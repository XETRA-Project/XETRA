"""① 수집: nginx access.jsonl을 cursors 위치부터 읽어 logs에 넣기

- 끝에 줄바꿈이 없는 줄은 다음 번으로 미룸 (nginx가 아직 쓰는 중일 수 있음)
- inode가 바뀌거나 파일이 작아지면 처음부터 (로그 회전. Windows 바인드 마운트는 inode를 믿기 어려워 둘 다 확인)
- 노이즈(healthcheck, request_id 없는 줄)는 버림
- 수집 룰(policies/collect_rules.yml: drop_paths, drop_ips)에 걸리는 줄도 버림
- 버린 줄도 커서는 넘김
- 한 줄이 실패해도 멈추지 않음: 오류로 남기고 건너뛴 뒤 커서를 넘김
- logs INSERT와 커서 갱신은 한 트랜잭션
"""
import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from packages.adapters.nginx import parser as normalize
from packages.storage.logs import insert_log

MAX_BYTES = 4 * 1024 * 1024  # 한 번에 읽는 최대 크기
DEFAULT_RULES_PATH = str(Path(__file__).resolve().parents[2] / "policies" / "collect_rules.yml")
DEFAULT_DROP_PATHS = ("/health", "/ping")


@dataclass
class Result:
    read: int = 0      # 읽은 줄 (빈 줄 제외)
    inserted: int = 0
    noise: int = 0     # is_noise로 버림
    ruled: int = 0     # 수집 룰로 버림
    failed: int = 0

    @property
    def dropped(self) -> int:
        return self.noise + self.ruled


@dataclass
class Rules:
    drop_paths: tuple = DEFAULT_DROP_PATHS
    drop_ips: tuple = field(default_factory=tuple)  # ip_network 목록


def is_noise(rec: dict) -> bool:
    """CONTRACTS.md 2절: nginx에서 버리는 줄"""
    return rec.get("user_agent") == "healthcheck" or normalize._val(rec.get("request_id")) is None


def parse_rules(data) -> Rules:
    """YAML에서 읽은 값 → Rules. 형식이 틀리면 ValueError. 빠진 항목은 기본값."""
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("최상위가 맵이 아님")
    unknown = set(data) - {"drop_paths", "drop_ips"}
    if unknown:
        raise ValueError(f"모르는 항목: {sorted(unknown)}")

    paths = data.get("drop_paths", list(DEFAULT_DROP_PATHS))
    if paths is None:
        paths = []
    if not isinstance(paths, list) or not all(isinstance(p, str) and p.startswith("/") for p in paths):
        raise ValueError("drop_paths는 '/'로 시작하는 문자열 목록이어야 함")

    ips = data.get("drop_ips", [])
    if ips is None:
        ips = []
    if not isinstance(ips, list) or not all(isinstance(i, str) for i in ips):
        raise ValueError("drop_ips는 문자열 목록이어야 함")
    nets = tuple(ipaddress.ip_network(i.strip(), strict=False) for i in ips)  # 틀리면 ValueError

    return Rules(drop_paths=tuple(paths), drop_ips=nets)


def load_rules(path: str = DEFAULT_RULES_PATH) -> Rules:
    """수집 룰 파일 읽기. 없거나 형식이 틀리면 경고 한 줄 남기고 기본값."""
    try:
        with open(path, encoding="utf-8") as f:
            return parse_rules(yaml.safe_load(f))
    except FileNotFoundError:
        print(f"[수집 경고] 수집 룰 파일 없음: {path}. 기본값 사용 (drop_paths={list(DEFAULT_DROP_PATHS)}, drop_ips=[])")
    except (yaml.YAMLError, ValueError) as e:
        msg = " ".join(str(e).split())  # YAML 오류는 여러 줄이라 한 줄로
        print(f"[수집 경고] 수집 룰 형식 오류: {path}: {msg}. 기본값 사용 "
              f"(drop_paths={list(DEFAULT_DROP_PATHS)}, drop_ips=[])")
    return Rules()


def path_matches(path, rule: str) -> bool:
    """정확히 같거나 "rule/"로 시작하면 참 (경로 경계 기준)"""
    if not isinstance(path, str):
        return False
    base = rule.rstrip("/")
    return path == rule or path == base or path.startswith(base + "/")


def is_ruled_out(rec: dict, ip, rules: Rules) -> bool:
    """수집 룰에 걸리면 참. ip는 normalize.client_ip 결과(없으면 None)."""
    path = normalize._val(rec.get("path"))
    if any(path_matches(path, r) for r in rules.drop_paths):
        return True
    return ip is not None and any(ip in net for net in rules.drop_ips)


def _load_cursor(cur, name):
    cur.execute('SELECT inode, "offset" FROM cursors WHERE name = %s', (name,))
    row = cur.fetchone()
    return (row[0], row[1] or 0) if row else (None, 0)


def _save_cursor(cur, name, inode, offset):
    cur.execute(
        'INSERT INTO cursors (name, inode, "offset", updated_at) VALUES (%s, %s, %s, now()) '
        'ON CONFLICT (name) DO UPDATE SET inode = EXCLUDED.inode, "offset" = EXCLUDED."offset", '
        "updated_at = now()",
        (name, inode, offset),
    )


def collect(conn, path: str, ip_field: str, rules: Rules | None = None) -> Result:
    rules = rules or Rules()
    res = Result()
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return res

    name = f"collect:{path}"
    with conn.cursor() as cur:
        inode, offset = _load_cursor(cur, name)
    if inode != st.st_ino or st.st_size < offset:
        if inode is not None:
            print(f"[수집] 파일이 바뀜 (inode {inode}→{st.st_ino}, 크기 {st.st_size} < {offset}). 처음부터 읽음")
        offset = 0
    if st.st_size == offset:
        return res

    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read(MAX_BYTES)
    end = data.rfind(b"\n")
    if end < 0:
        return res  # 줄이 아직 덜 써짐
    chunk = data[: end + 1]

    with conn.transaction(), conn.cursor() as cur:
        line_off = offset
        for line in chunk.split(b"\n")[:-1]:
            here, line_off = line_off, line_off + len(line) + 1
            if not line.strip():
                continue
            res.read += 1
            try:
                rec = json.loads(line.decode("utf-8", "replace"))
                if is_noise(rec):
                    res.noise += 1
                    continue
                if is_ruled_out(rec, normalize.client_ip(rec, ip_field), rules):
                    res.ruled += 1
                    continue
                row = normalize.to_log_row(rec, ip_field)
                with conn.transaction():  # savepoint: 이 줄만 되돌림
                    res.inserted += insert_log(cur, row)
            except Exception as e:
                res.failed += 1
                print(f"[수집 오류] {path}@{here}: {type(e).__name__}: {e} | {line[:200]!r}")
        _save_cursor(cur, name, st.st_ino, offset + len(chunk))
    if res.read:
        print(f"[수집] 읽음 {res.read} / 버림 {res.dropped} (노이즈 {res.noise}, 룰 {res.ruled})")
    return res
