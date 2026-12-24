"""① 수집: nginx access.jsonl을 cursors 위치부터 읽어 logs에 넣기

- 끝에 줄바꿈이 없는 줄은 다음 번으로 미룸 (nginx가 아직 쓰는 중일 수 있음)
- inode가 바뀌거나 파일이 작아지면 처음부터 (로그 회전. Windows 바인드 마운트는 inode를 믿기 어려워 둘 다 확인)
- 노이즈(진짜 헬스체크, request_id 없는 줄)는 버림
- 수집 룰(config/collect_rules.yml: drop_paths, drop_ips)에 걸리는 줄도 버림
- 버린 줄도 커서는 넘김
- 한 줄이 실패해도 멈추지 않음: 오류로 남기고 건너뛴 뒤 커서를 넘김
- logs INSERT와 커서 갱신은 한 트랜잭션

보안 원칙: 요청을 버리는 것은 "분석에서 숨기는 것"이라 위험하다. 그래서 공격자가 마음대로
바꿀 수 있는 값(User-Agent, X-Run-Id)만으로는 절대 버리지 않는다. 헬스체크는 공격자가 못 속이는
값(내부 IP = $remote_addr)으로 확인하고, 진짜 헬스체크와 똑같은 모양일 때만 버린다.
"""
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field

import yaml

import normalize

MAX_BYTES = 4 * 1024 * 1024  # 한 번에 읽는 최대 크기
DEFAULT_RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config", "collect_rules.yml")
DEFAULT_DROP_PATHS = ("/health", "/ping")
# 서버 내부로 믿는 대역 (nginx set_real_ip_from과 맞춤). 설정 파일 internal_ips로 덮어쓸 수 있음.
DEFAULT_INTERNAL = ("127.0.0.0/8", "172.16.0.0/12")


@dataclass
class Result:
    read: int = 0        # 읽은 줄 (빈 줄 제외)
    inserted: int = 0
    noise: int = 0       # is_noise로 버림
    ruled: int = 0       # 수집 룰로 버림
    failed: int = 0

    @property
    def dropped(self) -> int:
        return self.noise + self.ruled


@dataclass
class Rules:
    drop_paths: tuple = DEFAULT_DROP_PATHS
    drop_ips: tuple = field(default_factory=tuple)                                    # ip_network 목록
    internal_ips: tuple = field(default_factory=lambda: tuple(
        ipaddress.ip_network(n) for n in DEFAULT_INTERNAL))                          # 내부로 믿는 대역


def _is_internal(ip, rules: "Rules") -> bool:
    """ip(= $remote_addr, 공격자가 못 속이는 값)가 내부 대역인가"""
    return ip is not None and any(ip in net for net in rules.internal_ips)


def peer_ip(rec: dict):
    """nginx $remote_addr(peer_ip). 헤더가 아니라 접속 주소라 공격자가 바꿀 수 없음"""
    return normalize._ip(normalize.rename_old(rec).get("peer_ip"))


def is_noise(rec: dict, ip, rules: "Rules") -> bool:
    """버리는 줄 (CONTRACTS.md 2절). 공격자가 바꿀 수 있는 값만으로는 안 버림.

    - ip는 반드시 peer_ip(rec)로 넘김. CLIENT_IP_FIELD(forwarded_ip 등)는 X-Forwarded-For 헤더라
      공격자가 127.0.0.1로 바꿔 넣을 수 있음
    - request_id 없음: nginx $request_id는 서버가 붙임(위조 불가). 없으면 옛 형식/비정상 줄 → 버림
    - 헬스체크: User-Agent는 공격자가 'healthcheck'로 바꿀 수 있으므로, 내부 IP에서 왔고
      진짜 헬스체크와 똑같은 모양(path == "/", 쿼리 없음)일 때만 버림
    """
    if normalize._val(rec.get("request_id")) is None:
        return True
    if (rec.get("user_agent") == "healthcheck"
            and _is_internal(ip, rules)
            and normalize._val(rec.get("path")) == "/"
            and normalize._val(rec.get("query")) is None):
        return True
    return False


def _nets(value, name) -> tuple:
    if value is None:
        value = []
    if not isinstance(value, list) or not all(isinstance(i, str) for i in value):
        raise ValueError(f"{name}는 문자열 목록이어야 함")
    return tuple(ipaddress.ip_network(i.strip(), strict=False) for i in value)   # 틀리면 ValueError


def parse_rules(data) -> Rules:
    """YAML에서 읽은 값 → Rules. 형식이 틀리면 ValueError. 빠진 항목은 기본값."""
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("최상위가 맵이 아님")
    unknown = set(data) - {"drop_paths", "drop_ips", "internal_ips"}
    if unknown:
        raise ValueError(f"모르는 항목: {sorted(unknown)}")

    paths = data.get("drop_paths", list(DEFAULT_DROP_PATHS))
    if paths is None:
        paths = []
    if not isinstance(paths, list) or not all(isinstance(p, str) and p.startswith("/") for p in paths):
        raise ValueError("drop_paths는 '/'로 시작하는 문자열 목록이어야 함")

    internal = data.get("internal_ips")
    if internal is None and "internal_ips" not in data:
        internal_nets = tuple(ipaddress.ip_network(n) for n in DEFAULT_INTERNAL)
    else:
        internal_nets = _nets(internal, "internal_ips")

    return Rules(drop_paths=tuple(paths), drop_ips=_nets(data.get("drop_ips", []), "drop_ips"),
                 internal_ips=internal_nets)


def load_rules(path: str = DEFAULT_RULES_PATH) -> Rules:
    """수집 룰 파일 읽기. 없거나 형식이 틀리면 경고 한 줄 남기고 기본값."""
    try:
        with open(path, encoding="utf-8") as f:
            return parse_rules(yaml.safe_load(f))
    except FileNotFoundError:
        print(f"[수집 경고] 수집 룰 파일 없음: {path}. 기본값 사용")
    except (yaml.YAMLError, ValueError) as e:
        msg = " ".join(str(e).split())
        print(f"[수집 경고] 수집 룰 형식 오류: {path}: {msg}. 기본값 사용")
    return Rules()


# 버려도 되는 평범한 경로 글자. path는 디코딩 전 원본이라 %2e%2e, ;, \ 같은 글자가 그대로 들어 있음
PLAIN_PATH = re.compile(r"[A-Za-z0-9._~/-]*")


def is_plain_path(path: str) -> bool:
    """다른 주소로 바뀔 수 있는 모양이 없으면 참. /health/../admin 은 앱에 따라 /admin 이 됨"""
    return (PLAIN_PATH.fullmatch(path) is not None and "//" not in path
            and not any(seg in (".", "..") for seg in path.split("/")))


def path_matches(path, rule: str) -> bool:
    """정확히 같거나 "rule/"로 시작하면 참 (경로 경계 기준). 비튼 경로는 버리지 않고 분석함"""
    if not isinstance(path, str) or not (path == rule or is_plain_path(path)):
        return False
    base = rule.rstrip("/")
    return path == rule or path == base or path.startswith(base + "/")


def is_plain_request(rec: dict) -> bool:
    """공격 내용을 실을 자리가 없는 요청이면 참: GET·HEAD, 쿼리 없음, 디코이 표시 없음. rec는 rename_old를 거친 것"""
    return (rec.get("method") in ("GET", "HEAD")
            and normalize._val(rec.get("query")) is None
            and normalize._val(rec.get("bait_event")) is None
            and rec.get("used_bait_token") in (None, "", "-", 0, "0"))


def is_ruled_out(rec: dict, ip, rules: Rules) -> bool:
    """수집 룰에 걸리면 참. ip는 normalize.client_ip 결과(없으면 None).

    경로는 받은 그대로의 주소로 봄. 예전 로그의 path는 nginx가 정리한 주소라, /x/..%2fhealth 도 /health로 적힘
    """
    new = normalize.rename_old(rec)
    path = normalize._val(new.get("path"))
    if is_plain_request(new) and any(path_matches(path, r) for r in rules.drop_paths):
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
                ip = normalize.client_ip(rec, ip_field)
                if is_noise(rec, peer_ip(rec), rules):   # 헬스체크 확인은 헤더가 아닌 접속 주소로
                    res.noise += 1
                    continue
                if is_ruled_out(rec, ip, rules):
                    res.ruled += 1
                    continue
                row = normalize.to_log_row(rec, ip_field)
                with conn.transaction():  # savepoint: 이 줄만 되돌림
                    res.inserted += normalize.insert_log(cur, row)
            except Exception as e:
                res.failed += 1
                print(f"[수집 오류] {path}@{here}: {type(e).__name__}: {e} | {line[:200]!r}")
        _save_cursor(cur, name, st.st_ino, offset + len(chunk))
    if res.read:
        print(f"[수집] 읽음 {res.read} / 버림 {res.dropped} (노이즈 {res.noise}, 룰 {res.ruled})")
    return res
