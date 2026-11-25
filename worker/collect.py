"""① 수집: nginx access.jsonl을 cursors 위치부터 읽어 logs에 넣기

- 끝에 줄바꿈이 없는 줄은 다음 번으로 미룸 (nginx가 아직 쓰는 중일 수 있음)
- inode가 바뀌거나 파일이 작아지면 처음부터 (로그 회전. Windows 바인드 마운트는 inode를 믿기 어려워 둘 다 확인)
- 노이즈(healthcheck, request_id 없는 줄)는 버림
- 한 줄이 실패해도 멈추지 않음: 오류로 남기고 건너뛴 뒤 커서를 넘김
- logs INSERT와 커서 갱신은 한 트랜잭션
"""
import json
import os
from dataclasses import dataclass

import normalize

MAX_BYTES = 4 * 1024 * 1024  # 한 번에 읽는 최대 크기


@dataclass
class Result:
    inserted: int = 0
    dropped: int = 0
    failed: int = 0


def is_noise(rec: dict) -> bool:
    """CONTRACTS.md 2절: nginx에서 버리는 줄"""
    return rec.get("user_agent") == "healthcheck" or normalize._val(rec.get("request_id")) is None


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


def collect(conn, path: str, ip_field: str) -> Result:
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
            try:
                rec = json.loads(line.decode("utf-8", "replace"))
                if is_noise(rec):
                    res.dropped += 1
                    continue
                row = normalize.to_log_row(rec, ip_field)
                with conn.transaction():  # savepoint: 이 줄만 되돌림
                    res.inserted += normalize.insert_log(cur, row)
            except Exception as e:
                res.failed += 1
                print(f"[수집 오류] {path}@{here}: {type(e).__name__}: {e} | {line[:200]!r}")
        _save_cursor(cur, name, st.st_ino, offset + len(chunk))
    return res
