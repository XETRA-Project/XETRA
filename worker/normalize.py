"""nginx JSON → logs 행 (docs/CONTRACTS.md 3절, 이름은 docs/필드_이름표.md)

값은 바꾸지 않고 형식만 바꾼다. URL 디코딩 금지 (풀어 쓴 값은 탐지 엔진이 만듦).
예전 이름으로 찍힌 로그(xff, response_body_bytes 등)도 읽는다.
"""
import ipaddress
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

EMPTY = ("", "-")

# 예전 nginx 로그의 이름 → 새 이름
OLD_NAMES = {"client_ip": "ip", "req_body": "body", "response_body_bytes": "response_size",
             "duration_s": "response_time", "xff": "forwarded_ip", "jwt_header": "token_header",
             "jwt_unsigned": "token_unsigned", "honeytoken": "used_bait_token"}


def _val(v):
    """빈 값("", "-")은 None"""
    if v is None or (isinstance(v, str) and v in EMPTY):
        return None
    return v


def _ip(v):
    """IP로 해석되면 ip_address 객체, 아니면 None"""
    v = _val(v)
    if not isinstance(v, str):
        return None
    try:
        return ipaddress.ip_address(v.strip())
    except ValueError:
        return None


def rename_old(rec: dict) -> dict:
    """예전 이름을 새 이름으로 (새 이름이 이미 있으면 그대로)"""
    rec = dict(rec)
    if "raw_path" in rec:   # 예전 로그: path=$uri(정리된 주소), raw_path=받은 주소 그대로
        rec["path_normalized"] = rec.pop("path", None)
        rec["path"] = rec.pop("raw_path")
    for a, b in OLD_NAMES.items():
        if a in rec and b not in rec:
            rec[b] = rec.pop(a)
    return rec


def client_ip(rec: dict, ip_field: str):
    """CLIENT_IP_FIELD 값 → IP로 안 되면 peer_ip → 그것도 안 되면 None"""
    rec = rename_old(rec)
    ip_field = OLD_NAMES.get(ip_field, ip_field)
    v = rec.get(ip_field)
    if ip_field == "forwarded_ip" and isinstance(v, str):
        v = v.split(",")[0]
    return _ip(v) or _ip(rec.get("peer_ip"))


def _int(v):
    v = _val(v)
    return None if v is None else int(v)


def _float(v):
    v = _val(v)
    return None if v is None else float(v)


def _flag(v) -> bool:
    return v in (1, "1", True)


def to_log_row(rec: dict, ip_field: str) -> dict:
    """nginx JSON 한 줄(dict) → logs INSERT용 dict. 잘못된 값이면 예외. raw는 받은 그대로."""
    r = rename_old(rec)
    return {
        "time": datetime.fromtimestamp(float(r["time_unix_s"]), tz=timezone.utc),
        "source": "web",
        "ip": client_ip(r, ip_field),
        "method": _val(r.get("method")),
        "path": _val(r.get("path")),
        "query": _val(r.get("query")),
        "status": _int(r.get("status")),
        "user_agent": _val(r.get("user_agent")),
        "referer": _val(r.get("referer")),
        "host": _val(r.get("host")),
        "response_size": _int(r.get("response_size")),
        "response_time": _float(r.get("response_time")),
        "forwarded_ip": _val(r.get("forwarded_ip")),
        "request_bytes": _int(r.get("request_bytes")),
        "token_header": _val(r.get("token_header")),
        "token_unsigned": _val(None if r.get("token_unsigned") is None else str(r.get("token_unsigned"))),
        "body": _val(r.get("body")),
        "used_bait_token": _flag(r.get("used_bait_token")),
        "decoy": _flag(r.get("decoy")),
        "request_id": _val(r.get("request_id")),
        "testbed": _val(r.get("target")),
        "run_id": _val(r.get("run_id")),
        "raw": rec,
    }


COLUMNS = ["time", "source", "ip", "method", "path", "query", "status", "user_agent", "referer", "host",
           "response_size", "response_time", "forwarded_ip", "request_bytes", "token_header",
           "token_unsigned", "body", "used_bait_token", "decoy", "request_id", "testbed", "run_id", "raw"]

INSERT_SQL = (
    f"INSERT INTO logs ({', '.join(COLUMNS)}) "
    f"VALUES ({', '.join('%(' + c + ')s' for c in COLUMNS)}) "
    "ON CONFLICT DO NOTHING"
)


def insert_log(cur, row: dict) -> int:
    """logs에 한 줄. request_id가 이미 있으면 넣지 않음. 넣은 줄 수(0/1) 반환."""
    cur.execute(INSERT_SQL, {**row, "raw": Jsonb(row["raw"])})
    return cur.rowcount
