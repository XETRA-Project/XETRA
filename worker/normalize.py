"""nginx JSON → logs 행 (docs/CONTRACTS.md 3절)

값은 바꾸지 않고 이름과 형식만 바꾼다. URL 디코딩 금지.
"""
import ipaddress
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

EMPTY = ("", "-")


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


def client_ip(rec: dict, ip_field: str):
    """CLIENT_IP_FIELD 값 → IP로 안 되면 peer_ip → 그것도 안 되면 None"""
    v = rec.get(ip_field)
    if ip_field == "xff" and isinstance(v, str):
        v = v.split(",")[0]
    return _ip(v) or _ip(rec.get("peer_ip"))


def _int(v):
    v = _val(v)
    return None if v is None else int(v)


def _float(v):
    v = _val(v)
    return None if v is None else float(v)


def to_log_row(rec: dict, ip_field: str) -> dict:
    """nginx JSON 한 줄(dict) → logs INSERT용 dict. 잘못된 값이면 예외."""
    return {
        "time": datetime.fromtimestamp(float(rec["time_unix_s"]), tz=timezone.utc),
        "source": "web",
        "c_ip": client_ip(rec, ip_field),
        "cs_method": _val(rec.get("method")),
        "cs_uri_stem": _val(rec.get("path")),
        "cs_uri_query": _val(rec.get("query")),
        "sc_status": _int(rec.get("status")),
        "cs_user_agent": _val(rec.get("user_agent")),
        "cs_referer": _val(rec.get("referer")),
        "cs_host": _val(rec.get("host")),
        "bytes": _int(rec.get("response_body_bytes")),
        "req_time": _float(rec.get("duration_s")),
        "decoy": rec.get("decoy") in (1, "1", True),
        "request_id": _val(rec.get("request_id")),
        "testbed": _val(rec.get("target")),
        "run_id": _val(rec.get("run_id")),
        "raw": rec,
    }


COLUMNS = ["time", "source", "c_ip", "cs_method", "cs_uri_stem", "cs_uri_query", "sc_status",
           "cs_user_agent", "cs_referer", "cs_host", "bytes", "req_time", "decoy",
           "request_id", "testbed", "run_id", "raw"]

INSERT_SQL = (
    f"INSERT INTO logs ({', '.join(COLUMNS)}) "
    f"VALUES ({', '.join('%(' + c + ')s' for c in COLUMNS)}) "
    "ON CONFLICT DO NOTHING"
)


def insert_log(cur, row: dict) -> int:
    """logs에 한 줄. request_id가 이미 있으면 넣지 않음. 넣은 줄 수(0/1) 반환."""
    cur.execute(INSERT_SQL, {**row, "raw": Jsonb(row["raw"])})
    return cur.rowcount
