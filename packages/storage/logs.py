"""정규화된 접근 로그를 PostgreSQL에 저장한다."""
from psycopg.types.json import Jsonb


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
