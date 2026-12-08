"""psycopg 연결, 시작할 때 스키마 적용"""
import os
import time
from typing import Optional

import psycopg

HERE = os.path.dirname(os.path.abspath(__file__))
# 컨테이너에서는 compose가 db/schema.sql을 /app/schema.sql로 붙임. 컨테이너 밖에서 돌리면 저장소의 db/schema.sql
SCHEMA_CANDIDATES = (os.path.join(HERE, "schema.sql"), os.path.join(HERE, "..", "db", "schema.sql"))


def connect(retries: int = 30) -> psycopg.Connection:
    """DATABASE_URL로 연결. 각 단계는 conn.transaction()으로 직접 트랜잭션을 연다."""
    url = os.environ["DATABASE_URL"]
    for i in range(retries):
        try:
            return psycopg.connect(url, autocommit=True)
        except psycopg.OperationalError as e:
            if i == retries - 1:
                raise
            print(f"[db] 연결 대기 중: {e}")
            time.sleep(1)


def schema_path() -> Optional[str]:
    """적용할 스키마 파일 (SCHEMA_FILE 이 있으면 그것). 없으면 None"""
    env = os.environ.get("SCHEMA_FILE")
    for p in ((env,) if env else SCHEMA_CANDIDATES):
        if os.path.isfile(p):
            return p
    return None


def apply_schema(retries: int = 30) -> bool:
    """db/schema.sql 을 DB에 적용 (워커가 시작할 때 한 번).
    모든 문이 IF NOT EXISTS 라 기존 표와 데이터는 그대로 두고, 새로 생긴 표·인덱스만 만듦.
    그래서 schema.sql 에 표가 더해져도 팀원마다 DB를 지우거나 psql 로 적용할 필요가 없음.
    schema.sql 의 SET TIME ZONE 이 워커 연결에 남지 않게 따로 연결해서 적용함"""
    path = schema_path()
    if path is None:
        print("[db] 스키마 파일을 못 찾아 적용하지 않음 (SCHEMA_FILE 또는 db/schema.sql)")
        return False
    with open(path, encoding="utf-8") as f:
        sql = f.read()
    with connect(retries) as conn:
        conn.execute(sql)
    print(f"[db] 스키마 적용: {path}")
    return True
