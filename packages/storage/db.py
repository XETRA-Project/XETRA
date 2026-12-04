"""psycopg 연결"""
import os
import time

import psycopg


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
