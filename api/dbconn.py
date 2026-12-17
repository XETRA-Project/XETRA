"""DB 연결: 요청마다 하나 (FastAPI 의존성)

main.py(사건 API), auth.py(로그인 확인), dashboard.py가 같은 함수를 의존성으로 써서
한 요청 안에서는 연결이 하나만 열림 (FastAPI가 같은 의존성 결과를 요청 안에서 재사용)
"""
import os
import sys

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://xetra:xetra@localhost:5432/xetra")


def get_conn():
    try:
        conn = psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)
    except psycopg.OperationalError as e:
        print("[api] DB 연결 실패: %s" % e, file=sys.stderr)
        raise HTTPException(503, "DB에 연결할 수 없어 처리하지 않았습니다 (DB 확인 필요)")
    with conn:
        yield conn
