"""psycopg 연결, 시작할 때 스키마 적용"""
import os
import re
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


def statements(sql: str) -> list[str]:
    """schema.sql 을 문 하나씩으로 나눔 (-- 주석을 지우고 ; 로). schema.sql 에는 함수나 ; 가 든 글자가 없음"""
    body = re.sub(r"--[^\n]*", "", sql)
    return [s.strip() for s in body.split(";") if s.strip()]


def apply_schema(retries: int = 30) -> bool:
    """db/schema.sql 을 DB에 적용 (워커가 시작할 때 한 번). 모두 적용되면 True.
    모든 문이 IF NOT EXISTS 라 기존 표와 데이터는 그대로 두고, 새로 생긴 표·인덱스만 만듦.
    그래서 schema.sql 에 표가 더해져도 팀원마다 DB를 지우거나 psql 로 적용할 필요가 없음.
    - 문 하나씩 적용: 하나가 실패해도(예: 예전 칸 이름 그대로인 DB에서 인덱스) 나머지 새 표는 만듦
    - 실패해도 워커는 멈추지 않고 이유와 해결 방법을 출력함
    - schema.sql 의 SET TIME ZONE 이 워커 연결에 남지 않게 따로 연결해서 적용함"""
    path = schema_path()
    if path is None:
        print("[db] 스키마 파일을 못 찾아 적용하지 않음 (SCHEMA_FILE 또는 db/schema.sql)")
        return False
    with open(path, encoding="utf-8") as f:
        stmts = statements(f.read())
    failed = []
    with connect(retries) as conn:
        for s in stmts:
            try:
                conn.execute(s)
            except psycopg.Error as e:
                failed.append((s.splitlines()[0], str(e).strip().splitlines()[0]))
    if not failed:
        print(f"[db] 스키마 적용: {path} ({len(stmts)}문)")
        return True
    print(f"[db] 스키마 적용: {path} ({len(stmts)}문 중 {len(failed)}문 실패)")
    for head, err in failed:
        print(f"[db]   실패: {head} → {err}")
    print("[db]   이 DB는 예전 db/schema.sql로 만들어져 표 구조(칸 이름 등, 예: c_ip, cs_uri_stem)가 지금과 다릅니다. "
          "이대로는 수집·탐지가 실패할 수 있습니다")
    print("[db]   지워도 되는 로컬 DB면 docker compose down -v 후 다시 띄우세요 (DB 내용이 지워짐). "
          "서버 DB면 지우지 말고 담당자와 확인하세요")
    return False
