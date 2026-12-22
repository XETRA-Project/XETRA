"""워커가 시작할 때 db/schema.sql 을 적용 (기존 DB에도 새 표가 생기게). 다시 적용해도 안전한지 확인"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import db  # noqa: E402

# 컨테이너(compose가 붙인 /app/schema.sql)와 저장소(worker/../db/schema.sql) 둘 다에서 돌게 (test_sigma.py와 같은 방식)
WORKER = Path(__file__).resolve().parents[1]
SCHEMA = next(p for p in (WORKER / "schema.sql", WORKER.parent / "db" / "schema.sql") if p.is_file())


def test_finds_schema_without_env(monkeypatch):
    monkeypatch.delenv("SCHEMA_FILE", raising=False)
    assert Path(db.schema_path()).resolve() == SCHEMA


def test_schema_file_env_wins(monkeypatch, tmp_path):
    f = tmp_path / "s.sql"
    f.write_text("SELECT 1;", encoding="utf-8")
    monkeypatch.setenv("SCHEMA_FILE", str(f))
    assert db.schema_path() == str(f)
    monkeypatch.setenv("SCHEMA_FILE", str(tmp_path / "없음.sql"))
    assert db.schema_path() is None
    assert db.apply_schema() is False      # 파일이 없으면 적용하지 않고 워커는 계속


def test_schema_is_safe_to_apply_again():
    sql = re.sub(r"--[^\n]*", "", SCHEMA.read_text(encoding="utf-8"))
    creates = re.findall(r"CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX)\b[^;]*", sql, re.I)
    assert creates and all(re.search(r"IF NOT EXISTS", c, re.I) for c in creates)
    assert not re.search(r"\b(DROP|ALTER|TRUNCATE|DELETE|UPDATE|INSERT)\b", sql, re.I)
    assert "decoy_hits" in sql and "CREATE TABLE IF NOT EXISTS users" in sql and "user_sessions" in sql


def test_apply_schema_runs_file_on_own_connection(monkeypatch):
    ran = []

    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            ran.append("closed")

        def execute(self, sql):
            ran.append(sql)

    monkeypatch.delenv("SCHEMA_FILE", raising=False)
    monkeypatch.setattr(db, "connect", lambda retries=30: Conn())
    assert db.apply_schema() is True
    stmts = db.statements(SCHEMA.read_text(encoding="utf-8"))
    assert ran == stmts + ["closed"]   # 문 하나씩, 따로 연결해 적용하고 닫음 (SET TIME ZONE이 워커 연결에 안 남게)
    assert stmts[0] == "SET TIME ZONE 'Asia/Seoul'" and stmts[-1].startswith("CREATE INDEX IF NOT EXISTS ix_user_sessions_user")
    assert not any("--" in s for s in stmts)


def test_old_db_does_not_stop_worker(monkeypatch, capsys):
    # 예전 칸 이름(c_ip 등) 그대로인 DB: logs 인덱스는 실패해도 나머지(decoy_hits 등)는 만들고 워커는 계속
    ran = []

    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def execute(self, sql):
            if sql.startswith("CREATE INDEX IF NOT EXISTS ix_logs_ip_time"):
                raise db.psycopg.errors.UndefinedColumn('column "ip" does not exist')
            ran.append(sql)

    monkeypatch.delenv("SCHEMA_FILE", raising=False)
    monkeypatch.setattr(db, "connect", lambda retries=30: Conn())
    assert db.apply_schema() is False
    assert any(s.startswith("CREATE TABLE IF NOT EXISTS decoy_hits") for s in ran)
    out = capsys.readouterr().out
    assert "1문 실패" in out and 'column "ip" does not exist' in out and "docker compose down -v" in out
    assert "예전 db/schema.sql로 만들어져" in out and "서버 DB면 지우지 말고" in out   # 서버 DB를 무심코 지우지 않게
