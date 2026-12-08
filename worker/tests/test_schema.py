"""워커가 시작할 때 db/schema.sql 을 적용 (기존 DB에도 새 표가 생기게). 다시 적용해도 안전한지 확인"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import db  # noqa: E402

REPO_SCHEMA = Path(__file__).resolve().parents[2] / "db" / "schema.sql"


def test_finds_repo_schema_outside_container(monkeypatch):
    monkeypatch.delenv("SCHEMA_FILE", raising=False)
    assert Path(db.schema_path()).resolve() == REPO_SCHEMA


def test_schema_file_env_wins(monkeypatch, tmp_path):
    f = tmp_path / "s.sql"
    f.write_text("SELECT 1;", encoding="utf-8")
    monkeypatch.setenv("SCHEMA_FILE", str(f))
    assert db.schema_path() == str(f)
    monkeypatch.setenv("SCHEMA_FILE", str(tmp_path / "없음.sql"))
    assert db.schema_path() is None
    assert db.apply_schema() is False      # 파일이 없으면 적용하지 않고 워커는 계속


def test_schema_is_safe_to_apply_again():
    sql = re.sub(r"--[^\n]*", "", REPO_SCHEMA.read_text(encoding="utf-8"))
    creates = re.findall(r"CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX)\b[^;]*", sql, re.I)
    assert creates and all(re.search(r"IF NOT EXISTS", c, re.I) for c in creates)
    assert not re.search(r"\b(DROP|ALTER|TRUNCATE|DELETE|UPDATE|INSERT)\b", sql, re.I)
    assert "decoy_hits" in sql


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
    assert ran == [REPO_SCHEMA.read_text(encoding="utf-8"), "closed"]   # 따로 연결해 적용하고 닫음 (SET TIME ZONE이 워커 연결에 안 남게)
