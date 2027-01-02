"""미끼 설정 화면 API 시험 (DB·docker 없이). 실행: python -m pytest -q api/tests  (fastapi, httpx, pytest 필요)

DB는 가짜 연결로, nginx 감시 스크립트(nginx/xetra-reload.sh)는 결과만 돌려주는 함수로 대신함
"""
import datetime
import json
import os
import sys
import types

import pytest

pytest.importorskip("httpx")
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["BAIT_TOOL_DIR"] = os.path.join(ROOT, "tools", "bait")
sys.path.insert(0, os.path.join(ROOT, "api"))


class FakeDB:
    """decoy_changes·decoy_pending 흉내. fail: 이 글자가 든 SQL은 실패, fail_once: 한 번만"""
    def __init__(self):
        self.rows, self.pending, self.last, self.fail, self.fail_once = [], {}, [], None, None

    def cursor(self):
        return self

    def execute(self, sql, args=()):
        if self.fail and self.fail in sql:
            raise RuntimeError("db down")
        if self.fail_once and self.fail_once in sql:
            self.fail_once = None
            raise RuntimeError("connection lost")
        if "INSERT INTO decoy_pending" in sql:
            client, before, after, renamed, key = args
            i = len(self.rows) + 1
            self.rows.append({"id": i, "client": client, "on_before": json.loads(before), "on_after": json.loads(after),
                              "renamed": renamed, "ok": False, "message": "진행 중"})
            self.pending[i] = key
            self.last = [{"change_id": i}]
            return
        if "DELETE FROM decoy_pending" in sql:
            i, ok, message = args
            if self.pending.pop(i, None):
                self.rows[i - 1].update(ok=ok, message=message)
            return
        if "SELECT change_id, change_key" in sql:
            self.last = [{"change_id": i, "change_key": k} for i, k in self.pending.items()]
            return
        if "INSERT INTO decoy_changes" in sql:
            client, before, after, renamed, ok, message = args
            self.rows.append({"id": len(self.rows) + 1, "client": client, "on_before": json.loads(before),
                              "on_after": json.loads(after), "renamed": renamed, "ok": ok, "message": message})
        self.last = [{**r, "pending": r["id"] in self.pending} for r in self.rows[::-1]]

    def fetchone(self):
        return dict(self.last[0])

    def fetchall(self):
        return [dict(r) for r in self.last]


DB = [None]
fake_main = types.ModuleType("main")
fake_main.get_conn = lambda: (yield DB[0])
# 가짜 main 으로 decoys 를 따로 불러옴 (다른 시험이 진짜 main 으로 불러 둔 decoys 와 섞이지 않게)
real = {m: sys.modules.pop(m, None) for m in ("main", "decoys")}
sys.modules["main"] = fake_main
import decoys as D  # noqa: E402
for m, mod in real.items():
    if mod is not None:
        sys.modules[m] = mod
    else:
        sys.modules.pop(m, None)
B = D.B
# 로그인·권한은 test_auth.py 에서 봄. 여기서는 디코이 설정 권한이 있는 사용자로
USER = {"id": 1, "username": "tester", "role": "user", "can_edit_decoys": True}
HEAD = {"X-Xetra-Action": "apply-decoys"}
ON = {k: True for k in B.BAITS}


class App:
    def __init__(self, d):
        self.dir, self.reloads, self.status = d, 0, ("ok", "")
        app = FastAPI()
        app.include_router(D.router)
        app.dependency_overrides[D.need_edit_decoys] = lambda: USER
        self.c = TestClient(app, raise_server_exceptions=False)

    def reload(self):
        self.reloads += 1
        return self.status

    def path(self, n="bait.json"):
        return os.path.join(self.dir, n)

    def plan(self):
        return B.load(self.path())

    def files(self):
        return {n: open(self.path(n), encoding="utf-8").read() for n in B.FILES + ("bait.json",)}

    def get(self):
        return self.c.get("/api/decoys/config")

    def post(self, rename=False, **on):
        return self.c.post("/api/decoys/config", json={"on": {**ON, **on}, "rename": rename}, headers=HEAD)


@pytest.fixture
def app(tmp_path, monkeypatch):
    live, ctl = tmp_path / "live", tmp_path / "ctl"
    live.mkdir()
    ctl.mkdir()
    p = B.make_plan(random=True)
    B.write_files(B.render(p), str(live))
    B.save(p, str(live / "bait.json"))
    DB[0] = FakeDB()
    a = App(str(live))
    for k, v in {"NGINX_DIR": str(live), "CTL_DIR": str(ctl), "CONTROL": True, "_reload": a.reload}.items():
        monkeypatch.setattr(D, k, v)
    return a


def test_turning_one_off_keeps_names(app):
    before = app.plan()["names"]
    assert app.post(robots=False).status_code == 200
    assert app.plan()["names"] == before and app.plan()["on"] == {**ON, "robots": False}


@pytest.mark.parametrize("bad", ["", "{broken", "{}", "[]", "null", '{"names": {}}',
                                 '{"kind": "xetra-bait-plan", "version": 1, "on": {}, "names": {}}'])
def test_damaged_plan_is_never_overwritten(app, bad):
    with open(app.path(), "w", encoding="utf-8") as f:
        f.write(bad)
    before = app.files()
    for kw in ({"robots": False}, {"rename": True}):
        r = app.post(**kw)
        assert r.status_code == 409 and "계획서 손상" in r.json()["detail"]
    assert app.files() == before and app.reloads == 0
    g = app.get().json()
    assert (g["source"], g["control"], g["groups"], g["names"]) == ("damaged", False, [], {})
    assert "계획서 손상" in g["plan_problem"]


def test_damaged_plan_points_to_last_applied(app):
    assert app.post(rename=True).status_code == 200
    applied, app.status = app.plan(), ("testfail", "bad")
    assert app.post(rename=True).status_code == 502         # 실패한 변경은 되살릴 것에 넣지 않음
    with open(app.path(), "w") as f:
        f.write("{")
    assert B.APPLIED in app.get().json()["plan_problem"]
    assert B.load(app.path(B.APPLIED)) == applied            # 마지막 변경이 취소되지 않음 (지금 이름 그대로)


def test_first_view_makes_last_applied(app):
    app.get()
    assert B.load(app.path(B.APPLIED)) == app.plan()


def test_last_applied_write_failure_does_not_fail_apply(app, monkeypatch):
    def fail(d):
        raise OSError("disk full")
    monkeypatch.setattr(B, "keep_applied", fail)
    r = app.post(robots=False)
    assert r.status_code == 200 and B.APPLIED in r.json()["warnings"][0]


def test_damaged_plan_points_to_backup_without_last_applied(app):
    assert app.post(robots=False).status_code == 200      # 백업이 하나 생김
    os.remove(app.path(B.APPLIED))
    with open(app.path(), "w") as f:
        f.write("{")
    stamp, = os.listdir(app.path("backup"))
    assert "backup/%s/bait.json" % stamp in app.get().json()["plan_problem"]


def test_never_applied_folder_is_view_only(app):
    os.remove(app.path())
    g = app.get().json()
    assert (g["source"], g["control"], g["plan_problem"]) == ("default", False, "")
    assert app.post(robots=False).status_code == 403


def test_failed_reload_restores(app):
    before, app.status = app.files(), ("testfail", "bad")
    assert app.post(rename=True).status_code == 502
    assert app.files() == before


# ── 바꾼 기록: 적용 전에 "진행 중"으로 남기고, 끝나면 결과를 적음

def row(i=-1):
    r = DB[0].rows[i]
    return r["ok"], r["message"], r["id"] in DB[0].pending


def test_history_of_success_and_failure(app):
    assert app.post(robots=False).status_code == 200
    assert row() == (True, "", False)
    app.status = ("testfail", "syntax")
    assert app.post().status_code == 502
    ok, msg, pending = row()
    assert not ok and "syntax" in msg and not pending


def test_record_is_pending_while_applying(app, monkeypatch):
    seen = []
    monkeypatch.setattr(D, "_reload", lambda: seen.append(row()) or ("ok", ""))
    app.post(robots=False)
    assert seen == [(False, "진행 중", True)]


def test_no_change_without_record(app):
    before, DB[0].fail = app.files(), "INSERT INTO decoy_pending"
    assert app.post(robots=False).status_code == 503
    assert app.files() == before and app.reloads == 0


def test_connection_lost_after_apply_uses_new_connection(app):
    DB[0].fail_once = "DELETE FROM decoy_pending"
    r = app.post(robots=False)
    assert r.status_code == 200 and r.json()["warnings"] == []
    assert row() == (True, "", False)


def test_db_down_after_apply_is_filled_in_later(app, monkeypatch):
    def reload():
        DB[0].fail = "decoy_"         # nginx가 다시 읽는 사이에 DB가 죽음
        return app.reload()
    monkeypatch.setattr(D, "_reload", reload)
    r = app.post(robots=False)
    assert r.status_code == 200 and "진행 중" in r.json()["warnings"][0]     # 적용됐으므로 실패라고 답하지 않음
    assert app.plan()["on"]["robots"] is False
    monkeypatch.setattr(D, "_reload", app.reload)
    DB[0].fail = None
    assert row() == (False, "진행 중", True)
    h = app.get().json()["history"]
    assert len(h) == 1 and h[0]["ok"] and not h[0]["pending"]
    n = app.reloads
    app.get()
    assert app.reloads == n            # 정리가 끝났으면 다시 읽기를 또 부탁하지 않음


@pytest.mark.parametrize("stop", ["write_files", "save"])
def test_api_killed_while_applying(app, monkeypatch, stop):
    """설정을 쓰는 중에 API가 통째로 꺼짐 (되돌리기도 못 함) → 다시 켜진 뒤 bait.json 기준으로 맞춤"""
    before, real = app.files(), getattr(B, stop)

    def die(*a):
        if stop == "save":            # 설정 3개는 새것, bait.json 은 아직 예전 것
            raise SystemExit
        with open(app.path(B.FILES[0]), "w") as f:
            f.write("half")
        raise SystemExit
    monkeypatch.setattr(B, stop, die)
    monkeypatch.setattr(B, "copy_file", lambda *a: None)
    try:
        app.post(rename=True)
    except BaseException:
        pass
    monkeypatch.setattr(B, stop, real)
    assert app.files() != before and row() == (False, "진행 중", True)
    h = app.get().json()["history"]
    assert not h[0]["ok"] and not h[0]["pending"] and "반영되지 않음" in h[0]["message"]
    assert app.files() == before and app.reloads == 1


def test_api_killed_after_writing(app, monkeypatch):
    """bait.json 까지 쓴 뒤 꺼짐 → 적용된 것으로 채움"""
    def die():
        raise SystemExit
    monkeypatch.setattr(D, "_reload", die)
    monkeypatch.setattr(B, "copy_file", lambda *a: None)
    try:
        app.post(robots=False)
    except BaseException:
        pass
    monkeypatch.setattr(D, "_reload", app.reload)
    assert app.post(robots=False).status_code == 400       # 다음 적용 전에도 정리함 (이미 꺼져 있어 바뀐 것 없음)
    ok, msg, pending = row(0)
    assert ok and not pending and app.reloads == 1


def test_pending_waits_while_plan_is_damaged(app):
    app.post(robots=False)
    DB[0].pending[1] = "x"
    with open(app.path(), "w") as f:
        f.write("{")
    assert app.get().json()["history"][0]["pending"] is True


def test_rename_keeps_watching_old_names(app):
    old = app.plan()["names"]
    g = app.post(rename=True).json()["config"]
    watched = {o["key"]: o["value"] for o in g["old_names"]}
    assert watched["admin_path"] == old["admin_path"] and watched["role_header"] == old["role_header"]
    assert old["admin_path"] in app.files()["xetra_server.conf"]
    app.post(robots=False)
    assert old["admin_path"] not in app.files()["xetra_server.conf"]
    assert app.plan()["names"]["token_prefix"] == old["token_prefix"]


# ── DB가 꺼져 있으면 503과 이유 (아무것도 바꾸지 않음)

def test_db_error_before_apply_is_503(app):
    before, DB[0].fail = app.files(), "SELECT change_id, change_key"
    r = app.post(robots=False)
    assert r.status_code == 503 and "적용하지 않았습니다" in r.json()["detail"]
    assert app.files() == before and app.reloads == 0


def test_db_unreachable_is_503(app):
    """진짜 get_conn (dbconn.py, main.py 가 그대로 내보냄): 연결하지 못하면 500이 아니라 503"""
    import ast

    class OperationalError(Exception):
        pass

    def connect(*a, **kw):
        raise OperationalError("connection refused")
    with open(os.path.join(ROOT, "api", "dbconn.py"), encoding="utf-8") as f:
        fn = next(n for n in ast.parse(f.read()).body if isinstance(n, ast.FunctionDef) and n.name == "get_conn")
    ns = {"psycopg": types.SimpleNamespace(connect=connect, OperationalError=OperationalError), "DATABASE_URL": "",
          "dict_row": None, "sys": sys, "HTTPException": D.HTTPException}
    exec(compile(ast.Module([fn], []), "dbconn.py", "exec"), ns)
    api = FastAPI()
    api.include_router(D.router)
    api.dependency_overrides[fake_main.get_conn] = ns["get_conn"]
    api.dependency_overrides[D.need_edit_decoys] = lambda: USER
    before = app.files()
    r = TestClient(api, raise_server_exceptions=False).post("/api/decoys/config", json={"on": ON, "rename": True}, headers=HEAD)
    assert r.status_code == 503 and "DB" in r.json()["detail"]
    assert app.files() == before and app.reloads == 0


class StatusDB(FakeDB):
    """현황 조회용: 걸린 기록이 하나도 없음"""
    def execute(self, sql, args=()):
        self.last = [{"now": datetime.datetime.now(datetime.timezone.utc)}] if "SELECT now()" in sql else []


def test_status_is_unknown_while_plan_is_damaged(app):
    DB[0] = StatusDB()

    def on():
        s = app.c.get("/api/decoys/status").json()
        return {x["on"] for x in s["chains"]}, {x["on"] for x in s["baits"]}
    assert on() == ({True}, {True})
    with open(app.path(), "w") as f:
        f.write("{")
    assert on() == ({None}, {None})


class HitDB(FakeDB):
    """현황 조회용: 디코이 관리 주소에 세 IP가 왔고 그중 하나만 토큰을 넣음"""
    def execute(self, sql, args=()):
        now = datetime.datetime.now(datetime.timezone.utc)
        hit = lambda ip, ev, bid: {"ip": ip, "ev": ev, "bid": bid, "n": 1, "first_seen": now, "last_seen": now}
        self.last = [{"now": now}] if "SELECT now()" in sql else [
            hit("192.0.2.1", "path_hit", "admin-1"), hit("192.0.2.2", "path_hit", "admin-1"),
            hit("192.0.2.3", "path_hit", "admin-1"), hit("192.0.2.3", "token_issued", "token-1"),
            hit("192.0.2.3", "token_reused", "admin-1"), hit("192.0.2.4", "token_reused", "diag-1"),
        ] if "GROUP BY 1, 2, 3" in sql else []


def test_status_counts_token_use_at_admin(app):
    DB[0] = HitDB()
    chains = {x["key"]: {s["key"]: s["sources"] for s in x["steps"]} for x in app.c.get("/api/decoys/status").json()["chains"]}
    assert chains["robots"] == {"robots_served": 0, "admin_hit": 3, "admin_token": 1}   # 다른 곳에 넣은 토큰은 세지 않음


def test_diag_stays_on_while_another_decoy_points_to_it(app):
    def on(**off):
        assert app.post(**off).status_code == 200
        DB[0] = StatusDB()
        s = app.c.get("/api/decoys/status").json()
        DB[0] = FakeDB()
        return {x["bait_id"]: x["on"] for x in s["baits"]}, {x["key"]: x["on"] for x in s["chains"]}
    baits, chains = on(note=False, config=False, ops=False)
    assert baits["diag-1"] and baits["token-1"] and not baits["note-1"] and not baits["token-2"]
    assert chains["robots"] and not chains["note"]
    baits, _ = on(robots=False, note=False, config=False, ops=False)
    assert not baits["diag-1"] and not baits["token-1"]


def test_history_keeps_who_changed(app):
    """바꾼 기록에는 요청한 IP 대신 로그인한 사람의 아이디 (docs/DASHBOARD.md 5-4절)"""
    assert app.post(robots=False).status_code == 200
    assert DB[0].rows[-1]["client"] == "tester"
