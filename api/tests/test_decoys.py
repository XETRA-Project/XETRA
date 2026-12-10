"""미끼 설정 화면 API 시험 (DB·docker 없이). 실행: python -m pytest -q api/tests  (fastapi, httpx, pytest 필요)

DB는 가짜 연결로, nginx 감시 스크립트(nginx/xetra-reload.sh)는 결과만 돌려주는 함수로 대신함
"""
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
    """decoy_changes 흉내"""
    def __init__(self):
        self.rows, self.last = [], []

    def cursor(self):
        return self

    def execute(self, sql, args=()):
        if "INSERT INTO decoy_changes" in sql:
            client, before, after, renamed, ok, message = args
            self.rows.append({"id": len(self.rows) + 1, "client": client, "on_before": json.loads(before),
                              "on_after": json.loads(after), "renamed": renamed, "ok": ok, "message": message})
        self.last = self.rows[::-1]

    def fetchall(self):
        return [dict(r) for r in self.last]


DB = [None]
fake_main = types.ModuleType("main")
fake_main.get_conn = lambda: (yield DB[0])
real_main = sys.modules.get("main")
sys.modules["main"] = fake_main
import decoys as D  # noqa: E402
if real_main is not None:
    sys.modules["main"] = real_main
else:
    del sys.modules["main"]
B = D.B
HEAD = {"X-Xetra-Action": "apply-decoys"}
ON = {k: True for k in B.BAITS}


class App:
    def __init__(self, d):
        self.dir, self.reloads, self.status = d, 0, ("ok", "")
        app = FastAPI()
        app.include_router(D.router)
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


def test_damaged_plan_points_to_backup(app):
    assert app.post(robots=False).status_code == 200      # 백업이 하나 생김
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
