"""로그인·사용자 관리·권한 시험 (docs/DASHBOARD.md 5-4절). 실행: python -m pytest -q api/tests  (fastapi, httpx, pytest 필요)

- 앞의 두 시험은 DB 없이: 로그인 없는 요청이 모든 API에서 막히는지 (새 API를 더해도 이 시험이 잡음)
- 나머지는 진짜 PostgreSQL 이 필요: XETRA_TEST_DATABASE_URL 에 db/schema.sql 을 적용한 빈 DB 주소를 주면 돎.
  시험마다 users·user_sessions 표를 비우므로 쓰는 DB를 주지 않음
"""
import os
import sys

import pytest

pytest.importorskip("httpx")
from fastapi.routing import APIRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("BAIT_TOOL_DIR", os.path.join(ROOT, "tools", "bait"))
os.environ.setdefault("RULES_DIR", os.path.join(ROOT, "rules", "sigma"))
TEST_DB = os.environ.get("XETRA_TEST_DATABASE_URL", "")
if TEST_DB:
    os.environ["DATABASE_URL"] = TEST_DB
sys.path.insert(0, os.path.join(ROOT, "api"))
# 진짜 main 으로 불러옴 (test_decoys.py 가 가짜 main 으로 불러 둔 decoys 와 섞이지 않게)
saved = {m: sys.modules.pop(m, None) for m in ("main", "decoys")}
import auth  # noqa: E402
import main  # noqa: E402
import dbconn  # noqa: E402
for m, mod in saved.items():
    if mod is not None:
        sys.modules[m] = mod
    else:
        sys.modules.pop(m, None)

H = {"X-Xetra-Request": "1"}


class NoDB:
    """로그인 쿠키가 없으면 guard 는 DB를 읽지 않음. 그 밖의 쓰임이 있으면 시험이 실패하게"""
    def cursor(self):
        raise AssertionError("로그인 없이 DB를 읽음")


def api_routes(items):
    """앱의 API 경로 전부. FastAPI 0.16x 부터는 include_router 한 라우터를 펼치지 않고 original_router 로 보관함"""
    for r in items:
        if isinstance(r, APIRoute):
            yield r
        elif hasattr(r, "original_router"):
            yield from api_routes(r.original_router.routes)


def routes():
    for r in api_routes(main.app.routes):
        for m in r.methods:
            yield m, r.path.replace("{incident_id}", "1").replace("{user_id}", "1")


@pytest.fixture
def nodb():
    main.app.dependency_overrides[dbconn.get_conn] = lambda: (yield NoDB())
    yield TestClient(main.app, raise_server_exceptions=False)
    main.app.dependency_overrides.clear()


def test_every_api_needs_login(nodb):
    seen = set()
    for method, path in routes():
        seen.add(path)
        if path in auth.PUBLIC:
            continue
        r = nodb.request(method, path, headers=H, json={})
        assert r.status_code == 401, (method, path, r.status_code)
    # 로그인 없이 되는 것은 정해 둔 셋뿐이고, 사용자 관리·디코이 설정이 목록에 있는지
    assert auth.PUBLIC <= seen and {"/api/users", "/api/users/1", "/api/decoys/config", "/api/incidents/1"} <= seen
    for p in ("/docs", "/redoc", "/openapi.json"):
        assert nodb.get(p).status_code == 404


def test_changes_need_csrf_header(nodb):
    for method, path in routes():
        if method not in ("GET", "HEAD"):
            r = nodb.request(method, path, json={})
            assert r.status_code == 400 and "X-Xetra-Request" in r.json()["detail"], (method, path)


def test_password_hash_roundtrip():
    h = auth.hash_password("correct-horse-9")
    assert h.startswith("scrypt$16384$8$5$") and "correct-horse-9" not in h
    assert auth.check_password("correct-horse-9", h) and not auth.check_password("correct-horse-8", h)
    assert not auth.check_password("x", "garbage") and not auth.check_password("x", "scrypt$1$1$1$AA==$AA==")
    assert auth.password_problem("short", "kim") and auth.password_problem("Kim-Kim-Kim", "kim-kim-kim")
    assert auth.password_problem("a" * 129, "kim") and auth.password_problem("correct-horse-9", "kim") is None
    t = auth.temp_password()
    assert len(t) == 19 and auth.password_problem(t, "kim") is None and not set("0O1lI") & set(t)


# ───────────────────────── 진짜 DB ─────────────────────────

db = pytest.mark.skipif(not TEST_DB, reason="XETRA_TEST_DATABASE_URL 이 없음")


@pytest.fixture
def api():
    import psycopg
    with psycopg.connect(TEST_DB, autocommit=True) as c:
        c.execute("TRUNCATE user_sessions, users RESTART IDENTITY")
        c.execute("""INSERT INTO users (username, display_name, role, can_view_users, can_edit_decoys, can_edit_incidents,
                                        password_hash, must_change_password) VALUES ('boss', '관리자', 'admin', true, true, true, %s, false)""",
                  (auth.hash_password("boss-password-1"),))
    return lambda: TestClient(main.app, raise_server_exceptions=False)


def login(c, name, pw):
    return c.post("/api/auth/login", json={"username": name, "password": pw}, headers=H)


def new_user(admin, name="kim", **perms):
    r = admin.post("/api/users", json={"username": name, "display_name": "김보안", **perms}, headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def ready_user(api, admin, name="kim", **perms):
    """관리자가 만들고, 그 사용자가 임시 비밀번호를 바꾼 상태"""
    made = new_user(admin, name, **perms)
    c = api()
    assert login(c, name, made["temp_password"]).json()["must_change_password"] is True
    r = c.post("/api/auth/password", json={"current_password": made["temp_password"], "new_password": "kim-password-1"}, headers=H)
    assert r.status_code == 200 and r.json()["must_change_password"] is False
    return c, made["user"]["id"]


@db
def test_new_user_must_change_temp_password(api):
    admin = api()
    assert login(admin, "boss", "boss-password-1").status_code == 200
    made = new_user(admin)
    assert made["user"]["role"] == "user" and not any(made["user"][k] for k in auth.PERMS)   # 셋 다 꺼진 채로
    c = api()
    assert login(c, "kim", made["temp_password"]).status_code == 200
    assert c.get("/api/dashboard").status_code == 403          # 임시 비밀번호를 바꾸기 전에는
    assert c.get("/api/auth/me").json()["must_change_password"] is True
    r = c.post("/api/auth/password", json={"current_password": made["temp_password"], "new_password": made["temp_password"]}, headers=H)
    assert r.status_code == 422
    assert c.post("/api/auth/password", json={"current_password": made["temp_password"], "new_password": "kim-password-1"},
                  headers=H).status_code == 200
    assert c.get("/api/dashboard").status_code == 200


@db
def test_permissions_are_per_user_and_apply_at_once(api):
    admin = api()
    login(admin, "boss", "boss-password-1")
    kim, kim_id = ready_user(api, admin, "kim")
    lee, lee_id = ready_user(api, admin, "lee", can_edit_incidents=True)
    # 같은 일반 사용자라도 사람마다 다름
    assert kim.patch("/api/incidents/999999", json={"status": "investigating"}, headers=H).status_code == 403
    assert lee.patch("/api/incidents/999999", json={"status": "investigating"}, headers=H).status_code == 404   # 권한은 있음, 사건이 없음
    for c in (kim, lee):
        assert c.get("/api/users").status_code == 403
        assert c.get("/api/decoys/config").status_code == 403
        assert c.get("/api/decoys/status?range=1h").status_code == 200    # 디코이 현황은 누구나
    # 관리자가 kim 의 권한만 켬 → 다시 로그인하지 않아도 다음 요청부터
    r = admin.patch(f"/api/users/{kim_id}", json={"can_edit_incidents": True, "can_view_users": True, "can_edit_decoys": True}, headers=H)
    assert r.status_code == 200 and all(r.json()["user"][k] for k in auth.PERMS)
    assert kim.patch("/api/incidents/999999", json={"status": "investigating"}, headers=H).status_code == 404
    assert [u["username"] for u in kim.get("/api/users").json()["items"]] == ["boss", "kim", "lee"]
    assert kim.get("/api/decoys/config").status_code == 200
    assert lee.get("/api/users").status_code == 403                       # lee 는 그대로
    # 다시 끄면 바로 막힘
    admin.patch(f"/api/users/{kim_id}", json={"can_edit_incidents": False}, headers=H)
    assert kim.patch("/api/incidents/999999", json={"status": "investigating"}, headers=H).status_code == 403


@db
def test_only_admin_manages_users(api):
    admin = api()
    login(admin, "boss", "boss-password-1")
    kim, kim_id = ready_user(api, admin, "kim", can_view_users=True)
    # 목록 보기 권한이 있어도 바꾸지는 못함. 자기 권한도 못 올림
    assert kim.post("/api/users", json={"username": "evil"}, headers=H).status_code == 403
    assert kim.patch(f"/api/users/{kim_id}", json={"can_edit_decoys": True}, headers=H).status_code == 403
    assert kim.delete(f"/api/users/{kim_id}", headers=H).status_code == 403
    # 관리자 계정은 화면(API)에서 바꾸지 않음
    boss_id = admin.get("/api/auth/me").json()["id"]
    assert admin.patch(f"/api/users/{boss_id}", json={"disabled": True}, headers=H).status_code == 403
    assert admin.delete(f"/api/users/{boss_id}", headers=H).status_code == 403
    # 아이디 규칙·겹침
    assert admin.post("/api/users", json={"username": "Kim"}, headers=H).status_code == 409
    for bad in ("ab", "-kim", "kim kim", "김보안", "a" * 33):
        assert admin.post("/api/users", json={"username": bad}, headers=H).status_code == 422, bad
    assert admin.patch(f"/api/users/{kim_id}", json={}, headers=H).status_code == 400
    assert admin.patch("/api/users/999999", json={"disabled": True}, headers=H).status_code == 404


@db
def test_disable_reset_delete_end_sessions(api):
    admin = api()
    login(admin, "boss", "boss-password-1")
    kim, kim_id = ready_user(api, admin, "kim")
    assert admin.patch(f"/api/users/{kim_id}", json={"disabled": True}, headers=H).json()["user"]["disabled"] is True
    assert kim.get("/api/auth/me").status_code == 401
    assert login(api(), "kim", "kim-password-1").status_code == 403         # 비밀번호가 맞아도 사용 중지
    admin.patch(f"/api/users/{kim_id}", json={"disabled": False}, headers=H)
    assert login(kim, "kim", "kim-password-1").status_code == 200
    r = admin.patch(f"/api/users/{kim_id}", json={"reset_password": True}, headers=H).json()
    assert r["user"]["must_change_password"] is True and len(r["temp_password"]) == 19
    assert kim.get("/api/auth/me").status_code == 401
    assert login(kim, "kim", "kim-password-1").status_code == 401
    assert login(kim, "kim", r["temp_password"]).status_code == 200
    assert admin.delete(f"/api/users/{kim_id}", headers=H).json() == {"ok": True, "username": "kim"}
    assert kim.get("/api/auth/me").status_code == 401
    assert login(api(), "kim", r["temp_password"]).status_code == 401


@db
def test_lock_after_five_wrong(api):
    c = api()
    for i in range(auth.MAX_FAILS):
        r = login(c, "boss", "wrong-password-%d" % i)
        assert r.status_code == 401 and r.json()["detail"] == auth.WRONG
    assert login(c, "boss", "boss-password-1").status_code == 429
    assert login(c, "nobody", "boss-password-1").json()["detail"] == auth.WRONG     # 없는 아이디도 같은 문장
    import psycopg
    with psycopg.connect(TEST_DB, autocommit=True) as conn:       # 5분이 지난 것으로
        conn.execute("UPDATE users SET locked_until = now() - interval '1 second' WHERE username = 'boss'")
    assert login(c, "boss", "wrong-password-x").status_code == 401             # 1부터 다시 셈
    assert login(c, "boss", "boss-password-1").status_code == 200


@db
def test_cookie_and_logout(api):
    c = api()
    r = login(c, "boss", "boss-password-1")
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Max-Age=43200" in cookie
    token = c.cookies.get(auth.COOKIE)
    import psycopg
    with psycopg.connect(TEST_DB) as conn:
        stored = [x[0] for x in conn.execute("SELECT token_hash FROM user_sessions").fetchall()]
    assert token not in stored and auth._token_hash(token) in stored          # DB에는 SHA-256만
    assert c.post("/api/auth/logout", headers=H).status_code == 200
    assert c.get("/api/auth/me").status_code == 401
    assert api().get("/api/auth/setup").json() == {"needs_admin": False}
