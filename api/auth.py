"""로그인과 권한 (docs/DASHBOARD.md 5-4절)

    GET  /api/auth/setup      관리자 계정이 하나도 없나 (로그인 없이)
    POST /api/auth/login      {"username", "password"} → 쿠키 xetra_session 과 사용자
    POST /api/auth/logout     지금 로그인을 지움
    GET  /api/auth/me         로그인한 사용자
    POST /api/auth/password   {"current_password", "new_password"}

- guard: 앱 전체 의존성 (main.py). /api 요청마다 쿠키로 사용자를 DB에서 다시 읽어 request.state.user 에 둠.
  그래서 권한을 끄거나 계정을 사용 중지·삭제하면 다음 요청부터 막힘
- need_*: 권한이 필요한 API에 붙이는 의존성. 관리자는 권한 칸과 상관없이 모두 됨
- 비밀번호는 scrypt 해시만, 쿠키는 SHA-256만 DB에 남김. 비밀번호·쿠키 값은 출력하지 않음
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from dbconn import get_conn

router = APIRouter()

COOKIE = "xetra_session"
SESSION_HOURS = 12
MAX_FAILS = 5                # 연달아 이만큼 틀리면
LOCK_MINUTES = 5             # 이만큼 로그인을 막음
# 로그인 없이 되는 주소. 그 밖의 /api 는 모두 로그인이 필요 (main.py 가 앱 전체에 guard 를 붙임)
PUBLIC = frozenset({"/api/health", "/api/auth/login", "/api/auth/setup"})
# 임시 비밀번호를 아직 안 바꾼 사용자가 쓸 수 있는 주소
PASSWORD_STEP = frozenset({"/api/auth/me", "/api/auth/password", "/api/auth/logout"})
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# GET 이 아닌 요청에 있어야 하는 머리글. 다른 사이트(같은 컴퓨터의 다른 포트 포함)는 브라우저로 이 머리글을 붙여 보낼 수 없음
CSRF_HEADER = "X-Xetra-Request"
# 쿠키 Secure: auto 는 https 로 들어왔을 때만 (SSH 터널·로컬 시연은 http)
COOKIE_SECURE = os.environ.get("XETRA_COOKIE_SECURE", "auto")

ROLES = ("admin", "user")
PERMS = ("can_view_users", "can_edit_decoys", "can_edit_incidents")
USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
PASSWORD_MIN, PASSWORD_MAX = 10, 128

WRONG = "아이디나 비밀번호가 맞지 않습니다"

# 사용자 한 줄 (응답에 넣는 칸만. 비밀번호 해시·틀린 횟수는 넣지 않음). locked 는 DB 시각 기준
USER_COLS = """u.id, u.username, u.display_name, u.role, u.can_view_users, u.can_edit_decoys, u.can_edit_incidents,
    u.must_change_password, u.disabled, (u.locked_until IS NOT NULL AND u.locked_until > now()) AS locked,
    u.last_login_at, u.created_at, u.updated_at"""


def public(u: dict) -> dict:
    """응답용 사용자. 관리자의 권한 셋은 늘 true"""
    admin = u["role"] == "admin"
    out = {k: u[k] for k in ("id", "username", "display_name", "role", "must_change_password", "disabled", "locked",
                             "last_login_at", "created_at", "updated_at")}
    out.update({k: admin or bool(u[k]) for k in PERMS})
    return out


# ───────────────────────── 비밀번호 ─────────────────────────
# scrypt N=2^14, r=8, p=5 (한 번에 16MiB). 계산은 전용 스레드 하나에서 한 번에 하나씩:
# web 컨테이너 메모리 상한(192MB) 안에서 여러 스레드가 동시에 계산하면 상한을 넘어 꺼짐 (2026-12-17 확인)
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 5
SCRYPT_MAXMEM = 64 * 2 ** 20
_hasher = ThreadPoolExecutor(max_workers=1, thread_name_prefix="xetra-scrypt")
_dummy: list[str] = []


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=32)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = _hasher.submit(_scrypt, password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P).result()
    return "scrypt$%d$%d$%d$%s$%s" % (SCRYPT_N, SCRYPT_R, SCRYPT_P, _b64(salt), _b64(dk))


def check_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, dk = stored.split("$")
        n, r, p = int(n), int(r), int(p)
        salt, dk = base64.b64decode(salt), base64.b64decode(dk)
    except (ValueError, AttributeError):
        return False
    if kind != "scrypt" or not (2 ** 10 <= n <= 2 ** 16 and 1 <= r <= 16 and 1 <= p <= 16):
        return False
    got = _hasher.submit(_scrypt, password, salt, n, r, p).result()
    return hmac.compare_digest(got, dk)


def dummy_check(password: str) -> None:
    """없는 아이디도 비밀번호를 확인하는 만큼 시간을 씀 (응답 시간으로 아이디가 있는지 알 수 없게)"""
    if not _dummy:
        _dummy.append(hash_password(secrets.token_urlsafe(16)))
    check_password(password, _dummy[0])


def password_problem(password: str, username: str) -> Optional[str]:
    if len(password) < PASSWORD_MIN:
        return "비밀번호는 %d자 이상이어야 합니다" % PASSWORD_MIN
    if len(password) > PASSWORD_MAX:
        return "비밀번호는 %d자까지입니다" % PASSWORD_MAX
    if password.strip().lower() == username.lower():
        return "아이디와 같은 비밀번호는 쓸 수 없습니다"
    return None


def temp_password() -> str:
    """임시 비밀번호: 헷갈리는 글자(0 O 1 l I)를 뺀 16자를 4자씩 (예: k7Qm-xP3t-9wRa-Hd2v)"""
    abc = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(abc) for _ in range(4)) for _ in range(4))


# ───────────────────────── 로그인 확인 ─────────────────────────

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_user(conn, token: Optional[str]) -> Optional[dict]:
    if not token or len(token) > 200:
        return None
    cur = conn.cursor()
    cur.execute(f"""SELECT {USER_COLS} FROM user_sessions s JOIN users u ON u.id = s.user_id
                    WHERE s.token_hash = %s AND s.expires_at > now() AND NOT u.disabled""", (_token_hash(token),))
    return cur.fetchone()


def guard(request: Request, conn=Depends(get_conn)):
    """앱 전체 의존성: 바꾸는 요청의 머리글 확인 → 로그인 확인 → 임시 비밀번호면 바꾸는 주소만"""
    if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(400, "%s 머리글이 필요합니다" % CSRF_HEADER)
    path = request.url.path
    if path in PUBLIC:
        return None
    user = session_user(conn, request.cookies.get(COOKIE))
    if user is None:
        raise HTTPException(401, "로그인이 필요합니다")
    if user["must_change_password"] and path not in PASSWORD_STEP:
        raise HTTPException(403, "임시 비밀번호를 바꿔야 다른 기능을 쓸 수 있습니다")
    request.state.user = user
    return user


def current_user(request: Request) -> dict:
    user = getattr(request.state, "user", None)
    if user is None:      # guard 를 거치지 않은 앱 (시험 등)
        raise HTTPException(401, "로그인이 필요합니다")
    return user


def _need(perm: str, message: str):
    def dep(user: dict = Depends(current_user)) -> dict:
        if user["role"] != "admin" and not user[perm]:
            raise HTTPException(403, message)
        return user
    dep.__name__ = "need_" + perm
    return dep


need_view_users = _need("can_view_users", "사용자 목록을 볼 권한이 없습니다")
need_edit_decoys = _need("can_edit_decoys", "디코이 설정 권한이 없습니다")
need_edit_incidents = _need("can_edit_incidents", "사건 상태와 메모를 바꿀 권한이 없습니다")


def need_admin(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "관리자만 할 수 있습니다")
    return user


# ───────────────────────── API ─────────────────────────

def _cookie_secure(request: Request) -> bool:
    if COOKIE_SECURE in ("0", "1"):
        return COOKIE_SECURE == "1"
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "") == "https"


@router.get("/api/auth/setup")
def setup(conn=Depends(get_conn)):
    cur = conn.cursor()
    cur.execute("SELECT NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND NOT disabled) AS needs_admin")
    return cur.fetchone()


class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


@router.post("/api/auth/login")
def login(body: Login, request: Request, response: Response, conn=Depends(get_conn)):
    cur = conn.cursor()
    cur.execute(f"SELECT {USER_COLS}, u.password_hash FROM users u WHERE lower(u.username) = %s",
                (body.username.strip().lower(),))
    u = cur.fetchone()
    if u is None:
        dummy_check(body.password)
        raise HTTPException(401, WRONG)
    if u["locked"]:
        raise HTTPException(429, "로그인을 %d번 틀려 막아 두었습니다. %d분 뒤 다시 시도해 주세요" % (MAX_FAILS, LOCK_MINUTES))
    if not check_password(body.password, u["password_hash"]):
        # 막아 둔 시간이 지났으면 1부터 다시 셈. MAX_FAILS 번째면 LOCK_MINUTES 분 막음
        cur.execute(
            """UPDATE users SET
                 failed_logins = CASE WHEN locked_until IS NOT NULL THEN 1 ELSE failed_logins + 1 END,
                 locked_until = CASE WHEN (CASE WHEN locked_until IS NOT NULL THEN 1 ELSE failed_logins + 1 END) >= %(max)s
                                     THEN now() + make_interval(mins => %(mins)s) END
               WHERE id = %(id)s""", {"max": MAX_FAILS, "mins": LOCK_MINUTES, "id": u["id"]})
        raise HTTPException(401, WRONG)
    if u["disabled"]:
        raise HTTPException(403, "사용 중지된 계정입니다. 관리자에게 문의해 주세요")
    token = secrets.token_urlsafe(32)
    with conn.transaction():
        cur.execute("DELETE FROM user_sessions WHERE expires_at <= now()")
        cur.execute("""INSERT INTO user_sessions (token_hash, user_id, expires_at)
                       VALUES (%s, %s, now() + make_interval(hours => %s))""", (_token_hash(token), u["id"], SESSION_HOURS))
        cur.execute(f"""UPDATE users u SET failed_logins = 0, locked_until = NULL, last_login_at = now()
                        WHERE u.id = %s RETURNING {USER_COLS}""", (u["id"],))
        u = cur.fetchone()
    response.set_cookie(COOKIE, token, max_age=SESSION_HOURS * 3600, path="/", httponly=True, samesite="strict",
                        secure=_cookie_secure(request))
    return public(u)


@router.post("/api/auth/logout")
def logout(request: Request, response: Response, conn=Depends(get_conn)):
    token = request.cookies.get(COOKIE)
    if token:
        conn.cursor().execute("DELETE FROM user_sessions WHERE token_hash = %s", (_token_hash(token),))
    response.delete_cookie(COOKIE, path="/", httponly=True, samesite="strict", secure=_cookie_secure(request))
    return {"ok": True}


@router.get("/api/auth/me")
def me(user: dict = Depends(current_user)):
    return public(user)


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


@router.post("/api/auth/password")
def change_password(body: PasswordChange, request: Request, user: dict = Depends(current_user), conn=Depends(get_conn)):
    cur = conn.cursor()
    cur.execute("SELECT password_hash FROM users WHERE id = %s", (user["id"],))
    row = cur.fetchone()
    if row is None or not check_password(body.current_password, row["password_hash"]):
        raise HTTPException(400, "지금 비밀번호가 맞지 않습니다")
    problem = password_problem(body.new_password, user["username"])
    if problem:
        raise HTTPException(422, problem)
    if body.new_password == body.current_password:
        raise HTTPException(422, "지금과 다른 비밀번호를 정해 주세요")
    new_hash = hash_password(body.new_password)
    with conn.transaction():
        cur.execute(f"""UPDATE users u SET password_hash = %s, must_change_password = false, updated_at = now()
                        WHERE u.id = %s RETURNING {USER_COLS}""", (new_hash, user["id"]))
        u = cur.fetchone()
        # 다른 곳의 로그인은 끊고 지금 로그인은 남김
        cur.execute("DELETE FROM user_sessions WHERE user_id = %s AND token_hash <> %s",
                    (user["id"], _token_hash(request.cookies.get(COOKIE) or "")))
    return public(u)
