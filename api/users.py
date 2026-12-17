"""사용자 관리 API (docs/DASHBOARD.md 5-4절)

    GET    /api/users          사용자 목록 (관리자, 또는 사용자 목록 보기 권한)
    POST   /api/users          일반 사용자 추가 (관리자) → 임시 비밀번호를 한 번만 돌려줌
    PATCH  /api/users/{id}     일반 사용자 수정: 표시 이름, 권한 셋, 사용 중지, 비밀번호 초기화 (관리자)
    DELETE /api/users/{id}     일반 사용자 삭제 (관리자)

권한 셋은 일반 사용자 한 명마다 따로 켜고 끔. 관리자 계정은 화면에서 다루지 않고 서버 명령(users_cli.py)으로만
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from psycopg import errors
from pydantic import BaseModel, Field

from auth import PERMS, USER_COLS, USERNAME, hash_password, need_admin, need_view_users, public, temp_password
from dbconn import get_conn

router = APIRouter()

NAME_MAX = 40


def _display_name(v: Optional[str], username: str) -> str:
    """표시 이름: 앞뒤 빈칸·제어 문자를 빼고 40자까지. 비면 아이디"""
    v = "".join(ch for ch in (v or "") if ch.isprintable()).strip()[:NAME_MAX]
    return v or username


def _get(cur, user_id: int) -> dict:
    cur.execute(f"SELECT {USER_COLS} FROM users u WHERE u.id = %s", (user_id,))
    u = cur.fetchone()
    if u is None:
        raise HTTPException(404, "사용자를 찾을 수 없습니다")
    if u["role"] != "user":
        raise HTTPException(403, "관리자 계정은 화면에서 바꾸지 않습니다 (서버 명령 users_cli.py)")
    return u


@router.get("/api/users")
def list_users(_=Depends(need_view_users), conn=Depends(get_conn)):
    cur = conn.cursor()
    cur.execute(f"SELECT {USER_COLS} FROM users u ORDER BY u.role = 'admin' DESC, lower(u.username)")
    return {"items": [public(u) for u in cur.fetchall()]}


class NewUser(BaseModel):
    username: str = Field(max_length=64)
    display_name: str = Field("", max_length=200)
    can_view_users: bool = False
    can_edit_decoys: bool = False
    can_edit_incidents: bool = False


@router.post("/api/users")
def create_user(body: NewUser, _=Depends(need_admin), conn=Depends(get_conn)):
    name = body.username.strip().lower()
    if not USERNAME.match(name):
        raise HTTPException(422, "아이디는 영어 소문자·숫자·.·_·- 로 3~32자이고, 영어나 숫자로 시작해야 합니다")
    password = temp_password()
    cur = conn.cursor()
    try:
        cur.execute(
            f"""INSERT INTO users AS u (username, display_name, role, can_view_users, can_edit_decoys, can_edit_incidents,
                                    password_hash, must_change_password)
                VALUES (%s, %s, 'user', %s, %s, %s, %s, true) RETURNING {USER_COLS}""",
            (name, _display_name(body.display_name, name), body.can_view_users, body.can_edit_decoys,
             body.can_edit_incidents, hash_password(password)))
    except errors.UniqueViolation:
        raise HTTPException(409, "이미 있는 아이디입니다")
    return {"user": public(cur.fetchone()), "temp_password": password}


class UserChange(BaseModel):
    display_name: Optional[str] = Field(None, max_length=200)
    can_view_users: Optional[bool] = None
    can_edit_decoys: Optional[bool] = None
    can_edit_incidents: Optional[bool] = None
    disabled: Optional[bool] = None
    reset_password: bool = False


@router.patch("/api/users/{user_id}")
def update_user(user_id: int, body: UserChange, _=Depends(need_admin), conn=Depends(get_conn)):
    cur = conn.cursor()
    with conn.transaction():
        u = _get(cur, user_id)
        sets, args = [], []
        if body.display_name is not None:
            sets.append("display_name = %s")
            args.append(_display_name(body.display_name, u["username"]))
        for k in PERMS + ("disabled",):        # 칸 이름은 이 목록에서만 (요청 값으로 SQL을 만들지 않음)
            v = getattr(body, k)
            if v is not None:
                sets.append(f"{k} = %s")
                args.append(v)
        password = None
        if body.reset_password:
            password = temp_password()
            sets += ["password_hash = %s", "must_change_password = true", "failed_logins = 0", "locked_until = NULL"]
            args.append(hash_password(password))
        if not sets:
            raise HTTPException(400, "바꿀 것이 없습니다")
        cur.execute(f"UPDATE users u SET {', '.join(sets)}, updated_at = now() WHERE u.id = %s RETURNING {USER_COLS}",
                    (*args, user_id))
        u = cur.fetchone()
        # 사용 중지·비밀번호 초기화는 그 사용자의 로그인을 모두 끊음 (권한은 요청마다 다시 읽으므로 끊지 않아도 바로 반영)
        if body.disabled or body.reset_password:
            cur.execute("DELETE FROM user_sessions WHERE user_id = %s", (user_id,))
    out = {"user": public(u)}
    if password:
        out["temp_password"] = password
    return out


@router.delete("/api/users/{user_id}")
def delete_user(user_id: int, _=Depends(need_admin), conn=Depends(get_conn)):
    cur = conn.cursor()
    with conn.transaction():
        u = _get(cur, user_id)
        cur.execute("DELETE FROM user_sessions WHERE user_id = %s", (user_id,))
        cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
    return {"ok": True, "username": u["username"]}
