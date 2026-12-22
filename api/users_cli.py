"""대시보드 관리자 계정 명령 (docs/DASHBOARD.md 5-4절). web(로컬 시연은 api) 컨테이너 안에서 실행

    python users_cli.py admin <아이디> [--name 표시이름]   관리자를 만들거나 비밀번호를 다시 정함 (잠금·사용 중지도 풂)
    python users_cli.py list                               계정 목록
    python users_cli.py delete <아이디>                    관리자 계정 지우기 (일반 사용자는 화면 Users 에서)

비밀번호는 두 번 입력. 입력이 터미널이 아니면 표준 입력 첫 줄을 씀:
    echo '<비밀번호>' | docker compose exec -T api python users_cli.py admin admin
관리자 계정은 화면에서 만들거나 지우지 않음 (마지막 관리자를 지우거나 비밀번호를 잃지 않게)
"""
import argparse
import getpass
import sys

import psycopg
from psycopg.rows import dict_row

from auth import PERMS, USERNAME, hash_password, password_problem
from dbconn import DATABASE_URL

NO_TABLE = "users 표가 없습니다. worker를 먼저 띄워 db/schema.sql을 적용해 주세요 (docker compose up -d worker)"


def read_password() -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    a = getpass.getpass("비밀번호: ")
    b = getpass.getpass("한 번 더: ")
    if a != b:
        raise SystemExit("두 비밀번호가 다릅니다")
    return a


def cmd_admin(cur, a) -> int:
    name = a.username.strip().lower()
    if not USERNAME.match(name):
        raise SystemExit("아이디는 영어 소문자·숫자·.·_·- 로 3~32자이고, 영어나 숫자로 시작해야 합니다")
    cur.execute("SELECT id, role FROM users WHERE lower(username) = %s", (name,))
    row = cur.fetchone()
    if row and row["role"] != "admin":
        raise SystemExit("%s 는 일반 사용자 아이디입니다. 다른 아이디를 쓰거나 화면에서 지운 뒤 만들어 주세요" % name)
    password = read_password()
    problem = password_problem(password, name)
    if problem:
        raise SystemExit(problem)
    pw_hash = hash_password(password)
    perms = ", ".join(PERMS)
    if row:
        cur.execute(
            """UPDATE users SET password_hash = %s, must_change_password = false, disabled = false, failed_logins = 0,
                 locked_until = NULL, display_name = COALESCE(%s, display_name), updated_at = now() WHERE id = %s""",
            (pw_hash, a.name, row["id"]))
        cur.execute("DELETE FROM user_sessions WHERE user_id = %s", (row["id"],))
        print("[계정] 관리자 %s 비밀번호를 다시 정함 (잠금·사용 중지를 풀고 그 계정의 로그인을 끊음)" % name)
    else:
        cur.execute(
            f"""INSERT INTO users (username, display_name, role, {perms}, password_hash, must_change_password)
                VALUES (%s, %s, 'admin', true, true, true, %s, false)""", (name, a.name or name, pw_hash))
        print("[계정] 관리자 %s 를 만듦" % name)
    return 0


def cmd_list(cur, a) -> int:
    cur.execute("""SELECT username, display_name, role, disabled, last_login_at,
                          (locked_until IS NOT NULL AND locked_until > now()) AS locked
                   FROM users ORDER BY role = 'admin' DESC, lower(username)""")
    rows = cur.fetchall()
    if not rows:
        print("계정이 없습니다. python users_cli.py admin <아이디> 로 관리자를 만드세요")
    for r in rows:
        state = "사용 중지" if r["disabled"] else ("잠김" if r["locked"] else "사용 중")
        last = r["last_login_at"].strftime("%Y-%m-%d %H:%M") if r["last_login_at"] else "-"
        print("%-24s %-6s %-8s 마지막 로그인 %-16s %s" % (r["username"], "관리자" if r["role"] == "admin" else "일반",
                                                    state, last, r["display_name"]))
    return 0


def cmd_delete(cur, a) -> int:
    name = a.username.strip().lower()
    cur.execute("SELECT id, role FROM users WHERE lower(username) = %s", (name,))
    row = cur.fetchone()
    if row is None:
        raise SystemExit("%s 계정이 없습니다" % name)
    if row["role"] != "admin":
        raise SystemExit("%s 는 일반 사용자입니다. 화면 Users 에서 지워 주세요" % name)
    cur.execute("SELECT count(*) AS n FROM users WHERE role = 'admin' AND NOT disabled AND id <> %s", (row["id"],))
    if cur.fetchone()["n"] == 0:
        raise SystemExit("마지막 관리자라 지우지 않았습니다. 다른 관리자를 먼저 만들어 주세요")
    cur.execute("DELETE FROM user_sessions WHERE user_id = %s", (row["id"],))
    cur.execute("DELETE FROM users WHERE id = %s", (row["id"],))
    print("[계정] 관리자 %s 를 지움" % name)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="대시보드 관리자 계정 (docs/DASHBOARD.md 5-4절)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("admin", help="관리자를 만들거나 비밀번호를 다시 정함")
    a.add_argument("username")
    a.add_argument("--name", help="표시 이름 (없으면 아이디)")
    sub.add_parser("list", help="계정 목록")
    a = sub.add_parser("delete", help="관리자 계정 지우기")
    a.add_argument("username")
    args = ap.parse_args(argv)
    try:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:      # 끝나면 커밋, 오류면 되돌림
            return {"admin": cmd_admin, "list": cmd_list, "delete": cmd_delete}[args.cmd](conn.cursor(), args)
    except psycopg.errors.UndefinedTable:
        raise SystemExit(NO_TABLE)
    except psycopg.OperationalError as e:
        raise SystemExit("DB에 연결하지 못했습니다: %s" % e)


if __name__ == "__main__":
    sys.exit(main())
