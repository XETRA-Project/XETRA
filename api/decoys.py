"""미끼 설정 화면 API (docs/DASHBOARD.md 5-3절, docs/DECOY_SETUP.md 8절)

    GET  /api/decoys/config     지금 적용된 미끼 계획서(켜짐·꺼짐, 이름), 화면에서 바꿀 수 있는지, 바꾼 기록
    POST /api/decoys/config     {"on": {"robots": true, ...}, "rename": false}  미끼 켜고 끄기·이름 다시 뽑기를 바로 적용

적용 순서는 미끼 설정 도구(tools/bait/bait.py apply)와 같음: 계획 → 점검 → 설정 3개 쓰기(이전 것은 backup/) → nginx 다시 읽기.
API는 docker 권한이 없음. nginx 다시 읽기는 nginx 컨테이너 안의 감시 스크립트(nginx/xetra-reload.sh)에
요청 파일로 부탁하고, 감시 스크립트가 nginx -t 검사 뒤 다시 읽어 결과 파일을 남김. 실패하거나 답이 없으면 이전 설정으로 되돌림.

화면에서 바꾸기는 기본으로 꺼져 있음. 켜려면 XETRA_BAIT_CONTROL=1, 미끼 설정 폴더(XETRA_NGINX_DIR)를 쓸 수 있게,
감시 스크립트와 주고받는 폴더(XETRA_CTL_DIR)가 있어야 함. 저장소의 nginx/xetra/ 는 바꾸지 않음.
"""
import contextlib
import datetime
import inspect
import json
import os
import shutil
import sys
import threading
import time
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel

from main import get_conn

# 미끼 설정 도구를 그대로 씀 (docker-compose.yml 이 tools/bait 를 /app/bait 로 붙임)
BAIT_TOOL_DIR = os.environ.get("BAIT_TOOL_DIR", "/app/bait")
sys.path.insert(0, BAIT_TOOL_DIR)
try:
    import bait as B  # noqa: E402
except ImportError:      # 도구가 없으면 이 화면만 안 됨 (다른 API는 그대로)
    B = None

NGINX_DIR = os.environ.get("XETRA_NGINX_DIR_IN", "/app/nginx-xetra")   # 컨테이너 안 미끼 설정 폴더
CTL_DIR = os.environ.get("XETRA_CTL_DIR", "/run/xetra-ctl")             # nginx 감시 스크립트와 주고받는 폴더
CONTROL = os.environ.get("XETRA_BAIT_CONTROL", "") == "1"
SERVICE_URL = os.environ.get("XETRA_SERVICE_URL", "")                   # 적용 전 미리 요청해 겹침 점검 (bait.py check --url)
RELOAD_WAIT = float(os.environ.get("XETRA_RELOAD_WAIT", "15"))
# 이름을 다시 뽑아도 그대로 두는 것: 뼈대 디코이(.env DECOY_PATH와 같아야 함), robots 원래 금지 줄,
# 열쇠 앞 글자(바꾸면 이미 나간 열쇠를 예전 앞 글자로 며칠 더 감시해야 해서 명령으로만 바꿈, docs/DECOY_SETUP.md)
KEEP_ON_RENAME = ("skeleton_path", "skeleton_key", "token_prefix", "robots_keep")

router = APIRouter()
_lock = threading.Lock()     # 한 번에 하나만 적용 (uvicorn 프로세스 하나)


def _tool():
    if B is None:
        raise HTTPException(503, "디코이 설정 도구(tools/bait/bait.py)를 찾지 못했습니다")
    return B


def _current():
    """(지금 적용된 계획서, 출처, 손상된 이유)
    출처: applied / default (적용한 적이 없어 저장소 기본값 nginx/xetra/ 와 같은 값) / damaged (계획서가 있는데 쓸 수 없음).
    damaged 면 계획서는 None: 기본 이름으로 대신하면 쓰던 이름과 열쇠 앞 글자를 모두 덮어쓰게 됨"""
    b = _tool()
    try:
        return b.load_plan(os.path.join(NGINX_DIR, "bait.json")), "applied", ""
    except FileNotFoundError:
        return b.make_plan(), "default", ""
    except b.PlanError as e:
        return None, "damaged", "계획서 손상: bait.json %s.%s" % (str(e)[:300], _healthy_backup())


def _healthy_backup() -> str:
    """되살릴 수 있는 계획서 안내: 마지막으로 적용된 것 → 없으면 가장 최근 백업(마지막 변경 전 것)"""
    try:
        B.load_plan(os.path.join(NGINX_DIR, B.APPLIED))
        return " %s(마지막으로 적용된 계획서)으로 되살릴 수 있음 (docs/DECOY_SETUP.md 8절)" % B.APPLIED
    except (OSError, ValueError):
        pass
    d = os.path.join(NGINX_DIR, "backup")
    try:
        stamps = sorted(os.listdir(d), reverse=True)
    except OSError:
        stamps = []
    for s in stamps:
        try:
            B.load_plan(os.path.join(d, s, "bait.json"))
        except (OSError, ValueError):
            continue
        return " backup/%s/bait.json 으로 되살릴 수 있음. 마지막 변경 전 것 (docs/DECOY_SETUP.md 8절)" % s
    return " 쓸 수 있는 백업이 없음 (docs/DECOY_SETUP.md 8절)"


def control_state() -> tuple[bool, str]:
    """(화면에서 바꿀 수 있나, 못 하면 이유)"""
    if B is None:
        return False, "디코이 설정 도구를 찾지 못함"
    if not CONTROL:
        return False, "화면에서 바꾸기가 꺼져 있음 (XETRA_BAIT_CONTROL=1)"
    if not os.path.isdir(NGINX_DIR) or not os.access(NGINX_DIR, os.W_OK):
        return False, "디코이 설정 폴더를 쓸 수 없음"
    # 미끼 설정 도구(apply)로 한 번 만든 폴더만 바꿈. 저장소의 nginx/xetra/ 에는 bait.json 이 없어서 바뀌지 않음
    if not os.path.exists(os.path.join(NGINX_DIR, "bait.json")):
        return False, "디코이 설정 폴더에 적용된 계획서(bait.json)가 없음. tools/bait/bait.py apply 로 만든 폴더만 화면에서 바꿈"
    _, source, why = _current()
    if source == "damaged":
        return False, why
    if not os.path.isdir(CTL_DIR) or not os.access(CTL_DIR, os.W_OK):
        return False, "nginx 다시 읽기 감시와 주고받는 폴더가 없음"
    return True, ""


def _history(conn, limit=20):
    cur = conn.cursor()
    cur.execute("""SELECT c.id, c.changed_at, c.client, c.on_before, c.on_after, c.renamed, c.ok, c.message,
                          p.change_id IS NOT NULL AS pending
                   FROM decoy_changes c LEFT JOIN decoy_pending p ON p.change_id = c.id
                   ORDER BY c.id DESC LIMIT %s""", (limit,))
    return cur.fetchall()


def _view(conn, history=None):
    b = _tool()
    p, source, problem = _current()
    ok, why = control_state()
    p = p or {}
    names = {k: v for k, v in (p.get("names") or {}).items()}
    return {
        "control": ok, "control_note": why, "source": source,
        "plan_problem": problem,     # 계획서 손상 이유 (source 가 damaged 일 때. 이때 groups·names 는 비어 있음)
        # 기본값을 보여 줄 때는 적용한 적이 없으므로 시각을 비움 (make_plan 이 지금 시각을 넣음)
        "made_at": p.get("made_at") if source == "applied" else None,
        "made_by": p.get("made_by") if source == "applied" else None,
        "groups": [{"key": k, "on": bool((p.get("on") or {}).get(k))} for k in b.BAITS] if p else [],
        "names": names,
        # 아직 감시 중인 예전 열쇠 앞 글자 (끝 날짜가 안 지난 것). 이 기능이 없는 도구·계획서면 빈 목록
        "old_prefixes": [{"prefix": o.get("prefix"), "until": o.get("until")} for o in p.get("old_prefixes") or []
                         if isinstance(o, dict) and str(o.get("until", "")) >= datetime.date.today().isoformat()],
        "old_names": b.old_list(p) if p else [],     # 아직 감시하는 예전 주소·역할 머리글
        "history": _history(conn) if history is None else history,
    }


@router.get("/api/decoys/config")
def get_config(conn=Depends(get_conn)):
    if _lock.acquire(blocking=False):     # 지금 적용 중이면 건드리지 않음
        try:
            _recover(conn)
            # 이 파일이 생기기 전 판에서 올라왔으면 지금 것으로 한 번 만듦
            if control_state()[0] and not os.path.exists(os.path.join(NGINX_DIR, B.APPLIED)):
                _keep_applied()
        finally:
            _lock.release()
    return _view(conn)


class Change(BaseModel):
    on: dict[str, bool]
    rename: bool = False


def _reload() -> tuple[str, str]:
    """nginx 감시 스크립트에 다시 읽기를 부탁하고 결과를 기다림. (결과, 오류)
    결과: ok / testfail (문법 검사 실패, nginx는 이전 설정 그대로) / reloadfail / timeout (감시가 답하지 않음)"""
    rid = uuid.uuid4().hex
    res = os.path.join(CTL_DIR, "result")
    try:
        os.remove(res)
    except FileNotFoundError:
        pass
    tmp = os.path.join(CTL_DIR, "reload.tmp")
    with open(tmp, "w") as f:
        f.write(rid + "\n")
    os.replace(tmp, os.path.join(CTL_DIR, "reload"))     # 감시 스크립트가 반쯤 쓴 파일을 읽지 않게
    end = time.monotonic() + RELOAD_WAIT
    while time.monotonic() < end:
        try:
            with open(res) as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            time.sleep(0.3)
            continue
        if lines and lines[0] == rid:
            status = lines[1] if len(lines) > 1 else "reloadfail"
            if status == "ok":
                time.sleep(1.0)    # 다시 읽은 직후 잠깐은 예전 작업 프로세스가 요청을 받음 (bait.py 와 같음)
            return status, "\n".join(lines[2:])[-600:]
        time.sleep(0.3)
    try:
        os.remove(os.path.join(CTL_DIR, "reload"))       # 늦게 깨어난 감시 스크립트가 되돌린 설정을 또 읽지 않게
    except FileNotFoundError:
        pass
    return "timeout", "nginx 다시 읽기 감시가 %d초 안에 답하지 않음 (nginx 컨테이너의 xetra-reload 확인)" % RELOAD_WAIT


def _log(conn, client, before, after, renamed, ok, message):
    conn.cursor().execute(
        """INSERT INTO decoy_changes (client, on_before, on_after, renamed, ok, message)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (client, json.dumps(before), json.dumps(after), renamed, ok, message[:1000]))


def _begin(conn, client, before, after, renamed, key) -> int:
    """적용하기 전에 "진행 중" 기록을 남김 (두 표에 한 번에). 기록의 id"""
    cur = conn.cursor()
    cur.execute(
        """WITH c AS (INSERT INTO decoy_changes (client, on_before, on_after, renamed, ok, message)
                      VALUES (%s, %s, %s, %s, false, '진행 중') RETURNING id)
           INSERT INTO decoy_pending (change_id, change_key) SELECT id, %s FROM c RETURNING change_id""",
        (client, json.dumps(before), json.dumps(after), renamed, key))
    return cur.fetchone()["change_id"]


def _keep_applied() -> bool:
    """적용된 계획서를 되살리기용으로 남김. 못 남겨도 적용은 그대로"""
    try:
        B.keep_applied(NGINX_DIR)
        return True
    except (OSError, ValueError) as e:
        print("[decoys] %s 쓰기 실패: %s" % (B.APPLIED, e), file=sys.stderr)
        return False


def _finish(conn, change_id, ok, message) -> bool:
    """"진행 중" 기록에 결과를 적음. DB 연결이 끊겼으면 새 연결로 한 번 더. 그래도 안 되면 False (진행 중으로 남아 _recover 가 채움)"""
    def run(c):
        c.cursor().execute(
            """WITH d AS (DELETE FROM decoy_pending WHERE change_id = %s RETURNING change_id)
               UPDATE decoy_changes SET ok = %s, message = %s FROM d WHERE decoy_changes.id = d.change_id""",
            (change_id, ok, message[:1000]))
    try:
        run(conn)
        return True
    except Exception as e:      # 이미 적용한 뒤라 기록 실패로 요청을 실패시키지 않음
        print("[decoys] 변경 기록 %s 저장 실패, 다시 시도: %s" % (change_id, e), file=sys.stderr)
    try:
        with contextlib.contextmanager(get_conn)() as c:
            run(c)
        return True
    except Exception as e:
        print("[decoys] 변경 기록 %s 저장 실패: %s" % (change_id, e), file=sys.stderr)
        return False


def _recover(conn):
    """"진행 중"으로 남은 기록 정리 (적용 중에 API가 꺼졌거나 결과를 적지 못함). _lock 을 잡고 부름.
    bait.json 이 마지막에 쓰이므로 그 안의 change_key 가 같으면 적용된 것, 다르면 적용되지 않은 것.
    설정 3개는 중간에 멈췄을 수 있어 bait.json 으로 다시 만들고 nginx도 다시 읽혀 셋을 맞춤"""
    cur = conn.cursor()
    cur.execute("SELECT change_id, change_key FROM decoy_pending ORDER BY change_id")
    rows = cur.fetchall()
    if not rows or not control_state()[0]:
        return
    plan, source, _ = _current()
    if source != "applied":
        return
    try:
        B.write_files(B.render(plan), NGINX_DIR)
        status, err = _reload()
    except OSError as e:
        status, err = "reloadfail", str(e)
    if status == "ok":
        _keep_applied()
    for r in rows:
        done = r["change_key"] == plan.get("change_key")
        msg = ("결과를 적지 못했던 변경. 적용된 것을 나중에 확인함" if done
               else "적용 중에 멈춰 반영되지 않음. 설정은 이전 것 그대로")
        if status != "ok":
            msg += " / nginx 다시 읽기 실패: " + err
        _finish(conn, r["change_id"], done and status == "ok", msg)


def _client(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    return (xff.split(",")[0].strip() or (request.client.host if request.client else ""))[:100]


@router.post("/api/decoys/config")
def apply_config(body: Change, request: Request, conn=Depends(get_conn),
                 x_xetra_action: Optional[str] = Header(None)):
    b = _tool()
    # 다른 사이트가 브라우저로 몰래 보내지 못하게: 직접 붙인 머리글이 있어야 함 (단순 요청으로는 못 붙임)
    if x_xetra_action != "apply-decoys":
        raise HTTPException(400, "X-Xetra-Action 머리글이 필요합니다")
    _, source, problem = _current()
    if source == "damaged":
        raise HTTPException(409, problem)
    ok, why = control_state()
    if not ok:
        raise HTTPException(403, "화면에서 디코이를 바꿀 수 없습니다: " + why)
    bad = [k for k in body.on if k not in b.BAITS]
    if bad or set(body.on) != set(b.BAITS):
        raise HTTPException(422, "디코이 묶음은 %s 다섯 개를 모두 보내야 합니다" % ", ".join(b.BAITS))
    if not _lock.acquire(blocking=False):
        raise HTTPException(409, "다른 적용이 진행 중입니다. 잠시 뒤 다시 시도해 주세요")
    try:
        try:
            _recover(conn)
        except Exception as e:      # 아직 아무것도 바꾸지 않음
            print("[decoys] 진행 중 기록 확인 실패: %s" % e, file=sys.stderr)
            raise HTTPException(503, "바꾼 기록을 확인할 수 없어 적용하지 않았습니다 (DB 확인 필요)")
        cur_plan, source, problem = _current()
        if source != "applied":      # 확인한 뒤 잠깐 사이에 손상되거나 없어짐
            raise HTTPException(409, problem or "적용된 계획서(bait.json)가 없습니다")
        before = {k: bool((cur_plan.get("on") or {}).get(k)) for k in b.BAITS}
        if before == body.on and not body.rename:
            raise HTTPException(400, "바뀐 것이 없습니다")
        # 열쇠 앞 글자까지 무작위로 뽑는 도구(keep_prefix 가 있는 판)에는 앞 글자를 그대로 두라고 알림
        keep = {"keep_prefix": True} if "keep_prefix" in inspect.signature(b.make_plan).parameters else {}
        p = b.make_plan(cur_plan, random=body.rename,
                        off=[k for k, v in body.on.items() if not v], on=[k for k, v in body.on.items() if v], **keep)
        if body.rename:
            for k in KEEP_ON_RENAME:
                p["names"][k] = cur_plan["names"][k]
        if "old_prefixes" in p:     # 지금 앞 글자가 "예전 앞 글자"로 남지 않게
            p["old_prefixes"] = [o for o in p["old_prefixes"] if o.get("prefix") != p["names"]["token_prefix"]]
        p["made_by"] = "dashboard"
        probs = b.check_plan(p)
        if SERVICE_URL and body.rename and not any(r["level"] == "error" for r in probs):
            try:
                probs += b.probe_paths(p, SERVICE_URL, current=cur_plan)
            except OSError as e:
                probs.append({"level": "error", "message": "서비스에 미리 요청해 보지 못함: %s" % e})
        errs = [r["message"] for r in probs if r["level"] == "error"]
        client = _client(request)
        if errs:
            _log(conn, client, before, body.on, body.rename, False, "점검에서 멈춤: " + " / ".join(errs))
            raise HTTPException(422, "점검에서 멈췄습니다: " + " / ".join(errs))

        # 설정 3개 + bait.json 쓰기 (이전 것은 backup/<시각>/, bait.py apply 와 같음)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup = os.path.join(NGINX_DIR, "backup", stamp)
        names = b.FILES + ("bait.json",)
        old = [n for n in names if os.path.exists(os.path.join(NGINX_DIR, n))]
        if old:
            os.makedirs(backup, exist_ok=True)
            for n in old:
                shutil.copy2(os.path.join(NGINX_DIR, n), os.path.join(backup, n))

        # 바꾸기 전에 먼저 "진행 중"으로 기록. 기록할 수 없으면 바꾸지 않음 (이력 없는 변경이 생기지 않게)
        p["change_key"] = uuid.uuid4().hex
        try:
            change_id = _begin(conn, client, before, body.on, body.rename, p["change_key"])
        except Exception as e:
            print("[decoys] 변경 기록 시작 실패: %s" % e, file=sys.stderr)
            raise HTTPException(503, "바꾼 기록을 남길 수 없어 적용하지 않았습니다 (DB 확인 필요)")

        def restore():
            for n in names:
                f = os.path.join(NGINX_DIR, n)
                if n in old:
                    b.copy_file(os.path.join(backup, n), f)
                elif os.path.exists(f):
                    os.remove(f)

        try:
            b.write_files(b.render(p), NGINX_DIR)
            b.save(p, os.path.join(NGINX_DIR, "bait.json"))
            status, err = _reload()
        except BaseException:     # 기록은 "진행 중"으로 남겨 두고, 다음에 _recover 가 설정과 nginx를 맞춘 뒤 결과를 적음
            restore()
            raise
        if status != "ok":
            restore()
            msg = "nginx에 적용하지 못해 설정 파일을 이전 것으로 되돌렸습니다. "
            if status == "testfail":
                msg += "문법 검사에서 멈춰 nginx는 이전 설정 그대로입니다: " + err
            elif status == "timeout":
                msg += err
            else:      # 검사는 통과했는데 다시 읽기가 실패: 되돌린 설정을 한 번 더 읽힘
                back, err2 = _reload()
                msg += "다시 읽기 실패: %s / 되돌린 설정 다시 읽기: %s" % (err, "통과" if back == "ok" else back + " " + err2)
            _finish(conn, change_id, False, msg)
            raise HTTPException(502, msg)
        # 이번 변경으로 새로 생긴 경고만 (지금 설정에도 있던 경고는 이 화면의 일이 아님)
        old_warns = {r["message"] for r in b.check_plan(cur_plan) if r["level"] == "warn"}
        warns = [r["message"] for r in probs if r["level"] == "warn" and r["message"] not in old_warns]
        if not _keep_applied():
            warns.append("되살리기용 계획서(%s)를 쓰지 못함" % b.APPLIED)
        if not _finish(conn, change_id, True, " / ".join(warns)):
            warns.append("바꾼 기록의 결과를 저장하지 못해 \"진행 중\"으로 남음. 이 화면을 다시 열면 확인해서 채움")
        try:
            view = _view(conn)
        except Exception as e:     # 적용은 끝났으므로 기록을 못 읽어도 성공으로 답함
            print("[decoys] 바꾼 기록 읽기 실패: %s" % e, file=sys.stderr)
            view = _view(conn, history=[])
        return {"ok": True, "warnings": warns, "config": view}
    finally:
        _lock.release()


# ───────────────────────── 미끼 현황 (docs/DASHBOARD.md 5-3절 "현황") ─────────────────────────
# 로그의 미끼 표시(raw bait_event·bait_id·bait_token, docs/CONTRACTS.md 3절)와 디코이 검증 근거(kind decoy_verified)를 셈.
# 읽기만 함. 다시 쓴 열쇠가 어느 미끼에서 나왔는지는 같은 기간 안의 발급 로그와 열쇠 값을 맞춰 봄(기간 전에 받은 열쇠는 모름)
# 열쇠 값은 안 보이는 글자 ZWJ(그대로·URL 인코딩·JSON 이스케이프, docs/CONTRACTS.md 3절 bait_token_form)를 빼고 맞춤

from datetime import timedelta  # noqa: E402
from typing import Literal  # noqa: E402

from fastapi import Query  # noqa: E402

StatusRange = Literal["15m", "1h", "24h", "7d"]
STATUS_RANGES = {"15m": 900, "1h": 3600, "24h": 86400, "7d": 604800}

# bait_id → 미끼 묶음 (docs/DECOY_SETUP.md 2절). decoy 는 뼈대 디코이(logs.decoy)
BAIT_GROUP = {"robots-1": "robots", "admin-1": "robots", "note-1": "note", "diag-1": "note", "token-1": "note",
              "token-2": "config", "ops-1": "ops", "token-3": "ops", "pkg-1": "ops", "decoy": "skeleton"}
PASSIVE = {"note-1", "robots-1"}     # 받기만 한 것 (첫 화면·robots.txt는 누구나 받음). 출처 수·현황 목록에 넣지 않음
TOKENS = {"token-1": "note", "token-2": "config", "token-3": "ops"}
# 출처가 어디까지 왔나 (큰 것이 더 깊음)
LEVELS = {"hit": 1, "issued": 2, "reused": 3, "verified": 4}

BAIT_ROWS = f"""
WITH b AS (
    SELECT l.time, l.ip, COALESCE(l.raw->>'bait_event', '') AS ev, NULLIF(l.raw->>'bait_id', '') AS bid,
           NULLIF(regexp_replace(l.raw->>'bait_token', '\\u200d|%%e2%%80%%8d|\\\\u200d', '', 'gi'), '') AS tok, l.decoy
    FROM logs l
    WHERE l.source = 'web' AND l.time >= %(start)s AND l.ip IS NOT NULL
      AND (COALESCE(l.raw->>'bait_event', '') <> '' OR l.decoy)
)"""


# 안내 문장(AUDIT_TEXT)이 든 응답: 진단 주소의 200·401(상태·사용자 목록), 진단 열쇠·설정 파일 발급.
# 로그에 assess_client 칸(빈 값이어도)이 있는 줄만: 그 칸은 안내 문장과 함께 nginx에 들어가므로
# 칸이 없는 줄은 안내 문장을 넣기 전 응답 (2026-12-10 테스트베드에서 반영 전 출처가 "받은 출처"로 셈해진 것 고침)
AUDIT_SEEN_SQL = """
SELECT DISTINCT host(l.ip) AS ip FROM logs l
WHERE l.source = 'web' AND l.time >= %(start)s AND l.ip IS NOT NULL
  AND l.raw ? 'assess_client'
  AND ((l.raw->>'bait_id' = 'diag-1' AND l.status IN (200, 401))
       OR (l.raw->>'bait_event' = 'token_issued' AND l.raw->>'bait_id' IN ('token-1', 'token-2')))"""
# 머리글을 보낸 출처: R-099 근거 (같은 출처 10분에 1건이라 logs 전체를 뒤지지 않음)
AUDIT_SENT_SQL = """
SELECT host(d.ip) AS ip, left(d.matched->>'value', 200) AS value, max(d.time) AS last_seen
FROM detections d
WHERE d.time >= %(start)s AND d.ip IS NOT NULL AND d.matched->>'field' = 'assess_client'
  AND COALESCE(d.matched->>'value', '') <> ''
GROUP BY 1, 2"""


def _client_values(sent) -> list:
    """보낸 값마다 출처 수·마지막, 출처 많은 순 10개"""
    by = {}
    for r in sent:
        v = by.setdefault(r["value"], {"value": r["value"], "sources": 0, "last_seen": r["last_seen"]})
        v["sources"] += 1
        v["last_seen"] = max(v["last_seen"], r["last_seen"])
    return sorted(by.values(), key=lambda v: (-v["sources"], v["value"]))[:10]


def _status(cur, rng: str) -> dict:
    cur.execute("SELECT now() AS now")
    now = cur.fetchone()["now"]
    start = now - timedelta(seconds=STATUS_RANGES[rng])
    args = {"start": start}
    # ① 출처 × 일어난 일 × 미끼: 횟수, 처음·마지막
    cur.execute(BAIT_ROWS + """
        SELECT host(ip) AS ip, CASE WHEN ev = '' THEN 'decoy' ELSE ev END AS ev,
               CASE WHEN ev = '' THEN 'decoy' ELSE bid END AS bid,
               count(*) AS n, min(time) AS first_seen, max(time) AS last_seen
        FROM b GROUP BY 1, 2, 3""", args)
    rows = cur.fetchall()
    # ② 다시 쓴 열쇠 → 그 열쇠를 준 미끼 (같은 기간 안 발급 로그와 열쇠 값이 같음)
    cur.execute(BAIT_ROWS + """
        SELECT DISTINCT host(r.ip) AS ip, i.bid
        FROM b r JOIN b i ON i.ev = 'token_issued' AND i.tok = r.tok
        WHERE r.ev = 'token_reused' AND r.tok IS NOT NULL""", args)
    reuse_from = cur.fetchall()
    # ③ 디코이 검증 근거 (R-094) → 발급 로그의 미끼
    cur.execute("""
        SELECT host(d.ip) AS ip, NULLIF(l.raw->>'bait_id', '') AS bid, max(d.time) AS last_seen
        FROM detections d
        LEFT JOIN logs l ON (d.matched->>'issued_log_id') ~ '^[0-9]+$' AND l.id = (d.matched->>'issued_log_id')::bigint
        WHERE d.kind = 'decoy_verified' AND d.time >= %(start)s
        GROUP BY 1, 2""", args)
    verified = cur.fetchall()
    # ④ 점검 도구 안내 (R-099): 안내 문장이 든 응답을 받은 출처, 머리글을 보낸 출처와 값
    cur.execute(AUDIT_SEEN_SQL, args)
    audit_seen = {r["ip"] for r in cur.fetchall()}
    cur.execute(AUDIT_SENT_SQL, args)
    sent = cur.fetchall()
    clients = {}
    for r in sent:
        clients.setdefault(r["ip"], []).append(r)

    def ips(pred):
        return {r["ip"] for r in rows if pred(r)}

    took = ips(lambda r: r["ev"] == "token_issued")
    reused = ips(lambda r: r["ev"] == "token_reused")
    ver_ips = {v["ip"] for v in verified}
    active = ips(lambda r: r["bid"] not in PASSIVE) | ver_ips

    def reused_from(g):
        return {x["ip"] for x in reuse_from if TOKENS.get(x["bid"]) == g}

    def verified_from(g):
        return {v["ip"] for v in verified if TOKENS.get(v["bid"]) == g}

    def bid_ips(*bids):
        return ips(lambda r: r["bid"] in bids)

    issued = {t: ips(lambda r, t=t: r["ev"] == "token_issued" and r["bid"] == t) for t in TOKENS}
    steps = {
        "robots": [("robots_served", bid_ips("robots-1")), ("admin_hit", bid_ips("admin-1"))],
        "note": [("note_served", bid_ips("note-1")), ("diag_hit", bid_ips("diag-1") | issued["token-1"]),
                 ("issued", issued["token-1"]), ("reused", reused_from("note")), ("verified", verified_from("note"))],
        "config": [("issued", issued["token-2"]), ("reused", reused_from("config")), ("verified", verified_from("config"))],
        "ops": [("ops_hit", bid_ips("ops-1") | issued["token-3"]), ("issued", issued["token-3"]),
                ("reused", reused_from("ops")), ("verified", verified_from("ops"))],
        "skeleton": [("decoy_hit", bid_ips("decoy"))],
    }
    plan, source, _ = _current() if B is not None else ({}, None, "")
    on = (plan or {}).get("on") or {}

    def is_on(g):     # 계획서가 손상됐으면 켜졌는지 알 수 없음 (None)
        return None if source == "damaged" else bool(on.get(g, True))
    chains = [{"key": g, "on": is_on(g),
               "steps": [{"key": k, "sources": len(s)} for k, s in st]} for g, st in steps.items()]

    # ④ 출처마다 지금(또는 마지막) 사건: IP나 이어진 IP가 같은 사건 중 가장 최근
    src_ips = sorted(active)
    inc = {}
    if src_ips:
        cur.execute("""
            SELECT s.ip, x.id, x.actor, x.stage, x.severity, x.closed
            FROM unnest(%(ips)s::inet[]) AS u(addr) CROSS JOIN LATERAL (SELECT host(u.addr) AS ip) s
            JOIN LATERAL (SELECT * FROM incidents i WHERE i.ip = u.addr OR u.addr = ANY(i.linked_ips)
                          ORDER BY i.last_seen DESC LIMIT 1) x ON true""", {"ips": src_ips})
        inc = {r.pop("ip"): r for r in cur.fetchall()}

    # 미끼별 (한 번도 안 걸린 미끼도 0으로)
    baits = []
    for bid, g in BAIT_GROUP.items():
        mine = [r for r in rows if r["bid"] == bid]
        who = {r["ip"] for r in mine}
        actors = {}
        if bid not in PASSIVE:
            for ip in who:
                a = inc.get(ip, {}).get("actor", "none")
                actors[a] = actors.get(a, 0) + 1
        baits.append({"bait_id": bid, "group": g, "on": is_on(g), "passive": bid in PASSIVE,
                      "hits": sum(r["n"] for r in mine), "sources": len(who),
                      "last_seen": max((r["last_seen"] for r in mine), default=None), "actors": actors})

    # 걸린 출처: 어디까지 왔나 → 마지막 시각 순
    items = []
    for ip in src_ips:
        mine = [r for r in rows if r["ip"] == ip and r["bid"] not in PASSIVE]
        level = "verified" if ip in ver_ips else "reused" if ip in reused else "issued" if ip in took else "hit"
        times = ([r["last_seen"] for r in mine] + [v["last_seen"] for v in verified if v["ip"] == ip]
                 + [c["last_seen"] for c in clients.get(ip, [])])
        firsts = [r["first_seen"] for r in mine]
        items.append({"ip": ip, "level": level, "hits": sum(r["n"] for r in mine),
                      # bait_id 가 생기기 전(테스트베드 12-09 오후 전) 로그는 미끼 표시만 있고 장소 이름이 없음.
                      # 받아 감·다시 씀 숫자에는 세고, 장소 이름 목록에서만 뺌
                      "baits": sorted({r["bid"] for r in mine if r["bid"]}),
                      "clients": [c["value"] for c in sorted(clients.get(ip, []), key=lambda c: c["last_seen"], reverse=True)][:3],
                      "first_seen": min(firsts) if firsts else None, "last_seen": max(times) if times else None,
                      "incident": inc.get(ip)})
    items.sort(key=lambda x: (LEVELS[x["level"]], x["last_seen"] or start), reverse=True)
    return {
        "range": rng, "now": now, "since": start,
        "summary": {"touched": len(active), "took": len(took), "reused": len(reused), "verified": len(ver_ips)},
        "chains": chains, "baits": baits,
        "audit": {"on": None if source == "damaged" else bool(on.get("note", True) or on.get("config", True)),
                  "seen": len(audit_seen), "sent": len(clients), "followed": len(audit_seen & set(clients)),
                  "clients": _client_values(sent)},
        "sources": {"items": items[:100], "total": len(items)},
    }


@router.get("/api/decoys/status")
def get_status(rng: StatusRange = Query("1h", alias="range"), conn=Depends(get_conn)):
    return _status(conn.cursor(), rng)
