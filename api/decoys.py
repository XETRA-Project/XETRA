"""미끼 설정 화면 API (docs/DASHBOARD.md 5-3절, docs/DECOY_SETUP.md 8절)

    GET  /api/decoys/config     지금 적용된 미끼 계획서(켜짐·꺼짐, 이름), 화면에서 바꿀 수 있는지, 바꾼 기록
    POST /api/decoys/config     {"on": {"robots": true, ...}, "rename": false}  미끼 켜고 끄기·이름 다시 뽑기를 바로 적용

적용 순서는 미끼 설정 도구(tools/bait/bait.py apply)와 같음: 계획 → 점검 → 설정 3개 쓰기(이전 것은 backup/) → nginx 다시 읽기.
API는 docker 권한이 없음. nginx 다시 읽기는 nginx 컨테이너 안의 감시 스크립트(nginx/xetra-reload.sh)에
요청 파일로 부탁하고, 감시 스크립트가 nginx -t 검사 뒤 다시 읽어 결과 파일을 남김. 실패하거나 답이 없으면 이전 설정으로 되돌림.

화면에서 바꾸기는 기본으로 꺼져 있음. 켜려면 XETRA_BAIT_CONTROL=1, 미끼 설정 폴더(XETRA_NGINX_DIR)를 쓸 수 있게,
감시 스크립트와 주고받는 폴더(XETRA_CTL_DIR)가 있어야 함. 저장소의 nginx/xetra/ 는 바꾸지 않음.
"""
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
# 이름을 다시 뽑아도 그대로 두는 것: 뼈대 디코이(.env DECOY_PATH와 같아야 함), 열쇠 앞 글자(계약 값), robots 원래 금지 줄
KEEP_ON_RENAME = ("skeleton_path", "skeleton_key", "token_prefix", "robots_keep")

router = APIRouter()
_lock = threading.Lock()     # 한 번에 하나만 적용 (uvicorn 프로세스 하나)


def _tool():
    if B is None:
        raise HTTPException(503, "미끼 설정 도구(tools/bait/bait.py)를 찾지 못했습니다")
    return B


def _current():
    """(지금 적용된 계획서, 출처). 화면에서 적용한 적이 없으면 저장소 기본값(nginx/xetra/ 와 같은 값)"""
    b = _tool()
    f = os.path.join(NGINX_DIR, "bait.json")
    try:
        return b.load(f), "applied"
    except (OSError, ValueError):
        return b.make_plan(), "default"


def control_state() -> tuple[bool, str]:
    """(화면에서 바꿀 수 있나, 못 하면 이유)"""
    if B is None:
        return False, "미끼 설정 도구를 찾지 못함"
    if not CONTROL:
        return False, "화면에서 바꾸기가 꺼져 있음 (XETRA_BAIT_CONTROL=1)"
    if not os.path.isdir(NGINX_DIR) or not os.access(NGINX_DIR, os.W_OK):
        return False, "미끼 설정 폴더를 쓸 수 없음"
    # 미끼 설정 도구(apply)로 한 번 만든 폴더만 바꿈. 저장소의 nginx/xetra/ 에는 bait.json 이 없어서 바뀌지 않음
    if not os.path.exists(os.path.join(NGINX_DIR, "bait.json")):
        return False, "미끼 설정 폴더에 적용된 계획서(bait.json)가 없음. tools/bait/bait.py apply 로 만든 폴더만 화면에서 바꿈"
    if not os.path.isdir(CTL_DIR) or not os.access(CTL_DIR, os.W_OK):
        return False, "nginx 다시 읽기 감시와 주고받는 폴더가 없음"
    return True, ""


def _history(conn, limit=20):
    cur = conn.cursor()
    cur.execute("""SELECT id, changed_at, client, on_before, on_after, renamed, ok, message
                   FROM decoy_changes ORDER BY id DESC LIMIT %s""", (limit,))
    return cur.fetchall()


def _view(conn):
    b = _tool()
    p, source = _current()
    ok, why = control_state()
    names = {k: v for k, v in (p.get("names") or {}).items()}
    return {
        "control": ok, "control_note": why, "source": source,
        # 기본값을 보여 줄 때는 적용한 적이 없으므로 시각을 비움 (make_plan 이 지금 시각을 넣음)
        "made_at": p.get("made_at") if source == "applied" else None,
        "made_by": p.get("made_by") if source == "applied" else None,
        "groups": [{"key": k, "on": bool((p.get("on") or {}).get(k))} for k in b.BAITS],
        "names": names,
        "history": _history(conn),
    }


@router.get("/api/decoys/config")
def get_config(conn=Depends(get_conn)):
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
    ok, why = control_state()
    if not ok:
        raise HTTPException(403, "화면에서 미끼를 바꿀 수 없습니다: " + why)
    bad = [k for k in body.on if k not in b.BAITS]
    if bad or set(body.on) != set(b.BAITS):
        raise HTTPException(422, "미끼 묶음은 %s 다섯 개를 모두 보내야 합니다" % ", ".join(b.BAITS))
    if not _lock.acquire(blocking=False):
        raise HTTPException(409, "다른 적용이 진행 중입니다. 잠시 뒤 다시 시도해 주세요")
    try:
        cur_plan, _ = _current()
        before = {k: bool((cur_plan.get("on") or {}).get(k)) for k in b.BAITS}
        if before == body.on and not body.rename:
            raise HTTPException(400, "바뀐 것이 없습니다")
        p = b.make_plan(cur_plan, random=body.rename,
                        off=[k for k, v in body.on.items() if not v], on=[k for k, v in body.on.items() if v])
        if body.rename:
            for k in KEEP_ON_RENAME:
                p["names"][k] = cur_plan["names"][k]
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

        def restore():
            for n in names:
                f = os.path.join(NGINX_DIR, n)
                if n in old:
                    shutil.copy2(os.path.join(backup, n), f)
                elif os.path.exists(f):
                    os.remove(f)

        try:
            b.write_files(b.render(p), NGINX_DIR)
            b.save(p, os.path.join(NGINX_DIR, "bait.json"))
            status, err = _reload()
        except BaseException:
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
            _log(conn, client, before, body.on, body.rename, False, msg)
            raise HTTPException(502, msg)
        # 이번 변경으로 새로 생긴 경고만 (지금 설정에도 있던 경고는 이 화면의 일이 아님)
        old_warns = {r["message"] for r in b.check_plan(cur_plan) if r["level"] == "warn"}
        warns = [r["message"] for r in probs if r["level"] == "warn" and r["message"] not in old_warns]
        _log(conn, client, before, body.on, body.rename, True, " / ".join(warns))
        return {"ok": True, "warnings": warns, "config": _view(conn)}
    finally:
        _lock.release()
