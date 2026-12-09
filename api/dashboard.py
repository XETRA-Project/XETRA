"""대시보드(상황판) API. 형식과 계산 방법은 docs/DASHBOARD.md 3절

    GET /api/dashboard?range=15m|1h|24h|7d
    GET /api/incidents/{id}/storyline?limit=5&verdicts=2   상황판은 기본값, 사건 페이지는 전부
    GET /api/incidents/{id}/hits?kind=&title=&limit=20      사건 페이지에서 근거 묶음을 펼칠 때
    GET /api/pipeline                       왼쪽 메뉴의 처리 상태 (가벼움)

읽기만 한다. 로그 값(경로, matched 값)은 그대로 돌려주므로 화면은 텍스트로만 출력해야 함.
"""
import math
from datetime import datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

router = APIRouter()

Range = Literal["15m", "1h", "24h", "7d"]
# 기간 → (길이 초, 칸 크기 초)
RANGES = {"15m": (900, 30), "1h": (3600, 120), "24h": (86400, 3600), "7d": (604800, 21600)}

AI_ACTORS = ("ai_agent", "ai_suspect")
AI_KINDS = ("decoy", "decoy_verified", "tool_fingerprint", "think_act", "retry", "sequence",
            "ai_rhythm")   # 판정에서 AI 근거로 쓰는 kind (worker/judge.py actor_of). ai_rhythm은 보강 근거(R-084)
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
GRADE_RANK_SQL = "CASE d.grade WHEN 'strong' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END"


def _get_conn():
    # main.py 의 get_conn 을 쓰되, 순환 import 를 피하려고 여기서 불러옴
    from main import get_conn
    yield from get_conn()


def _pipeline(cur) -> dict:
    """처리 상태: 마지막 로그 시각, 탐지·판정이 아직 처리하지 않은 줄 수(최대 10001까지 셈), 열린 사건 수"""
    cur.execute(
        """SELECT now() AS now, (SELECT max(time) FROM logs) AS last_log_at,
             (SELECT count(*) FROM (SELECT 1 FROM logs WHERE id > coalesce((SELECT last_id FROM cursors WHERE name = 'detect'), 0)
                                    LIMIT 10001) s) AS pending_detect,
             (SELECT count(*) FROM (SELECT 1 FROM detections WHERE id > coalesce((SELECT last_id FROM cursors WHERE name = 'judge'), 0)
                                    LIMIT 10001) s) AS pending_judge,
             (SELECT count(*) FROM incidents WHERE closed = false AND actor <> 'observe') AS open_incidents""")
    return cur.fetchone()


@router.get("/api/pipeline")
def pipeline(conn=Depends(_get_conn)):
    return _pipeline(conn.cursor())


@router.get("/api/dashboard")
def dashboard(rng: Range = Query("1h", alias="range"), conn=Depends(_get_conn)):
    length, bucket = RANGES[rng]   # 이름이 range 이면 파이썬 내장 range() 를 가려서 rng 로 받음
    n = length // bucket
    cur = conn.cursor()
    cur.execute("SELECT now() AS now")
    now = cur.fetchone()["now"]
    # 칸 경계를 정각에 맞춤: 마지막 칸이 지금을 포함하도록 끝을 칸 크기의 배수로 올림
    end_ts = math.ceil(now.timestamp() / bucket) * bucket
    start = datetime.fromtimestamp(end_ts - length, tz=now.tzinfo)
    # 추세를 셀 시각: 기간 시작, 각 칸 끝 (마지막 칸 끝은 아직 오지 않았으므로 지금)
    points = [start + timedelta(seconds=k * bucket) for k in range(n)] + [now]

    # 지금 열린 사건 집계 (observe 는 따로 셈)
    cur.execute(
        """SELECT
             count(*) FILTER (WHERE actor IN ('ai_agent', 'ai_suspect')) AS ai_open,
             count(*) FILTER (WHERE actor = 'ai_agent') AS ai_agent,
             count(*) FILTER (WHERE actor = 'ai_suspect') AS ai_suspect,
             count(*) FILTER (WHERE actor <> 'observe' AND severity IN ('critical', 'high')) AS urgent,
             count(*) FILTER (WHERE actor <> 'observe' AND severity = 'critical') AS critical,
             count(*) FILTER (WHERE actor <> 'observe' AND severity = 'high') AS high,
             count(*) FILTER (WHERE actor = 'automation') AS automation,
             count(*) FILTER (WHERE actor = 'automation' AND severity = 'high') AS auto_high,
             count(*) FILTER (WHERE actor = 'automation' AND severity = 'medium') AS auto_medium,
             count(*) FILTER (WHERE actor = 'automation' AND severity = 'low') AS auto_low,
             count(*) FILTER (WHERE actor <> 'observe' AND status = 'new') AS unreviewed,
             count(*) FILTER (WHERE actor = 'observe') AS observe,
             max(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                               WHEN 'low' THEN 1 ELSE 0 END) FILTER (WHERE actor <> 'observe') AS top_rank
           FROM incidents WHERE closed = false""")
    c = cur.fetchone()
    overall = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}.get(c["top_rank"]) if c["top_rank"] is not None else None

    # 추세: 기간 시작과 각 칸 끝 시각에 열려 있던 사건 수 (actor·severity 는 지금 값)
    cur.execute(
        """SELECT b.t,
             count(i.id) FILTER (WHERE i.actor IN ('ai_agent', 'ai_suspect')) AS ai,
             count(i.id) FILTER (WHERE i.actor <> 'observe' AND i.severity IN ('critical', 'high')) AS urgent,
             count(i.id) FILTER (WHERE i.actor = 'automation') AS automation
           FROM unnest(%(points)s::timestamptz[]) WITH ORDINALITY AS b(t, k)
           LEFT JOIN incidents i ON i.first_seen <= b.t AND (i.closed_at IS NULL OR i.closed_at > b.t)
           GROUP BY b.k, b.t ORDER BY b.k""",
        {"points": points})
    pts = cur.fetchall()
    prev, trend = pts[0], pts[1:]   # 기간 시작 값, 칸마다 끝 시각 값 (n 개)

    summary = {
        "ai_open": {"value": c["ai_open"], "ai_agent": c["ai_agent"], "ai_suspect": c["ai_suspect"],
                    "prev": prev["ai"], "trend": [p["ai"] for p in trend]},
        "urgent": {"value": c["urgent"], "critical": c["critical"], "high": c["high"],
                   "prev": prev["urgent"], "trend": [p["urgent"] for p in trend]},
        "automation": {"value": c["automation"], "high": c["auto_high"], "medium": c["auto_medium"], "low": c["auto_low"],
                       "prev": prev["automation"], "trend": [p["automation"] for p in trend]},
        "unreviewed": {"value": c["unreviewed"]},
    }

    # 행위자 × 진행 단계 (열린 사건, observe 제외)
    cur.execute("""SELECT actor, stage, count(*) AS count FROM incidents
                   WHERE closed = false AND actor <> 'observe' GROUP BY actor, stage""")
    matrix = cur.fetchall()

    # 근거 추이: 칸마다 근거 수. 그 근거가 붙은 사건의 판정으로 나눔
    cur.execute(
        """SELECT floor(extract(epoch FROM d.time - %(start)s::timestamptz) / %(bucket)s)::int AS k,
             count(*) FILTER (WHERE i.actor IN ('ai_agent', 'ai_suspect')) AS ai,
             count(*) FILTER (WHERE i.actor = 'automation') AS automation
           FROM detections d JOIN incidents i ON i.id = d.incident_id
           WHERE d.time >= %(start)s AND d.time < %(now)s
           GROUP BY k""",
        {"start": start, "now": now, "bucket": bucket})
    by_k = {r["k"]: r for r in cur.fetchall()}
    timeline = [{"t": start + timedelta(seconds=k * bucket),
                 "ai": by_k.get(k, {}).get("ai", 0), "automation": by_k.get(k, {}).get("automation", 0)}
                for k in range(n)]

    # 그래프 위 표시: 기간 안에 생긴 high 이상 AI 사건
    cur.execute(
        """SELECT id AS incident_id, first_seen AS t, severity FROM incidents
           WHERE actor IN ('ai_agent', 'ai_suspect') AND severity IN ('critical', 'high')
             AND first_seen >= %s AND first_seen <= %s ORDER BY first_seen LIMIT 20""", (start, now))
    marks = cur.fetchall()

    # 많이 걸린 근거 (기간 안). AI 신호는 kind 로 가름
    cur.execute(
        """SELECT d.title, (array_agg(d.signal ORDER BY d.id))[1] AS signal, count(*) AS count,
             bool_or(d.kind = ANY(%(ai_kinds)s)) AS is_ai
           FROM detections d WHERE d.time >= %(start)s AND d.time <= %(now)s
           GROUP BY d.title ORDER BY count(*) DESC, d.title""",
        {"start": start, "now": now, "ai_kinds": list(AI_KINDS)})
    rows = cur.fetchall()
    top_evidence = {
        "ai": [{k: r[k] for k in ("title", "signal", "count")} for r in rows if r["is_ai"]][:4],
        "general": [{k: r[k] for k in ("title", "signal", "count")} for r in rows if not r["is_ai"]][:4],
    }

    # 판정 변화 최근 5줄
    cur.execute(
        """SELECT h.id, h.incident_id, host(i.ip) AS ip, h.time, h.prev_actor, h.prev_stage, h.prev_severity,
             h.actor, h.stage, h.severity, h.alerted_at
           FROM incident_history h JOIN incidents i ON i.id = h.incident_id
           ORDER BY h.time DESC, h.id DESC LIMIT 5""")
    changes = cur.fetchall()

    pipeline = _pipeline(cur)

    return {"generated_at": now, "range": rng, "bucket_seconds": bucket, "overall": overall,
            "summary": summary, "matrix": matrix, "observe": c["observe"], "timeline": timeline, "marks": marks,
            "top_evidence": top_evidence, "changes": changes, "pipeline": pipeline}


@router.get("/api/incidents/{incident_id}/storyline")
def storyline(incident_id: int, limit: int = Query(5, ge=1, le=100), verdicts: int = Query(2, ge=0, le=100),
              conn=Depends(_get_conn)):
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM incidents WHERE id = %s", (incident_id,))
    if not cur.fetchone():
        raise HTTPException(404, "사건을 찾을 수 없습니다")

    # 근거를 같은 종류(kind + title)끼리 묶음
    cur.execute(
        f"""SELECT d.kind, d.title, count(*) AS count, min(d.time) AS time, max(d.time) AS last_time,
              max({GRADE_RANK_SQL}) AS grade_rank,
              (array_agg(d.grade ORDER BY {GRADE_RANK_SQL} DESC))[1] AS grade,
              (array_agg(d.signal ORDER BY d.time, d.id))[1] AS signal,
              (array_agg(d.detector ORDER BY d.time, d.id))[1] AS detector,
              (array_agg(d.log_id ORDER BY d.time, d.id))[1] AS log_id,
              (array_agg(d.matched ORDER BY d.time, d.id))[1] AS matched,
              array_agg(DISTINCT d.rule_id) AS rule_ids, array_agg(DISTINCT d.detector) AS detectors,
              (array_agg(host(d.linked_ip) ORDER BY d.time, d.id) FILTER (WHERE d.linked_ip IS NOT NULL))[1] AS linked_ip
            FROM detections d WHERE d.incident_id = %s GROUP BY d.kind, d.title""",
        (incident_id,))
    groups = cur.fetchall()
    # 많으면 등급이 높고 횟수가 많은 묶음부터 limit 개
    groups = sorted(groups, key=lambda g: (-g["grade_rank"], -g["count"], g["time"]))[:limit]

    log_ids = [g["log_id"] for g in groups if g["log_id"] is not None]
    paths = {}
    if log_ids:
        cur.execute("SELECT id, path FROM logs WHERE id = ANY(%s)", (log_ids,))
        paths = {r["id"]: r["path"] for r in cur.fetchall()}

    steps = []
    for g in groups:
        path = paths.get(g["log_id"])
        detail = {"field": "path", "value": path} if path else g["matched"]
        steps.append({"type": "evidence", "time": g["time"], "last_time": g["last_time"], "count": g["count"],
                      "kind": g["kind"], "title": g["title"], "grade": g["grade"], "signal": g["signal"],
                      "detector": g["detector"], "detail": detail, "linked_ip": g["linked_ip"],
                      "matched": g["matched"], "rule_ids": g["rule_ids"], "detectors": g["detectors"]})

    # 판정 변화: 사건 시작이나 행위자·진행 단계가 바뀐 줄, 최근 것부터 verdicts 개.
    # trigger: 그 판정을 바꾼 근거(detection_id)의 묶음
    if verdicts:
        cur.execute(
            """SELECT h.id, h.time, h.prev_actor, h.prev_stage, h.prev_severity, h.actor, h.stage, h.severity,
                      h.reason, h.alerted_at, d.kind AS trigger_kind, d.title AS trigger_title
               FROM incident_history h LEFT JOIN detections d ON d.id = h.detection_id
               WHERE h.incident_id = %s AND (h.prev_actor IS NULL OR h.prev_actor <> h.actor OR h.prev_stage <> h.stage)
               ORDER BY h.time DESC, h.id DESC LIMIT %s""", (incident_id, verdicts))
        for h in cur.fetchall():
            kind, title = h.pop("trigger_kind"), h.pop("trigger_title")
            steps.append({"type": "verdict", **h, "trigger": {"kind": kind, "title": title} if title else None})

    # 같은 시각이면 근거를 판정보다 앞에
    steps.sort(key=lambda s: (s["time"], 0 if s["type"] == "evidence" else 1))
    return {"incident_id": incident_id, "steps": steps}


@router.get("/api/incidents/{incident_id}/hits")
def hits(incident_id: int, kind: str = Query(..., max_length=100), title: str = Query(..., max_length=300),
         limit: int = Query(20, ge=1, le=200), conn=Depends(_get_conn)):
    """근거 묶음(kind + title) 하나의 근거와, 근거가 가리키는 로그 줄의 요청 정보. 시각 순"""
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM incidents WHERE id = %s", (incident_id,))
    if not cur.fetchone():
        raise HTTPException(404, "사건을 찾을 수 없습니다")
    cur.execute("SELECT count(*) AS n FROM detections WHERE incident_id = %s AND kind = %s AND title = %s",
                (incident_id, kind, title))
    total = cur.fetchone()["n"]
    cur.execute(
        """SELECT d.id, d.time, d.log_id, d.matched, l.method, l.path, l.query, l.status
           FROM detections d LEFT JOIN logs l ON l.id = d.log_id
           WHERE d.incident_id = %s AND d.kind = %s AND d.title = %s
           ORDER BY d.time, d.id LIMIT %s""",
        (incident_id, kind, title, limit))
    return {"total": total, "items": cur.fetchall()}
