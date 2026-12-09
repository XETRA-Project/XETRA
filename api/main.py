"""XETRA 사건 API (읽기 + 사건 상태 변경)

    GET   /api/health
    GET   /api/dashboard?range=                 대시보드 (dashboard.py, docs/DASHBOARD.md)
    GET   /api/incidents/{id}/storyline         사건 스토리라인 (dashboard.py)
    GET   /api/rules                            룰 정보: 설명·MITRE·오탐 가능성·출처 (rules.py, 시작할 때 읽어 둠)
    GET   /api/incidents?actor=&severity=&stage=&status=&open=&q=&sort=&limit=&offset=   (값 여러 개는 쉼표로)
    GET   /api/incidents/{id}
    GET   /api/incidents/{id}/decoy-paths?limit=&offset=   그 사건이 두드린 미끼 주소 전부 (경로마다 횟수)
    PATCH /api/incidents/{id}   {"status": ..., "note": ...}
    /                            STATIC_DIR 가 있으면 빌드한 상황판 화면 (docs/DEPLOY.md 3절)

값은 DB 값 그대로 (actor, stage, severity 등). 화면 표시 이름은 frontend에서 (docs/CONTRACTS.md 6절).
로그 값(경로, UA 등)에는 공격 문자열이 그대로 들어 있으므로 화면은 텍스트로만 출력해야 함.
"""
import os
import re
from typing import Literal, Optional, get_args

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://xetra:xetra@localhost:5432/xetra")

Actor = Literal["ai_agent", "ai_suspect", "automation", "observe"]
Severity = Literal["critical", "high", "medium", "low", "info"]
Stage = Literal["recon", "attempt", "success_suspected"]
Status = Literal["new", "investigating", "resolved", "false_positive"]

app = FastAPI(title="XETRA API")
# 화면을 개발 서버(vite)로 따로 띄울 때만 필요. API가 화면까지 내보내면 같은 주소라 쓰지 않음
CORS_ORIGINS = [o.strip() for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "PATCH"],
    allow_headers=["Content-Type"],
)


def get_conn():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True) as conn:
        yield conn


INC_COLS = """i.id, host(i.ip) AS ip,
    ARRAY(SELECT host(x) FROM unnest(i.linked_ips) AS x) AS linked_ips,
    i.first_seen, i.last_seen, i.actor, i.stage, i.severity, i.score, i.reason, i.targets,
    i.status, i.note, i.closed, i.closed_at, i.created_at, i.updated_at"""

# 핵심 근거 1~2개: 서로 다른 (kind, title) 중 grade가 높고 많이 나온 순
TOP_EVIDENCE = """ARRAY(
    SELECT d.title FROM detections d WHERE d.incident_id = i.id
    GROUP BY d.kind, d.title
    ORDER BY max(CASE d.grade WHEN 'strong' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) DESC, count(*) DESC
    LIMIT 2) AS top_evidence"""

# 격리됨: 그 사건의 근거 중 복제 서버가 처리한 요청에서 나온 것(matched.shadow)이 있음 (docs/CONTRACTS.md 5절)
ISOLATED = """EXISTS (SELECT 1 FROM detections d WHERE d.incident_id = i.id
    AND d.matched->>'shadow' = 'true') AS isolated"""

# 그 사건의 근거 수 (목록용)
HITS = "(SELECT count(*) FROM detections d WHERE d.incident_id = i.id) AS hits"

# 미끼 주소: 그 사건의 근거 중 미끼 룰이 "주소로" 잡은 요청의 path (중복 없이). 화면이 targets를
# 공격받은 지점과 미끼 경로로 나눌 때 씀 (docs/DASHBOARD.md 3절 "기존 API에 더하는 것")
# - 미끼 룰: 탐지기가 decoy이거나 시트 번호가 R-090~099 (rules.BAIT_RULE_IDS). 인자 %(bait_rules)s
# - 주소로 잡은 것만: matched.field가 path·decoy. 가짜 열쇠를 진짜 API에 넣어 보낸 요청은 주소가 진짜라 빠짐
# - targets에 든 경로만: 화면은 targets(최대 50곳)를 나누는 데만 씀. 미끼 주소 밑을 수천 곳 두드린 사건도 응답이 커지지 않게
DECOY_PATHS = """ARRAY(
    SELECT DISTINCT l.path FROM detections d JOIN logs l ON l.id = d.log_id
    WHERE d.incident_id = i.id
      AND (d.detector = 'decoy' OR d.rule_id = ANY(%(bait_rules)s::text[]))
      AND d.matched->>'field' IN ('path', 'decoy')
      AND l.path IN (SELECT t->>'path' FROM jsonb_array_elements(i.targets) AS t)
    ORDER BY l.path) AS decoy_paths"""


def decoy_union(incident: str) -> str:
    """그 사건이 두드린 미끼 주소 (path, hits, first_seen, last_seen) 줄들. 같은 경로가 여러 줄일 수 있음
    - 근거 한 건 = 요청 한 번: 미끼 룰이 주소로 잡은 근거의 path. 단 decoy_hits 장부가 있는 근거는 장부로 셈
    - decoy_hits: 근거를 10분에 1건만 쓰는 미끼 경로 룰(xetra.dedupe)이 그 근거 밑에 남긴 주소들 (건너뛴 요청 포함)
    incident: 사건 id를 가리키는 SQL 식 ("i.id" 또는 "%(id)s"). 인자 %(bait_rules)s"""
    return f"""
    SELECT l.path, 1 AS hits, d.time AS first_seen, d.time AS last_seen
    FROM detections d JOIN logs l ON l.id = d.log_id
    WHERE d.incident_id = {incident}
      AND (d.detector = 'decoy' OR d.rule_id = ANY(%(bait_rules)s::text[]))
      AND d.matched->>'field' IN ('path', 'decoy')
      AND NOT EXISTS (SELECT 1 FROM decoy_hits h WHERE h.detection_id = d.id)
    UNION ALL
    SELECT h.path, h.hits, h.first_seen, h.last_seen
    FROM decoy_hits h JOIN detections d ON d.id = h.detection_id
    WHERE d.incident_id = {incident}"""


# 미끼 주소 수: decoy_paths(targets 안의 것만)와 달리 그 사건이 두드린 미끼 주소 전부를 셈 (중복 없이).
# 목록 화면의 "미끼 N곳", 사건 화면의 "미끼 경로 N곳"에 씀. 주소 목록은 /api/incidents/{id}/decoy-paths
DECOY_PATH_COUNT = f"(SELECT count(DISTINCT p.path) FROM ({decoy_union('i.id')}) AS p) AS decoy_path_count"

SEVERITY_ORDER = """CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3 ELSE 4 END"""

# 사건 목록 정렬 (docs/DASHBOARD.md 3절). 정해 둔 글만 SQL에 넣음. 같으면 사건 번호 큰 순
LIST_SORTS = {
    "priority": f"i.closed ASC, {SEVERITY_ORDER}, i.score DESC, i.last_seen DESC, i.id DESC",
    "recent": "i.last_seen DESC, i.id DESC",
    "oldest": "i.last_seen ASC, i.id DESC",
    "started": "i.first_seen DESC, i.id DESC",
    "hits": "hits DESC, i.id DESC",
}


def many(name: str, raw: Optional[str], allowed) -> list[str]:
    """쉼표로 여러 값 (actor=ai_agent,ai_suspect). 정해진 값이 아니면 422"""
    vals = [v.strip() for v in (raw or "").split(",") if v.strip()]
    bad = [v for v in vals if v not in get_args(allowed)]
    if bad:
        raise HTTPException(422, f"{name}에 쓸 수 없는 값: {', '.join(bad)}")
    return list(dict.fromkeys(vals))


def like_escape(s: str) -> str:
    """LIKE에서 %, _ 를 글자 그대로 찾게 (기본 escape 문자는 \\)"""
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


from dashboard import router as dashboard_router  # noqa: E402  (get_conn 을 먼저 정의한 뒤 불러옴)
from rules import BAIT_RULE_IDS, router as rules_router  # noqa: E402

app.include_router(dashboard_router)
app.include_router(rules_router)


@app.get("/api/health")
def health(conn=Depends(get_conn)):
    conn.execute("SELECT 1")
    return {"ok": True}


@app.get("/api/incidents")
def list_incidents(
    severity: Optional[str] = None,
    actor: Optional[str] = None,
    stage: Optional[str] = None,
    status: Optional[str] = None,
    open: Optional[bool] = None,
    q: Optional[str] = Query(None, max_length=200),
    sort: Literal["priority", "recent", "oldest", "started", "hits"] = "priority",
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    conn=Depends(get_conn),
):
    # 필터·검색·정렬은 사건 목록 화면용 (docs/DASHBOARD.md 3절·5-2절). 같은 인자 안은 OR, 인자끼리는 AND
    where, args = [], {}
    for col, raw, allowed in (("severity", severity, Severity), ("actor", actor, Actor),
                              ("stage", stage, Stage), ("status", status, Status)):
        vals = many(col, raw, allowed)
        if vals:
            where.append(f"i.{col} = ANY(%({col})s::text[])")   # col은 위 네 이름 중 하나 (사용자 입력 아님)
            args[col] = vals
        elif col == "actor":
            where.append("i.actor <> 'observe'")  # observe는 목록에 올리지 않음 (actor=observe로 따로 조회)
    if open is not None:
        where.append("i.closed = %(closed)s")
        args["closed"] = not open
    text = (q or "").strip()
    if text:
        # IP·연결된 IP는 앞부분, 경로는 들어 있으면(대소문자 무시), 사건 번호는 같으면
        cond = ["host(i.ip) LIKE %(q_prefix)s",
                "EXISTS (SELECT 1 FROM unnest(i.linked_ips) AS x WHERE host(x) LIKE %(q_prefix)s)",
                "EXISTS (SELECT 1 FROM jsonb_array_elements(i.targets) AS t WHERE t->>'path' ILIKE %(q_part)s)"]
        args["q_prefix"] = like_escape(text) + "%"
        args["q_part"] = "%" + like_escape(text) + "%"
        if re.fullmatch(r"#?\d{1,18}", text):
            cond.append("i.id = %(q_id)s")
            args["q_id"] = int(text.lstrip("#"))
        where.append("(" + " OR ".join(cond) + ")")
    w = "WHERE " + " AND ".join(where)

    cur = conn.cursor()
    cur.execute(f"SELECT count(*) AS n FROM incidents i {w}", args)
    total = cur.fetchone()["n"]
    cur.execute(
        f"""SELECT {INC_COLS}, {ISOLATED}, {TOP_EVIDENCE}, {HITS}, {DECOY_PATHS}, {DECOY_PATH_COUNT} FROM incidents i {w}
            ORDER BY {LIST_SORTS[sort]}
            LIMIT %(limit)s OFFSET %(offset)s""",
        {**args, "limit": limit, "offset": offset, "bait_rules": BAIT_RULE_IDS},
    )
    items = cur.fetchall()
    for it in items:  # 목록에는 긴 글을 뺌
        it.pop("reason", None)
        it.pop("note", None)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: int, conn=Depends(get_conn)):
    cur = conn.cursor()
    cur.execute(f"SELECT {INC_COLS}, {ISOLATED}, {TOP_EVIDENCE}, {DECOY_PATHS}, {DECOY_PATH_COUNT} FROM incidents i "
                "WHERE i.id = %(id)s",
                {"id": incident_id, "bait_rules": BAIT_RULE_IDS})
    inc = cur.fetchone()
    if not inc:
        raise HTTPException(404, "사건을 찾을 수 없습니다")

    # 근거 묶음: 같은 (kind, title)은 한 줄로
    cur.execute(
        """SELECT d.kind, d.title,
                  (array_agg(d.grade ORDER BY CASE d.grade WHEN 'strong' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC))[1]
                      AS grade,
                  array_agg(DISTINCT d.detector) AS detectors, array_agg(DISTINCT d.rule_id) AS rule_ids,
                  count(*) AS count, min(d.time) AS first_time, max(d.time) AS last_time,
                  (array_agg(d.matched ORDER BY d.id))[1] AS matched
           FROM detections d WHERE d.incident_id = %(id)s
           GROUP BY d.kind, d.title
           ORDER BY max(CASE d.grade WHEN 'strong' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) DESC, min(d.time)""",
        {"id": incident_id},
    )
    evidence = cur.fetchall()

    cur.execute(
        """SELECT id, time, prev_actor, prev_stage, prev_severity, actor, stage, severity,
                  detection_id, reason, alerted_at
           FROM incident_history WHERE incident_id = %s ORDER BY time, id""",
        (incident_id,),
    )
    history = cur.fetchall()

    # 근거 로그: 근거가 가리키는 logs 줄 (원본 raw 포함). 최근 것부터 200줄, 전체 줄 수는 logs_total
    cur.execute(
        """SELECT l.id, l.time, l.source, host(l.ip) AS ip, l.method, l.path, l.query,
                  l.status, l.user_agent, l.referer, l.host, l.response_size, l.response_time, l.decoy,
                  l.request_id, l.testbed, l.run_id, l.raw
           FROM logs l
           WHERE l.id IN (SELECT d.log_id FROM detections d WHERE d.incident_id = %s AND d.log_id IS NOT NULL)
           ORDER BY l.time DESC, l.id DESC LIMIT 200""",
        (incident_id,),
    )
    logs = cur.fetchall()
    cur.execute(
        "SELECT count(DISTINCT log_id) AS n FROM detections WHERE incident_id = %s AND log_id IS NOT NULL", (incident_id,))
    logs_total = cur.fetchone()["n"]

    # 근거 목록: 오래된 것부터 500개 + 위 logs 줄을 가리키는 근거 전부 (화면의 "걸린 근거" 칸이 비지 않게)
    cur.execute(
        """SELECT d.id, d.log_id, host(d.ip) AS ip, d.time, d.detector, d.rule_id, d.title, d.grade,
                  d.kind, d.matched, host(d.linked_ip) AS linked_ip,
                  d.window_start, d.window_end, d.observed, d.threshold
           FROM detections d
           WHERE d.incident_id = %(id)s
             AND (d.log_id = ANY(%(log_ids)s)
                  OR d.id IN (SELECT id FROM detections WHERE incident_id = %(id)s ORDER BY time, id LIMIT 500))
           ORDER BY d.time, d.id""",
        {"id": incident_id, "log_ids": [l["id"] for l in logs]},
    )
    detections = cur.fetchall()

    return {"incident": inc, "evidence": evidence, "detections": detections, "history": history, "logs": logs,
            "logs_total": logs_total}


@app.get("/api/incidents/{incident_id}/decoy-paths")
def incident_decoy_paths(incident_id: int, limit: int = Query(500, ge=1, le=5000), offset: int = Query(0, ge=0),
                         conn=Depends(get_conn)):
    """그 사건이 두드린 미끼 주소 전부 (경로 순). 경로마다 두드린 횟수와 처음·마지막 시각.
    근거는 10분에 1건만 남겨도 주소는 decoy_hits 장부로 전부 셈 (docs/DASHBOARD.md 3절)"""
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM incidents WHERE id = %s", (incident_id,))
    if not cur.fetchone():
        raise HTTPException(404, "사건을 찾을 수 없습니다")
    args = {"id": incident_id, "bait_rules": BAIT_RULE_IDS, "limit": limit, "offset": offset}
    union = decoy_union("%(id)s")
    cur.execute(f"SELECT count(DISTINCT p.path) AS n FROM ({union}) AS p", args)
    total = cur.fetchone()["n"]
    cur.execute(
        f"""SELECT p.path, sum(p.hits)::int AS hits, min(p.first_seen) AS first_seen, max(p.last_seen) AS last_seen
            FROM ({union}) AS p GROUP BY p.path ORDER BY p.path LIMIT %(limit)s OFFSET %(offset)s""", args)
    return {"items": cur.fetchall(), "total": total, "limit": limit, "offset": offset}


class IncidentUpdate(BaseModel):
    status: Status
    note: Optional[str] = None


@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: int, body: IncidentUpdate, conn=Depends(get_conn)):
    cur = conn.cursor()
    cur.execute(
        f"""UPDATE incidents i SET status = %s, note = COALESCE(%s, i.note), updated_at = now()
            WHERE i.id = %s RETURNING {INC_COLS}""",
        (body.status, body.note, incident_id),
    )
    inc = cur.fetchone()
    if not inc:
        raise HTTPException(404, "사건을 찾을 수 없습니다")
    return inc


# 빌드한 화면 (index.html, assets/). 모든 /api 주소를 정의한 뒤에 붙여야 /api 를 가리지 않음
STATIC_DIR = os.environ.get("STATIC_DIR", "")
if STATIC_DIR and os.path.isdir(STATIC_DIR):
    from fastapi.staticfiles import StaticFiles

    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="web")
