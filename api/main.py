"""XETRA 사건 API (읽기 + 사건 상태 변경)

    GET   /api/health
    GET   /api/dashboard?range=                 대시보드 (dashboard.py, docs/DASHBOARD.md)
    GET   /api/incidents/{id}/storyline         사건 스토리라인 (dashboard.py)
    GET   /api/rules                            룰 정보: 설명·MITRE·오탐 가능성·출처 (rules.py, 시작할 때 읽어 둠)
    GET   /api/incidents?actor=&severity=&stage=&status=&open=&q=&sort=&limit=&offset=   (값 여러 개는 쉼표로)
    GET   /api/incidents/{id}
    GET   /api/incidents/{id}/decoy-paths?limit=&offset=   그 사건이 두드린 미끼 주소 전부 (경로마다 횟수)
    PATCH /api/incidents/{id}   {"status": ..., "note": ...}   사건 상태·메모 권한(can_edit_incidents)
    GET   /api/decoys/config                    미끼 설정: 켜짐·꺼짐, 이름, 바꾼 기록 (decoys.py)
    POST  /api/decoys/config                    미끼 켜고 끄기·이름 다시 뽑기를 바로 적용 (XETRA_BAIT_CONTROL=1 일 때만)
    /api/auth/...                               로그인·로그아웃·내 정보·비밀번호 바꾸기 (auth.py)
    /api/users ...                              사용자 관리 (users.py)
    /                            STATIC_DIR 가 있으면 빌드한 대시보드 화면 (docs/DEPLOY.md 3절)

값은 DB 값 그대로 (actor, stage, severity 등). 화면 표시 이름은 frontend에서 (docs/CONTRACTS.md 6절).
로그인 (docs/DASHBOARD.md 5-4절): /api/health, /api/auth/login, /api/auth/setup 말고는 모두 로그인이 필요함.
앱 전체 의존성(auth.guard)으로 막아서 새로 더하는 API도 따로 적지 않아도 막힘. FastAPI 문서 주소(/docs 등)는 끔
로그 값(경로, UA 등)에는 공격 문자열이 그대로 들어 있으므로 화면은 텍스트로만 출력해야 함.
"""
import os
import re
from typing import Literal, Optional, get_args

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from psycopg import errors as pg_errors
from pydantic import BaseModel

from auth import guard, need_edit_incidents
from dbconn import DATABASE_URL, get_conn  # noqa: F401  (decoys.py 가 main.get_conn 으로 씀)

Actor = Literal["ai_agent", "ai_suspect", "automation", "observe"]
Severity = Literal["critical", "high", "medium", "low", "info"]
Stage = Literal["recon", "attempt", "success_suspected"]
Status = Literal["new", "investigating", "resolved", "false_positive"]

# 문서 주소(/docs, /redoc, /openapi.json)는 앱 전체 의존성이 걸리지 않아 로그인 없이 열리므로 끔
app = FastAPI(title="XETRA API", docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(guard)])
# 화면을 개발 서버(vite)로 따로 띄울 때만 필요. API가 화면까지 내보내면 같은 주소라 쓰지 않음
CORS_ORIGINS = [o.strip() for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "PATCH"],
    allow_headers=["Content-Type"],
)


@app.exception_handler(pg_errors.UndefinedTable)
def no_table(request, exc):
    """새 표(users 등)가 아직 없음: worker가 시작할 때 db/schema.sql 을 적용함 (docs/DEPLOY.md 4-5)"""
    return JSONResponse({"detail": "DB 표가 아직 없습니다. worker를 다시 띄워 db/schema.sql을 적용해 주세요"}, status_code=503)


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

# 복제 서버 유도: 그 사건의 근거 중 복제 서버가 처리한 요청에서 나온 것(matched.shadow)이 있음 (docs/CONTRACTS.md 5절)
# isolated는 있음/없음, shadow_hits는 그 근거 수. 화면은 "복제 서버 N건 유도"로 보여 줌
ISOLATED = """EXISTS (SELECT 1 FROM detections d WHERE d.incident_id = i.id
    AND d.matched->>'shadow' = 'true') AS isolated"""
SHADOW_HITS = """(SELECT count(*) FROM detections d WHERE d.incident_id = i.id
    AND d.matched->>'shadow' = 'true') AS shadow_hits"""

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


# 미끼 토큰으로 이어진 사건 (docs/CONTRACTS.md 5절 "미끼 토큰으로 이어진 사건", docs/DASHBOARD.md 3절)
# R-094 근거(kind decoy_verified)의 matched.issued_log_id가 가리키는 발급 로그 한 줄로, 토큰을 받아 간 IP와 다시 쓴 IP의 사건을 잇는다.
# 보여 주기만 하고 사건을 합치지 않음. 같은 사건 안(사건 IP·linked_ips)에서 받고 쓴 것은 빼고, 한 쪽 최대 20줄
# - received_from: 이 사건이 다시 쓴 토큰을 다른 IP가 받아 갔음. 그 IP의 사건 = 발급 시각 앞뒤 10분에 걸친 사건 (없으면 null)
# - reused_by: 이 사건의 IP가 받아 간 토큰을 다른 사건이 다시 씀
TOKEN_LINK_COLS = """d.id AS detection_id, d.time AS used_at, host(d.ip) AS user_ip,
    (d.matched->>'elapsed_seconds')::float AS elapsed_seconds,
    l.id AS issued_log_id, l.time AS issued_at, host(l.ip) AS issuer_ip, l.path AS issue_path,
    l.raw->>'bait_id' AS bait_id, l.request_id AS issued_request_id"""
TOKEN_LINK_ISSUED = "(d.matched->>'issued_log_id') ~ '^[0-9]+$' AND l.id = (d.matched->>'issued_log_id')::bigint"
TOKEN_LINK_OTHER = "o.id AS other_id, o.ip AS other_ip_inet, o.actor AS other_actor, o.stage AS other_stage, "                    "o.severity AS other_severity, o.closed AS other_closed"
TOKEN_LINKS_RECEIVED = f"""
SELECT {TOKEN_LINK_COLS}, {TOKEN_LINK_OTHER}
FROM detections d JOIN incidents i ON i.id = d.incident_id JOIN logs l ON {TOKEN_LINK_ISSUED}
LEFT JOIN LATERAL (
    SELECT * FROM incidents x
    WHERE x.id <> i.id AND (x.ip = l.ip OR l.ip = ANY(x.linked_ips))
      AND x.first_seen <= l.time + interval '10 minutes' AND x.last_seen >= l.time - interval '10 minutes'
    ORDER BY abs(extract(epoch FROM x.first_seen - l.time)), x.id LIMIT 1) o ON true
WHERE d.incident_id = %(id)s AND d.kind = 'decoy_verified'
  AND l.ip IS NOT NULL AND NOT (l.ip = i.ip OR l.ip = ANY(i.linked_ips))
ORDER BY d.time, d.id LIMIT 20"""
TOKEN_LINKS_REUSED = f"""
SELECT {TOKEN_LINK_COLS}, {TOKEN_LINK_OTHER}
FROM incidents i JOIN detections d ON d.kind = 'decoy_verified' AND d.incident_id IS NOT NULL AND d.incident_id <> i.id
JOIN logs l ON {TOKEN_LINK_ISSUED}
JOIN incidents o ON o.id = d.incident_id
WHERE i.id = %(id)s AND (l.ip = i.ip OR l.ip = ANY(i.linked_ips))
  AND l.time >= i.first_seen - interval '10 minutes' AND l.time <= i.last_seen + interval '10 minutes'
ORDER BY d.time, d.id LIMIT 20"""


def token_links(cur, incident_id: int) -> list:
    """이 사건과 미끼 토큰으로 이어진 다른 사건들 (받은 쪽·쓴 쪽). 시간순"""
    out = []
    for direction, sql in (("received_from", TOKEN_LINKS_RECEIVED), ("reused_by", TOKEN_LINKS_REUSED)):
        cur.execute(sql, {"id": incident_id})
        for r in cur.fetchall():
            other_id = r.pop("other_id")
            other = None if other_id is None else {
                "id": other_id, "ip": str(r["other_ip_inet"]), "actor": r["other_actor"], "stage": r["other_stage"],
                "severity": r["other_severity"], "closed": r["other_closed"]}
            for k in ("other_ip_inet", "other_actor", "other_stage", "other_severity", "other_closed"):
                r.pop(k)
            out.append({"direction": direction, **r, "other_ip": r["issuer_ip"] if direction == "received_from" else r["user_ip"],
                        "incident": other})
    return sorted(out, key=lambda x: (x["used_at"], x["detection_id"]))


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
from decoys import router as decoys_router  # noqa: E402
from auth import router as auth_router  # noqa: E402
from users import router as users_router  # noqa: E402

app.include_router(dashboard_router)
app.include_router(rules_router)
app.include_router(decoys_router)
app.include_router(auth_router)
app.include_router(users_router)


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
        f"""SELECT {INC_COLS}, {ISOLATED}, {SHADOW_HITS}, {TOP_EVIDENCE}, {HITS}, {DECOY_PATHS}, {DECOY_PATH_COUNT} FROM incidents i {w}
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
    cur.execute(f"SELECT {INC_COLS}, {ISOLATED}, {SHADOW_HITS}, {TOP_EVIDENCE}, {HITS}, {DECOY_PATHS}, {DECOY_PATH_COUNT} FROM incidents i "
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
            "logs_total": logs_total, "token_links": token_links(cur, incident_id)}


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
def update_incident(incident_id: int, body: IncidentUpdate, _=Depends(need_edit_incidents), conn=Depends(get_conn)):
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
