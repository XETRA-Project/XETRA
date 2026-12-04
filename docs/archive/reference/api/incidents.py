"""
XETRA 사건 API (docs/사건_API_명세.md 기준)

C의 FastAPI 앱에 붙일 때:  app.include_router(incidents.router)
DB 연결은 get_conn()만 C의 방식으로 바꾸면 됨
"""
from __future__ import annotations

import os
from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel

router = APIRouter(prefix="/api/incidents", tags=["incidents"])

LEVEL_NAME = {1: "AI 공격 탐지", 2: "AI 공격 가능성 높음", 3: "이상 행위"}
STATUS_NAME = {"new": "신규", "investigating": "확인 중", "resolved": "처리 완료", "false_positive": "오탐"}
Status = Literal["new", "investigating", "resolved", "false_positive"]

INC_COLS = """id, host(c_ip) AS c_ip, testbeds, first_seen, last_seen, level, score, status, closed,
              closed_at, evidence_count, sources, summary, reason, note"""


def get_conn():
    url = os.environ.get("DATABASE_URL", "postgresql://xetra:xetra@localhost:5432/xetra")
    with psycopg.connect(url, row_factory=dict_row) as conn:
        yield conn


def _named(inc: dict) -> dict:
    inc["level_name"] = LEVEL_NAME.get(inc["level"])
    inc["status_name"] = STATUS_NAME.get(inc["status"])
    return inc


@router.get("")
def list_incidents(
    level: int | None = Query(None, ge=1, le=3),
    status: Status | None = None,
    host: str | None = None,
    ip: str | None = None,
    open: bool | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    conn=Depends(get_conn),
):
    where, args = [], {}
    if level is not None:
        where.append("level = %(level)s"); args["level"] = level
    if status:
        where.append("status = %(status)s"); args["status"] = status
    if host:
        where.append("%(host)s = ANY(testbeds)"); args["host"] = host
    if ip:
        where.append("host(c_ip) LIKE %(ip)s"); args["ip"] = ip + "%"
    if open is not None:
        where.append("closed = %(closed)s"); args["closed"] = not open
    w = ("WHERE " + " AND ".join(where)) if where else ""
    with conn.cursor() as cur:
        cur.execute(f"SELECT count(*) AS n FROM incidents {w}", args)
        total = cur.fetchone()["n"]
        cur.execute(f"""SELECT {INC_COLS} FROM incidents {w}
                        ORDER BY closed ASC, level ASC, score DESC, last_seen DESC
                        LIMIT %(limit)s OFFSET %(offset)s""", {**args, "limit": limit, "offset": offset})
        items = [_named(r) for r in cur.fetchall()]
    for i in items:  # 목록에는 reason, note 제외
        i.pop("reason", None); i.pop("note", None); i.pop("closed_at", None)
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/{incident_id}")
def get_incident(incident_id: int, conn=Depends(get_conn)):
    with conn.cursor() as cur:
        cur.execute(f"SELECT {INC_COLS} FROM incidents WHERE id = %s", (incident_id,))
        inc = cur.fetchone()
        if not inc:
            raise HTTPException(404, "사건을 찾을 수 없습니다")
        cur.execute("""
            SELECT d.grade, d.kind, d.rule_title AS title,
                   array_agg(DISTINCT d.rule_id) AS rule_ids,
                   max(d.matched_field) AS matched_field, max(d.matched_value) AS matched_value,
                   count(*) AS hits, min(d.time) AS first_time, max(d.time) AS last_time,
                   array_agg(DISTINCT d.source) AS sources,
                   max(d.observed) AS observed, max(d.threshold) AS threshold
            FROM incident_evidence e JOIN detections d ON d.id = e.detection_id
            WHERE e.incident_id = %s
            GROUP BY d.kind, d.grade, d.rule_title
            ORDER BY CASE d.grade WHEN 'strong' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, min(d.time)""",
                    (incident_id,))
        evidence = cur.fetchall()
        for e in evidence:
            for k in ("observed", "threshold"):
                if e[k] is not None:
                    e[k] = float(e[k])
        cur.execute("""
            SELECT l.id AS log_id, l.time, l.source, l.cs_method, l.cs_uri_stem, l.cs_uri_query,
                   l.sc_status, l.cs_user_agent, l.decoy,
                   json_agg(DISTINCT jsonb_build_object('rule_id', d.rule_id, 'field', d.matched_field,
                                                       'value', d.matched_value)) AS matched
            FROM incident_evidence e
            JOIN detections d ON d.id = e.detection_id
            JOIN logs l ON l.id = d.log_id
            WHERE e.incident_id = %s
            GROUP BY l.id ORDER BY l.time, l.id LIMIT 200""", (incident_id,))
        logs = cur.fetchall()
        cur.execute("SELECT level, score, changed_at FROM incident_level_history "
                    "WHERE incident_id = %s ORDER BY changed_at, id", (incident_id,))
        history = cur.fetchall()
    return {"incident": _named(inc), "evidence": evidence, "logs": logs,
            "level_history": history, "timeline": [], "guide": []}


class StatusUpdate(BaseModel):
    status: Status
    note: str | None = None


@router.patch("/{incident_id}")
def update_incident(incident_id: int, body: StatusUpdate, conn=Depends(get_conn)):
    with conn.cursor() as cur:
        cur.execute(f"""UPDATE incidents SET status = %s, note = COALESCE(%s, note), updated_at = now()
                        WHERE id = %s RETURNING {INC_COLS}""", (body.status, body.note, incident_id))
        inc = cur.fetchone()
        if not inc:
            raise HTTPException(404, "사건을 찾을 수 없습니다")
    conn.commit()
    return _named(inc)
