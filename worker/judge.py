"""④ 판정: detections → incidents, incident_history, detections.incident_id (docs/CONTRACTS.md 5절)

- 행위자·진행 단계·심각도·점수·이유 문장·알림 조건은 DB 없이 도는 순수 함수
- 사건은 메모리에 들고 있지 않고 매번 DB의 근거를 다시 집계 (재시작해도 복원할 것이 없음)
- 사건·history 쓰기와 커서 갱신은 한 트랜잭션. 알림은 커밋 뒤에 보내고 alerted_at을 채움
  (보내기 전에 죽으면 다음 번에 alerted_at이 빈 줄을 다시 보냄)
"""
import os
from dataclasses import dataclass
from datetime import timedelta, timezone

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

CLOSE_MINUTES = int(os.environ.get("INCIDENT_CLOSE_MINUTES", "10"))
BATCH = 1000
MAX_TARGETS = 50
KST = timezone(timedelta(hours=9), "KST")

# ---------------------------------------------------------------- 규칙 (순수 함수)

DECISIVE = {"decoy", "tool_fingerprint"}
AI_BEHAVIOR = {"think_act", "retry", "sequence"}
OBSERVE_ONLY = {"profile", "think_act", "retry", "sequence", "same_tls_fp"}

ACTOR_RANK = {"observe": 0, "automation": 1, "ai_suspect": 2, "ai_agent": 3}
STAGE_RANK = {"recon": 0, "attempt": 1, "success_suspected": 2}
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
GRADE_POINTS = {"strong": 50, "medium": 20, "weak": 5}
GRADE_RANK = {"weak": 0, "medium": 1, "strong": 2}

SEVERITY = {
    "ai_agent":   {"recon": "high",   "attempt": "critical", "success_suspected": "critical"},
    "ai_suspect": {"recon": "medium", "attempt": "high",     "success_suspected": "critical"},
    "automation": {"recon": "low",    "attempt": "medium",   "success_suspected": "high"},
    "observe":    {"recon": "info",   "attempt": "info",     "success_suspected": "info"},
}

ACTOR_NAME = {"ai_agent": "AI 에이전트", "ai_suspect": "AI 의심", "automation": "자동화 도구", "observe": "관찰"}
STAGE_TEXT = {"recon": "아직 탐색 단계", "attempt": "공격 시도가 있음", "success_suspected": "공격 성공이 의심됨"}


@dataclass
class Evidence:
    """근거 묶음 하나 (같은 kind·title·grade·detector를 모은 것)"""
    kind: str
    title: str
    grade: str
    detector: str
    count: int = 1
    first: object = None
    last: object = None


@dataclass(frozen=True)
class Verdict:
    actor: str
    stage: str
    severity: str
    score: int


def actor_of(kinds: set) -> str:
    if kinds & DECISIVE:
        return "ai_agent"
    if kinds & AI_BEHAVIOR and len(kinds) >= 2:  # AI 행동 증거 + 그것과 다른 kind 1개 이상
        return "ai_suspect"
    if len(kinds) == 1 and kinds <= OBSERVE_ONLY:
        return "observe"
    return "automation"


def stage_of(kinds: set) -> str:
    if "success_suspected" in kinds:
        return "success_suspected"
    if "web_attack" in kinds:
        return "attempt"
    return "recon"


def score_of(evs: list) -> int:
    """서로 다른 (kind + title)마다 가장 높은 grade 점수 하나. 엔진 2종 이상이면 +10. 최대 100"""
    best = {}
    for e in evs:
        key = (e.kind, e.title)
        best[key] = max(best.get(key, 0), GRADE_POINTS[e.grade])
    score = sum(best.values()) + (10 if len({e.detector for e in evs}) >= 2 else 0)
    return min(score, 100)


def evaluate(evs: list) -> Verdict:
    kinds = {e.kind for e in evs}
    actor, stage = actor_of(kinds), stage_of(kinds)
    return Verdict(actor, stage, SEVERITY[actor][stage], score_of(evs))


def should_alert(prev, new) -> bool:
    """prev: 이전 (actor, stage, severity) 또는 None(새 사건). new: 새 (actor, stage, severity)"""
    actor, stage, sev = new
    if SEV_RANK[sev] < SEV_RANK["high"]:
        return False
    if prev is None or prev[2] is None:
        return True
    p_actor, p_stage, p_sev = prev
    if SEV_RANK[p_sev] < SEV_RANK["high"]:
        return True
    return ACTOR_RANK[actor] > ACTOR_RANK[p_actor] or STAGE_RANK[stage] > STAGE_RANK[p_stage]


def _fmt_time(t):
    return t.astimezone(KST).strftime("%H:%M:%S") if t else "?"


def reason_of(evs: list, v: Verdict, linked_ips=()) -> str:
    """"{행위자 이름} 판정: {가장 강한 근거 1~2개}. {흐름 요약}. {진행 단계 설명}." """
    groups = {}
    for e in evs:
        g = groups.setdefault((e.kind, e.title), {"title": e.title, "grade": e.grade, "count": 0})
        g["count"] += e.count
        if GRADE_RANK[e.grade] > GRADE_RANK[g["grade"]]:
            g["grade"] = e.grade
    top = sorted(groups.values(), key=lambda g: (-GRADE_RANK[g["grade"]], -g["count"]))[:2]
    strong = ", ".join(g["title"] + (f" {g['count']}회" if g["count"] > 1 else "") for g in top)

    total = sum(e.count for e in evs)
    firsts = [e.first for e in evs if e.first]
    lasts = [e.last for e in evs if e.last]
    flow = f"근거 {total}건 ({_fmt_time(min(firsts) if firsts else None)}~{_fmt_time(max(lasts) if lasts else None)})"
    if linked_ips:
        flow += f", 연결된 IP {', '.join(str(ip) for ip in linked_ips)}"
    return f"{ACTOR_NAME[v.actor]} 판정: {strong}. {flow}. {STAGE_TEXT[v.stage]}."


# ---------------------------------------------------------------- DB

def _close_idle(cur, clock) -> int:
    """기준 시각(가장 최근 detection의 time)보다 CLOSE_MINUTES 넘게 근거가 없는 사건 닫기"""
    cur.execute(
        "UPDATE incidents SET closed = true, closed_at = %s, updated_at = now() "
        "WHERE closed = false AND last_seen < %s",
        (clock, clock - timedelta(minutes=CLOSE_MINUTES)),
    )
    return cur.rowcount


def _find_open(cur, ip):
    """c_ip = ip 또는 ip = ANY(linked_ips)인 열린 사건. c_ip가 같은 쪽을 먼저"""
    cur.execute(
        "SELECT * FROM incidents WHERE closed = false AND (c_ip = %s OR %s = ANY(linked_ips)) "
        "ORDER BY (c_ip = %s) DESC, id LIMIT 1",
        (ip, ip, ip),
    )
    return cur.fetchone()


def _evidence(cur, incident_id) -> list:
    cur.execute(
        "SELECT kind, title, grade, detector, count(*) AS count, min(time) AS first, max(time) AS last "
        "FROM detections WHERE incident_id = %s GROUP BY kind, title, grade, detector",
        (incident_id,),
    )
    return [Evidence(**r) for r in cur.fetchall()]


def _target_path(cur, log_id):
    """targets용 경로: 근거 줄의 cs_uri_stem 한 칸만 log_id로 가져옴"""
    if log_id is None:
        return None
    cur.execute("SELECT cs_uri_stem FROM logs WHERE id = %s", (log_id,))
    r = cur.fetchone()
    return r["cs_uri_stem"] if r else None


def _attach(cur, det) -> tuple:
    """근거를 붙일 사건을 찾거나 만들고 (incident row, 새 사건인가) 반환"""
    if det["linked_ip"] is not None:
        inc = _find_open(cur, det["linked_ip"])
        if inc:
            if det["c_ip"] != inc["c_ip"] and det["c_ip"] not in inc["linked_ips"]:
                cur.execute(
                    "UPDATE incidents SET linked_ips = array_append(linked_ips, %s) WHERE id = %s "
                    "RETURNING *", (det["c_ip"], inc["id"]))
                inc = cur.fetchone()
            return inc, False
    inc = _find_open(cur, det["c_ip"])
    if inc:
        return inc, False
    v = evaluate([Evidence(det["kind"], det["title"], det["grade"], det["detector"])])
    cur.execute(
        "INSERT INTO incidents (c_ip, first_seen, last_seen, actor, stage, severity, score) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING *",
        (det["c_ip"], det["time"], det["time"], v.actor, v.stage, v.severity, v.score),
    )
    return cur.fetchone(), True


def _apply(cur, det) -> int:
    """근거 한 줄 처리. 건드린 사건 id 반환"""
    _close_idle(cur, det["time"])
    inc, is_new = _attach(cur, det)
    cur.execute("UPDATE detections SET incident_id = %s WHERE id = %s", (inc["id"], det["id"]))

    evs = _evidence(cur, inc["id"])
    v = evaluate(evs)
    reason = reason_of(evs, v, inc["linked_ips"])
    targets = list(inc["targets"] or [])
    path = _target_path(cur, det["log_id"])
    if path and len(targets) < MAX_TARGETS and all(t.get("path") != path for t in targets):
        targets.append({"path": path})

    cur.execute(
        "UPDATE incidents SET last_seen = GREATEST(last_seen, %s), first_seen = LEAST(first_seen, %s), "
        "actor = %s, stage = %s, severity = %s, score = %s, reason = %s, targets = %s, updated_at = now() "
        "WHERE id = %s",
        (det["time"], det["time"], v.actor, v.stage, v.severity, v.score, reason, Jsonb(targets), inc["id"]),
    )

    prev = None if is_new else (inc["actor"], inc["stage"], inc["severity"])
    if is_new or prev != (v.actor, v.stage, v.severity):
        cur.execute(
            "INSERT INTO incident_history (incident_id, time, prev_actor, prev_stage, prev_severity, "
            "actor, stage, severity, detection_id, reason) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (inc["id"], det["time"], *(prev or (None, None, None)), v.actor, v.stage, v.severity,
             det["id"], reason),
        )
    return inc["id"]


def judge(conn) -> tuple:
    """cursors('judge') 이후 detections를 한 묶음 처리. (처리한 근거 수, 건드린 사건 수) 반환"""
    touched = set()
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT last_id FROM cursors WHERE name = 'judge' FOR UPDATE")
        r = cur.fetchone()
        last_id = (r["last_id"] or 0) if r else 0
        cur.execute(
            "SELECT id, log_id, c_ip, time, detector, title, grade, kind, linked_ip "
            "FROM detections WHERE id > %s ORDER BY id LIMIT %s", (last_id, BATCH))
        dets = cur.fetchall()
        for det in dets:
            touched.add(_apply(cur, det))
        if dets:
            cur.execute(
                "INSERT INTO cursors (name, last_id, updated_at) VALUES ('judge', %s, now()) "
                "ON CONFLICT (name) DO UPDATE SET last_id = EXCLUDED.last_id, updated_at = now()",
                (dets[-1]["id"],))
    return len(dets), len(touched)


# ---------------------------------------------------------------- 알림

def _notify(h) -> None:
    """뼈대: 콘솔 출력. 디스코드(DISCORD_WEBHOOK_URL)는 나중에"""
    prev = f"{h['prev_actor']}/{h['prev_stage']}/{h['prev_severity']} → " if h["prev_actor"] else ""
    print(f"[알림] 사건 #{h['incident_id']} {h['c_ip']} {prev}{h['actor']}/{h['stage']}/{h['severity']} "
          f"| {h['reason']}")


def send_alerts(conn) -> int:
    """alerted_at이 빈 history 줄 중 알림 조건에 맞는 것을 보내고 alerted_at 채우기"""
    sent = 0
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT h.*, i.c_ip FROM incident_history h JOIN incidents i ON i.id = h.incident_id "
            "WHERE h.alerted_at IS NULL AND h.severity IN ('high', 'critical') ORDER BY h.id")
        for h in cur.fetchall():
            prev = (h["prev_actor"], h["prev_stage"], h["prev_severity"]) if h["prev_actor"] else None
            if not should_alert(prev, (h["actor"], h["stage"], h["severity"])):
                continue
            _notify(h)
            cur.execute("UPDATE incident_history SET alerted_at = now() WHERE id = %s AND alerted_at IS NULL",
                        (h["id"],))
            sent += 1
    return sent
