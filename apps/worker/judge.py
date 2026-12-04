"""④ 판정: detections → incidents, incident_history, detections.incident_id (packages/contracts/CONTRACTS.md 5절)

- 행위자·진행 단계·심각도·점수·이유 문장·알림 조건은 DB 없이 도는 순수 함수
- 사건은 메모리에 들고 있지 않고 매번 DB의 근거를 다시 집계 (재시작해도 복원할 것이 없음)
- 사건·history 쓰기와 커서 갱신은 한 트랜잭션. 알림은 커밋 뒤에 보내고 alerted_at을 채움
  (보내기 전에 죽으면 다음 번에 alerted_at이 빈 줄을 다시 보냄)
"""
import os
from datetime import timedelta

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from packages.contracts.verdict import Evidence
from packages.engine.assessment.verdict import evaluate, reason_of, should_alert

CLOSE_MINUTES = int(os.environ.get("INCIDENT_CLOSE_MINUTES", "10"))
BATCH = 1000
MAX_TARGETS = 50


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
    """ip = IP 또는 IP = ANY(linked_ips)인 열린 사건. ip가 같은 쪽을 먼저"""
    cur.execute(
        "SELECT * FROM incidents WHERE closed = false AND (ip = %s OR %s = ANY(linked_ips)) "
        "ORDER BY (ip = %s) DESC, id LIMIT 1",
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
    """targets용 경로: 근거 줄의 path 한 칸만 log_id로 가져옴"""
    if log_id is None:
        return None
    cur.execute("SELECT path FROM logs WHERE id = %s", (log_id,))
    r = cur.fetchone()
    return r["path"] if r else None


def _attach(cur, det) -> tuple:
    """근거를 붙일 사건을 찾거나 만들고 (incident row, 새 사건인가) 반환"""
    if det["linked_ip"] is not None:
        inc = _find_open(cur, det["linked_ip"])
        if inc:
            if det["ip"] != inc["ip"] and det["ip"] not in inc["linked_ips"]:
                cur.execute(
                    "UPDATE incidents SET linked_ips = array_append(linked_ips, %s) WHERE id = %s "
                    "RETURNING *", (det["ip"], inc["id"]))
                inc = cur.fetchone()
            return inc, False
    inc = _find_open(cur, det["ip"])
    if inc:
        return inc, False
    v = evaluate([Evidence(det["kind"], det["title"], det["grade"], det["detector"])])
    cur.execute(
        "INSERT INTO incidents (ip, first_seen, last_seen, actor, stage, severity, score) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING *",
        (det["ip"], det["time"], det["time"], v.actor, v.stage, v.severity, v.score),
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
            "SELECT id, log_id, ip, time, detector, title, grade, kind, linked_ip "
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
    print(f"[알림] 사건 #{h['incident_id']} {h['ip']} {prev}{h['actor']}/{h['stage']}/{h['severity']} "
          f"| {h['reason']}")


def send_alerts(conn) -> int:
    """alerted_at이 빈 history 줄 중 알림 조건에 맞는 것을 보내고 alerted_at 채우기"""
    sent = 0
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT h.*, i.ip FROM incident_history h JOIN incidents i ON i.id = h.incident_id "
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
