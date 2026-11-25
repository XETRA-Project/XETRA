"""
XETRA 판정 엔진 실행기 v1

detections 테이블에서 새 탐지 기록을 읽어 → core.py로 판정 → incidents 관련 테이블에 저장

  python -m judge.runner --once            # 쌓여 있는 것만 처리하고 종료 (테스트, 재생용)
  python -m judge.runner                   # 2초마다 반복 (워커 컨테이너에서 실행)

DB 접속: 환경변수 DATABASE_URL (예: postgresql://xetra:xetra@localhost:5432/xetra)

사건 종료 시간 기준: 지금까지 처리한 탐지 기록의 가장 늦은 시간
→ 지난 로그를 재생할 때도 10분 규칙이 그대로 맞게 동작
"""
from __future__ import annotations

import argparse
import os
import time
from datetime import datetime

import psycopg
from psycopg.rows import dict_row

from judge.core import Detection, Incident, Judge, load_config

DET_COLS = "id, time, host(c_ip) AS c_ip, source, rule_id, COALESCE(rule_title, rule_id) AS rule_title, " \
           "grade, kind, cs_host, matched_field, matched_value"


def to_det(r: dict) -> Detection:
    return Detection(**r)


class Runner:
    def __init__(self, conn: psycopg.Connection, cfg: dict | None = None, batch: int = 1000):
        self.conn, self.batch = conn, batch
        self.judge = Judge(cfg or load_config())
        self.saved_dets: dict[int, set[int]] = {}   # 사건 id → 저장된 탐지 id
        self.saved_hist: dict[int, int] = {}        # 사건 id → 저장된 이력 수
        self.clock: datetime | None = None
        self._restore_open()

    # 재시작 시 진행 중 사건을 DB에서 다시 불러옴
    def _restore_open(self) -> None:
        with self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT id, host(c_ip) AS c_ip, first_seen, last_seen, level, score, testbeds "
                        "FROM incidents WHERE closed = FALSE")
            for r in cur.fetchall():
                inc = Incident(id=r["id"], c_ip=r["c_ip"], first_seen=r["first_seen"],
                               last_seen=r["last_seen"], level=r["level"], score=r["score"],
                               testbeds=set(r["testbeds"]))
                cur.execute(f"SELECT {DET_COLS} FROM detections d JOIN incident_evidence e "
                            "ON e.detection_id = d.id WHERE e.incident_id = %s ORDER BY d.time, d.id", (inc.id,))
                inc.detections = [to_det(x) for x in cur.fetchall()]
                cur.execute("SELECT level, score, changed_at FROM incident_level_history "
                            "WHERE incident_id = %s ORDER BY changed_at, id", (inc.id,))
                inc.history = [(h["level"], h["score"], h["changed_at"]) for h in cur.fetchall()]
                self.judge.open[inc.c_ip] = inc
                self.saved_dets[inc.id] = {d.id for d in inc.detections}
                self.saved_hist[inc.id] = len(inc.history)
                self.clock = max(self.clock or inc.last_seen, inc.last_seen)

    def step(self) -> int:
        """새 탐지 기록 한 묶음 처리. 처리한 건수를 돌려줌"""
        with self.conn.transaction(), self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT last_id FROM judge_cursor WHERE name = 'judge' FOR UPDATE")
            last_id = cur.fetchone()["last_id"]
            cur.execute(f"SELECT {DET_COLS} FROM detections WHERE id > %s ORDER BY id LIMIT %s",
                        (last_id, self.batch))
            rows = cur.fetchall()
            touched: dict[int, Incident] = {}
            for r in rows:
                d = to_det(r)
                before = set(map(id, self.judge.closed))
                inc = self.judge.add(d)
                for c in self.judge.closed:          # add() 안에서 10분 지나 닫힌 사건
                    if id(c) not in before:
                        touched[id(c)] = c
                touched[id(inc)] = inc
                self.clock = max(self.clock or d.time, d.time)
            if self.clock:
                for c in self.judge.close_idle(self.clock):
                    touched[id(c)] = c
            alerts = []
            for inc in touched.values():
                self._save(cur, inc)
                if inc.alert_needed:
                    alerts.append(inc)
                    inc.alert_needed = False
            if rows:
                cur.execute("UPDATE judge_cursor SET last_id = %s WHERE name = 'judge'", (rows[-1]["id"],))
        for inc in alerts:  # 2주차: 여기서 디스코드 알림 발송
            print(f"[알림 대상] 사건 #{inc.id} {inc.c_ip} {inc.level}단계 {inc.score}점 - {inc.summary}")
        return len(rows)

    def _save(self, cur, inc: Incident) -> None:
        vals = dict(c_ip=inc.c_ip, testbeds=sorted(inc.testbeds), first_seen=inc.first_seen,
                    last_seen=inc.last_seen, level=inc.level, score=inc.score, closed=inc.closed,
                    closed_at=inc.closed_at, evidence_count=len(inc.detections), sources=inc.sources,
                    summary=inc.summary, reason=inc.reason)
        if inc.id is None:
            cur.execute("""INSERT INTO incidents (c_ip, testbeds, first_seen, last_seen, level, score, closed,
                           closed_at, evidence_count, sources, summary, reason)
                           VALUES (%(c_ip)s, %(testbeds)s, %(first_seen)s, %(last_seen)s, %(level)s, %(score)s,
                           %(closed)s, %(closed_at)s, %(evidence_count)s, %(sources)s, %(summary)s, %(reason)s)
                           RETURNING id""", vals)
            inc.id = cur.fetchone()["id"]
            self.saved_dets[inc.id], self.saved_hist[inc.id] = set(), 0
        else:
            cur.execute("""UPDATE incidents SET testbeds=%(testbeds)s, last_seen=%(last_seen)s, level=%(level)s,
                           score=%(score)s, closed=%(closed)s, closed_at=%(closed_at)s,
                           evidence_count=%(evidence_count)s, sources=%(sources)s, summary=%(summary)s,
                           reason=%(reason)s, updated_at=now() WHERE id=%(id)s""", {**vals, "id": inc.id})
        new = [d.id for d in inc.detections if d.id not in self.saved_dets[inc.id]]
        if new:
            cur.executemany("INSERT INTO incident_evidence (incident_id, detection_id) VALUES (%s, %s) "
                            "ON CONFLICT DO NOTHING", [(inc.id, x) for x in new])
            self.saved_dets[inc.id].update(new)
        for lv, sc, at in inc.history[self.saved_hist[inc.id]:]:
            cur.execute("INSERT INTO incident_level_history (incident_id, level, score, changed_at) "
                        "VALUES (%s, %s, %s, %s)", (inc.id, lv, sc, at))
        self.saved_hist[inc.id] = len(inc.history)
        if inc.closed:  # 닫힌 사건은 메모리에서 정리
            self.judge.closed = [c for c in self.judge.closed if c is not inc]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="쌓인 것만 처리하고 종료")
    ap.add_argument("--interval", type=float, default=2.0)
    a = ap.parse_args()
    url = os.environ.get("DATABASE_URL", "postgresql://xetra:xetra@localhost:5432/xetra")
    with psycopg.connect(url) as conn:
        r = Runner(conn)
        while True:
            n = r.step()
            if n:
                print(f"탐지 기록 {n}건 처리")
            elif a.once:
                break
            if not n:
                time.sleep(a.interval)


if __name__ == "__main__":
    main()
