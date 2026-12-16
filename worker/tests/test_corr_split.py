"""상관 룰의 "timespan 안에 한 번"은 응답을 만든 곳(진짜 앱·nginx 직접 응답·복제 서버)마다 따로 셈 (2026-12-17, PR #88 리뷰).
디코이 우회 성공(nginx가 직접 답한 200)이 먼저 근거로 쓰여도, 같은 IP가 5분 안에 진짜 앱에서 우회에 성공하면
그 근거가 따로 남아 판정이 성공 의심이 되는지 실제 탐지 진입점(_detect_row)과 R-040 룰로 확인"""
import ipaddress
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import detect  # noqa: E402
import judge  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RULE_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                            os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))
T0 = datetime(2026, 12, 17, 0, 20, tzinfo=timezone.utc)
IP = ipaddress.ip_address("192.0.2.48")
BYPASS = "xetra_r040_bypass"


class MiniDB:
    """_detect_row가 쓰는 SQL만 흉내 내는 메모리 DB. logs는 넣은 줄, detections는 INSERT된 근거"""

    def __init__(self):
        self.logs, self.detections = [], []
        self.rowcount, self._all, self._one = 1, [], None

    def add_log(self, **cols):
        row = {c: None for c in detect.LOG_COLUMNS}
        row.update(source="web", ip=IP, method="GET", query="", host="shop.example", decoy=False, raw={},
                   id=len(self.logs) + 1)
        row.update(cols)
        t = tuple(row[c] for c in detect.LOG_COLUMNS)
        self.logs.append(t)
        return detect._row(t)

    def execute(self, sql, params):
        self._all, self._one = [], None
        col = {c: i for i, c in enumerate(detect.LOG_COLUMNS)}
        if sql.startswith("SELECT id FROM logs WHERE source = 'web' AND ip"):        # _window
            ip, start, end, last = params
            self._all = [(t[col["id"]],) for t in self.logs
                         if t[col["ip"]] == ip and start <= t[col["time"]] <= end and t[col["id"]] <= last]
        elif sql.startswith(f"SELECT {', '.join(detect.LOG_COLUMNS)} FROM logs WHERE id = ANY"):
            self._all = [t for t in self.logs if t[col["id"]] in params[0]]
        elif sql.startswith("SELECT 1 FROM detections"):                              # _recent_alert
            rule_id, ip, key, start, end, nginx_reply, shadow = params
            self._one = next(((1,) for d in self.detections
                              if d["rule_id"] == rule_id and d["ip"] == ip and d["matched"].obj.get("value") == key
                              and start <= d["time"] <= end
                              and bool(d["matched"].obj.get("nginx_reply")) == nginx_reply
                              and bool(d["matched"].obj.get("shadow")) == shadow), None)
        elif sql == detect.INSERT_SQL:
            self.detections.append(dict(params))
            self._one = (len(self.detections),)
        # 나머지(앞선 응답 코드, 발급 기록, 연결 IP, 미끼 주소 장부, 단건 dedupe)는 빈 결과

    def fetchall(self):
        return self._all

    def fetchone(self):
        return self._one

    def run(self, rules, *rows):
        for r in rows:
            detect._detect_row(self, rules, r)

    def bypass(self):
        return [d["matched"].obj for d in self.detections if d["rule_id"] == BYPASS]

    def evidence(self):
        """판정이 읽는 근거 묶음 (judge._evidence와 같은 칸)"""
        return [judge.Evidence(d["kind"], d["title"], d["grade"], d["detector"], 1, d["time"], d["time"],
                               (d["rule_id"],), False, bool(d["matched"].obj.get("shadow")),
                               bool(d["matched"].obj.get("nginx_reply")))
                for d in self.detections]


DECOY = ("/backup-admin//config", {"upstream_status": "", "bait_id": "admin-1", "bait_event": "path_hit"})
SHADOW = ("/api//Users", {"upstream_status": "200", "shadow": "1"})
APP = ("/api//Users", {"upstream_status": "200"})


def scenario(db, first):
    """진짜 앱 401 → (10초 뒤) 첫 우회 성공(first = (경로, raw)) → (1분 뒤) 진짜 앱 우회 성공"""
    denied = db.add_log(time=T0, path="/rest/admin/application-configuration", status=401,
                        response_size=30, raw={"upstream_status": "401"})
    first = db.add_log(time=T0 + timedelta(seconds=10), path=first[0], status=200,
                       response_size=1200, raw=first[1])
    real = db.add_log(time=T0 + timedelta(seconds=70), path="/rest/admin/.%2e/application-configuration",
                      status=200, response_size=5000, raw={"upstream_status": "200"})
    return denied, first, real


@pytest.mark.parametrize("first, flag", [(DECOY, "nginx_reply"), (SHADOW, "shadow")])
def test_real_app_bypass_after_decoy_or_shadow_bypass_is_kept(first, flag):
    db, rules = MiniDB(), detect.load_rules(RULE_DIR)
    db.run(rules, *scenario(db, first))
    kept = db.bypass()
    assert len(kept) == 2                              # 예전에는 첫 근거 때문에 진짜 앱 근거를 건너뜀
    assert kept[0].get(flag) is True
    assert "nginx_reply" not in kept[1] and "shadow" not in kept[1]
    assert judge.stage_of(db.evidence()) == "success_suspected"


def test_decoy_bypass_alone_stays_attempt():
    db, rules = MiniDB(), detect.load_rules(RULE_DIR)
    denied, first, _ = scenario(db, DECOY)
    db.run(rules, denied, first)
    assert [m.get("nginx_reply") for m in db.bypass()] == [True]
    assert judge.stage_of(db.evidence()) != "success_suspected"


def test_same_place_bypass_still_once_per_window():
    # 응답을 만든 곳이 같으면 예전처럼 5분에 한 번 (알림 단위 그대로)
    db, rules = MiniDB(), detect.load_rules(RULE_DIR)
    denied, first, real = scenario(db, APP)
    db.run(rules, denied, first, real)
    assert len(db.bypass()) == 1
