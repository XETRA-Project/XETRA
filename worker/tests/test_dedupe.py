"""xetra.dedupe: 미끼 경로 밑을 수천 번 두드려도 같은 룰·같은 IP 근거는 10분에 1건.
미끼 주소는 그 근거 밑 decoy_hits 장부에 전부 남음 (사건 화면이 미끼 경로를 전부 보여 줄 수 있게)"""
import ipaddress
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import detect  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RULE_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                            os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))
NOW = datetime(2026, 12, 8, tzinfo=timezone.utc)


KEPT, NEW = 41, 77   # 10분 안에 이미 쓴 근거 id, 새로 넣은 근거 id


class Cursor:
    def __init__(self, written=False):
        self.written, self.calls, self.rowcount, self._one = written, [], 1, None

    def execute(self, sql, params):
        self.calls.append((sql, params))
        if sql.startswith("SELECT id FROM detections"):
            self._one = (KEPT,) if self.written else None
        elif sql == detect.INSERT_SQL:
            self._one = (NEW,)
        else:
            self._one = None

    def ledger(self):
        return [p for s, p in self.calls if s == detect.DECOY_HIT_SQL]

    def fetchall(self):
        return []

    def fetchone(self):
        return self._one


def rule(name):
    return next(r for r in detect.load_rules(str(RULE_DIR)).singles if r.name == name)


def request(path, **extra):
    row = {"id": 50, "time": NOW, "time_unix_s": NOW.timestamp(), "ip": "192.0.2.7",
           "ip_obj": ipaddress.ip_address("192.0.2.7"), "method": "GET", "path": path, "query": "",
           "status": 404, "raw": {}}
    row.update(extra)
    return row


def admin_hit(path):
    # nginx가 /backup-admin/ 밑 요청에 찍는 미끼 표시 (R-090은 2026-12-09부터 주소 대신 이것을 봄)
    return detect.rc.prepare(request(path, status=403, raw={"bait_id": "admin-1", "bait_event": "path_hit"}))


def test_decoy_rules_have_ten_minute_dedupe():
    for name in ("xetra_r090_decoy_path", "xetra_r091_bait_path", "xetra_r092_honeytoken_reuse"):
        assert rule(name).dedupe == 600
    assert rule("xetra_r094_verified_bait_reuse").dedupe == 0     # 발급 검증은 건마다 남김
    assert rule("xetra_r093_token_decoy").dedupe == 0             # 토큰마다 원래 IP(linked_ip)를 찾으므로 건마다


def test_first_request_writes_evidence_then_skips_within_window():
    r = rule("xetra_r090_decoy_path")
    rules = detect.Rules([r], [])
    cur = Cursor(written=False)
    assert detect._detect_row(cur, rules, admin_hit("/backup-admin/zz1")) == 1
    params = next(p for s, p in cur.calls if s == detect.INSERT_SQL)
    assert params["matched"].obj == {"field": "path", "value": "/backup-admin/zz1",   # 미끼 주소 표시는 그대로
                                     "nginx_reply": True}   # 미끼 주소는 nginx가 직접 답함 (2026-12-17)
    cur = Cursor(written=True)        # 10분 안에 같은 룰·같은 IP 근거가 이미 있음
    assert detect._detect_row(cur, rules, admin_hit("/backup-admin/zz2")) == 0
    check = next(p for s, p in cur.calls if s.startswith("SELECT id FROM detections"))
    assert check[0] == "xetra_r090_decoy_path" and (NOW - check[2]).total_seconds() == 600


def test_every_decoy_path_goes_to_ledger_of_kept_evidence():
    rules = detect.Rules([rule("xetra_r090_decoy_path")], [])
    cur = Cursor(written=False)       # 첫 요청: 근거를 쓰고 그 근거 밑에 주소를 남김
    detect._detect_row(cur, rules, admin_hit("/backup-admin/zz1"))
    assert cur.ledger() == [{"detection_id": NEW, "path": "/backup-admin/zz1", "time": NOW}]
    cur = Cursor(written=True)        # 10분 안의 다음 요청: 근거는 안 쓰지만 주소는 이미 쓴 근거 밑에 남김
    detect._detect_row(cur, rules, admin_hit("/backup-admin/zz2"))
    assert not any(s == detect.INSERT_SQL for s, _ in cur.calls)
    assert cur.ledger() == [{"detection_id": KEPT, "path": "/backup-admin/zz2", "time": NOW}]
    assert "ON CONFLICT (detection_id, path) DO UPDATE SET hits = decoy_hits.hits + 1" in detect.DECOY_HIT_SQL


def test_token_reuse_dedupe_keeps_no_path_ledger():
    # R-092 재사용은 진짜 API 주소에 가짜 토큰을 넣은 것이라 주소가 미끼가 아님 (matched.field = used_bait_token)
    rules = detect.Rules([rule("xetra_r092_honeytoken_reuse")], [])
    for written in (False, True):
        cur = Cursor(written=written)
        detect._detect_row(cur, rules, request("/rest/basket/1", used_bait_token=1))
        assert cur.ledger() == []


def test_rules_without_dedupe_still_write_every_request():
    r = rule("xetra_r094_verified_bait_reuse")
    assert r.dedupe == 0
    cur = Cursor(written=True)
    detect._detect_row(cur, detect.Rules([r], []), request("/backup-admin/x"))
    assert not any(s.startswith("SELECT id FROM detections") for s, _ in cur.calls)
    assert cur.ledger() == []


def test_bait_mark_rule_with_matched_field_still_fills_ledger():
    # 미끼 표시(bait_id)로 거는 룰도 matched_field: path면 장부에 주소가 남음 (룰 전환 뒤에도 사건 화면이 그대로)
    r = detect.rc.from_dict({"name": "t_bait", "title": "T", "level": "medium",
                             "xetra": {"signal": "공격 증거", "dedupe": "10m", "matched_field": "path"},
                             "detection": {"selection": {"bait_id": "admin-1"}, "condition": "selection"}})
    rules = detect.Rules([r], [])
    for written, kept in ((False, NEW), (True, KEPT)):
        cur = Cursor(written=written)
        detect._detect_row(cur, rules, detect.rc.prepare(request("/backup-admin/zz9", status=403,
                                                                 raw={"bait_id": "admin-1", "bait_event": "path_hit"})))
        assert cur.ledger() == [{"detection_id": kept, "path": "/backup-admin/zz9", "time": NOW}]


def test_bait_path_without_mark_is_not_evidence():
    # 표시가 없으면(미끼 표시를 안 남기는 nginx) 주소가 같아도 근거를 안 씀. 미끼 주소는 nginx 설정에만 둠
    cur = Cursor(written=False)
    assert detect._detect_row(cur, detect.Rules([rule("xetra_r090_decoy_path")], []),
                              detect.rc.prepare(request("/backup-admin/zz1", status=403))) == 0
    assert cur.ledger() == []
