"""xetra.dedupe: 미끼 경로 밑을 수천 번 두드려도 같은 룰·같은 IP 근거는 10분에 1건"""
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


class Cursor:
    def __init__(self, written=False):
        self.written, self.calls, self.rowcount, self._one = written, [], 1, None

    def execute(self, sql, params):
        self.calls.append((sql, params))
        self._one = (1,) if (sql.startswith("SELECT 1 FROM detections") and self.written) else None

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


def test_decoy_rules_have_ten_minute_dedupe():
    for name in ("xetra_r090_decoy_path", "xetra_r091_bait_path", "xetra_r092_honeytoken_reuse"):
        assert rule(name).dedupe == 600
    assert rule("xetra_r094_verified_bait_reuse").dedupe == 0     # 발급 검증은 건마다 남김
    assert rule("xetra_r093_token_decoy").dedupe == 0             # 토큰마다 원래 IP(linked_ip)를 찾으므로 건마다


def test_first_request_writes_evidence_then_skips_within_window():
    r = rule("xetra_r090_decoy_path")
    rules = detect.Rules([r], [])
    cur = Cursor(written=False)
    assert detect._detect_row(cur, rules, request("/backup-admin/zz1")) == 1
    sql, params = cur.calls[-1]
    assert sql == detect.INSERT_SQL
    assert params["matched"].obj == {"field": "path", "value": "/backup-admin/zz1"}   # 미끼 주소 표시는 그대로
    cur = Cursor(written=True)        # 10분 안에 같은 룰·같은 IP 근거가 이미 있음
    assert detect._detect_row(cur, rules, request("/backup-admin/zz2")) == 0
    check = next(p for s, p in cur.calls if s.startswith("SELECT 1 FROM detections"))
    assert check[0] == "xetra_r090_decoy_path" and (NOW - check[2]).total_seconds() == 600


def test_rules_without_dedupe_still_write_every_request():
    r = rule("xetra_r094_verified_bait_reuse")
    assert r.dedupe == 0
    cur = Cursor(written=True)
    detect._detect_row(cur, detect.Rules([r], []), request("/backup-admin/x"))
    assert not any(s.startswith("SELECT 1 FROM detections") for s, _ in cur.calls)
