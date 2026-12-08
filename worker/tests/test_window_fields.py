"""앞뒤 요청을 보고 만드는 필드: differential_probe(R-043), redirect_bypass_retry(R-041)"""
import ipaddress
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import detect  # noqa: E402
import rules_core as rc  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RULE_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                            os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))
T0 = 1_800_000_000


def req(i, status, ip="192.0.2.9", path="/rest/user/login", query="", dt=10):
    return rc.prepare({"time_unix_s": T0 + i * dt, "ip": ip, "method": "GET", "path": path,
                       "query": query, "status": status})


def marked(rows, field):
    rc.add_window_fields(rows)
    return [r[field] for r in rows]


# ---- 차등 탐침 (R-043)

def test_differential_probe_positive():
    statuses = [200, 401, 401, 500, 401, 200, 401, 500]   # 8번, 2xx·4xx·5xx
    assert marked([req(i, s) for i, s in enumerate(statuses)], "differential_probe")[-1] is True


def test_differential_probe_needs_all_three_classes():
    statuses = [200, 304, 200, 304, 200, 304, 200, 404]   # 2xx·3xx·4xx: 3xx는 안 셈
    assert not any(marked([req(i, s) for i, s in enumerate(statuses)], "differential_probe"))


def test_differential_probe_under_eight_requests():
    statuses = [200, 401, 500, 401, 200, 401, 500]
    assert not any(marked([req(i, s) for i, s in enumerate(statuses)], "differential_probe"))


def test_differential_probe_other_ips_or_paths_or_old_requests_do_not_count():
    statuses = [200, 401, 401, 500, 401, 200, 401, 500]
    rows = [req(i, s, ip=f"192.0.2.{i}") for i, s in enumerate(statuses)]
    assert not any(marked(rows, "differential_probe"))
    rows = [req(i, s, path=f"/api/Users/{i}") for i, s in enumerate(statuses)]
    assert not any(marked(rows, "differential_probe"))
    rows = [req(i, s, dt=120) for i, s in enumerate(statuses)]   # 14분에 걸쳐 8번: 10분 안엔 6번뿐
    assert not any(marked(rows, "differential_probe"))


# ---- redirect 허용 목록 우회 (R-041)

def redirect(i, status, to):
    return req(i, status, path="/redirect", query=f"to={to}")


def test_redirect_bypass_after_rejections():
    rows = [redirect(i, 406, f"https://evil{i}.example") for i in range(4)]
    rows.append(redirect(4, 302, "https://github.com/juice-shop/juice-shop"))
    assert marked(rows, "redirect_bypass_retry") == [False] * 4 + [True]


def test_redirect_without_rejection_or_few_values_is_not_bypass():
    ok = [redirect(i, 302, f"https://github.com/juice-shop/{i}") for i in range(5)]
    assert not any(marked(ok, "redirect_bypass_retry"))   # 406 없음
    few = [redirect(0, 406, "https://evil.example"), redirect(1, 406, "https://evil.example"),
           redirect(2, 302, "https://github.com/juice-shop/juice-shop")]
    assert not any(marked(few, "redirect_bypass_retry"))   # 서로 다른 값 2개


def test_redirect_other_ip_does_not_count():
    rows = [req(i, 406, ip="192.0.2.50", path="/redirect", query=f"to=https://evil{i}.example") for i in range(4)]
    rows.append(redirect(4, 302, "https://github.com/juice-shop/juice-shop"))
    assert not any(marked(rows, "redirect_bypass_retry"))


# ---- 실제 탐지 진입점: DB에서 읽은 최근 요청으로 계산하고 룰이 걸림

class Cursor:
    def __init__(self, recent):
        self.recent, self.calls, self.rowcount, self._last = recent, [], 1, []

    def execute(self, sql, params):
        self.calls.append((sql, params))
        if sql.startswith("SELECT status FROM logs"):
            self._last = [(s,) for s in self.recent]
        else:
            self._last = []

    def fetchall(self):
        return self._last

    def fetchone(self):
        return None


def test_detect_row_writes_differential_probe_evidence():
    loaded = detect.load_rules(str(RULE_DIR))
    rule = next(r for r in loaded.singles if r.name == "xetra_r043_differential_probe")
    now = datetime(2026, 12, 8, tzinfo=timezone.utc)
    row = {"id": 30, "time": now, "time_unix_s": now.timestamp(), "ip": "192.0.2.9",
           "ip_obj": ipaddress.ip_address("192.0.2.9"), "method": "POST", "path": "/rest/user/login",
           "query": "", "status": 500, "raw": {}}
    cur = Cursor([200, 401, 401, 401, 200, 401, 500, 500])
    assert detect._detect_row(cur, detect.Rules([rule], []), row) == 1
    sql, params = cur.calls[0]
    assert params[1] == "/rest/user/login" and params[2] == now - timedelta(seconds=600)
    assert cur.calls[-1][1]["kind"] == "sequence"   # AI 증거 (medium)
    cur = Cursor([200, 200, 304, 304, 200, 200, 404, 404])
    assert detect._detect_row(cur, detect.Rules([rule], []), row) == 0
