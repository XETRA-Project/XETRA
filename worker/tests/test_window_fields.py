"""앞뒤 요청을 보고 만드는 필드: differential_probe(R-043), redirect_bypass_retry(R-041), think_rhythm(R-084)"""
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


# ---- 실제 탐지 진입점: DB에서 읽은 최근 요청으로 필드를 계산하고, R-043은 (IP, 경로)마다 10분에 한 번만 알림

class Cursor:
    def __init__(self, recent, db_row, alerted=False):
        self.recent, self.db_row, self.alerted = recent, db_row, alerted
        self.calls, self.rowcount, self._all, self._one = [], 1, [], None

    def execute(self, sql, params):
        self.calls.append((sql, params))
        self._all, self._one = [], None
        if sql.startswith("SELECT status FROM logs"):          # window_fields: 같은 IP·경로 최근 응답 코드
            self._all = [(s,) for s in self.recent]
        elif sql.startswith("SELECT id FROM logs"):             # _window: 상관룰용 최근 요청 id (지금 줄만)
            self._all = [(self.db_row[0],)]
        elif sql.startswith("SELECT id, time"):                 # _window: 처음 보는 줄의 내용
            self._all = [self.db_row]
        elif sql.startswith("SELECT 1 FROM detections"):        # _recent_alert
            self._one = (1,) if self.alerted else None

    def fetchall(self):
        return self._all

    def fetchone(self):
        return self._one


def _login_row():
    now = datetime(2026, 12, 8, tzinfo=timezone.utc)
    ip = ipaddress.ip_address("192.0.2.9")
    row = {"id": 30, "time": now, "time_unix_s": now.timestamp(), "source": "web", "ip": "192.0.2.9",
           "ip_obj": ip, "method": "POST", "path": "/rest/user/login", "query": "", "status": 500, "raw": {}}
    db_row = tuple(ip if c == "ip" else row.get(c) for c in detect.LOG_COLUMNS)   # DB에서 다시 읽은 줄 (필드 없음)
    return now, row, db_row


def test_detect_row_writes_one_differential_probe_alert():
    rules = detect.load_rules(str(RULE_DIR))
    names = [r.name for r in rules.singles] + [c.name for c in rules.corrs]
    assert "xetra_r043_differential_probe_hit" in names and "xetra_r043_differential_probe" in names
    now, row, db_row = _login_row()
    cur = Cursor([200, 401, 401, 401, 200, 401, 500, 500], db_row)
    assert detect._detect_row(cur, rules, dict(row)) == 1
    assert cur.calls[0][1][1] == "/rest/user/login" and cur.calls[0][1][2] == now - timedelta(seconds=600)
    params = cur.calls[-1][1]
    assert params["rule_id"] == "xetra_r043_differential_probe" and params["kind"] == "sequence"
    assert params["matched"].obj == {"field": "ip,path", "value": "192.0.2.9|/rest/user/login"}
    # 같은 IP·경로로 10분 안에 이미 알림을 썼으면 다시 쓰지 않음
    cur = Cursor([200, 401, 401, 401, 200, 401, 500, 500], db_row, alerted=True)
    assert detect._detect_row(cur, rules, dict(row)) == 0
    # 2xx·3xx·4xx만이면 필드가 거짓이라 알림 없음
    cur = Cursor([200, 200, 304, 304, 200, 200, 404, 404], db_row)
    assert detect._detect_row(cur, rules, dict(row)) == 0


# ---- AI 리듬 (R-084): 묶음 요청 뒤 불규칙한 쉼

def burst_rows(pauses, ip="192.0.2.30", size=4, sec_fetch="", path="/api/Products/1"):
    """묶음(size개, 0.2초 간격) → 쉼(pauses[i]초)을 되풀이하고 마지막 묶음으로 끝남"""
    rows, t = [], T0
    for p in list(pauses) + [None]:
        for _ in range(size):
            rows.append(rc.prepare({"time_unix_s": t, "ip": ip, "method": "GET", "path": path,
                                    "status": 200, "sec_fetch_mode": sec_fetch}))
            t += 0.2
        if p is not None:
            t += p
    return rows


def test_think_rhythm_irregular_pauses_after_bursts():
    assert marked(burst_rows([3, 9, 4, 14, 6]), "think_rhythm")[-1] is True


def test_think_rhythm_fixed_delay_script_is_not_rhythm():
    assert not any(marked(burst_rows([6, 6, 6, 6, 6]), "think_rhythm"))


def test_think_rhythm_needs_enough_cycles_and_bursts():
    assert not any(marked(burst_rows([3, 9, 4]), "think_rhythm"))          # 쉼 3번
    assert not any(marked(burst_rows([3, 9, 4, 14, 6], size=2), "think_rhythm"))   # 묶음이 2개씩


def test_think_rhythm_skips_browser_and_static_requests():
    assert not any(marked(burst_rows([3, 9, 4, 14, 6], sec_fetch="cors"), "think_rhythm"))
    assert not any(marked(burst_rows([3, 9, 4, 14, 6], path="/main.js"), "think_rhythm"))


def test_think_rhythm_continuous_scanner_is_not_rhythm():
    rows = [req(i, 404, ip="192.0.2.31", path=f"/x{i}", dt=0.05) for i in range(300)]
    assert not any(marked(rows, "think_rhythm"))


def test_think_rhythm_long_gaps_are_not_pauses():
    assert not any(marked(burst_rows([300, 200, 400, 250, 500]), "think_rhythm"))
