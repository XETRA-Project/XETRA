"""탐지 _window: 한 번 룰을 돌린 줄은 적어 두고 처음 보는 줄만 DB에서 읽음. 결과는 매번 다시 돌릴 때와 같음. DB 없이"""
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import detect  # noqa: E402

T0 = datetime(2026, 12, 9, 3, 0, tzinfo=timezone.utc)
IP_COL = detect.LOG_COLUMNS.index("ip")


def log(i, path, ip="192.0.2.9"):
    d = dict.fromkeys(detect.LOG_COLUMNS)
    d.update(id=i, time=T0 + timedelta(seconds=i), source="web", ip=ip, method="GET", path=path,
             status=200, raw={"path": path})
    return tuple(d[c] for c in detect.LOG_COLUMNS)


class FakeCur:
    """logs 표 흉내: id 목록 조회(같은 IP만)와 id = ANY(...) 조회만"""

    def __init__(self, rows):
        self.rows = {r[0]: r for r in rows}
        self.full_reads = []
        self._out = []

    def execute(self, sql, params):
        if sql.startswith("SELECT id FROM logs"):
            ip, last = params[0], params[3]
            self._out = [(i,) for i in sorted(self.rows) if i <= last and self.rows[i][IP_COL] == ip]
        else:
            ids = params[0]
            self.full_reads.append(sorted(ids))
            self._out = [self.rows[i] for i in ids]

    def fetchall(self):
        return self._out


class CountingRule:
    def __init__(self, name, word):
        self.name, self.word, self.calls = name, word, 0

    def match(self, r):
        self.calls += 1
        return {"field": "path"} if self.word in r["path"] else None


def rules():
    singles = [CountingRule("sqli", "union"), CountingRule("ftp", "/ftp")]
    corr = SimpleNamespace(timespan=600, group_by=["ip"], field="path")
    return detect.Rules(singles, [corr])


def now(i, path, ip="192.0.2.9"):
    return {"id": i, "ip_obj": ip, "time": T0 + timedelta(seconds=i)}


def test_second_window_reads_only_new_rows():
    paths = ["/a", "/ftp/x", "/q?union", "/b"]
    cur = FakeCur([log(i + 1, p) for i, p in enumerate(paths[:3])])
    rs = rules()
    first = detect._window(cur, rs, now(3, paths[2]))
    cur.rows[4] = log(4, paths[3])
    second = detect._window(cur, rs, now(4, paths[3]))
    assert cur.full_reads == [[1, 2, 3], [4]]           # 두 번째는 새 줄 4만 읽음
    assert sum(s.calls for s in rs.singles) == 2 * 4     # 줄 4개 × 룰 2개, 한 번씩만
    assert [h for _, _, h in first] == [set(), {"ftp"}, {"sqli"}]
    assert [h for _, _, h in second] == [set(), {"ftp"}, {"sqli"}, set()]


def test_same_result_as_without_cache():
    paths = ["/ftp/a", "/x", "/ftp/b?union", "/y", "/ftp/c"]
    rows = [log(i + 1, p) for i, p in enumerate(paths)]
    cached = rules()
    for i in range(1, 6):   # 줄이 하나씩 들어올 때마다 창을 만듦 (적어 둔 것을 씀)
        got = detect._window(FakeCur(rows[:i]), cached, now(i, paths[i - 1]))
    fresh = detect._window(FakeCur(rows), rules(), now(5, paths[4]))   # 처음부터 다시 계산
    assert [(t, r["id"], r["path"], r["ip"], h) for t, r, h in got] == \
        [(t, r["id"], r["path"], r["ip"], h) for t, r, h in fresh]


def test_cache_keeps_only_fields_correlation_reads():
    cur = FakeCur([log(1, "/a")])
    rs = rules()
    (_, r, _), = detect._window(cur, rs, now(1, "/a"))
    assert set(r) == {"id", "ip", "path"}


def test_cache_is_trimmed(monkeypatch):
    monkeypatch.setattr(detect, "WINDOW_CACHE_MAX", 4)
    rows = [log(i, "/a") for i in range(1, 7)]
    rs = rules()
    out = detect._window(FakeCur(rows), rs, now(6, "/a"))
    assert len(out) == 6                     # 이번 창은 온전히 돌려줌
    assert list(rs.window_cache) == [4, 5, 6]   # 먼저 넣은 절반을 버림


def test_interleaved_ips_stay_separate():
    """두 IP의 요청이 번갈아 들어와 적어 둔 것이 섞여 있어도, 창에는 그 IP 줄만 들어감"""
    a, b = "192.0.2.9", "198.51.100.7"
    rows = [log(i, "/ftp/x" if i % 2 else "/q?union", a if i % 2 else b) for i in range(1, 9)]
    cur, rs = FakeCur([]), rules()
    for i, row in enumerate(rows, 1):   # 한 줄씩 들어올 때마다 그 줄 IP의 창을 만듦
        cur.rows[i] = row
        ip = a if i % 2 else b
        got = detect._window(cur, rs, now(i, "", ip))
        assert {r["ip"] for _, r, _ in got} == {ip}
    assert [r["id"] for _, r, _ in detect._window(cur, rs, now(7, "", a))] == [1, 3, 5, 7]
    assert [h for _, _, h in detect._window(cur, rs, now(8, "", b))] == [{"sqli"}] * 4
    assert len(rs.window_cache) == 8    # 두 IP 줄이 한 곳에 적혀 있음
