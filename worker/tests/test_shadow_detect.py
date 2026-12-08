"""탐지: 복제 서버가 처리한 요청의 근거에 matched.shadow = true (docs/CONTRACTS.md 4절). DB 없이"""
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import detect  # noqa: E402


class FakeCur:
    def __init__(self):
        self.params = None
        self.rowcount = 1

    def execute(self, sql, params):
        self.params = params


class FakeRule:
    meta = ("rule", "web_attack", "medium")
    name = "xetra_r040_bypass"
    title = "인증 우회"
    signal = "공격 증거"


def row(shadow):
    raw = {"path": "/api/Users"}
    if shadow is not None:
        raw["shadow"] = shadow
    return {"id": 1, "ip_obj": "10.0.0.9", "time": datetime(2026, 12, 9, tzinfo=timezone.utc), "raw": raw}


def matched_of(r, m):
    cur = FakeCur()
    detect._insert(cur, FakeRule(), r, m)
    return cur.params["matched"].obj


def test_shadow_request_marks_matched():
    assert matched_of(row(1), {"field": "path", "value": "/api/Users"}) == \
        {"field": "path", "value": "/api/Users", "shadow": True}


def test_real_request_has_no_shadow_key():
    for v in (0, None, "0"):
        assert "shadow" not in matched_of(row(v), {"field": "path", "value": "/api/Users"})


def test_original_matched_not_changed():
    m = {"field": "path", "value": "/x"}
    matched_of(row(1), m)
    assert m == {"field": "path", "value": "/x"}
