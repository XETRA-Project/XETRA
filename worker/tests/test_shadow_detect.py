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


# ---- nginx가 직접 답한 요청: matched.nginx_reply (docs/CONTRACTS.md 4절, 2026-12-17)

def raw_row(**raw):
    return {"id": 2, "ip_obj": "10.0.0.9", "time": datetime(2026, 12, 17, tzinfo=timezone.utc), "raw": raw}


def test_empty_upstream_status_marks_nginx_reply():
    """앱에 넘기지 않고 nginx가 답함: 미끼 주소 변형의 200, ModSecurity 403, 본문 크기 초과 413"""
    for v in ("", "-", None):
        m = matched_of(raw_row(upstream_status=v, bait_event="token_reused", bait_id="token-1"), {"field": "ip", "value": "x"})
        assert m["nginx_reply"] is True


def test_app_response_has_no_nginx_reply():
    for raw in ({"upstream_status": "200"}, {"upstream_status": "502"},
                {"upstream_status": "200", "bait_id": "diag-1"}):     # 칸이 있으면 칸이 기준
        assert "nginx_reply" not in matched_of(raw_row(**raw), {"field": "path", "value": "/x"})


def test_without_upstream_status_uses_bait_marks():
    """칸이 없는 로그: nginx가 답하는 미끼 장소이거나 열쇠 발급이면 nginx가 답한 것"""
    for raw in ({"bait_id": "diag-1", "bait_event": "path_hit"}, {"bait_id": "pkg-1", "bait_event": "token_reused"},
                {"bait_id": "robots-1", "bait_event": "robots_served"}, {"bait_id": "token-2", "bait_event": "token_issued"}):
        assert matched_of(raw_row(**raw), {"field": "path", "value": "/x"})["nginx_reply"] is True
    for raw in ({}, {"bait_id": "note-1", "bait_event": "note_served"}, {"bait_id": "token-1", "bait_event": "token_reused"}):
        assert "nginx_reply" not in matched_of(raw_row(**raw), {"field": "path", "value": "/x"})


def test_shadow_and_nginx_reply_together():
    m = matched_of(raw_row(shadow=1, upstream_status="200"), {"field": "path", "value": "/x"})
    assert m.get("shadow") is True and "nginx_reply" not in m
