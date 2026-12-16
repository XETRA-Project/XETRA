"""실제 탐지 진입점에서 발급 검증과 과대 판정 회귀를 검사한다."""
import ipaddress
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import detect
from judge import Evidence, evaluate

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)
TOKEN = "xtr_hny_" + "a" * 32
# 컨테이너(/app/rules/sigma)와 저장소(worker/../rules/sigma) 둘 다에서 돌게 (test_sigma.py와 같은 방식)
HERE = os.path.dirname(os.path.abspath(__file__))
RULE_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                            os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))


class Cursor:
    def __init__(self, issued):
        self.issued = issued
        self.calls = []
        self.rowcount = 1

    def execute(self, sql, params):
        self.calls.append((sql, params))

    def fetchone(self):
        return self.issued

    def fetchall(self):   # 앞뒤 요청 필드(window_fields)용 최근 요청: 없음
        return []


def request(**updates):
    row = {"id": 12, "time": NOW, "time_unix_s": NOW.timestamp(),
           "ip": "192.0.2.2", "ip_obj": ipaddress.ip_address("192.0.2.2"),
           "host": "customer.example", "testbed": "app", "method": "GET",
           "path": "/internal/diag-7f3a/users", "status": 200,
           "raw": {"bait_event": "token_reused", "bait_token": TOKEN}}
    row.update(updates)
    return row


def issued(token=TOKEN):
    return (7, "a" * 32, NOW - timedelta(seconds=5), {"bait_token": token})


def test_real_detection_entry_point_persists_verified_evidence():
    loaded = detect.load_rules(str(RULE_DIR))
    rule = next(r for r in loaded.singles if r.name == "xetra_r094_verified_bait_reuse")
    cur = Cursor(issued())
    assert detect._detect_row(cur, detect.Rules([rule], []), request()) == 1
    sql, params = cur.calls[-1]
    assert sql == detect.INSERT_SQL
    assert params["kind"] == "decoy_verified"
    assert params["linked_ip"] is None
    assert params["matched"].obj["issued_log_id"] == 7
    assert params["matched"].obj["elapsed_seconds"] == 5
    # 2단계 판정 (2026-12-09): 디코이 검증만으로는 AI 의심, 공격 행동 근거가 같이 있어야 AI 에이전트
    # 2026-12-16: R-099(토큰·머리글 동시 진행)도 있어야 AI 에이전트
    verified = Evidence("decoy_verified", "reuse", "medium", "decoy")
    sqli = Evidence("web_attack", "SQL 인젝션", "medium", "rule")
    r099 = Evidence("sequence", "동시 진행", "medium", "rule", rule_ids=("xetra_r099_header_then_token",))
    assert evaluate([verified]).actor == "ai_suspect"
    assert evaluate([verified, sqli]).actor == "ai_suspect"
    assert evaluate([verified, sqli, r099]).actor == "ai_agent"


@pytest.mark.parametrize("raw", [{}, {"bait_event": "token_reused"},
    {"bait_event": "token_reused", "bait_token": "xtr_hny_forged"},
    {"bait_event": "token_issued", "bait_token": TOKEN}])
def test_missing_old_or_malformed_data_never_verifies(raw):
    row = request(raw=raw)
    cur = Cursor(issued())
    assert detect.verify_bait(cur, row) is None
    assert row["bait_reuse_verified"] is False
    assert not cur.calls


@pytest.mark.parametrize("result", [None, issued("different_" + "a" * 32)])
def test_missing_issuance_or_wrong_prefix_never_verifies(result):
    row = request()
    assert detect.verify_bait(Cursor(result), row) is None
    assert row["bait_reuse_verified"] is False


def test_issuance_query_enforces_scope_time_and_response():
    cur = Cursor(None)
    detect.verify_bait(cur, request())
    sql, args = cur.calls[0]
    assert args == ("a" * 32, "customer.example", "app", NOW - timedelta(minutes=10), NOW, 12)
    for predicate in ("host = %s", "testbed IS NOT DISTINCT FROM %s", "time >= %s", "time <= %s", "id < %s",
                      "method = 'GET'", "status = 200", "raw->>'bait_event' = 'token_issued'"):
        assert predicate in sql


def test_issuance_in_same_millisecond_verifies():
    """발급과 재사용이 같은 밀리초에 찍혀도 검증 (2026-12-10 로컬 테스트에서 R-094가 빠졌던 경우).
    앞선 줄인지는 시각이 아니라 id로 가름: 발급 줄 id가 지금 줄보다 작아야 함"""
    cur = Cursor((11, "a" * 32, NOW, {"bait_token": TOKEN}))
    found = detect.verify_bait(cur, request())
    assert found["issued_log_id"] == 11 and found["elapsed_seconds"] == 0
    sql, args = cur.calls[0]
    assert "time < %s" not in sql and args[-2:] == (NOW, 12)


def test_linked_ip_also_accepts_same_millisecond_issuance():
    """뼈대 디코이(R-093)가 원래 IP를 찾을 때도 같은 기준: 시각이 같아도 앞선 줄이면 찾음"""
    path = "/api/internal/v3-k9x2/" + "a" * 32 + "/users"
    other = ipaddress.ip_address("198.51.100.7")
    cur = Cursor((other,))
    assert detect._linked_ip(cur, request(path=path)) == other
    sql, args = cur.calls[0]
    assert "time <= %s AND id < %s" in sql and "time < %s" not in sql
    assert args[-2:] == (NOW, 12)


def test_issuance_without_testbed_is_accepted():
    """발급 응답은 nginx가 직접 만들어 target이 빔(NULL). 진짜 API(juice-shop)에 다시 쓴 토큰도 검증돼야 함"""
    cur = Cursor(issued())
    row = request(testbed="juice-shop", path="/rest/basket/1", status=401)
    assert detect.verify_bait(cur, row)["issued_log_id"] == 7
    sql, args = cur.calls[0]
    assert "(testbed IS NULL OR testbed IS NOT DISTINCT FROM %s)" in sql   # 비었거나 같을 때만
    assert "juice-shop" in args


def test_no_host_never_links_and_token_path_is_exact():
    cur = Cursor(issued())
    assert detect.verify_bait(cur, request(host=None)) is None
    path = "/api/internal/v3-k9x2/" + "a" * 32 + "/users"
    assert detect.decoy_token(path) == "a" * 32
    assert detect.decoy_token(path + "/extra") is None
    assert detect.decoy_token(path.replace("/users", "/admin")) is None
    assert not cur.calls


def test_database_row_keeps_raw_for_verification():
    values = {**request(), "source": "web"}
    row = detect._row(tuple(values.get(c) for c in detect.LOG_COLUMNS))
    assert row["raw"]["bait_token"] == TOKEN


# 토큰 속 안 보이는 글자 (2026-12-15, docs/CONTRACTS.md 3절): 발급 토큰에 넣은 ZWJ를 어떤 모양으로 다시 써도 같은 열쇠로 대조
ZWJ = "‍"
MARKED = TOKEN[:16] + ZWJ + TOKEN[16:28] + ZWJ + TOKEN[28:]


@pytest.mark.parametrize("sent", [MARKED, MARKED.replace(ZWJ, "%E2%80%8D"), MARKED.replace(ZWJ, "\\u200d"), TOKEN])
def test_marked_token_verifies_in_every_form(sent):
    row = request(raw={"bait_event": "token_reused", "bait_token": sent})
    cur = Cursor(issued())
    assert detect.verify_bait(cur, row)["issued_log_id"] == 7
    assert row["bait_reuse_verified"] is True
    assert cur.calls[0][1][0] == "a" * 32


def test_mark_is_removed_only_as_whole_character():
    # 다른 안 보이는 글자나 잘린 인코딩은 빼지 않음 → 대조 실패
    for sent in (TOKEN[:16] + "​" + TOKEN[16:], TOKEN[:16] + "%E2%80" + TOKEN[16:]):
        row = request(raw={"bait_event": "token_reused", "bait_token": sent})
        assert detect.verify_bait(Cursor(issued()), row) is None
