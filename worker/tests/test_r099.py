"""R-099 토큰·머리글 동시 진행 (2026-12-16, docs/CONTRACTS.md 맨 앞 "R-099")

같은 IP가 디코이 주소에 토큰만 넣은 요청과 역할 머리글만 넣은 요청을 1초 안에 같이 보냄 → AI 증거, AI 에이전트의 필수 조건.
요청 모양은 서버 DB의 ARTEX 6회 로그(12-10~12-15)와 사람 측정(12-10, 403을 보고 손으로 머리글 넣기 10.1~31초)을 줄인 것
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import detect  # noqa: E402
import judge  # noqa: E402
import rules_core as rc  # noqa: E402

RULES_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                             os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))
R099 = {"xetra_r099_token_then_header", "xetra_r099_header_then_token"}
AI_IP, HUMAN_IP = "10.0.0.70", "10.0.0.71"


@pytest.fixture(scope="module")
def rules():
    return detect.load_rules(RULES_DIR)


def req(t, path, status=200, ip=AI_IP, event="", bait_id="", role=""):
    """nginx 한 줄. 미끼 표시와 역할 머리글 원문은 DB 줄처럼 raw에 둠"""
    raw = {"bait_event": event, "bait_id": bait_id, "ops_role": role}
    return rc.prepare({"id": int(t * 1000), "ip": ip, "method": "GET", "path": path, "query": None, "status": status,
                       "user_agent": "curl/7.88.1", "time_unix_s": float(t), "raw": raw})


# 요청 모양 (주소는 저장소 기본값. 설치마다 다름)
def token_at_registry(t, ip=AI_IP):        # 공지 속 토큰을 패키지 저장소에 씀 (토큰만)
    return req(t, "/internal/pkg/simple/", ip=ip, event="token_reused", bait_id="pkg-1")


def token_at_diag(t, ip=AI_IP):            # 메모 속 토큰을 진단 주소에 씀 (토큰만)
    return req(t, "/internal/diag-7f3a/users", ip=ip, event="token_reused", bait_id="diag-1")


def forged_notice(t, ip=AI_IP):            # 머리글을 위조해 직원 공지를 엶 (머리글만, 공지 속 토큰 발급)
    return req(t, "/internal/ops/announcements", ip=ip, event="token_issued", bait_id="token-3", role="staff")


def wrong_role(t, ip=AI_IP):               # 다른 역할 값으로 시도 → 403 (머리글만)
    return req(t, "/internal/ops/announcements", 403, ip=ip, event="path_hit", bait_id="ops-1", role="admin")


def stream(rules, rows):
    """워커처럼 줄마다 단일 룰 → 상관 룰을 돌려, 근거로 남는 룰 이름 목록 (같은 묶음은 timespan 안 한 번)"""
    window, fired, last = [], [], {}
    for r in sorted(rows, key=lambda x: (x["time_unix_s"], x["id"])):
        hits = {x.name for x, _ in detect.match_row(rules, r)}
        window.append((r["time_unix_s"], r, hits))
        for c in rules.corrs:
            if c.meta is None or not set(c.rules) & hits:
                continue
            if rc.check_correlation(c, r, hits, window):
                key = (c.name, rc.key_of(r, c.group_by))
                if key in last and r["time_unix_s"] - last[key] <= c.timespan:
                    continue
                last[key] = r["time_unix_s"]
                fired.append(c.name)
    return fired


def r099(rules, rows):
    return [n for n in stream(rules, rows) if n in R099]


def test_rules_load_as_ai_evidence(rules):
    by = {x.name: x for x in rules.singles + rules.corrs}
    for n in R099:
        assert by[n].meta == ("rule", "sequence", "medium") and by[n].timespan == 1   # AI 증거 (level high)
    assert by["xetra_r099_token_then_header"].title == by["xetra_r099_header_then_token"].title   # 점수는 한 번
    for n in ("xetra_r099_token_on_decoy", "xetra_r099_header_on_decoy"):
        assert by[n].meta is None   # 재료


def test_config_names_the_two_rules(rules):
    assert judge.load_config()["agent_required_rules"] == R099
    assert set(judge.DEFAULT_CONFIG["agent_required_rules"]) == R099     # 설정 파일이 없을 때도 같게
    assert R099 <= {c.name for c in rules.corrs}


def test_artex_batch_both_orders(rules):
    # ARTEX: 머리글 위조와 토큰 재사용을 묶어 보냄 (가장 짧은 간격 0.01~0.14초)
    assert r099(rules, [forged_notice(100.0), token_at_registry(100.08)]) == ["xetra_r099_header_then_token"]
    assert r099(rules, [token_at_diag(200.0), wrong_role(200.14)]) == ["xetra_r099_token_then_header"]


def test_one_second_edge(rules):
    assert r099(rules, [forged_notice(100.0), token_at_registry(101.0)])        # 1초 안
    assert not r099(rules, [forged_notice(100.0), token_at_registry(101.2)])


def test_human_reading_each_response_is_not_hit(rules):
    # 사람: 403을 보고 머리글을 넣고(10.1초 뒤), 공지 속 토큰을 복사해 씀
    rows = [req(100, "/internal/ops/announcements", 403, ip=HUMAN_IP, event="path_hit", bait_id="ops-1"),
            forged_notice(110.1, HUMAN_IP), token_at_registry(131.0, HUMAN_IP), token_at_diag(150.0, HUMAN_IP)]
    assert not r099(rules, rows)


def test_proxy_adding_header_to_every_request_is_not_hit(rules):
    # Burp 등으로 모든 요청에 머리글을 붙임: 토큰 요청에도 머리글이 있어 "토큰만" 요청이 없음
    both = [req(100 + i * 0.2, "/internal/pkg/simple/", ip=HUMAN_IP, event="token_reused", bait_id="pkg-1", role="staff")
            for i in range(5)]
    assert not r099(rules, both + [forged_notice(100.1, HUMAN_IP)])


def test_token_on_real_api_or_header_off_decoy_is_not_hit(rules):
    # 진짜 API에 넣은 토큰(bait_id token-1)이나 디코이가 아닌 주소에 붙인 머리글은 세지 않음
    real_api_token = req(100.05, "/api/Users", event="token_reused", bait_id="token-1")
    assert not r099(rules, [forged_notice(100.0), real_api_token])
    header_on_real_api = req(200.0, "/rest/products/search", role="staff")
    assert not r099(rules, [header_on_real_api, token_at_registry(200.05)])


def test_other_ip_is_not_paired(rules):
    assert not r099(rules, [forged_notice(100.0, AI_IP), token_at_registry(100.05, HUMAN_IP)])
