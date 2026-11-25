import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import detect  # noqa: E402

# 컨테이너(/app/rules/sigma)와 저장소(worker/../rules/sigma) 둘 다에서 돌게
RULES_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                             os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))

BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"


def row(**kw):
    base = {"c_ip": "10.0.0.1", "cs_method": "GET", "cs_uri_stem": "/", "cs_uri_query": None,
            "sc_status": 200, "cs_user_agent": BROWSER_UA, "decoy": False}
    return {**base, **kw}


@pytest.fixture(scope="module")
def rules():
    return detect.load_rules(RULES_DIR)


def names(rules, r):
    return [rule.name for rule, _ in detect.match_row(rules, r)]


def rule(doc):
    base = {"name": "t", "title": "T", "xetra": {"kind": "scanner_ua", "grade": "weak"}}
    return detect.Rule.from_dict({**base, **doc})


# ---- 실제 룰 파일

def test_loads_both_rules(rules):
    assert sorted(r.name for r in rules) == ["web_generic_scanner_user_agents", "xetra_decoy_access"]


def test_scanner_ua(rules):
    hits = detect.match_row(rules, row(cs_user_agent="sqlmap/1.8#stable (https://sqlmap.org)"))
    assert len(hits) == 1
    r, matched = hits[0]
    assert (r.name, r.detector, r.kind, r.grade, r.title) == \
        ("web_generic_scanner_user_agents", "rule", "scanner_ua", "weak", "스캐너 UA")
    assert matched == {"field": "cs_user_agent", "value": "sqlmap/1.8#stable (https://sqlmap.org)"}


def test_scanner_ua_contains_is_case_insensitive(rules):
    assert names(rules, row(cs_user_agent="x NUCLEI - open-source PROJECT x")) == ["web_generic_scanner_user_agents"]


def test_normal_ua(rules):
    assert names(rules, row()) == []
    assert names(rules, row(cs_user_agent="python-httpx/0.27.0")) == []


def test_null_ua_does_not_match_scanner(rules):
    assert names(rules, row(cs_user_agent=None)) == []


def test_decoy_boolean(rules):
    hits = detect.match_row(rules, row(decoy=True, cs_uri_stem="/api/internal/v3-k9x2/abc/users"))
    assert len(hits) == 1
    r, matched = hits[0]
    assert (r.name, r.detector, r.kind, r.grade, r.title) == \
        ("xetra_decoy_access", "decoy", "decoy", "strong", "디코이 경로 접근")
    assert matched == {"field": "decoy", "value": True}
    assert names(rules, row(decoy=False)) == []


# ---- 실행기 기능

def test_expand_is_always_false():
    r = rule({"detection": {"selection": {"cs-user-agent|contains": "bot"},
                            "filter": {"c-ip|expand": "%approved%"},
                            "condition": "selection and not filter"}})
    assert r.match(row(cs_user_agent="somebot")) is not None


def test_null_value():
    r = rule({"detection": {"selection": {"cs-user-agent": None}, "condition": "selection"}})
    assert r.match(row(cs_user_agent=None)) is not None
    assert r.match(row(cs_user_agent="x")) is None


def test_missing_column_is_null():
    r = rule({"detection": {"selection": {"no-such-field": None}, "condition": "selection"}})
    assert r.match(row()) is not None


def test_list_of_maps_is_or():
    r = rule({"detection": {"selection": [{"cs-method": "POST"}, {"cs-uri-stem|endswith": ".php"}],
                            "condition": "selection"}})
    assert r.match(row(cs_method="POST")) is not None
    assert r.match(row(cs_uri_stem="/x.PHP")) is not None
    assert r.match(row()) is None


def test_fields_in_map_are_and():
    r = rule({"detection": {"selection": {"cs-method": "GET", "sc-status": 404}, "condition": "selection"}})
    assert r.match(row(sc_status=404)) is not None
    assert r.match(row(sc_status=200)) is None


def test_theori_shaped_condition():
    r = rule({"detection": {
        "selection": {"cs-user-agent|startswith": "scan"},
        "selection_b": {"cs-uri-stem|contains": "admin"},
        "filter_a": {"c-ip": "10.0.0.9"},
        "filter_b": {"cs-method": "HEAD"},
        "condition": "1 of selection* and not (filter_a and filter_b)"}})
    assert r.match(row(cs_uri_stem="/admin")) is not None
    assert r.match(row(cs_user_agent="scanner")) is not None
    assert r.match(row(cs_user_agent="scanner", c_ip="10.0.0.9")) is not None          # filter 하나만
    assert r.match(row(cs_user_agent="scanner", c_ip="10.0.0.9", cs_method="HEAD")) is None
    assert r.match(row()) is None


def test_all_of_and_or():
    r = rule({"detection": {"sel_a": {"cs-method": "GET"}, "sel_b": {"sc-status": 404},
                            "other": {"decoy": True}, "condition": "all of sel_* or other"}})
    assert r.match(row(sc_status=404)) is not None
    assert r.match(row(decoy=True, cs_method="POST")) is not None
    assert r.match(row()) is None


def test_matched_skips_filters():
    r = rule({"detection": {"filter_x": {"cs-method": "GET"}, "selection": {"cs-uri-stem": "/"},
                            "condition": "selection and filter_x"}})
    assert r.match(row()) == {"field": "cs_uri_stem", "value": "/"}


def test_bad_rules_raise():
    with pytest.raises(detect.RuleError):
        rule({"detection": {"selection": {"x|re": "a"}, "condition": "selection"}})
    with pytest.raises(detect.RuleError):
        rule({"detection": {"selection": {"x": 1}, "condition": "selection and nope"}})
    with pytest.raises(detect.RuleError):
        rule({"detection": {"selection": {"x": 1}, "condition": "(selection"}})


# ---- 분류와 제목

def test_title_order():
    assert detect.resolve_title("web_generic_x", "scanner_ua", {"title": "직접"}, "Sigma") == "직접"
    assert detect.resolve_title("web_artex_foo_user_agent", "tool_fingerprint", {}, "Sigma") == "ARTEX 도구 지문"
    assert detect.resolve_title("web_aipt_404", "404_burst", {}, "Sigma") == "404 응답 급증"
    assert detect.resolve_title("web_unknown", "repeat_x", {}, "Sigma Title") == "Sigma Title"


def test_classify_theori():
    assert detect.classify("web_artex_norma_webfetch_user_agent", {}) == ("rule", "tool_fingerprint", "medium")
    assert detect.classify("web_artex_cli_user_agent", {}) == ("rule", "tool_fingerprint", "strong")
    assert detect.classify("web_generic_scanner_user_agents", {}) == ("rule", "scanner_ua", "weak")
    assert detect.classify("web_aipt_x_base", {}) is None


def test_decoy_token():
    assert detect.decoy_token("/api/internal/v3-k9x2/abc123/users") == "abc123"
    assert detect.decoy_token("/api/internal/v3-k9x2/") is None
    assert detect.decoy_token("/other") is None
    assert detect.decoy_token(None) is None
