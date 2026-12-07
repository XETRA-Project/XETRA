import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import detect  # noqa: E402
import rules_core as rc  # noqa: E402

# 컨테이너(/app/rules/sigma)와 저장소(worker/../rules/sigma) 둘 다에서 돌게
RULES_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                             os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))

BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def row(**kw):
    base = {"id": 1, "ip": "10.0.0.1", "method": "GET", "path": "/", "query": None, "status": 200,
            "user_agent": BROWSER_UA, "decoy": False, "time_unix_s": 1000.0}
    return {**base, **kw}


@pytest.fixture(scope="module")
def rules():
    return detect.load_rules(RULES_DIR)


def names(rules, r):
    return [rule.name for rule, _ in detect.match_row(rules, r)]


def rule(doc):
    base = {"name": "t", "title": "T", "level": "medium", "xetra": {"signal": "공격 증거"}}
    return rc.from_dict({**base, **doc})


# ---- 실제 룰 파일

def test_all_rules_load(rules):
    assert len(rules.singles) >= 40 and len(rules.corrs) >= 20
    for r in rules.singles + rules.corrs:
        assert r.signal in rc.SIGNAL_MAP, r.name


def test_skeleton_decoy(rules):
    hits = detect.match_row(rules, row(decoy=True, path="/api/internal/v3-k9x2/abc/users"))
    got = {r.name: r.meta for r, _ in hits}
    assert got["xetra_r093_token_decoy"] == ("decoy", "decoy", "weak")


def test_bait_path_is_contact(rules):
    hits = dict((r.name, r) for r, _ in detect.match_row(rules, row(path="/internal/diag-7f3a/status")))
    assert hits["xetra_r091_bait_path"].meta == ("decoy", "decoy", "weak")


def test_scanner_ua_is_reference(rules):
    hits = {r.name: r for r, _ in detect.match_row(rules, row(user_agent="sqlmap/1.8#stable (https://sqlmap.org)"))}
    assert any(r.signal == "참고만" and r.meta == ("rule", "scanner_ua", "weak") for r in hits.values())


def test_ffuf_both_user_agents_are_scanner(rules):
    for ua in ["ffuf/2.1.0", "Fuzz Faster U Fool v2.1.0-dev"]:
        assert "xetra_r072_recon_ua" in [r.name for r, _ in detect.match_row(rules, row(user_agent=ua))]


def test_normal_browser_gets_no_written_detection(rules):
    for p in ["/", "/assets/public/favicon_js.ico"]:
        assert [r.name for r, _ in detect.match_row(rules, row(path=p)) if r.meta is not None] == []


def test_sqli_is_attack(rules):
    r = row(path="/rest/products/search", query="q=1%27%20OR%201%3D1--")
    assert any(x.kind == "web_attack" for x, _ in detect.match_row(rules, r) if x.meta)


# ---- 실행기 기능

def test_case_sensitive_and_re():
    r = rule({"detection": {"a": {"user_agent|contains": "bot"}, "condition": "a"}})
    assert r.match(rc.prepare(row(user_agent="xbotx"))) is not None
    assert r.match(rc.prepare(row(user_agent="xBOTx"))) is None
    r = rule({"detection": {"a": {"user_agent|re": "(?i)bot"}, "condition": "a"}})
    assert r.match(rc.prepare(row(user_agent="xBOTx"))) is not None


def test_decoded_and_numbers():
    r = rule({"detection": {"a": {"query_decoded|contains": "' OR"}, "b": {"status|gte": 500},
                            "condition": "a and not b"}})
    assert r.match(rc.prepare(row(query="q=1%27+OR+1"))) is not None
    assert r.match(rc.prepare(row(query="q=1%27+OR+1", status=500))) is None


def test_null_and_bool():
    r = rule({"detection": {"a": {"user_agent": None}, "condition": "a"}})
    assert r.match(rc.prepare(row(user_agent=None))) is not None
    assert r.match(rc.prepare(row(user_agent="x"))) is None
    r = rule({"detection": {"a": {"used_bait_token": 1}, "condition": "a"}})
    assert r.match(rc.prepare(row(used_bait_token=True))) is not None
    assert r.match(rc.prepare(row(used_bait_token=False))) is None


def test_list_of_maps_is_or_and_theori_condition():
    r = rule({"detection": {"selection": [{"method": "POST"}, {"path|endswith": ".php"}],
                            "filter_a": {"ip": "10.0.0.9"}, "filter_b": {"method": "POST"},
                            "condition": "1 of selection* and not (filter_a and filter_b)"}})
    assert r.match(rc.prepare(row(method="POST"))) is not None
    assert r.match(rc.prepare(row(path="/x.php"))) is not None
    assert r.match(rc.prepare(row(method="POST", ip="10.0.0.9"))) is None
    assert r.match(rc.prepare(row())) is None


def test_bad_rules_raise():
    with pytest.raises(rc.RuleError):
        rule({"detection": {"selection": {"x|base64": "a"}, "condition": "selection"}})
    with pytest.raises(rc.RuleError):
        rule({"detection": {"selection": {"x": 1}, "condition": "selection and nope"}})
    with pytest.raises(rc.RuleError):
        rule({"detection": {"selection": {"x": 1}, "condition": "(selection"}})


def test_classify():
    assert rc.classify("x", {"signal": "AI 확정"}, "critical") == ("decoy", "decoy", "weak")
    assert rc.classify("x", {"signal": "AI 증거"}, "high") == ("rule", "sequence", "medium")
    assert rc.classify("x", {"signal": "AI 증거"}, "low") == ("rule", "profile", "weak")
    assert rc.classify("x", {"signal": "공격 증거"}, "low") == ("rule", "probe", "weak")
    assert rc.classify("x", {"signal": "공격 증거"}, "informational") is None
    assert rc.classify("web_generic_scanner_user_agents", {}) == ("rule", "scanner_ua", "weak")
    assert rc.classify("web_aipt_x_base", {}) is None


# ---- 상관 룰

def _corr(type_, rules, gte=0, field=None, span="1m", group=("ip",)):
    doc = {"name": "c", "title": "C", "level": "high", "xetra": {"signal": "AI 증거"},
           "correlation": {"type": type_, "rules": list(rules), "group-by": list(group), "timespan": span,
                           "condition": {"gte": gte, **({"field": field} if field else {})}}}
    return rc.from_dict(doc)


def _win(*items):
    """(시각, 경로, 맞은 룰들) → window"""
    return [(t, row(id=i, time_unix_s=t, path=p), set(h)) for i, (t, p, h) in enumerate(items)]


def test_event_and_value_count():
    w = _win((0, "/a", {"x"}), (10, "/a", {"x"}), (20, "/b", {"x"}))
    cur = w[-1][1]
    assert rc.check_correlation(_corr("event_count", ["x"], 3), cur, {"x"}, w)["observed"] == 3
    assert rc.check_correlation(_corr("value_count", ["x"], 3, "path"), cur, {"x"}, w) is None
    assert rc.check_correlation(_corr("value_count", ["x"], 2, "path"), cur, {"x"}, w)["observed"] == 2
    assert rc.check_correlation(_corr("event_count", ["x"], 3, span="15s"), cur, {"x"}, w) is None


def test_temporal_ordered():
    w = _win((0, "/a", {"a"}), (5, "/b", {"b"}))
    c = _corr("temporal_ordered", ["a", "b"], span="10s")
    assert rc.check_correlation(c, w[-1][1], {"b"}, w) is not None
    assert rc.check_correlation(c, w[-1][1], {"a"}, w) is None          # 마지막이 b가 아니면 안 맞음
    w2 = _win((0, "/a", {"a"}), (20, "/b", {"b"}))
    assert rc.check_correlation(c, w2[-1][1], {"b"}, w2) is None        # 10초 넘음


def test_decoy_token():
    assert detect.decoy_token("/api/internal/v3-k9x2/" + "a" * 32 + "/users") == "a" * 32
    assert detect.decoy_token("/api/internal/v3-k9x2/") is None
    assert detect.decoy_token(None) is None
