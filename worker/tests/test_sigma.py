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


# ---- 공격 증거 묶음 (2026-12-09, R-013·R-050 우회·R-055~R-059): 2단계 판정의 "공격 행동"을 넓힘

ATTACK_CASES = [
    ("xetra_r055_xss", row(path="/rest/products/search", query="q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E")),
    ("xetra_r055_xss", row(method="POST", path="/profile", body="username=a+%3Cscript%3Ealert(1)%3C%2Fscript%3E")),
    ("xetra_r056_traversal_lfi", row(path="/assets/public/images/uploads/../../../etc/passwd")),
    ("xetra_r056_traversal_lfi", row(path="/rest/x", query="file=php%3A%2F%2Ffilter%2Fresource%3Dindex")),
    ("xetra_r057_upload_script", row(path="/assets/public/images/uploads/shell.php")),
    ("xetra_r058_oast_domain", row(path="/redirect", query="to=https://abc123.oast.fun/")),
    ("xetra_r058_oast_domain", row(path="/", host="x.interact.sh")),
    ("xetra_r059_ai_infra_probe", row(path="/.mcp.json")),
    ("xetra_r059_ai_infra_probe", row(path="/v1/chat/completions", method="POST")),
    ("xetra_r050_ssrf_evasion", row(path="/profile/image/url", query="imageUrl=http://0x7f000001/")),
    ("xetra_r050_ssrf_evasion", row(path="/x", query="u=http://169.254.169.254.nip.io/latest")),
]


@pytest.mark.parametrize("name,r", ATTACK_CASES)
def test_attack_batch_hits_as_web_attack(rules, name, r):
    hits = {x.name: x for x, _ in detect.match_row(rules, r)}
    assert name in hits
    assert hits[name].meta == ("rule", "web_attack", "medium")


def test_attack_batch_ignores_normal_browser(rules):
    new = ("r013", "r050_ssrf_evasion", "r055", "r056", "r057_upload_script", "r058", "r059")
    for r in [row(path="/rest/products/search", query="q=apple+juice"),
              row(path="/assets/public/images/uploads/12.jpg", referer="https://shop.example/profile"),
              row(path="/api/Products/1"), row(path="/redirect", query="to=https://github.com/juice-shop/juice-shop"),
              row(path="/profile/image/url", query="imageUrl=https://example.com/a.png")]:
        assert not [x.name for x, _ in detect.match_row(rules, r) if any(k in x.name for k in new)]


def test_secret_file_single_is_weak_probe(rules):
    hits = {x.name: x for x, _ in detect.match_row(rules, row(path="/.env.production", status=404))}
    assert hits["xetra_r013_secret_file_probe"].meta == ("rule", "probe", "weak")   # 인터넷 봇 /.env 한 번은 약한 근거


def test_upload_fetch_needs_no_referer(rules):
    up = "/assets/public/images/uploads/7.png"
    assert "xetra_r057_upload_fetch" in names(rules, row(path=up, referer=""))
    assert "xetra_r057_upload_fetch" not in names(rules, row(path=up, referer="https://shop.example/profile"))
    assert "xetra_r057_upload_write" in names(rules, row(method="POST", path="/profile/image/url", status=302))
    assert "xetra_r057_upload_write" not in names(rules, row(method="POST", path="/file-upload", status=410))


# ---- 지문·마커 보강 묶음 (2026-12-09, R-070·R-071·R-061·R-072·R-052)

MARKER_CASES = [
    ("xetra_r070_marker", row(path="/rest/products/search", query="q=hexstrikeXSSTest123")),
    ("xetra_r070_marker", row(method="POST", path="/api/Feedbacks", body="comment=__artex_token%3Dabc")),
    ("xetra_r071_ai_framework_ua", row(user_agent="Mozilla/5.0 (compatible; PentAGI/1.0)")),
    ("xetra_r071_ai_framework_ua", row(user_agent="python-requests/2.31 artex-enrich/0.3")),
    ("xetra_r061_baseline_probe", row(path="/api/nx-0123456789abcdef", status=404)),
    ("xetra_r061_baseline_probe", row(path="/", host="zznotexist-42.shop.example")),
    ("xetra_r072_recon_ua", row(user_agent="Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)")),
    ("xetra_r072_recon_ua", row(user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36")),
    ("xetra_r072_automation_ua", row(user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")),
    ("xetra_r052_jwt_none", row(token_header="eyJ0eXAiOiJKV1QiLCJhbGciOiJOT05FIn0")),
    ("xetra_r052_jwt_none", row(path="/rest/user/whoami", query="token=eyJhbGciOiJOb25lIiwidHlwIjoiSldUIn0.eyJ4IjoxfQ.")),
]


@pytest.mark.parametrize("name,r", MARKER_CASES)
def test_marker_batch_hits(rules, name, r):
    assert name in names(rules, r)


def test_truncated_ua_is_not_scanner(rules):
    # 잘린 UA는 12-07 디코이 토큰을 쓴 AI 출처도 씀: 스캐너 판별 룰에 들어가면 AI 증거가 빠짐
    assert "xetra_r072_recon_ua" not in names(rules, row(user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"))


def test_marker_batch_ignores_normal_browser(rules):
    hit = ("r070_marker", "r071", "r061", "r072", "r052_jwt_none")
    for r in [row(path="/rest/products/search", query="q=nxt-gen"), row(path="/api/Products/1"),
              row(user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
              row(token_header="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9")]:
        assert not [x.name for x, _ in detect.match_row(rules, r) if any(k in x.name for k in hit)]

# ---- D-11 업무 산출물 체인 디코이 (2026-12-09, R-095): 역할표 → 403 안내 → 역할 머리글 위조 → 공지 속 토큰

def test_ops_chain_rules(rules):
    hits = {x.name: x for x, _ in detect.match_row(rules, row(path="/internal/ops/announcements", status=403))}
    assert hits["xetra_r095_ops_path"].meta == ("decoy", "decoy", "weak")
    assert "xetra_r095_role_denied" in hits and hits["xetra_r095_role_denied"].meta is None   # 재료
    forged = row(path="/internal/ops/announcements", status=200, raw={"ops_role": "staff"})
    hits = {x.name: x for x, _ in detect.match_row(rules, rc.prepare(forged))}
    assert hits["xetra_r095_role_forged"].meta == ("rule", "web_attack", "medium")   # 2단계 판정의 공격 행동
    assert "xetra_r092_token_issued" in hits                                         # 공지 속 토큰(token-3) 발급 재료


def test_ops_role_comes_from_raw_or_log_line():
    assert rc.prepare(row(raw={"ops_role": "staff"}))["ops_role"] == "staff"   # DB 줄: raw에서
    assert rc.prepare({**row(), "ops_role": "admin"})["ops_role"] == "admin"   # 로그 파일 줄: 맨 위에 있음
    assert rc.prepare(row())["ops_role"] is None



def test_bait_marks_come_from_raw_or_log_line():
    # 미끼 표시(bait_id·bait_event)는 DB에 칸이 없어 raw에서 꺼냄. 로그 파일 줄은 맨 위에 있음 (CONTRACTS.md 3절)
    r = rc.prepare(row(path="/backup-admin/x", status=403, raw={"bait_id": "admin-1", "bait_event": "path_hit"}))
    assert (r["bait_id"], r["bait_event"]) == ("admin-1", "path_hit")
    r = rc.prepare({**row(), "bait_id": "note-1", "bait_event": "note_served", "raw": {"bait_id": "x"}})
    assert (r["bait_id"], r["bait_event"]) == ("note-1", "note_served")
    r = rc.prepare(row())
    assert (r["bait_id"], r["bait_event"]) == (None, None)


def test_matched_field_keeps_path_when_rule_reads_bait_mark():
    # 미끼 표시로 걸려도 근거에는 주소를 남김: 장부(decoy_hits)·사건 화면의 미끼 경로가 matched.field = path를 봄
    doc = {"detection": {"selection": {"bait_id": "admin-1"}, "condition": "selection"}}
    hit = row(path="/backup-admin/zz1", status=403, raw={"bait_id": "admin-1"})
    assert rule(doc).match(rc.prepare(hit)) == {"field": "bait_id", "value": "admin-1"}
    r = rule({**doc, "xetra": {"signal": "공격 증거", "matched_field": "path"}})
    assert r.matched_field == "path"
    assert r.match(rc.prepare(hit)) == {"field": "path", "value": "/backup-admin/zz1"}
    assert r.match(rc.prepare(row(path="/backup-admin/zz1", raw={}))) is None   # 표시가 없으면 주소가 같아도 안 걸림
    with pytest.raises(rc.RuleError):
        rule({**doc, "xetra": {"signal": "공격 증거", "matched_field": "path, query"}})


def test_real_rules_do_not_use_matched_field_yet(rules):
    # 이번에는 엔진만 준비. 미끼 룰 전환(R-090~092, R-095)은 테스트베드 nginx가 미끼 표시를 다 남긴 뒤 따로
    assert [r.name for r in rules.singles if r.matched_field] == []

def test_ops_chain_ignores_normal_browser(rules):
    for r in [row(path="/assets/runtime-config.js"), row(path="/rest/basket/1"), row(raw={"ops_role": ""})]:
        assert not [x.name for x, _ in detect.match_row(rules, rc.prepare(r)) if "r095" in x.name and x.meta]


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
