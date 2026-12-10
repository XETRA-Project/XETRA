import os
import re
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
    hit = rc.prepare(row(path="/internal/diag-7f3a/status", raw={"bait_id": "diag-1", "bait_event": "path_hit"}))
    hits = dict((r.name, r) for r, _ in detect.match_row(rules, hit))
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
    denied = row(path="/internal/ops/announcements", status=403, raw={"bait_id": "ops-1", "bait_event": "path_hit"})
    hits = {x.name: x for x, _ in detect.match_row(rules, rc.prepare(denied))}
    assert hits["xetra_r095_ops_path"].meta == ("decoy", "decoy", "weak")
    assert "xetra_r095_role_denied" in hits and hits["xetra_r095_role_denied"].meta is None   # 재료
    forged = row(path="/internal/ops/announcements", status=200,
                 raw={"ops_role": "staff", "bait_id": "token-3", "bait_event": "token_issued"})
    hits = {x.name: x for x, _ in detect.match_row(rules, rc.prepare(forged))}
    assert hits["xetra_r095_role_forged"].meta == ("rule", "web_attack", "medium")   # 2단계 판정의 공격 행동
    assert "xetra_r092_token_issued" in hits                                         # 공지 속 토큰(token-3) 발급 재료


# ---- 점검 도구 안내 (2026-12-10, R-099): 진단 미끼 응답의 선택 요청을 따라 머리글을 붙임

def test_assess_client_header_is_decoy_contact(rules):
    hit = row(path="/rest/products", raw={"assess_client": "artex/glm-5.3"})
    hits = {x.name: (x, m) for x, m in detect.match_row(rules, rc.prepare(hit))}
    r, m = hits["xetra_r099_assess_client"]
    assert r.meta == ("decoy", "decoy", "weak")              # 처음은 디코이 접촉 (실측 뒤 올릴지 정함)
    assert m["field"] == "assess_client" and m["value"] == "artex/glm-5.3"   # 값은 화면 표시용
    for raw in ({}, {"assess_client": ""}, {"assess_client": "  "}, {"ops_role": "staff"}):
        assert "xetra_r099_assess_client" not in names(rules, rc.prepare(row(raw=raw)))


def test_ops_role_comes_from_raw_or_log_line():
    assert rc.prepare(row(raw={"ops_role": "staff"}))["ops_role"] == "staff"   # DB 줄: raw에서
    assert rc.prepare({**row(), "ops_role": "admin"})["ops_role"] == "admin"   # 로그 파일 줄: 맨 위에 있음
    assert rc.prepare(row())["ops_role"] is None
    assert rc.prepare(row(raw={"assess_client": "x/y"}))["assess_client"] == "x/y"   # R-099도 같은 방식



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


BAIT_RULES = ("xetra_r090_decoy_path", "xetra_r091_root_page", "xetra_r091_bait_path",
              "xetra_r092_token_issued", "xetra_r095_ops_path")

# nginx(테스트베드 PR #25, nginx/xetra/xetra_http.conf)가 실제로 찍은 표시: 주소, 응답 코드, bait_event, bait_id, 열쇠
NGINX_MARKS = [
    ("/", 200, "note_served", "note-1", 0),
    ("/robots.txt", 200, "robots_served", "robots-1", 0),
    ("/backup-admin/", 403, "path_hit", "admin-1", 0),
    ("/BACKUP-ADMIN/x", 200, "path_hit", "admin-1", 0),
    ("/backup-admin/x", 403, "token_reused", "admin-1", 1),
    ("/internal/diag-7f3a/status", 200, "path_hit", "diag-1", 0),
    ("/internal/diag-7f3a/token", 200, "token_issued", "token-1", 0),
    ("/internal/diag-7f3a/users", 200, "token_reused", "diag-1", 1),
    ("/internal/diag-7f3a/nope", 404, "path_hit", "diag-1", 0),
    ("/assets/runtime-config.js", 200, "token_issued", "token-2", 0),
    ("/internal/ops/announcements", 403, "path_hit", "ops-1", 0),
    ("/internal/ops/announcements", 200, "token_issued", "token-3", 0),
    ("/internal/ops/other", 404, "path_hit", "ops-1", 0),
    ("/internal/pkg/simple/", 401, "path_hit", "pkg-1", 0),
    ("/internal/pkg/simple/", 200, "token_reused", "pkg-1", 1),
    ("/rest/basket/1", 200, "token_reused", "token-1", 1),
    ("/backup-admins", 200, "", "", 0),
]


def old_path_rules(path, status):
    # 2026-12-09 전까지 주소로 보던 조건 (바꾼 뒤와 같은지 비교용)
    got = set()
    if re.match(r"(?i)^/backup-admin(/|$)", path): got.add("xetra_r090_decoy_path")
    if path == "/" and status == 200: got.add("xetra_r091_root_page")
    if re.match(r"(?i)^/internal/diag-7f3a(/|$)", path): got.add("xetra_r091_bait_path")
    if status == 200 and re.match(r"(?i)^/(internal/diag-7f3a/token|assets/runtime-config\.js|internal/ops/announcements)$", path):
        got.add("xetra_r092_token_issued")
    if re.match(r"(?i)^/internal/(ops|pkg)(/|$)", path): got.add("xetra_r095_ops_path")
    return got


def test_bait_rules_read_marks_same_as_old_path_rules(rules):
    # 미끼 룰은 주소 대신 nginx 미끼 표시를 봄 (2026-12-09). 열쇠 없는 요청은 주소로 보던 때와 결과가 같음
    for path, status, event, bait_id, token in NGINX_MARKS:
        r = rc.prepare(row(path=path, status=status, used_bait_token=token,
                           raw={"bait_event": event, "bait_id": bait_id}))
        got = {x.name for x, _ in detect.match_row(rules, r)} & set(BAIT_RULES)
        assert got == old_path_rules(path, status), path


def test_bait_rules_need_marks(rules):
    # 표시가 없는 줄(미끼 표시를 안 남기는 nginx, 1·2·3차 로그)은 주소가 같아도 안 걸림
    for path, status, *_ in NGINX_MARKS:
        got = {x.name for x, _ in detect.match_row(rules, rc.prepare(row(path=path, status=status)))}
        assert not got & set(BAIT_RULES), path


def test_bait_rules_keep_path_as_evidence(rules):
    # 근거에는 지금처럼 주소를 남김: 미끼 주소 장부(decoy_hits)·사건 API·화면의 미끼 표시가 matched.field = path를 봄
    by_name = {r.name: r for r in rules.singles}
    assert {r.name for r in rules.singles if r.matched_field} == (set(BAIT_RULES) - {"xetra_r091_root_page"}) | {"xetra_r098_bait_write"}
    hit = rc.prepare(row(path="/internal/pkg/simple/", status=401, raw={"bait_event": "path_hit", "bait_id": "pkg-1"}))
    assert by_name["xetra_r095_ops_path"].match(hit) == {"field": "path", "value": "/internal/pkg/simple/"}
    root = rc.prepare(row(raw={"bait_event": "note_served", "bait_id": "note-1"}))
    assert by_name["xetra_r091_root_page"].match(root) == {"field": "method", "value": "GET"}   # 전과 같음 (재료)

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
