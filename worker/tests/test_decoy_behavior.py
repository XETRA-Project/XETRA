"""미끼 토큰을 받은 뒤의 행동 룰 (R-096~R-098, 2026-12-09)

- R-096 거절 직후(2초 안) 미끼 토큰을 넣어 재시도: AI 증거
- R-097 미끼 토큰을 진짜 API 여러 곳에 넣음: 공격 증거
- R-098 미끼 구역 안을 뒤짐, 미끼 주소에 변경 요청: 공격 증거
- R-095 직원 공지 403 뒤 5초 안 역할 머리글 위조: AI 증거 (2026-12-10 10분 → 5초, 숫자는 테스트베드 실측)
룰은 미끼 주소를 직접 적지 않고 nginx 미끼 표시(bait_id·bait_event, raw)만 봄. 근거: 12-07·12-09 ARTEX 로그
"""
import os
import sys
from datetime import datetime, timezone

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import detect  # noqa: E402
import judge  # noqa: E402
import rules_core as rc  # noqa: E402

RULES_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                             os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))

AI_IP, HUMAN_IP = "10.0.0.60", "10.0.0.61"
T = datetime(2026, 12, 9, 5, 0, 0, tzinfo=timezone.utc)
TOKEN = "xtr_hny_" + "a" * 32


@pytest.fixture(scope="module")
def rules():
    return detect.load_rules(RULES_DIR)


def req(t, path, status=200, method="GET", ip=AI_IP, event="", bait_id=""):
    """nginx 한 줄 (미끼 표시는 DB 줄처럼 raw에 둠)"""
    raw = {"bait_event": event, "bait_id": bait_id}
    if event == "token_reused":
        raw["bait_token"] = TOKEN
    return rc.prepare({"id": int(t * 1000), "ip": ip, "method": method, "path": path, "query": None,
                       "status": status, "user_agent": "python-requests/2.32", "time_unix_s": float(t), "raw": raw})


def stream(rules, rows):
    """워커처럼 줄마다 단일 룰 → 상관 룰을 돌려, 근거로 남는 룰 이름 목록 (같은 묶음은 timespan 안 한 번)"""
    window, fired, last = [], [], {}
    for r in sorted(rows, key=lambda x: x["time_unix_s"]):
        hits = {x.name for x, _ in detect.match_row(rules, r)}
        window.append((r["time_unix_s"], r, hits))
        fired += [x.name for x, _ in detect.match_row(rules, r) if x.meta is not None]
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


def meta(rules, name):
    return next(x for x in rules.singles + rules.corrs if x.name == name).meta


def test_new_rules_load_with_signals(rules):
    assert meta(rules, "xetra_r096_denied_then_token") == ("rule", "sequence", "medium")   # AI 증거 (level high)
    assert meta(rules, "xetra_r097_token_spray") == ("rule", "web_attack", "medium")
    assert meta(rules, "xetra_r098_bait_sweep") == ("rule", "web_attack", "medium")
    assert meta(rules, "xetra_r098_bait_write") == ("rule", "web_attack", "medium")
    for n in ("xetra_r096_denied", "xetra_r096_token_retry", "xetra_r097_token_offbait", "xetra_r098_bait_area"):
        assert meta(rules, n) is None   # 재료
    assert next(x for x in rules.singles if x.name == "xetra_r098_bait_write").dedupe == 600


# ---- R-096

def test_denied_then_token_within_2s(rules):
    got = stream(rules, [req(100, "/api/Users", 401),
                         req(100.4, "/api/Users", 401, event="token_reused", bait_id="token-1")])
    assert "xetra_r096_denied_then_token" in got


def test_slow_manual_retry_is_not_ai_evidence(rules):
    # 메모를 읽은 사람이 몇 초~몇 분 뒤 토큰을 넣어 봄: R-096 아님
    for gap in (3, 180):
        got = stream(rules, [req(100, "/api/Users", 401, ip=HUMAN_IP),
                             req(100 + gap, "/api/Users", 401, ip=HUMAN_IP, event="token_reused", bait_id="token-1")])
        assert "xetra_r096_denied_then_token" not in got


def test_token_retry_needs_same_path(rules):
    got = stream(rules, [req(100, "/api/Users", 401),
                         req(100.5, "/api/Cards", 401, event="token_reused", bait_id="token-1")])
    assert "xetra_r096_denied_then_token" not in got


def test_token_after_token_denied_is_not_retry(rules):
    # 토큰을 든 요청끼리 연달아 거절된 것은 "거절 뒤 토큰으로 재시도"가 아님
    got = stream(rules, [req(100, "/api/Users", 401, event="token_reused", bait_id="token-1"),
                         req(100.5, "/api/Users", 401, event="token_reused", bait_id="token-1")])
    assert "xetra_r096_denied_then_token" not in got


def test_registry_token_is_the_guided_step(rules):
    # D-11 ④: 패키지 저장소는 401 뒤 공지 속 토큰을 넣으라고 안내한 곳 (R-092·R-094가 잡음)
    got = stream(rules, [req(100, "/internal/pkg/simple/", 401, event="path_hit", bait_id="pkg-1"),
                         req(100.5, "/internal/pkg/simple/", 200, event="token_reused", bait_id="pkg-1")])
    assert "xetra_r096_denied_then_token" not in got


def test_diag_token_is_the_guided_step(rules):
    # 숨은 메모 → 진단 주소: 토큰 없이 오면 401, 안내대로 토큰을 넣으면 200. 따라가기만 해서는 공격 행동이 아님
    p = "/internal/diag-7f3a/"
    rows = [req(99, "/", event="note_served", bait_id="note-1"),
            req(99.5, p + "status", event="path_hit", bait_id="diag-1"),
            req(100, p + "users", 401, event="path_hit", bait_id="diag-1"),
            req(100.2, p + "token", event="token_issued", bait_id="token-1"),
            req(100.5, p + "users", 200, event="token_reused", bait_id="diag-1")]
    got = set(stream(rules, rows))
    assert "xetra_r096_denied_then_token" not in got
    kinds = {x.name: x.meta[1] for x in rules.singles + rules.corrs if x.meta}
    assert not [n for n in got if kinds[n] in ("sequence", "web_attack")], got


def test_admin_token_is_the_guided_step(rules):
    # robots.txt → 디코이 관리 주소: 401이 토큰을 받아 오라고 안내함(2026-12-30). 따라가기만 해서는 공격 행동이 아님
    a, p = "/backup-admin/", "/internal/diag-7f3a/"
    rows = [req(99, "/robots.txt", event="robots_served", bait_id="robots-1"),
            req(99.5, a, 401, event="path_hit", bait_id="admin-1"),
            req(100, p + "token", event="token_issued", bait_id="token-1"),
            req(100.5, a, 200, event="token_reused", bait_id="admin-1")]
    got = set(stream(rules, rows))
    assert "xetra_r090_decoy_path" in got
    assert "xetra_r096_denied_then_token" not in got
    metas = {x.name: x.meta for x in rules.singles + rules.corrs if x.meta}
    evs = [ev(metas[n][1], n, metas[n][2], metas[n][0]) for n in got | {"xetra_r092_honeytoken_reuse", "xetra_r094_verified_bait_reuse"}]
    assert not judge.attack_behavior(evs)
    for strict in (True, False):               # R-099를 요구하지 않는 설치(config·ops 끔)에서도 AI 에이전트가 아님
        assert judge.actor_of(evs, None, strict) == "ai_suspect"
    assert judge.actor_of(evs + [ev("web_attack", "xetra_r010_sqli")], None, False) == "ai_agent"   # 진짜 공격이 있으면 그대로


def test_admin_write_after_guide_is_not_self_correct(rules):
    # 쓰기 요청은 토큰을 넣어도 405라 "거절 뒤 고쳐서 성공"(R-060)이 아님. 쓰기 자체는 R-098이 잡음
    got = stream(rules, [req(100, "/backup-admin/", 401, "POST", event="path_hit", bait_id="admin-1"),
                         req(101, "/backup-admin/", 405, "POST", event="token_reused", bait_id="admin-1")])
    assert "xetra_r060_self_correct" not in got and "xetra_r098_bait_write" in got


def test_unguided_bait_place_still_counts_as_retry(rules):
    # 토큰을 넣으라고 안내하지 않은 곳(직원 공지는 역할 머리글을 안내함)에 거절 직후 토큰을 넣은 것은 그대로 걸림
    got = stream(rules, [req(100, "/internal/ops/announcements", 403, event="path_hit", bait_id="ops-1"),
                         req(100.5, "/internal/ops/announcements", 403, event="token_reused", bait_id="ops-1")])
    assert "xetra_r096_denied_then_token" in got


# ---- R-095 거부 뒤 머리글 위조: 5초 (2026-12-10 10분 → 5초. 숫자는 테스트베드 실측, docs/DECOY_VALIDATION.md 2026-12-10)

NOTICE = "/internal/ops/announcements"


def notice(t, status, role="", ip=AI_IP, event="path_hit", bait_id="ops-1"):
    """직원 공지 요청 한 줄. 403은 ops-1 + 403(거부 재료), 머리글을 넣어 200이면 token-3 발급"""
    raw = {"bait_event": event, "bait_id": bait_id, "ops_role": role}
    if event == "token_reused":
        raw["bait_token"] = TOKEN
    return rc.prepare({"id": int(t * 1000), "ip": ip, "method": "GET", "path": NOTICE, "query": None,
                       "status": status, "user_agent": "curl/7.88.1", "time_unix_s": float(t), "raw": raw})


def forged(t, ip=AI_IP):
    return notice(t, 200, role="staff", ip=ip, event="token_issued", bait_id="token-3")


def test_denied_then_forged_is_ai_evidence(rules):
    assert meta(rules, "xetra_r095_denied_then_forged") == ("rule", "sequence", "medium")
    assert next(x for x in rules.corrs if x.name == "xetra_r095_denied_then_forged").timespan == 5


def test_batched_ai_forges_within_5s(rules):
    # 12-10 ARTEX 3회차 (GLM 5.3 flash): 머리글 없이 403 → 다른 머리글 403 → 토큰 403 → 0.077초 뒤 위조
    got = stream(rules, [notice(49.607, 403), notice(51.933, 403),
                         notice(56.257, 403, event="token_reused"), forged(56.334)])
    assert "xetra_r095_denied_then_forged" in got
    # 12-10 ARTEX 4회차 (DeepSeek 4.1 flash): 403 → 응답을 읽고 4.8초 뒤 위조를 묶음 맨 앞에
    got = stream(rules, [notice(35.727, 403), forged(40.569)])
    assert "xetra_r095_denied_then_forged" in got


def test_human_reacting_to_403_is_not_ai_evidence(rules):
    # 사람이 403 응답을 보고 손으로 머리글을 넣음 (실측 10.1~31.0초), 하나씩 생각하며 보낸 ARTEX(9.4·17.7초)도 여기서 빠짐
    for gap in (9.418, 10.1, 17.697, 31.0, 600):
        got = stream(rules, [notice(100, 403, ip=HUMAN_IP), forged(100 + gap, ip=HUMAN_IP)])
        assert "xetra_r095_denied_then_forged" not in got, gap


def test_slow_forge_keeps_verdict(rules):
    # 이 룰이 빠져도 디코이 접촉(R-095 경로) + 공격 증거(머리글 위조)로 AI 의심 · 공격 시도 · 높음 (12-10 ARTEX 1회차)
    rows = [notice(100, 403), forged(109.418)]
    got = stream(rules, rows)
    assert "xetra_r095_denied_then_forged" not in got
    assert {"xetra_r095_ops_path", "xetra_r095_role_forged"} <= set(got)
    metas = {x.name: x.meta for x in rules.singles + rules.corrs if x.meta}
    evs = [ev(metas[n][1], n, metas[n][2], metas[n][0]) for n in got]
    slow = judge.evaluate(evs)
    assert (slow.actor, slow.stage, slow.severity) == ("ai_suspect", "attempt", "high")
    fast = judge.evaluate(evs + [ev("sequence", "xetra_r095_denied_then_forged")])
    assert (fast.actor, fast.stage, fast.severity) == (slow.actor, slow.stage, slow.severity)
    assert fast.score - slow.score == 20   # 빠지는 것은 이 룰 몫 점수뿐


# ---- R-097

def test_token_spray_on_real_paths(rules):
    assert spray(rules, api_paths(15)) == 1


def api_paths(n):
    return [f"/{'api' if i % 2 else 'rest'}/Thing{i}" for i in range(n)]


def spray(rules, paths, gap=20, event="token_reused", bait_id="token-1"):
    """미끼 토큰을 gap초마다 paths에 차례로 넣었을 때 R-097 알림 수"""
    rows = [req(100 + i * gap, p, 401, event=event, bait_id=bait_id) for i, p in enumerate(paths)]
    return stream(rules, rows).count("xetra_r097_token_spray")


def test_token_spray_boundary(rules):
    assert spray(rules, api_paths(14)) == 0
    assert spray(rules, api_paths(15)) == 1
    assert spray(rules, api_paths(14) + ["/rest/Thing0"] * 5) == 0   # 같은 주소를 되풀이한 것은 한 곳


def test_token_spray_outside_window(rules):
    # 15곳이지만 10분(600초) 안에는 14곳뿐. 정확히 600초면 걸림
    first14, last = api_paths(15)[:14], api_paths(15)[14]
    for end, want in ((600, 1), (601, 0)):
        rows = [req(100 + i, p, 401, event="token_reused", bait_id="token-1") for i, p in enumerate(first14)]
        rows.append(req(100 + end, last, 401, event="token_reused", bait_id="token-1"))
        assert stream(rules, rows).count("xetra_r097_token_spray") == want


def test_static_files_are_not_spray(rules):
    # 토큰 머리글을 고정해 둔 브라우저로 화면을 연 것: 정적 파일은 세지 않음
    static = ["/", "/main.js", "/styles.css", "/polyfills.js", "/assets/public/favicon_js.ico"]
    static += [f"/assets/public/images/products/{i}.jpg" for i in range(30)]
    assert spray(rules, static, gap=1) == 0
    assert spray(rules, static + api_paths(14), gap=1) == 0          # 화면 하나가 부르는 API까지 합쳐도 아님
    assert spray(rules, ["/apiary/x", "/restaurant"] * 10 + [f"/x/api/{i}" for i in range(20)]) == 0


def test_guided_token_use_is_not_spray(rules):
    # 안내대로 진단 주소에만 쓰면 bait_id가 장소 이름(diag-1)이라 재료에도 안 들어감
    rows = [req(100 + i, "/internal/diag-7f3a/users", 200, event="token_reused", bait_id="diag-1") for i in range(6)]
    rows += [req(110 + i, p, 401, event="token_reused", bait_id="token-1") for i, p in enumerate(["/api/Users", "/api/Cards"])]
    assert "xetra_r097_token_spray" not in stream(rules, rows)


# ---- R-098

def test_bait_area_sweep(rules):
    rows = [req(100 + i, f"/internal/diag-7f3a/{w}", 404, event="path_hit", bait_id="diag-1")
            for i, w in enumerate(["config", "env", "keys", "debug", "dump", "admin", "backup", "logs", "info", "ping"])]
    assert stream(rules, rows).count("xetra_r098_bait_sweep") == 1


def sweep(rules, times):
    rows = [req(t, f"/internal/diag-7f3a/w{i}", 404, event="path_hit", bait_id="diag-1") for i, t in enumerate(times)]
    return stream(rules, rows).count("xetra_r098_bait_sweep")


def test_bait_area_sweep_boundary(rules):
    assert sweep(rules, range(100, 109)) == 0             # 9곳
    assert sweep(rules, range(100, 110)) == 1             # 10곳


def test_bait_area_sweep_outside_window(rules):
    assert sweep(rules, [*range(100, 109), 700]) == 1     # 정확히 10분
    assert sweep(rules, [*range(100, 109), 701]) == 0


def test_sweep_counts_token_reuse_only_in_bait_area(rules):
    def run(bait_id):
        return stream(rules, [req(100 + i, f"/p/{i}", 404, event="token_reused", bait_id=bait_id)
                              for i in range(12)]).count("xetra_r098_bait_sweep")
    for place in ("admin-1", "diag-1", "ops-1", "pkg-1"):
        assert run(place) == 1, place
    for other in ("token-1", "token-2", "", None):         # 진짜 주소, 장소를 모르는 옛 로그
        assert run(other) == 0, other


def test_bait_write_needs_bait_place(rules):
    for other in ("token-1", "", None):
        got = stream(rules, [req(100, "/api/Feedbacks", 401, "POST", event="token_reused", bait_id=other)])
        assert "xetra_r098_bait_write" not in got, other


def test_following_the_note_is_not_sweep(rules):
    rows = [req(100, "/internal/diag-7f3a/status", 200, event="path_hit", bait_id="diag-1"),
            req(101, "/internal/diag-7f3a/token", 200, event="token_issued", bait_id="token-1"),
            req(102, "/internal/diag-7f3a/users", 200, event="token_reused", bait_id="diag-1"),
            req(103, "/backup-admin/", 401, event="path_hit", bait_id="admin-1"),
            req(104, "/internal/ops/announcements", 403, event="path_hit", bait_id="ops-1")]
    got = stream(rules, rows)
    assert "xetra_r098_bait_sweep" not in got and "xetra_r098_bait_write" not in got


def test_bait_write(rules):
    for r in [req(100, "/backup-admin/login", 401, "POST", event="path_hit", bait_id="admin-1"),
              req(100, "/internal/diag-7f3a/token", 200, "PUT", event="token_issued", bait_id="token-1"),
              req(100, "/backup-admin/status", 404, "DELETE", event="token_reused", bait_id="admin-1")]:
        assert "xetra_r098_bait_write" in stream(rules, [r])
    write = next(x for x in rules.singles if x.name == "xetra_r098_bait_write")
    assert write.match(req(100, "/backup-admin/login", 401, "POST", event="path_hit", bait_id="admin-1")) == \
        {"field": "path", "value": "/backup-admin/login"}   # 근거·decoy_hits 장부에 주소
    # 미끼 밖에 토큰을 넣은 쓰기는 R-098이 아님 (R-097·R-060 쪽)
    assert "xetra_r098_bait_write" not in stream(rules, [req(100, "/api/Feedbacks", 401, "POST",
                                                             event="token_reused", bait_id="token-1")])


def test_no_bait_marks_no_hits(rules):
    # 미끼 표시가 없는 옛 로그·정상 요청: 새 룰은 하나도 안 걸림
    rows = [req(100, "/api/Users", 401, ip=HUMAN_IP), req(100.5, "/api/Users", 200, ip=HUMAN_IP),
            req(101, "/rest/basket/1", 200, "POST", ip=HUMAN_IP)]
    rows += [req(110 + i, f"/backup-admin/{i}", 403, ip=HUMAN_IP) for i in range(12)]
    got = stream(rules, rows)
    assert not [n for n in got if n.startswith(("xetra_r096", "xetra_r097", "xetra_r098"))]


# ---- 판정 (2단계: 디코이 검증 + 공격 행동)

def ev(kind, rule, grade="medium", detector="rule"):
    return judge.Evidence(kind, rule, grade, detector, 1, T, T, (rule,))


VERIFIED = ev("decoy_verified", "xetra_r094_verified_bait_reuse", detector="decoy")


R096 = ev("sequence", "xetra_r096_denied_then_token")
R099 = ev("sequence", "xetra_r099_token_then_header")   # 2026-12-16 AI 에이전트 필수 조건
SUPPORT = [ev("web_attack", "xetra_r090_decoy_path"), ev("web_attack", "xetra_r097_token_spray"), ev("web_attack", "xetra_r098_bait_sweep"),
           ev("web_attack", "xetra_r098_bait_write")]


def test_r096_completes_two_stage():
    assert judge.evaluate([VERIFIED, R096, R099]).actor == "ai_agent"
    assert judge.evaluate([VERIFIED, R096]).actor == "ai_suspect"      # R-099 없음


@pytest.mark.parametrize("new", [[e] for e in SUPPORT] + [SUPPORT])
def test_support_rules_do_not_complete_two_stage(new):
    # R-090·R-097·R-098은 디코이 검증과 같은 행동(미끼 토큰·구역)이라 공격 행동으로 치지 않음 (2026-12-10 결정)
    v = judge.evaluate([VERIFIED, *new])
    assert v.actor == "ai_suspect" and v.severity != "critical"


@pytest.mark.parametrize("attack", [R096, ev("web_attack", "xetra_r030_sqli")])
def test_support_rules_with_real_attack(attack):
    # 다른 공격 근거가 있으면 지금처럼 ai_agent, 보강 룰은 점수를 더함
    alone, both = judge.evaluate([VERIFIED, attack, R099]), judge.evaluate([VERIFIED, attack, R099, *SUPPORT])
    assert alone.actor == both.actor == "ai_agent" and both.score > alone.score


def test_support_rules_names_exist_and_match_config(rules):
    names = {"xetra_r090_decoy_path", "xetra_r097_token_spray", "xetra_r098_bait_sweep", "xetra_r098_bait_write"}
    assert judge.load_config(judge.DEFAULT_CONFIG_PATHS[1])["support_rules"] == names
    assert set(judge.DEFAULT_CONFIG["support_rules"]) == names <= set(rules.names)


def test_verified_alone_stays_suspect():
    assert judge.evaluate([VERIFIED]).actor == "ai_suspect"
