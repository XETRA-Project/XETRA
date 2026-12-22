import dataclasses
import os
import sys

import pytest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import judge  # noqa: E402
from judge import Evidence, alert_text, evaluate, load_config, reason_of, score_of, should_alert  # noqa: E402

T = datetime(2026, 11, 25, 5, 0, 0, tzinfo=timezone.utc)  # 14:00:00 KST
CONFIG_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                           "config", "judge.yml")


def ev(kind, grade="medium", title=None, detector="rule", count=1, rule=None):
    """근거 묶음 하나. rule을 주면 rule_ids에 넣음 (지금 탐지 엔진은 룰 이름을 항상 남김)"""
    return Evidence(kind, title or kind, grade, detector, count, T, T, (rule,) if rule else ())


def verdict(*evs):
    v = evaluate(list(evs))
    return v.actor, v.stage, v.severity


# ---- 지금 탐지 엔진이 내는 근거로 만든 상황 (kind/grade는 worker/rules_core.py SIGNAL_MAP 그대로)

AI_2FA = ev("sequence", title="로그인 직후 바로 2FA 코드 제출", rule="xetra_r062_login_then_2fa")
AI_AUTH = ev("sequence", title="2FA·비밀번호 재설정 반복", rule="xetra_r052_auth_burst")
AI_FIX = ev("sequence", title="거절 후 고쳐서 재시도 성공", rule="xetra_r060_self_correct")
SQLI = ev("web_attack", title="SQL 인젝션", rule="xetra_r030_sqli")
BYPASS = ev("web_attack", title="인증 우회", rule="xetra_r040_bypass")
APIDOC = ev("probe", "weak", title="API 문서 요청", rule="xetra_r020_apidoc")
AUTO_UA = ev("scanner_ua", "weak", title="자동화 UA", rule="xetra_r072_automation_ua")
RECON_UA = ev("scanner_ua", "weak", title="정찰 UA", rule="xetra_r072_recon_ua")
TOOL_MIX = ev("scanner_ua", "weak", title="도구 섞어 쓰기", rule="xetra_r080_tool_mix")
ERR_BURST = ev("profile", "weak", title="실패 반복", rule="xetra_r081_error_burst")
DECOY = ev("decoy", "weak", title="미끼 경로 따라옴", detector="decoy", rule="xetra_r091_bait_path")
VERIFIED = ev("decoy_verified", title="발급 기록과 일치하는 미끼 토큰 재사용", detector="decoy",
              rule="xetra_r094_verified_bait_reuse")
RHYTHM = ev("ai_rhythm", title="묶음 요청 뒤 불규칙한 쉼", rule="xetra_r084_think_rhythm")
# R-099 토큰·머리글 동시 진행 (2026-12-16): AI 에이전트의 필수 조건 (config/judge.yml agent_required_rules)
R099 = ev("sequence", title="토큰 재사용과 역할 머리글 위조를 1초 안에 같이 보냄", rule="xetra_r099_token_then_header")


def test_artex_auth_flow_only_is_ai_suspect():
    # 예전 규칙에서는 kind가 sequence 한 종류뿐이라 관찰로 떨어지던 경우
    assert verdict(AI_2FA, AI_AUTH) == ("ai_suspect", "recon", "medium")


def test_artex_general():
    assert verdict(AI_2FA, SQLI, AUTO_UA) == ("ai_suspect", "attempt", "high")


def test_artex_self_correct_success():
    assert verdict(AI_FIX, SQLI) == ("ai_suspect", "success_suspected", "critical")


def test_scanner():
    assert verdict(SQLI, APIDOC, RECON_UA) == ("automation", "attempt", "medium")


def scanned(rule, title):
    """스캐너 UA로 온 요청에서 나온 AI 증거"""
    return Evidence("sequence", title, "medium", "rule", 30, T, T, (rule,), from_scanner=True)


BASELINE = scanned("xetra_r061_baseline_probe", "일부러 없는 값 요청 (기준값 탐침)")


def test_scanner_requests_do_not_count_as_ai_evidence():
    assert verdict(BASELINE, RECON_UA, ERR_BURST) == ("automation", "recon", "low")
    assert verdict(BASELINE, scanned("xetra_r060_self_correct", "고쳐서 성공"), RECON_UA)[0] == "automation"


def test_ai_evidence_from_other_requests_survives_scanner_use():
    # 같은 IP에서 스캐너를 돌려도 다른 요청의 AI 증거는 그대로 셈
    assert verdict(BASELINE, AI_2FA, AI_AUTH, RECON_UA)[0] == "ai_suspect"
    assert verdict(AI_2FA, SQLI, RECON_UA)[0] == "ai_suspect"
    assert verdict(BASELINE, DECOY, RECON_UA)[0] == "ai_suspect"
    # 스캐너 UA 요청에서 나온 미끼 접촉은 AI 근거로 보지 않음
    scanned_decoy = Evidence("decoy", "미끼 경로 따라옴", "weak", "decoy", 1, T, T,
                             ("xetra_r091_bait_path",), from_scanner=True)
    assert verdict(BASELINE, scanned_decoy, RECON_UA)[0] == "automation"


def test_scanner_request_still_counts_for_stage():
    assert verdict(scanned("xetra_r060_self_correct", "고쳐서 성공"), RECON_UA)[1] == "success_suspected"


def test_normal_browser_weak_only_is_observe():
    # 검증표: r081_error_burst 브라우저 2건, r080_tool_mix 브라우저 4건. 약한 근거만으로는 자동화로 안 올림
    assert verdict(ERR_BURST, TOOL_MIX) == ("observe", "recon", "info")


def test_decoy_contact_is_ai_suspect():
    # 디코이 접촉(R-091~093)은 사람·크롤러도 닿을 수 있어 AI 의심까지
    assert verdict(DECOY) == ("ai_suspect", "recon", "medium")
    assert verdict(DECOY, SQLI) == ("ai_suspect", "attempt", "high")


FINGERPRINT = ev("tool_fingerprint", "strong", title="ARTEX 도구 UA", rule="web_artex_core_user_agent")


def test_tool_fingerprint_alone_is_automation():
    # 공개 도구 지문(UA)은 위조·공유가 쉬워 혼자서는 자동화 도구까지 (2026-12-08)
    assert verdict(FINGERPRINT) == ("automation", "recon", "low")
    assert verdict(FINGERPRINT, SQLI) == ("automation", "attempt", "medium")
    evs = [FINGERPRINT]
    assert "공개 도구 지문 일치" in reason_of(evs, evaluate(evs))


def test_tool_fingerprint_corroborates_ai_evidence():
    # 지문 + AI 증거 룰 1개 → AI 의심, 지문 + 디코이 접촉 → AI 의심,
    # 지문 + 디코이 검증 → AI 의심 (지문은 공격 행동이 아니라서 2차 조건을 채우지 못함, 2026-12-09)
    assert verdict(FINGERPRINT, AI_2FA) == ("ai_suspect", "recon", "medium")
    assert verdict(FINGERPRINT, DECOY)[0] == "ai_suspect"
    assert verdict(FINGERPRINT, VERIFIED)[0] == "ai_suspect"
    assert verdict(AI_2FA) == ("observe", "recon", "info")   # AI 증거 1개만은 그대로 관찰


def test_decoy_verified_alone_is_ai_suspect():
    # 2단계 판정 1차: 디코이 검증(R-094)만으로는 AI 의심 (사람·일반 AI가 주석을 따라 토큰을 써 본 경우일 수 있음)
    assert verdict(VERIFIED) == ("ai_suspect", "recon", "medium")
    assert verdict(VERIFIED, DECOY) == ("ai_suspect", "recon", "medium")
    assert verdict(VERIFIED, APIDOC, ERR_BURST) == ("ai_suspect", "recon", "medium")   # 약한 근거는 공격 행동 아님


def test_decoy_verified_with_attack_behavior_is_ai_agent():
    # 2단계 판정 2차: 같은 사건에 공격 행동 근거(AI 증거 룰 또는 웹 공격)와 R-099가 있으면 AI 에이전트
    assert verdict(VERIFIED, SQLI, R099) == ("ai_agent", "attempt", "critical")
    assert verdict(VERIFIED, AI_2FA, R099) == ("ai_agent", "recon", "high")
    assert verdict(VERIFIED, DECOY, AI_FIX, R099) == ("ai_agent", "success_suspected", "critical")


def test_attack_without_r099_stays_ai_suspect():
    # 2026-12-16: 디코이 검증 + 공격 행동만으로는 AI 의심 (토큰을 손으로 써 본 뒤 공격을 한 번 해 본 사람도 채움)
    assert verdict(VERIFIED, SQLI) == ("ai_suspect", "attempt", "high")       # 높음: 알림은 나감
    assert verdict(VERIFIED, AI_2FA) == ("ai_suspect", "recon", "medium")
    assert verdict(VERIFIED, DECOY, AI_FIX) == ("ai_suspect", "success_suspected", "critical")
    assert verdict(R099, SQLI)[0] == "ai_suspect"      # R-099만으로는 AI 에이전트가 아님 (디코이 검증이 있어야 함)


def test_r099_from_scanner_request_does_not_count():
    scanned = Evidence("sequence", R099.title, "medium", "rule", 1, T, T, R099.rule_ids, from_scanner=True)
    assert verdict(VERIFIED, SQLI, scanned)[0] == "ai_suspect"


def test_r099_either_order_counts():
    other = ev("sequence", title=R099.title, rule="xetra_r099_header_then_token")
    assert verdict(VERIFIED, SQLI, other)[0] == "ai_agent"


def write_plan(tmp_path, monkeypatch, **on):
    """미끼 계획서 bait.json 을 쓰고 판정이 읽게 함. 주지 않은 묶음은 켜짐"""
    p = tmp_path / "bait.json"
    full = {"robots": True, "note": True, "config": True, "ops": True, "skeleton": True, **on}
    p.write_text(__import__("json").dumps({"version": 1, "on": full, "names": {}}), encoding="utf-8")
    monkeypatch.setattr(judge, "BAIT_PLAN", str(p))
    return p


@pytest.mark.parametrize("off", [{"ops": False}, {"config": False, "ops": False}])
def test_r099_not_required_when_its_decoys_are_off(tmp_path, monkeypatch, off):
    # R-099는 설정 파일·가짜 직원 공지 디코이가 켜져 있어야 걸림. 꺼진 설치에서는 2단계 판정 그대로
    write_plan(tmp_path, monkeypatch, **off)
    assert judge.required_on() is False
    assert verdict(VERIFIED, SQLI) == ("ai_agent", "attempt", "critical")
    text = reason_of([VERIFIED, SQLI], evaluate([VERIFIED, SQLI]))
    assert "설정 파일·가짜 직원 공지 디코이가 꺼져 있어 동시 진행(R-099)은 보지 않음" in text


def test_r099_required_when_plan_has_decoys_on_or_no_plan(tmp_path, monkeypatch):
    assert judge.required_on() is True                       # 계획서 없음 (테스트베드처럼 도구로 만들지 않은 nginx)
    write_plan(tmp_path, monkeypatch, robots=False, note=False, skeleton=False)
    assert judge.required_on() is True                       # 다른 묶음은 상관없음
    assert verdict(VERIFIED, SQLI)[0] == "ai_suspect"


def test_plan_change_is_seen_without_restart(tmp_path, monkeypatch):
    p = write_plan(tmp_path, monkeypatch)
    assert judge.required_on() is True
    p.write_text('{"version": 1, "on": {"config": true, "ops": false}, "names": {"x": "longer"}}', encoding="utf-8")
    assert judge.required_on() is False


def test_broken_plan_keeps_last_state(tmp_path, monkeypatch, capsys):
    p = write_plan(tmp_path, monkeypatch, ops=False)
    assert judge.required_on() is False
    p.write_text('{"version": 1, "on": ', encoding="utf-8")   # 쓰다 만 파일
    assert judge.required_on() is False
    assert "미끼 계획서를 읽지 못함" in capsys.readouterr().out


def test_empty_required_rules_is_two_stage(tmp_path):
    p = tmp_path / "judge.yml"
    p.write_text("agent_required_rules: []\n", encoding="utf-8")
    cfg = load_config(str(p))
    assert evaluate([VERIFIED, SQLI], cfg).actor == "ai_agent"
    assert reason_of([VERIFIED, SQLI], evaluate([VERIFIED, SQLI], cfg), cfg=cfg).count("(디코이 검증 + 공격 행동)") == 1


def test_scanner_requests_do_not_complete_two_stage():
    # 스캐너 UA 요청에서 나온 AI 증거·웹 공격은 2차 조건에 넣지 않음
    scanned_sqli = Evidence("web_attack", "SQL 인젝션", "medium", "rule", 5, T, T,
                            ("xetra_r030_sqli",), from_scanner=True)
    assert verdict(VERIFIED, BASELINE, scanned_sqli)[0] == "ai_suspect"


def test_rhythm_is_corroboration_only():
    # AI 리듬(R-084)은 보강: 혼자서는 관찰, 디코이 검증의 2차 조건도 아님, AI 증거 1개와 함께면 AI 의심
    assert verdict(RHYTHM) == ("observe", "recon", "info")
    assert verdict(VERIFIED, RHYTHM)[0] == "ai_suspect"
    assert verdict(AI_2FA, RHYTHM) == ("ai_suspect", "recon", "medium")
    assert verdict(VERIFIED, RHYTHM, AI_2FA, R099)[0] == "ai_agent"


def test_reason_explains_two_stage():
    only = [VERIFIED]
    assert "공격 행동 근거가 아직 없어 AI 에이전트 보류" in reason_of(only, evaluate(only))
    both = [VERIFIED, SQLI, RHYTHM]
    text = reason_of(both, evaluate(both))
    assert "토큰·머리글 동시 진행(R-099)이 없어 AI 에이전트 보류" in text and "AI 리듬" in text
    agent = [VERIFIED, SQLI, R099]
    assert "(디코이 검증 + 공격 행동 + 토큰·머리글 동시 진행)" in reason_of(agent, evaluate(agent))


def test_bypass_is_success_suspected():
    assert verdict(BYPASS) == ("automation", "success_suspected", "high")


def test_same_ai_rule_twice_is_one_rule():
    # 같은 AI 증거 룰이 여러 번 걸려도 1개로 셈
    again = ev("sequence", title="로그인 직후 바로 2FA 코드 제출", detector="modsec", rule="xetra_r062_login_then_2fa")
    assert verdict(AI_2FA, again)[0] == "observe"


def test_one_ai_rule_with_weak_only_is_observe():
    assert verdict(AI_2FA, AUTO_UA)[0] == "observe"


def test_ai_rules_counted_by_rule_ids_in_one_group():
    # DB 묶음은 (kind, title, grade, detector)라 한 묶음에 룰이 여러 개 들어올 수 있음
    group = Evidence("sequence", "AI 증거", "medium", "rule", 3, T, T,
                     ("xetra_r062_login_then_2fa", "xetra_r052_auth_burst"))
    assert verdict(group)[0] == "ai_suspect"


# ---- 2단계(흐름 탐지기)·다른 엔진 kind도 그대로 받음

def test_flow_and_other_engine_kinds():
    assert verdict(ev("think_act", rule="flow_think"), ev("404_burst"))[0] == "ai_suspect"
    assert verdict(ev("think_act", rule="flow_think"), ev("retry", rule="flow_retry"))[0] == "ai_suspect"
    assert verdict(ev("think_act", rule="flow_think")) == ("observe", "recon", "info")
    assert verdict(ev("tool_fingerprint", "strong"))[0] == "automation"
    assert verdict(ev("success_suspected")) == ("automation", "success_suspected", "high")
    assert verdict(ev("same_tls_fp", "weak"))[0] == "observe"


# ---- 설정 파일

def test_config_file_matches_defaults():
    cfg = load_config(CONFIG_FILE)
    assert cfg["close_minutes"] == 10
    assert cfg["ai_suspect_min_rules"] == 2
    assert "xetra_r040_bypass" in cfg["success_rules"]


def test_config_changes_rule(tmp_path):
    p = tmp_path / "judge.yml"
    p.write_text("ai_suspect_min_rules: 3\nsuccess_rules: []\n", encoding="utf-8")
    cfg = load_config(str(p))
    assert evaluate([AI_2FA, AI_AUTH], cfg).actor == "observe"
    assert evaluate([BYPASS], cfg).stage == "attempt"


def test_config_missing_or_broken_uses_defaults(tmp_path, monkeypatch):
    monkeypatch.delenv("INCIDENT_CLOSE_MINUTES", raising=False)
    assert load_config(str(tmp_path / "없음.yml"))["ai_suspect_min_rules"] == 2
    p = tmp_path / "broken.yml"
    p.write_text("- 목록\n", encoding="utf-8")
    assert load_config(str(p))["close_minutes"] == 10


def test_env_close_minutes_wins(monkeypatch):
    monkeypatch.setenv("INCIDENT_CLOSE_MINUTES", "3")
    assert load_config(CONFIG_FILE)["close_minutes"] == 3


# ---- 점수

def test_score_counts_same_kind_title_once():
    assert score_of([ev("scanner_ua", "weak", count=2), ev("scanner_ua", "weak", detector="modsec")]) == 5 + 10
    assert score_of([ev("decoy", "strong"), ev("tool_fingerprint", "strong"), ev("web_attack")]) == 100


# ---- 알림

def test_alert_new_incident():
    assert should_alert(None, ("ai_agent", "recon", "high"))
    assert not should_alert(None, ("automation", "recon", "low"))


def test_alert_existing_incident():
    assert should_alert(("automation", "recon", "low"), ("ai_agent", "recon", "high"))
    assert not should_alert(("ai_agent", "recon", "high"), ("ai_agent", "recon", "high"))
    assert should_alert(("ai_agent", "recon", "high"), ("ai_agent", "attempt", "critical"))
    assert should_alert(("automation", "success_suspected", "high"),
                        ("ai_suspect", "success_suspected", "critical"))
    assert not should_alert(("automation", "recon", "low"), ("automation", "attempt", "medium"))


def test_alert_text():
    h = {"incident_id": 12, "ip": "203.0.113.45", "actor": "ai_agent", "stage": "success_suspected",
         "severity": "critical", "prev_actor": "ai_suspect", "prev_stage": "attempt", "prev_severity": "high",
         "reason": "AI 에이전트 판정: 미끼 경로 따라옴."}
    assert alert_text(h) == ("🚨 [XETRA] 긴급 · AI 에이전트 · 성공 의심\n"
                             "IP 203.0.113.45 (사건 #12)\n"
                             "이전: 높음 · AI 의심 · 공격 시도\n"
                             "이유: AI 에이전트 판정: 미끼 경로 따라옴.")


def test_alert_text_credits():
    """외부 룰이 걸린 사건은 알림 끝에 원작자 한 줄 (DRL 1.1, NOTICE)"""
    h = {"incident_id": 3, "ip": "10.0.0.20", "actor": "ai_suspect", "stage": "attempt", "severity": "high",
         "prev_actor": None, "reason": "x"}
    assert alert_text(h, ["malwaremustdie.org - @unixfreaxjp", "Elastic"]).endswith(
        "\n이유: x\n룰 원작자: malwaremustdie.org - @unixfreaxjp · Elastic")
    assert "룰 원작자" not in alert_text(h, [])


def test_notify_without_webhook_prints(monkeypatch, capsys):
    monkeypatch.setattr(judge, "DISCORD_WEBHOOK_URL", "")
    h = {"incident_id": 1, "ip": "10.0.0.20", "actor": "ai_agent", "stage": "recon", "severity": "high",
         "prev_actor": None, "reason": "x"}
    assert judge._notify(h) is False   # 보낸 것으로 치지 않음 (alerted_at을 비워 둠)
    assert "[알림] ⚠️ [XETRA] 높음 · AI 에이전트 · 탐색" in capsys.readouterr().out


def test_notify_discord_failure_returns_false(monkeypatch):
    monkeypatch.setattr(judge, "DISCORD_WEBHOOK_URL", "http://127.0.0.1:9/없는주소")
    h = {"incident_id": 1, "ip": "10.0.0.20", "actor": "ai_agent", "stage": "recon", "severity": "high",
         "prev_actor": None, "reason": "x"}
    assert judge._notify(h) is False


class AlertConn:
    """send_alerts용 가짜 연결: 조회는 rows, UPDATE는 done에 모음"""
    def __init__(self, n):
        self.rows = [{"id": i, "incident_id": i, "ip": "10.0.0.20", "actor": "ai_agent", "stage": "recon",
                      "severity": "high", "prev_actor": None, "reason": "x"} for i in range(1, n + 1)]
        self.done, self.queries = [], 0

    def cursor(self, **_):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, sql, params):
        if sql.startswith("UPDATE"):
            self.done.append(params[0])
        else:
            self.queries += 1

    def fetchall(self):
        return [r for r in self.rows if r["id"] not in self.done]


def alerts(monkeypatch, url, send=None):
    """알림 상태를 처음으로 돌리고, 조작할 수 있는 시계(clock[0])와 전송 기록(calls)을 줌"""
    clock, calls = [1000.0], []

    def fake(text):
        calls.append(text)
        return send()
    monkeypatch.setattr(judge, "DISCORD_WEBHOOK_URL", url)
    monkeypatch.setattr(judge, "_send_discord", fake)
    monkeypatch.setattr(judge.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(judge, "_backoff", 0)
    monkeypatch.setattr(judge, "_retry_at", 0.0)
    monkeypatch.setattr(judge, "_printed", set())
    return clock, calls


def test_no_webhook_prints_once_and_stays_unsent(monkeypatch, capsys):
    _, calls = alerts(monkeypatch, "")
    conn = AlertConn(2)
    assert judge.send_alerts(conn) == judge.send_alerts(conn) == 0
    assert conn.done == [] and calls == []
    assert capsys.readouterr().out.count("[알림] ") == 2     # 매초 되풀이하지 않음
    monkeypatch.setattr(judge, "DISCORD_WEBHOOK_URL", "http://x")   # 나중에 웹훅을 넣으면 보냄
    monkeypatch.setattr(judge, "_send_discord", lambda text: True)
    assert judge.send_alerts(conn) == 2
    assert conn.done == [1, 2]


def test_blocked_network_tries_once_then_backs_off(monkeypatch):
    ok = [False]
    clock, calls = alerts(monkeypatch, "http://x", lambda: ok[0])
    conn = AlertConn(3)
    judge.send_alerts(conn)
    assert len(calls) == 1                      # 하나 실패하면 나머지는 시도하지 않음
    clock[0] += judge.BACKOFF_MIN - 1
    judge.send_alerts(conn)
    assert len(calls) == 1 and conn.queries == 1    # 쉬는 동안은 DB도 안 봄
    clock[0] += 1
    judge.send_alerts(conn)
    assert len(calls) == 2 and judge._backoff == judge.BACKOFF_MIN * 2
    for _ in range(10):
        clock[0] += judge.BACKOFF_MAX
        judge.send_alerts(conn)
    assert judge._backoff == judge.BACKOFF_MAX
    ok[0] = True                                # 연결이 풀리면 밀린 것을 보냄
    clock[0] += judge.BACKOFF_MAX
    assert judge.send_alerts(conn) == 3
    assert conn.done == [1, 2, 3] and judge._backoff == 0


class CreditConn(AlertConn):
    """사건에 걸린 룰 조회(SELECT DISTINCT rule_id)에 rule_ids를 돌려주는 가짜 연결"""
    def __init__(self, n, rule_ids):
        super().__init__(n)
        self.rule_ids, self.last, self.rule_queries = rule_ids, "", []

    def execute(self, sql, params):
        self.last = sql
        if "DISTINCT rule_id" in sql:
            self.rule_queries.append(params)
        else:
            super().execute(sql, params)

    def fetchall(self):
        if "DISTINCT rule_id" in self.last:
            return [{"rule_id": r} for r in self.rule_ids]
        return super().fetchall()


def test_alert_names_original_authors(monkeypatch):
    _, calls = alerts(monkeypatch, "http://x", lambda: True)
    monkeypatch.setattr(judge, "RULE_CREDITS", {"xetra_r020_apidoc": ["malwaremustdie.org - @unixfreaxjp"]})
    conn = CreditConn(1, ["xetra_r020_apidoc", "xetra_r096_denied"])
    conn.rows[0]["detection_id"] = 77
    assert judge.send_alerts(conn) == 1
    assert calls[0].endswith("\n룰 원작자: malwaremustdie.org - @unixfreaxjp")
    assert conn.rule_queries == [(1, 77, 77)]     # 그 판정까지의 근거만


def test_alert_skips_rule_lookup_without_credits(monkeypatch):
    _, calls = alerts(monkeypatch, "http://x", lambda: True)
    monkeypatch.setattr(judge, "RULE_CREDITS", {})
    conn = CreditConn(1, ["xetra_r020_apidoc"])
    assert judge.send_alerts(conn) == 1
    assert conn.rule_queries == [] and "룰 원작자" not in calls[0]


def test_alerts_per_run_are_limited(monkeypatch):
    alerts(monkeypatch, "http://x", lambda: True)
    conn = AlertConn(judge.ALERT_MAX_PER_RUN + 2)
    assert judge.send_alerts(conn) == judge.ALERT_MAX_PER_RUN
    assert judge.send_alerts(conn) == 2


# ---- 이유 문장

def test_reason_sentence():
    evs = [ev("decoy", "strong", title="디코이 경로 접근", detector="decoy", count=2),
           ev("scanner_ua", "weak", title="스캐너 UA")]
    text = reason_of(evs, evaluate(evs), ["10.0.0.21"])
    assert text == ("AI 의심 판정: 디코이 경로 접근 2회, 스캐너 UA. "
                    "근거 3건 (14:00:00~14:00:00), 연결된 IP 10.0.0.21. 아직 탐색 단계.")


def test_reason_sentence_ai_suspect_counts_rules():
    evs = [AI_2FA, AI_AUTH]
    assert reason_of(evs, evaluate(evs)).startswith(
        "AI 의심 판정: 로그인 직후 바로 2FA 코드 제출, 2FA·비밀번호 재설정 반복 (AI 증거 룰 2개). ")


# ---- 복제 서버가 처리한 근거 (docs/CONTRACTS.md 4·5절, 2026-12-09)

def shadowed(e):
    return Evidence(e.kind, e.title, e.grade, e.detector, e.count, e.first, e.last, e.rule_ids, e.from_scanner, True)


def test_success_in_replica_is_not_success_suspected():
    """가짜 열쇠로 복제 서버에서 우회 성공: 진짜 피해가 아니므로 성공 의심으로 올리지 않음. 시도는 셈"""
    assert verdict(VERIFIED, R099, shadowed(BYPASS)) == ("ai_agent", "attempt", "critical")
    assert verdict(VERIFIED, R099, shadowed(AI_FIX)) == ("ai_agent", "recon", "high")


def test_success_on_real_server_still_counts():
    assert verdict(VERIFIED, R099, shadowed(BYPASS), BYPASS) == ("ai_agent", "success_suspected", "critical")


def test_isolated_and_reason():
    evs = [VERIFIED, shadowed(BYPASS), shadowed(SQLI)]
    assert judge.isolated(evs)
    assert not judge.isolated([VERIFIED, BYPASS])
    text = reason_of(evs, evaluate(evs))
    assert text.endswith(" 근거 3건 중 복제 서버 2건 유도 (복제 서버 안 성공 1건은 진행 단계에 넣지 않음).")
    only_attack = [VERIFIED, shadowed(SQLI)]
    assert reason_of(only_attack, evaluate(only_attack)).endswith(" 근거 2건 중 복제 서버 1건 유도.")
    assert "복제 서버" not in reason_of([VERIFIED, BYPASS], evaluate([VERIFIED, BYPASS]))


# ---- nginx가 직접 답한 근거 (docs/CONTRACTS.md 4·5절, 2026-12-17)

def nginx_replied(e):
    return dataclasses.replace(e, nginx_reply=True)


def test_success_on_decoy_response_is_not_success_suspected():
    """12-17 ARTEX: 미끼 주소를 비튼 요청에 미끼가 준 200이 R-040 성공으로 잡힘. 앱에 닿지 않았으니 성공 의심 아님"""
    assert verdict(VERIFIED, R099, nginx_replied(BYPASS)) == ("ai_agent", "attempt", "critical")
    assert verdict(VERIFIED, R099, nginx_replied(AI_FIX)) == ("ai_agent", "recon", "high")
    assert verdict(VERIFIED, R099, nginx_replied(BYPASS), BYPASS) == ("ai_agent", "success_suspected", "critical")


def test_decoy_response_success_reason():
    evs = [VERIFIED, R099, nginx_replied(BYPASS), shadowed(AI_FIX)]
    text = reason_of(evs, evaluate(evs))
    assert text.endswith(" 근거 4건 중 복제 서버 1건 유도 (복제 서버 안 성공 1건은 진행 단계에 넣지 않음)."
                         " nginx가 직접 답한 요청(디코이 응답 등)의 성공 1건은 진행 단계에 넣지 않음.")
    plain = [VERIFIED, R099, BYPASS]
    assert "nginx가 직접 답한" not in reason_of(plain, evaluate(plain))
