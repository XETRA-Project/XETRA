import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from judge import Evidence, evaluate, reason_of, score_of, should_alert  # noqa: E402

T = datetime(2026, 11, 25, 5, 0, 0, tzinfo=timezone.utc)  # 14:00:00 KST


def ev(kind, grade="medium", title=None, detector="rule", count=1):
    return Evidence(kind, title or kind, grade, detector, count, T, T)


def verdict(*evs):
    v = evaluate(list(evs))
    return v.actor, v.stage, v.severity


# ---- 행위자·단계·심각도

def test_decoy_only():
    assert verdict(ev("decoy", "strong", detector="decoy")) == ("ai_agent", "recon", "high")


def test_scanner_only():
    assert verdict(ev("scanner_ua", "weak")) == ("automation", "recon", "low")


def test_think_act_plus_burst_is_ai_suspect():
    assert verdict(ev("think_act"), ev("404_burst"))[0] == "ai_suspect"


def test_two_ai_behaviors_is_ai_suspect():
    assert verdict(ev("think_act"), ev("retry"))[0] == "ai_suspect"


def test_observe_only_kinds():
    assert verdict(ev("think_act")) == ("observe", "recon", "info")
    assert verdict(ev("profile", "weak")) == ("observe", "recon", "info")
    assert verdict(ev("same_tls_fp", "weak"))[0] == "observe"
    assert verdict(ev("profile", "weak", title="a"), ev("profile", "weak", title="b"))[0] == "observe"


def test_success_suspected_only_is_automation():
    assert verdict(ev("success_suspected")) == ("automation", "success_suspected", "high")


def test_stage_and_severity():
    assert verdict(ev("scanner_ua", "weak"), ev("web_attack")) == ("automation", "attempt", "medium")
    assert verdict(ev("decoy", "strong"), ev("web_attack")) == ("ai_agent", "attempt", "critical")
    assert verdict(ev("think_act"), ev("web_attack")) == ("ai_suspect", "attempt", "high")


# ---- 점수

def test_score_counts_same_kind_title_once():
    assert score_of([ev("scanner_ua", "weak", count=2), ev("scanner_ua", "weak", detector="modsec")]) == 5 + 10
    assert score_of([ev("decoy", "strong"), ev("tool_fingerprint", "strong"), ev("web_attack")]) == 100


# ---- 알림

def test_alert_new_incident():
    assert should_alert(None, ("ai_agent", "recon", "high"))
    assert not should_alert(None, ("automation", "recon", "low"))


def test_alert_existing_incident():
    # high 첫 진입
    assert should_alert(("automation", "recon", "low"), ("ai_agent", "recon", "high"))
    # high 유지, 순위 그대로 (점수만 바뀜 등)
    assert not should_alert(("ai_agent", "recon", "high"), ("ai_agent", "recon", "high"))
    # high에서 단계 상승
    assert should_alert(("ai_agent", "recon", "high"), ("ai_agent", "attempt", "critical"))
    assert should_alert(("automation", "success_suspected", "high"),
                        ("ai_suspect", "success_suspected", "critical"))
    # high 미만으로의 변화는 알림 없음
    assert not should_alert(("automation", "recon", "low"), ("automation", "attempt", "medium"))


# ---- 이유 문장

def test_reason_sentence():
    evs = [ev("decoy", "strong", title="디코이 경로 접근", detector="decoy", count=2),
           ev("scanner_ua", "weak", title="스캐너 UA")]
    text = reason_of(evs, evaluate(evs), ["10.0.0.21"])
    assert text == ("AI 에이전트 판정: 디코이 경로 접근 2회, 스캐너 UA. "
                    "근거 3건 (14:00:00~14:00:00), 연결된 IP 10.0.0.21. 아직 탐색 단계.")
