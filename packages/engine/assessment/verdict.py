"""사건의 행위자, 단계, 심각도와 알림 조건을 계산한다."""
from datetime import timedelta, timezone

from packages.contracts.verdict import Evidence, Verdict

KST = timezone(timedelta(hours=9), "KST")

DECISIVE = {"decoy", "tool_fingerprint"}
AI_BEHAVIOR = {"think_act", "retry", "sequence"}
OBSERVE_ONLY = {"profile", "think_act", "retry", "sequence", "same_tls_fp"}

ACTOR_RANK = {"observe": 0, "automation": 1, "ai_suspect": 2, "ai_agent": 3}
STAGE_RANK = {"recon": 0, "attempt": 1, "success_suspected": 2}
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
GRADE_POINTS = {"strong": 50, "medium": 20, "weak": 5}
GRADE_RANK = {"weak": 0, "medium": 1, "strong": 2}

SEVERITY = {
    "ai_agent": {"recon": "high", "attempt": "critical", "success_suspected": "critical"},
    "ai_suspect": {"recon": "medium", "attempt": "high", "success_suspected": "critical"},
    "automation": {"recon": "low", "attempt": "medium", "success_suspected": "high"},
    "observe": {"recon": "info", "attempt": "info", "success_suspected": "info"},
}

ACTOR_NAME = {"ai_agent": "AI 에이전트", "ai_suspect": "AI 의심", "automation": "자동화 도구", "observe": "관찰"}
STAGE_TEXT = {"recon": "아직 탐색 단계", "attempt": "공격 시도가 있음", "success_suspected": "공격 성공이 의심됨"}


def actor_of(kinds: set) -> str:
    if kinds & DECISIVE:
        return "ai_agent"
    if kinds & AI_BEHAVIOR and len(kinds) >= 2:   # AI 행동 증거 + 그것과 다른 kind 1개 이상
        return "ai_suspect"
    if len(kinds) == 1 and kinds <= OBSERVE_ONLY:
        return "observe"
    return "automation"


def stage_of(kinds: set) -> str:
    if "success_suspected" in kinds:
        return "success_suspected"
    if "web_attack" in kinds:
        return "attempt"
    return "recon"


def score_of(evs: list) -> int:
    """서로 다른 (kind + title)마다 가장 높은 grade 점수 하나. 엔진 2종 이상이면 +10. 최대 100"""
    best = {}
    for e in evs:
        key = (e.kind, e.title)
        best[key] = max(best.get(key, 0), GRADE_POINTS[e.grade])
    score = sum(best.values()) + (10 if len({e.detector for e in evs}) >= 2 else 0)
    return min(score, 100)


def evaluate(evs: list) -> Verdict:
    kinds = {e.kind for e in evs}
    actor, stage = actor_of(kinds), stage_of(kinds)
    return Verdict(actor, stage, SEVERITY[actor][stage], score_of(evs))


def should_alert(prev, new) -> bool:
    """prev: 이전 (actor, stage, severity) 또는 None(새 사건). new: 새 (actor, stage, severity)"""
    actor, stage, sev = new
    if SEV_RANK[sev] < SEV_RANK["high"]:
        return False
    if prev is None or prev[2] is None:
        return True
    p_actor, p_stage, p_sev = prev
    if SEV_RANK[p_sev] < SEV_RANK["high"]:
        return True
    return ACTOR_RANK[actor] > ACTOR_RANK[p_actor] or STAGE_RANK[stage] > STAGE_RANK[p_stage]


def _fmt_time(t):
    return t.astimezone(KST).strftime("%H:%M:%S") if t else "?"


def reason_of(evs: list, v: Verdict, linked_ips=()) -> str:
    """"{행위자 이름} 판정: {가장 강한 근거 1~2개}. {흐름 요약}. {진행 단계 설명}." """
    groups = {}
    for e in evs:
        g = groups.setdefault((e.kind, e.title), {"title": e.title, "grade": e.grade, "count": 0})
        g["count"] += e.count
        if GRADE_RANK[e.grade] > GRADE_RANK[g["grade"]]:
            g["grade"] = e.grade
    top = sorted(groups.values(), key=lambda g: (-GRADE_RANK[g["grade"]], -g["count"]))[:2]
    strong = ", ".join(g["title"] + (f" {g['count']}회" if g["count"] > 1 else "") for g in top)

    total = sum(e.count for e in evs)
    firsts = [e.first for e in evs if e.first]
    lasts = [e.last for e in evs if e.last]
    flow = f"근거 {total}건 ({_fmt_time(min(firsts) if firsts else None)}~{_fmt_time(max(lasts) if lasts else None)})"
    if linked_ips:
        flow += f", 연결된 IP {', '.join(str(ip) for ip in linked_ips)}"
    return f"{ACTOR_NAME[v.actor]} 판정: {strong}. {flow}. {STAGE_TEXT[v.stage]}."
