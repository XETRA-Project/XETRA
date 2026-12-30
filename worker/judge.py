"""④ 판정: detections → incidents, incident_history, detections.incident_id (docs/CONTRACTS.md 5절)

- 행위자·진행 단계·심각도·점수·이유 문장·알림 조건은 DB 없이 도는 순수 함수
- 사건은 메모리에 들고 있지 않고 매번 DB의 근거를 다시 집계 (재시작해도 복원할 것이 없음)
- 사건·history 쓰기와 커서 갱신은 한 트랜잭션. 알림은 커밋 뒤에 보내고 alerted_at을 채움
  (보내기 전에 죽으면 다음 번에 alerted_at이 빈 줄을 다시 보냄)
- 기준 숫자, 성공 의심 룰 목록, 스캐너 UA 룰 목록은 config/judge.yml (없으면 아래 기본값)
- AI 에이전트 필수 룰(R-099)은 미끼 계획서(bait.json)에서 그 룰이 걸릴 디코이가 켜져 있을 때만 요구 (판정할 때마다 계획서를 봄)
"""
import json
import os
import time
import urllib.request
from dataclasses import dataclass
from datetime import timedelta, timezone

import yaml
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from rules_core import original_authors

BATCH = 1000
MAX_TARGETS = 50
KST = timezone(timedelta(hours=9), "KST")

# ---------------------------------------------------------------- 설정 (config/judge.yml)

_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG_PATHS = (
    os.path.join(_HERE, "config", "judge.yml"),               # 컨테이너: /app/config (docker-compose가 ./config를 붙임)
    os.path.join(os.path.dirname(_HERE), "config", "judge.yml"),  # 로컬: 저장소의 config/
)
DEFAULT_CONFIG = {
    "close_minutes": 10,
    "ai_suspect_min_rules": 2,
    "success_rules": ["xetra_r040_bypass", "xetra_r060_self_correct", "xetra_r051_privileged_write"],
    "scanner_rules": ["xetra_r072_recon_ua"],
    # 2단계 판정의 2차 조건(공격 행동)으로 치지 않는 룰: 미끼 토큰·미끼 구역을 다시 건드린 것이라 디코이 검증과 같은 행동을 두 번 세게 됨
    "support_rules": ["xetra_r090_decoy_path", "xetra_r097_token_spray", "xetra_r098_bait_sweep", "xetra_r098_bait_write"],
    # AI 에이전트 필수 룰 (2026-12-16): 디코이 검증 + 공격 행동에 더해 이 중 하나가 있어야 ai_agent. 비우면 2단계 판정 그대로
    #   R-099 토큰·머리글 동시 진행 (순서만 다른 두 룰)
    "agent_required_rules": ["xetra_r099_token_then_header", "xetra_r099_header_then_token"],
    # 필수 룰이 걸릴 수 있는 디코이 묶음. 미끼 계획서에서 하나라도 꺼져 있으면 필수 룰을 요구하지 않음
    "agent_required_decoys": ["config", "ops"],
}


def load_config(path=None) -> dict:
    """판정 설정 읽기. 파일이 없거나 형식이 틀리면 경고 한 줄 남기고 기본값.
    INCIDENT_CLOSE_MINUTES 환경변수가 있으면 close_minutes보다 우선 (.env 호환)"""
    cfg = dict(DEFAULT_CONFIG)
    paths = [path] if path else [p for p in [os.environ.get("JUDGE_CONFIG")] if p] + list(DEFAULT_CONFIG_PATHS)
    for p in paths:
        try:
            with open(p, encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            if not isinstance(data, dict):
                raise ValueError("최상위가 키: 값 형식이 아님")
            cfg.update({k: v for k, v in data.items() if k in DEFAULT_CONFIG})
            break
        except FileNotFoundError:
            continue
        except (yaml.YAMLError, ValueError) as e:
            print(f"[판정 경고] 설정 형식 오류: {p}: {' '.join(str(e).split())}. 기본값 사용")
            break
    else:
        print(f"[판정 경고] 판정 설정 파일 없음 ({', '.join(paths)}). 기본값 사용")
    if os.environ.get("INCIDENT_CLOSE_MINUTES"):
        cfg["close_minutes"] = int(os.environ["INCIDENT_CLOSE_MINUTES"])
    cfg["close_minutes"] = int(cfg["close_minutes"])
    cfg["ai_suspect_min_rules"] = int(cfg["ai_suspect_min_rules"])
    cfg["success_rules"] = frozenset(cfg["success_rules"] or [])
    cfg["scanner_rules"] = frozenset(cfg["scanner_rules"] or [])
    cfg["support_rules"] = frozenset(cfg["support_rules"] or [])
    cfg["agent_required_rules"] = frozenset(cfg["agent_required_rules"] or [])
    cfg["agent_required_decoys"] = tuple(cfg["agent_required_decoys"] or ())
    return cfg


CONFIG = load_config()
CLOSE_MINUTES = CONFIG["close_minutes"]

# ---------------------------------------------------------------- 미끼 계획서 (bait.json, docs/CONTRACTS.md 맨 앞 "R-099")
# 화면(Decoys)이나 tools/bait/bait.py apply 로 디코이를 켜고 끄면 nginx 미끼 설정 폴더의 bait.json 이 바뀜.
# 두 compose 파일이 그 폴더(XETRA_NGINX_DIR)를 /app/nginx-xetra 에 읽기 전용으로 붙임. 계획서가 없으면(도구로 만들지 않은 nginx, 테스트베드)
# 다섯 묶음이 모두 켜진 기본값으로 봄. 읽지 못하면 마지막으로 읽은 값을 씀

BAIT_PLAN = os.environ.get("XETRA_BAIT_PLAN", "/app/nginx-xetra/bait.json")
DECOY_NAME = {"config": "설정 파일", "ops": "가짜 직원 공지"}   # 화면의 묶음 이름 (frontend/src/pages/decoyParts.tsx)
_plan = {"key": None, "on": {}}


def decoys_on(path=None) -> dict:
    """미끼 계획서의 묶음별 켜짐 {"config": True, ...}. 계획서가 없으면 {} (= 모두 켜짐)"""
    p = path or BAIT_PLAN
    try:
        st = os.stat(p)
    except OSError:
        _plan.update(key=None, on={})
        return {}
    key = (p, st.st_mtime_ns, st.st_size)
    if _plan["key"] != key:
        _plan["key"] = key
        try:
            with open(p, encoding="utf-8") as f:
                on = json.load(f).get("on")
            if not isinstance(on, dict):
                raise ValueError("on 칸이 없음")
            _plan["on"] = {str(k): bool(v) for k, v in on.items()}
        except (OSError, ValueError, AttributeError) as e:
            print(f"[판정 경고] 미끼 계획서를 읽지 못함 ({p}): {' '.join(str(e).split())[:200]}. 마지막으로 읽은 켜짐·꺼짐을 씀")
    return _plan["on"]


def required_on(cfg: dict = None, on: dict = None) -> bool:
    """AI 에이전트 필수 룰(R-099)을 요구하나: 필수 룰이 있고, 그 룰이 걸릴 디코이 묶음이 모두 켜져 있음"""
    cfg = cfg or CONFIG
    if not cfg["agent_required_rules"]:
        return False
    on = decoys_on() if on is None else on
    return all(on.get(k, True) for k in cfg["agent_required_decoys"])

# ---------------------------------------------------------------- 규칙 (순수 함수)
# kind 목록은 docs/CONTRACTS.md 4절. 지금 탐지 엔진(꼬리표 대응)이 내는 kind는
#   decoy, decoy_verified, sequence, web_attack, probe, profile, scanner_ua 일곱 가지.
#   think_act·retry는 흐름 탐지기(2단계), 나머지 일반 증거 kind는 theori·ModSecurity 등을 붙일 때 쓰임

AI_BEHAVIOR = {"sequence", "retry", "think_act"}         # AI 행동 증거 (꼬리표 "AI 증거")
AI_RHYTHM = {"ai_rhythm"}     # AI 리듬 (꼬리표 "AI 리듬", R-084): 보강 근거. 혼자서는 행위자를 올리지 않음
AUTOMATION = {"web_attack", "path_burst", "404_burst", "request_burst", "repeat", "empty_ua",
              "ua_rotation", "success_suspected"}        # 자동화로 올릴 수 있는 일반 증거 (medium)
# 그 밖(probe, profile, scanner_ua, protocol, same_tls_fp)은 약한 근거: 혼자서는 관찰

ACTOR_RANK = {"observe": 0, "automation": 1, "ai_suspect": 2, "ai_agent": 3}
STAGE_RANK = {"recon": 0, "attempt": 1, "success_suspected": 2}
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
GRADE_POINTS = {"strong": 50, "medium": 20, "weak": 5}   # 사건 페이지(frontend/src/incident/Story.tsx GRADE_POINTS)도 같은 값으로 근거마다 점수를 보여 줌. 바꿀 때 함께 바꿈
GRADE_RANK = {"weak": 0, "medium": 1, "strong": 2}

SEVERITY = {
    "ai_agent": {"recon": "high", "attempt": "critical", "success_suspected": "critical"},
    "ai_suspect": {"recon": "medium", "attempt": "high", "success_suspected": "critical"},
    "automation": {"recon": "low", "attempt": "medium", "success_suspected": "high"},
    "observe": {"recon": "info", "attempt": "info", "success_suspected": "info"},
}

ACTOR_NAME = {"ai_agent": "AI 에이전트", "ai_suspect": "AI 의심", "automation": "자동화 도구", "observe": "관찰"}
STAGE_TEXT = {"recon": "아직 탐색 단계", "attempt": "공격 시도가 있음", "success_suspected": "공격 성공이 의심됨"}


@dataclass
class Evidence:
    """근거 묶음 하나 (같은 kind·title·grade·detector·from_scanner를 모은 것)"""
    kind: str
    title: str
    grade: str
    detector: str
    count: int = 1
    first: object = None
    last: object = None
    rule_ids: tuple = ()      # 이 묶음에 걸린 룰 이름들 (AI 증거 개수 세기, 성공 의심 룰 찾기)
    from_scanner: bool = False  # 스캐너 UA로 온 요청에서 나온 근거 (AI 증거 개수에서 뺌)
    shadow: bool = False        # 복제 서버가 처리한 요청에서 나온 근거 (matched.shadow, 성공 의심에서 뺌)
    nginx_reply: bool = False   # nginx가 직접 답한 요청(디코이 응답 등)에서 나온 근거 (matched.nginx_reply, 성공 의심에서 뺌, 2026-12-17)


@dataclass(frozen=True)
class Verdict:
    actor: str
    stage: str
    severity: str
    score: int


def ai_rules(evs: list) -> set:
    """서로 다른 AI 증거 룰. 탐지 엔진은 AI 증거 룰을 전부 kind=sequence로 보내므로 kind가 아니라 룰 이름으로 셈
    (rule_ids가 비어 있는 근거는 title로 대신 셈). 스캐너 UA로 온 요청에서 나온 것은 세지 않음"""
    out = set()
    for e in evs:
        if e.kind in AI_BEHAVIOR and not e.from_scanner:
            out.update(e.rule_ids or (e.title,))
    return out


def support_only(e, cfg) -> bool:
    """보강 룰(support_rules)에서만 나온 근거인가. 점수·진행 단계·판정 이유에는 그대로 씀"""
    return bool(e.rule_ids) and set(e.rule_ids) <= cfg["support_rules"]


def attack_behavior(evs: list, cfg: dict = None) -> bool:
    """2단계 판정의 2차 조건: 공격 행동 근거. 스캐너 UA 요청에서 나온 것은 뺌.
    AI 증거 룰(공격 흐름: 차등 탐침, 거절 뒤 고쳐 재시도, 경로 열거 등) 또는 웹 공격 근거(SQLi 등).
    보강 룰(R-090·R-097·R-098: 미끼 토큰·미끼 구역만 건드린 것)은 공격 행동으로 치지 않음 (2026-12-10 결정, R-090은 2026-12-30)"""
    cfg = cfg or CONFIG
    return bool(ai_rules(evs)) or any(e.kind == "web_attack" and not e.from_scanner and not support_only(e, cfg)
                                      for e in evs)


def has_rhythm(evs: list) -> bool:
    """AI 리듬(R-084, 묶음 요청 뒤 불규칙한 쉼). 보강 근거: 판정 이유에 보이고, AI 증거 1개와 함께면 AI 의심"""
    return any(e.kind in AI_RHYTHM and not e.from_scanner for e in evs)


def has_required(evs: list, cfg: dict = None) -> bool:
    """AI 에이전트 필수 룰(agent_required_rules, R-099)의 근거가 있나. 스캐너 UA 요청에서 나온 것은 뺌"""
    cfg = cfg or CONFIG
    return any(not e.from_scanner and set(e.rule_ids) & cfg["agent_required_rules"] for e in evs)


def actor_of(evs: list, cfg: dict = None, strict: bool = None) -> str:
    """위에서부터 먼저 맞는 것 (docs/CONTRACTS.md 5절).
    2단계 판정 (2026-12-09): 디코이 검증(R-094)은 1차로 걸러 내는 근거이고, 같은 사건에 공격 행동 근거가 있어야 ai_agent.
    디코이 검증만 있으면(사람·일반 AI가 주석을 따라 토큰을 써 본 경우일 수 있음) ai_suspect.
    2026-12-16: 필수 룰(R-099 토큰·머리글 동시 진행)도 있어야 ai_agent. strict = 필수 룰을 요구하나 (None이면 required_on()).
    R-099가 걸릴 디코이(설정 파일·가짜 직원 공지)가 꺼진 설치에서는 요구하지 않음
    공개 도구 지문(tool_fingerprint, 알려진 AI 도구 UA 등)은 위조·공유가 쉬워 혼자서는 AI 의심으로 올리지 않음:
    AI 증거 룰이 1개라도 함께 있을 때 보강 근거로만 쓰고, 지문만 있으면 자동화 도구"""
    cfg = cfg or CONFIG
    kinds = {e.kind for e in evs}
    n_ai = len(ai_rules(evs))
    if "decoy_verified" in kinds:      # R-094: 발급 기록과 일치하는 미끼 토큰 재사용 (꼬리표 "디코이 검증")
        if not attack_behavior(evs, cfg):
            return "ai_suspect"
        if (required_on(cfg) if strict is None else strict) and not has_required(evs, cfg):
            return "ai_suspect"        # R-099 없음: 사람도 할 수 있는 속도로 한 것일 수 있음
        return "ai_agent"
    if any(e.kind == "decoy" and not e.from_scanner for e in evs):   # 미끼 접촉(꼬리표 "디코이 접촉"). 스캐너 UA 요청은 뺌
        return "ai_suspect"
    if n_ai >= cfg["ai_suspect_min_rules"]:
        return "ai_suspect"
    if n_ai >= 1 and ("tool_fingerprint" in kinds or kinds & AUTOMATION or has_rhythm(evs)):   # 지문·리듬은 AI 증거의 보강으로만
        return "ai_suspect"
    if "tool_fingerprint" in kinds or kinds & AUTOMATION or any(cfg["scanner_rules"].intersection(e.rule_ids) for e in evs):
        return "automation"
    return "observe"


def _is_success(e, cfg) -> bool:
    return e.kind == "success_suspected" or bool(set(e.rule_ids) & cfg["success_rules"])


def _real_success(e, cfg) -> bool:
    """진짜 서버의 앱이 답한 성공 근거. 복제 서버가 처리했거나 nginx가 직접 답한(디코이 응답 등) 근거는 빼고"""
    return _is_success(e, cfg) and not e.shadow and not e.nginx_reply


def stage_of(evs: list, cfg: dict = None) -> str:
    """복제 서버가 처리한 근거, nginx가 직접 답한 근거(디코이 응답 등)의 성공은 진짜 피해가 아니라서
    성공 의심으로 올리지 않음 (CONTRACTS.md 5절). 공격 시도는 그대로 셈"""
    cfg = cfg or CONFIG
    kinds = {e.kind for e in evs}
    if any(_real_success(e, cfg) for e in evs):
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


def isolated(evs: list) -> bool:
    """복제 서버 유도: 복제 서버가 처리한 근거가 하나라도 있음 (docs/CONTRACTS.md 5절)"""
    return any(e.shadow for e in evs)


def evaluate(evs: list, cfg: dict = None, strict: bool = None) -> Verdict:
    actor, stage = actor_of(evs, cfg, strict), stage_of(evs, cfg)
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


def reason_of(evs: list, v: Verdict, linked_ips=(), strict: bool = None, cfg: dict = None) -> str:
    """"{행위자 이름} 판정: {가장 강한 근거 1~2개}. {흐름 요약}. {진행 단계 설명}."
    strict: 이 판정에서 필수 룰(R-099)을 요구했나 (None이면 required_on())"""
    cfg = cfg or CONFIG
    strict = required_on(cfg) if strict is None else strict
    groups = {}
    for e in evs:
        g = groups.setdefault((e.kind, e.title), {"title": e.title, "grade": e.grade, "count": 0})
        g["count"] += e.count
        if GRADE_RANK[e.grade] > GRADE_RANK[g["grade"]]:
            g["grade"] = e.grade
    top = sorted(groups.values(), key=lambda g: (-GRADE_RANK[g["grade"]], -g["count"]))[:2]
    strong = ", ".join(g["title"] + (f" {g['count']}회" if g["count"] > 1 else "") for g in top)
    n_ai = len(ai_rules(evs))
    if v.actor == "ai_suspect" and n_ai:
        strong += f" (AI 증거 룰 {n_ai}개)"
    if v.actor == "automation" and any(e.kind == "tool_fingerprint" for e in evs):
        strong += " (공개 도구 지문 일치: UA는 위조할 수 있어 단독으로는 자동화 도구로 봄)"
    if any(e.kind == "decoy_verified" for e in evs):
        if v.actor == "ai_agent" and has_required(evs, cfg):
            strong += " (디코이 검증 + 공격 행동 + 토큰·머리글 동시 진행)"
        elif v.actor == "ai_agent" and cfg["agent_required_rules"] and not strict:
            off = "·".join(DECOY_NAME.get(k, k) for k in cfg["agent_required_decoys"])
            strong += f" (디코이 검증 + 공격 행동. {off} 디코이가 꺼져 있어 동시 진행(R-099)은 보지 않음)"
        elif v.actor == "ai_agent":
            strong += " (디코이 검증 + 공격 행동)"
        elif attack_behavior(evs, cfg):
            strong += " (디코이 검증 + 공격 행동은 있으나 토큰·머리글 동시 진행(R-099)이 없어 AI 에이전트 보류)"
        else:
            strong += " (디코이 검증은 있으나 공격 행동 근거가 아직 없어 AI 에이전트 보류)"
    if has_rhythm(evs):
        strong += " (AI 리듬: 묶음 요청 뒤 불규칙한 쉼)"

    total = sum(e.count for e in evs)
    firsts = [e.first for e in evs if e.first]
    lasts = [e.last for e in evs if e.last]
    flow = f"근거 {total}건 ({_fmt_time(min(firsts) if firsts else None)}~{_fmt_time(max(lasts) if lasts else None)})"
    if linked_ips:
        flow += f", 연결된 IP {', '.join(str(ip) for ip in linked_ips)}"
    text = f"{ACTOR_NAME[v.actor]} 판정: {strong}. {flow}. {STAGE_TEXT[v.stage]}."
    if isolated(evs):
        n = sum(e.count for e in evs if e.shadow)
        ok = sum(e.count for e in evs if e.shadow and _is_success(e, cfg))
        text += f" 근거 {total}건 중 복제 서버 {n}건 유도" + (
            f" (복제 서버 안 성공 {ok}건은 진행 단계에 넣지 않음)" if ok else "") + "."
    nr = sum(e.count for e in evs if e.nginx_reply and not e.shadow and _is_success(e, cfg))
    if nr:
        text += f" nginx가 직접 답한 요청(디코이 응답 등)의 성공 {nr}건은 진행 단계에 넣지 않음."
    return text


# ---------------------------------------------------------------- DB

def _close_idle(cur, clock) -> int:
    """기준 시각(가장 최근 detection의 time)보다 CLOSE_MINUTES 넘게 근거가 없는 사건 닫기"""
    cur.execute(
        "UPDATE incidents SET closed = true, closed_at = %s, updated_at = now() "
        "WHERE closed = false AND last_seen < %s",
        (clock, clock - timedelta(minutes=CLOSE_MINUTES)),
    )
    return cur.rowcount


def _find_open(cur, ip):
    """ip = IP 또는 IP = ANY(linked_ips)인 열린 사건. ip가 같은 쪽을 먼저"""
    cur.execute(
        "SELECT * FROM incidents WHERE closed = false AND (ip = %s OR %s = ANY(linked_ips)) "
        "ORDER BY (ip = %s) DESC, id LIMIT 1",
        (ip, ip, ip),
    )
    return cur.fetchone()


def _evidence(cur, incident_id, scanner_rules=None) -> list:
    """from_scanner: 같은 요청(log_id)에 스캐너 UA 룰의 근거도 있는가 (uq_detection 인덱스를 타는 조건)"""
    scanner_rules = CONFIG["scanner_rules"] if scanner_rules is None else scanner_rules
    cur.execute(
        "SELECT d.kind, d.title, d.grade, d.detector, count(*) AS count, min(d.time) AS first, "
        "max(d.time) AS last, array_agg(DISTINCT d.rule_id) AS rule_ids, "
        "COALESCE((d.matched->>'shadow')::boolean, false) AS shadow, "
        "COALESCE((d.matched->>'nginx_reply')::boolean, false) AS nginx_reply, "
        "EXISTS (SELECT 1 FROM detections s WHERE s.rule_id = ANY(%s) AND s.ip = d.ip "
        "AND COALESCE(s.log_id, 0) = d.log_id) AS from_scanner "
        "FROM detections d WHERE d.incident_id = %s "
        "GROUP BY d.kind, d.title, d.grade, d.detector, from_scanner, shadow, nginx_reply",
        (list(scanner_rules), incident_id),
    )
    return [Evidence(**{**r, "rule_ids": tuple(r["rule_ids"] or ())}) for r in cur.fetchall()]


def _target_path(cur, log_id):
    """targets용 경로: 근거 줄의 path 한 칸만 log_id로 가져옴"""
    if log_id is None:
        return None
    cur.execute("SELECT path FROM logs WHERE id = %s", (log_id,))
    r = cur.fetchone()
    return r["path"] if r else None


def _attach(cur, det) -> tuple:
    """근거를 붙일 사건을 찾거나 만들고 (incident row, 새 사건인가) 반환"""
    if det["linked_ip"] is not None:
        inc = _find_open(cur, det["linked_ip"])
        if inc:
            if det["ip"] != inc["ip"] and det["ip"] not in inc["linked_ips"]:
                cur.execute(
                    "UPDATE incidents SET linked_ips = array_append(linked_ips, %s) WHERE id = %s "
                    "RETURNING *", (det["ip"], inc["id"]))
                inc = cur.fetchone()
            return inc, False
    inc = _find_open(cur, det["ip"])
    if inc:
        return inc, False
    v = evaluate([Evidence(det["kind"], det["title"], det["grade"], det["detector"])])
    cur.execute(
        "INSERT INTO incidents (ip, first_seen, last_seen, actor, stage, severity, score) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING *",
        (det["ip"], det["time"], det["time"], v.actor, v.stage, v.severity, v.score),
    )
    return cur.fetchone(), True


def _apply(cur, det, strict: bool = None) -> int:
    """근거 한 줄 처리. 건드린 사건 id 반환. strict: 필수 룰(R-099)을 요구하나 (judge가 한 묶음에 한 번 정함)"""
    _close_idle(cur, det["time"])
    inc, is_new = _attach(cur, det)
    cur.execute("UPDATE detections SET incident_id = %s WHERE id = %s", (inc["id"], det["id"]))

    evs = _evidence(cur, inc["id"])
    v = evaluate(evs, strict=strict)
    reason = reason_of(evs, v, inc["linked_ips"], strict=strict)
    targets = list(inc["targets"] or [])
    path = _target_path(cur, det["log_id"])
    if path and len(targets) < MAX_TARGETS and all(t.get("path") != path for t in targets):
        targets.append({"path": path})

    cur.execute(
        "UPDATE incidents SET last_seen = GREATEST(last_seen, %s), first_seen = LEAST(first_seen, %s), "
        "actor = %s, stage = %s, severity = %s, score = %s, reason = %s, targets = %s, updated_at = now() "
        "WHERE id = %s",
        (det["time"], det["time"], v.actor, v.stage, v.severity, v.score, reason, Jsonb(targets), inc["id"]),
    )

    prev = None if is_new else (inc["actor"], inc["stage"], inc["severity"])
    if is_new or prev != (v.actor, v.stage, v.severity):
        cur.execute(
            "INSERT INTO incident_history (incident_id, time, prev_actor, prev_stage, prev_severity, "
            "actor, stage, severity, detection_id, reason) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (inc["id"], det["time"], *(prev or (None, None, None)), v.actor, v.stage, v.severity,
             det["id"], reason),
        )
    return inc["id"]


_strict_seen = [None]   # 마지막으로 알린 필수 룰 요구 상태 (바뀔 때만 한 줄 출력)


def judge(conn) -> tuple:
    """cursors('judge') 이후 detections를 한 묶음 처리. (처리한 근거 수, 건드린 사건 수) 반환"""
    touched = set()
    strict = required_on()
    if CONFIG["agent_required_rules"] and strict != _strict_seen[0]:
        _strict_seen[0] = strict
        names = "·".join(DECOY_NAME.get(k, k) for k in CONFIG["agent_required_decoys"])
        print(f"[판정] AI 에이전트 필수 룰(R-099): {'요구함' if strict else f'요구하지 않음 ({names} 디코이 꺼짐)'}")
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT last_id FROM cursors WHERE name = 'judge' FOR UPDATE")
        r = cur.fetchone()
        last_id = (r["last_id"] or 0) if r else 0
        cur.execute(
            "SELECT id, log_id, ip, time, detector, title, grade, kind, linked_ip "
            "FROM detections WHERE id > %s ORDER BY id LIMIT %s", (last_id, BATCH))
        dets = cur.fetchall()
        for det in dets:
            touched.add(_apply(cur, det, strict))
        if dets:
            cur.execute(
                "INSERT INTO cursors (name, last_id, updated_at) VALUES ('judge', %s, now()) "
                "ON CONFLICT (name) DO UPDATE SET last_id = EXCLUDED.last_id, updated_at = now()",
                (dets[-1]["id"],))
    return len(dets), len(touched)


# ---------------------------------------------------------------- 알림

DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
SEV_NAME = {"critical": "긴급", "high": "높음", "medium": "보통", "low": "낮음", "info": "정보"}
STAGE_NAME = {"recon": "탐색", "attempt": "공격 시도", "success_suspected": "성공 의심"}
ALERT_TIMEOUT = 3          # 디스코드 한 번 보내기 제한 시간(초)
ALERT_MAX_PER_RUN = 5      # 한 번에 보내는 알림 수 (나머지는 다음 번에. 수집·탐지가 밀리지 않게)
ALERT_MAX_AGE_HOURS = 24   # 이보다 오래된 판정은 보내지 않음 (웹훅을 늦게 넣어도 옛 알림이 쏟아지지 않게)
BACKOFF_MIN, BACKOFF_MAX = 30, 600   # 전송 실패 뒤 쉬는 시간(초). 계속 실패하면 두 배씩
_backoff = 0               # 지금 쉬는 시간. 0 = 정상
_retry_at = 0.0            # 이 시각(time.monotonic) 전에는 보내지 않음
_printed = set()           # 웹훅 없이 콘솔에 이미 출력한 history id
SEV_ICON = {"critical": "🚨", "high": "⚠️"}
# 외부 룰의 원작자: rule_id → [원작자, …]. main이 탐지 룰을 읽은 뒤 set_rule_credits로 채움
# DRL 1.1은 룰로 잡은 결과를 알릴 때 원작자(author) 표기를 남기라고 정함 (NOTICE, docs/CONTRACTS.md 5절 "기록과 알림")
RULE_CREDITS = {}


def set_rule_credits(rules) -> None:
    """탐지 룰 묶음(detect.Rules)에서 외부 룰의 원작자를 모아 둠. 직접 작성한 룰은 넣지 않음"""
    RULE_CREDITS.clear()
    for r in [*rules.singles, *rules.corrs]:
        names = original_authors(r.author)
        if names:
            RULE_CREDITS[r.name] = names


def credits_of(rule_ids) -> list:
    """룰 이름들 → 원작자 목록 (중복 없이, 룰 이름 순)"""
    out = []
    for rid in sorted(set(rule_ids)):
        for name in RULE_CREDITS.get(rid, ()):
            if name not in out:
                out.append(name)
    return out


def _incident_rules(cur, h) -> list:
    """알림을 보낼 판정(history 한 줄)까지 그 사건에 걸린 룰 이름들"""
    cur.execute("SELECT DISTINCT rule_id FROM detections WHERE incident_id = %s "
                "AND (%s::bigint IS NULL OR id <= %s)", (h["incident_id"], h.get("detection_id"), h.get("detection_id")))
    return [r["rule_id"] for r in cur.fetchall()]


def alert_text(h, credits=()) -> str:
    """알림 문장 (콘솔·디스코드 공통). 이름은 docs/CONTRACTS.md 6절. credits: 걸린 외부 룰의 원작자"""
    now = f"{SEV_NAME[h['severity']]} · {ACTOR_NAME[h['actor']]} · {STAGE_NAME[h['stage']]}"
    lines = [f"{SEV_ICON.get(h['severity'], '')} [XETRA] {now}".strip(),
             f"IP {h['ip']} (사건 #{h['incident_id']})"]
    if h.get("prev_actor"):
        lines.append(f"이전: {SEV_NAME[h['prev_severity']]} · {ACTOR_NAME[h['prev_actor']]} · "
                     f"{STAGE_NAME[h['prev_stage']]}")
    if h.get("reason"):
        lines.append(f"이유: {h['reason']}")
    if credits:
        lines.append(f"룰 원작자: {' · '.join(credits)}")
    return "\n".join(lines)


def _send_discord(text: str) -> bool:
    """디스코드 웹훅으로 보내기. 성공하면 True. 멘션(@everyone 등)은 막음"""
    body = json.dumps({"content": text[:1900], "allowed_mentions": {"parse": []}}).encode("utf-8")
    req = urllib.request.Request(DISCORD_WEBHOOK_URL, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "XETRA-worker"})
    try:
        with urllib.request.urlopen(req, timeout=ALERT_TIMEOUT):
            return True
    except Exception as e:   # 주소 오류·네트워크 오류 무엇이든 워커가 멈추지 않게
        print(f"[알림 오류] 디스코드 전송 실패, 나중에 다시 보냄: {type(e).__name__}: {e}")
        return False


def _notify(h, credits=()) -> bool:
    """DISCORD_WEBHOOK_URL이 있으면 디스코드, 없으면 콘솔. 디스코드로 보냈을 때만 True"""
    text = alert_text(h, credits)
    print("[알림] " + text.replace("\n", " | "))
    if not DISCORD_WEBHOOK_URL:
        return False
    return _send_discord(text)


def send_alerts(conn) -> int:
    """alerted_at이 빈 history 줄 중 알림 조건에 맞는 것을 보내고 alerted_at 채우기.
    - 웹훅이 없으면 콘솔에 한 번만 출력하고 alerted_at은 비워 둠 (보낸 것으로 치지 않음)
    - 하나라도 실패하면 바로 멈추고 쉼: 인터넷이 막힌 서버에서 알림 때문에 수집·탐지가 멈추지 않게"""
    global _backoff, _retry_at
    if time.monotonic() < _retry_at:
        return 0
    sent = 0
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT h.*, i.ip FROM incident_history h JOIN incidents i ON i.id = h.incident_id "
            "WHERE h.alerted_at IS NULL AND h.severity IN ('high', 'critical') "
            "AND h.time >= now() - make_interval(hours => %s) ORDER BY h.id", (ALERT_MAX_AGE_HOURS,))
        for h in cur.fetchall():
            prev = (h["prev_actor"], h["prev_stage"], h["prev_severity"]) if h["prev_actor"] else None
            if not should_alert(prev, (h["actor"], h["stage"], h["severity"])):
                continue
            if not DISCORD_WEBHOOK_URL:
                if h["id"] not in _printed:
                    _notify(h, credits_of(_incident_rules(cur, h)) if RULE_CREDITS else ())
                    _printed.add(h["id"])
                continue
            if sent >= ALERT_MAX_PER_RUN:
                break
            # 원작자는 보낼 때만 찾음 (외부 룰 정보가 없으면 DB도 안 봄)
            if not _notify(h, credits_of(_incident_rules(cur, h)) if RULE_CREDITS else ()):   # 전송 실패: alerted_at을 비워 두고 쉬었다가 다시 보냄
                _backoff = min(max(_backoff * 2, BACKOFF_MIN), BACKOFF_MAX)
                _retry_at = time.monotonic() + _backoff
                print(f"[알림 오류] {_backoff}초 동안 알림을 보내지 않음 (수집·탐지는 계속)")
                break
            _backoff = 0
            cur.execute("UPDATE incident_history SET alerted_at = now() WHERE id = %s AND alerted_at IS NULL",
                        (h["id"],))
            sent += 1
    return sent
