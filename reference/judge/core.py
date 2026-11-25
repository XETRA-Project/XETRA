"""
XETRA 판정 엔진 핵심 로직 v1 (DB와 분리된 순수 로직)

입력: 탐지 기록(detections) 목록  →  출력: 사건(incidents) 목록
- 같은 IP의 탐지를 하나의 사건으로 묶음 (마지막 탐지 후 N분간 새 탐지가 없으면 종료)
- 근거 등급(강/중/약)과 종류(kind)로 3단계 판정, 점수 계산
- 단계가 오르면 알림 대상으로 표시 (2주차 디스코드 알림에서 사용)

DB 저장은 runner.py에서 이 모듈을 불러서 처리한다.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import yaml

LEVEL_NAME = {1: "AI 공격 탐지", 2: "AI 공격 가능성 높음", 3: "이상 행위"}
GRADE_ORDER = {"strong": 0, "medium": 1, "weak": 2}
GRADE_KO = {"strong": "강한", "medium": "중간", "weak": "약한"}


def load_config(path: str | None = None) -> dict:
    path = path or os.path.join(os.path.dirname(__file__), "judge.yaml")
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


@dataclass
class Detection:
    id: int
    time: datetime
    c_ip: str
    source: str
    rule_id: str
    rule_title: str
    grade: str
    kind: str
    cs_host: str | None = None
    matched_field: str | None = None
    matched_value: str | None = None
    log_ref: int | None = None   # 테스트 도구용: 원본 로그 행 번호


@dataclass
class Incident:
    c_ip: str
    first_seen: datetime
    last_seen: datetime
    id: int | None = None
    level: int = 3
    score: int = 0
    closed: bool = False
    closed_at: datetime | None = None
    detections: list[Detection] = field(default_factory=list)
    testbeds: set[str] = field(default_factory=set)
    history: list[tuple[int, int, datetime]] = field(default_factory=list)  # (level, score, 시간)
    alert_needed: bool = False   # 새로 1·2단계가 되었거나 단계가 올라감
    summary: str = ""
    reason: str = ""

    # 같은 흔적(kind + title)끼리 묶은 근거
    def evidence_groups(self) -> dict[tuple[str, str, str], list[Detection]]:
        groups: dict[tuple[str, str, str], list[Detection]] = {}
        for d in self.detections:
            groups.setdefault((d.grade, d.kind, d.rule_title), []).append(d)
        return groups

    @property
    def sources(self) -> list[str]:
        return sorted({d.source for d in self.detections})


def _engines(dets: list[Detection], cfg: dict) -> set[str]:
    return {cfg["engines"].get(d.source, d.source) for d in dets}


def judge(inc: Incident, cfg: dict) -> None:
    """사건의 단계, 점수, 요약, 판정 이유를 다시 계산"""
    lv, sc = cfg["levels"], cfg["score"]
    groups = inc.evidence_groups()
    strong = [k for k in groups if k[0] == "strong"]
    medium = [k for k in groups if k[0] == "medium"]
    weak = [k for k in groups if k[0] == "weak"]
    medium_kinds = {k[1] for k in medium}
    medium_engines = _engines([d for k in medium for d in groups[k]], cfg)
    all_engines = _engines(inc.detections, cfg) - {"decoy"}

    if len(strong) >= lv["level1_min_strong"]:
        level = 1
    elif len(medium_kinds) >= lv["level2_min_medium_kinds"] or \
            (medium and len(medium_engines - {"decoy"}) >= lv["level2_min_medium_engines"]):
        level = 2
    else:
        level = 3

    score = len(strong) * sc["strong"] + len(medium) * sc["medium"] + len(weak) * sc["weak"]
    bonus = sc["multi_engine_bonus"] if len(all_engines) >= 2 else 0
    score = min(sc["max"], score + bonus)

    # 요약: 가장 센 근거 1~2개
    ordered = sorted(groups, key=lambda k: (GRADE_ORDER[k[0]], min(d.time for d in groups[k])))
    inc.summary = " + ".join(k[2] for k in ordered[:2])

    # 판정 이유 문장
    if level == 1:
        why = f"강한 근거({strong[0][2]})가 있어 1단계로 판정했습니다."
    elif level == 2:
        names = ", ".join(sorted({k[2] for k in medium}))
        why = f"서로 다른 중간 근거({names})가 함께 확인되어 2단계로 판정했습니다."
    else:
        why = "AI 공격 기준에 해당하는 근거가 부족해 3단계(담당자 확인 필요)로 판정했습니다."
    if bonus:
        eng_ko = {"sigma": "Sigma", "modsec": "ModSecurity", "suricata": "Suricata"}
        names = ", ".join(eng_ko.get(e, e) for e in sorted(all_engines))
        why += f" 근거가 {names} {len(all_engines)}곳에서 확인되어 +{bonus}점이 더해졌습니다."
    inc.reason = why

    # 단계/점수 변화 기록, 알림 대상 표시
    prev_level = inc.history[-1][0] if inc.history else None
    if prev_level is None or level != prev_level or score != inc.score:
        inc.history.append((level, score, inc.last_seen))
    if level in cfg["alert"]["levels"] and (prev_level is None or level < prev_level):
        inc.alert_needed = True
    inc.level, inc.score = level, score


class Judge:
    """탐지 기록을 시간순으로 받아 사건을 만들고 갱신"""

    def __init__(self, cfg: dict | None = None):
        self.cfg = cfg or load_config()
        self.close_after = timedelta(minutes=self.cfg["incident"]["close_after_minutes"])
        self.open: dict[str, Incident] = {}      # IP → 진행 중 사건
        self.closed: list[Incident] = []

    def add(self, d: Detection) -> Incident:
        inc = self.open.get(d.c_ip)
        if inc and d.time - inc.last_seen > self.close_after:
            self._close(inc, inc.last_seen + self.close_after)
            inc = None
        if inc is None:
            inc = Incident(c_ip=d.c_ip, first_seen=d.time, last_seen=d.time)
            self.open[d.c_ip] = inc
        inc.detections.append(d)
        inc.last_seen = max(inc.last_seen, d.time)
        if d.cs_host:
            inc.testbeds.add(d.cs_host)
        judge(inc, self.cfg)
        return inc

    def close_idle(self, now: datetime) -> list[Incident]:
        """now 기준으로 10분 넘게 조용한 사건 종료"""
        done = [i for i in self.open.values() if now - i.last_seen > self.close_after]
        for inc in done:
            self._close(inc, inc.last_seen + self.close_after)
        return done

    def _close(self, inc: Incident, when: datetime) -> None:
        inc.closed, inc.closed_at = True, when
        self.open.pop(inc.c_ip, None)
        self.closed.append(inc)

    def all_incidents(self) -> list[Incident]:
        return self.closed + list(self.open.values())
