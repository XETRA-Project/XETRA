"""사건 판정의 입력 근거와 출력 형식."""
from dataclasses import dataclass


@dataclass
class Evidence:
    """근거 묶음 하나 (같은 kind·title·grade·detector를 모은 것)"""
    kind: str
    title: str
    grade: str
    detector: str
    count: int = 1
    first: object = None
    last: object = None


@dataclass(frozen=True)
class Verdict:
    actor: str
    stage: str
    severity: str
    score: int
