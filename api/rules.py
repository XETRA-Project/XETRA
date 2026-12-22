"""탐지 룰 정보 API (읽기 전용). 형식은 docs/DASHBOARD.md 3절 "GET /api/rules"

    GET /api/rules     룰 목록: rule_id → 제목, 설명, MITRE 번호, 오탐 가능성, level, 출처, 작성자, 라이선스

- 룰 파일(RULES_DIR/*.yml)은 API가 시작할 때 한 번만 읽어 메모리에 둠. 요청 값으로 파일 경로를 만들지 않음
- 룰을 바꾸면 API 재시작 (worker와 같음)
- rule_id = Sigma `name` (worker/rules_core.py 와 같은 규칙). 파일에 없는 rule_id(CRS 번호 등)는 목록에 없음
"""
import glob
import os
import re

import yaml
from fastapi import APIRouter

router = APIRouter()

_HERE = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.environ.get("RULES_DIR") or next(
    (p for p in ("/app/rules/sigma", os.path.join(os.path.dirname(_HERE), "rules", "sigma")) if os.path.isdir(p)),
    "/app/rules/sigma")

MITRE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
# 설명에서 출처·바꾼 점 앞까지만: "…. 원본: … / 바꾼 점: …", "…. 직접 작성 / 근거: …"
SOURCE_MARK = re.compile(r"\s*(원본\s*:|직접 작성)")
# 룰 파일에 license가 없으면 저장소 기본 라이선스 (LICENSE). 외부 룰은 파일에 SPDX 표기가 있음 (NOTICE)
DEFAULT_LICENSE = "Apache-2.0"


def _list(v) -> list:
    if v is None:
        return []
    return [str(x) for x in (v if isinstance(v, list) else [v])]


def summary_of(description) -> str:
    """description에서 출처 앞 부분만 (출처 표시가 없으면 전체)"""
    text = " ".join(str(description or "").split())
    m = SOURCE_MARK.search(text)
    return (text[:m.start()] if m else text).rstrip(" /")


def rule_info(doc: dict):
    name = doc.get("name") or doc.get("id")
    if not name:
        return None
    xetra = doc.get("xetra") if isinstance(doc.get("xetra"), dict) else {}
    tags = _list(doc.get("tags"))
    return {
        "rule_id": str(name),
        "title": str(xetra.get("title") or doc.get("title") or name),
        "summary": summary_of(doc.get("description")),
        "mitre": [m.group(1).upper() for t in tags if (m := MITRE.match(t))],
        "falsepositives": _list(doc.get("falsepositives")),
        "references": _list(doc.get("references")),
        "level": doc.get("level"),
        "signal": xetra.get("signal"),
        "status": doc.get("status"),
        "sheet_id": xetra.get("sheet_id"),
        "correlation": "correlation" in doc,
        "author": str(doc["author"]) if doc.get("author") else None,
        "license": str(doc.get("license") or DEFAULT_LICENSE),
    }


def load(rules_dir: str = RULES_DIR) -> dict:
    """{rule_id: 정보}. 읽지 못한 파일·문서는 건너뛰고 한 줄 남김"""
    out = {}
    for path in sorted(glob.glob(os.path.join(rules_dir, "*.yml"))):
        try:
            with open(path, encoding="utf-8") as f:
                docs = [d for d in yaml.safe_load_all(f) if isinstance(d, dict)]
        except (OSError, yaml.YAMLError) as e:
            print(f"[룰 정보] 건너뜀 {os.path.basename(path)}: {type(e).__name__}")
            continue
        for doc in docs:
            info = rule_info(doc)
            if info:
                out[info["rule_id"]] = info
    if not out:
        print(f"[룰 정보] 룰을 하나도 읽지 못함 ({rules_dir}). 화면의 룰 설명이 비어 보임")
    return out


RULES = load()

# 미끼 룰의 rule_id: 시트 번호가 디코이 블록(R-090~099)인 룰. 사건 API가 미끼 주소(decoy_paths)를 고를 때 씀
# (화면의 "디코이 접근" 표시와 같은 기준. docs/DASHBOARD.md 3절·5절)
BAIT_RULE_IDS = sorted(r["rule_id"] for r in RULES.values() if re.match(r"^R-09\d$", r["sheet_id"] or ""))


@router.get("/api/rules")
def rules():
    """룰 목록. 순서: 시트 번호(R-0XX) → rule_id"""
    items = sorted(RULES.values(), key=lambda r: (r["sheet_id"] or "~", r["rule_id"]))
    return {"items": items, "total": len(items)}
