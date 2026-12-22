"""룰 라이선스 표기 (NOTICE, docs/XETRA_룰_작성_규칙.md 2절)

- 외부 룰(MalwareMustDie·SigmaHQ = DRL 1.1, Elastic = Elastic License 2.0)을 references에 적은 문서는
  license에 그 라이선스가 있고, author가 "원본: <원작자> / 수정: <XETRA 작성자>" 모양이어야 함
- DRL 1.1은 룰로 잡은 결과를 알릴 때도 원작자를 남기라고 정함: 알림(judge.RULE_CREDITS)에 원작자가 들어가는지 봄
"""
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import detect  # noqa: E402
import judge  # noqa: E402
from rules_core import original_authors  # noqa: E402

RULES_DIR = next(p for p in [os.path.join(HERE, "..", "rules", "sigma"),
                             os.path.join(HERE, "..", "..", "rules", "sigma")] if os.path.isdir(p))
MMD = "malwaremustdie.org - @unixfreaxjp"
# references 주소 → license에 있어야 할 SPDX 이름, 원작자에 있어야 할 이름 (None = 룰마다 다름)
SOURCES = [
    (re.compile(r"github\.com/unixfreaxjp/malwaremustdie/"), "DRL-1.1", MMD),
    (re.compile(r"github\.com/SigmaHQ/sigma/"), "DRL-1.1", None),
    (re.compile(r"github\.com/elastic/detection-rules/"), "Elastic-2.0", "Elastic"),
]
LICENSE_TEXT = {"DRL-1.1": "DRL-1.1.md", "Elastic-2.0": "Elastic-2.0.txt", "MIT": "MIT-ThreatDefence.txt"}


def docs():
    for name in sorted(os.listdir(RULES_DIR)):
        if name.endswith(".yml"):
            with open(os.path.join(RULES_DIR, name), encoding="utf-8") as f:
                for d in yaml.safe_load_all(f):
                    if d:
                        yield name, d


def licenses(d) -> set:
    return {x.strip() for x in str(d.get("license") or "").split(" AND ") if x.strip()}


def test_third_party_rules_keep_author_and_license():
    bad = []
    for fname, d in docs():
        refs = " ".join(str(r) for r in d.get("references") or [])
        lic, origs = licenses(d), original_authors(str(d.get("author") or ""))
        for pat, spdx, who in SOURCES:
            if not pat.search(refs):
                continue
            if spdx not in lic:
                bad.append(f"{fname} {d['name']}: license에 {spdx} 없음")
            if not origs or (who and who not in origs):
                bad.append(f"{fname} {d['name']}: author 원작자에 {who or '원래 룰의 author'} 없음")
        if lic and not origs:
            bad.append(f"{fname} {d['name']}: license가 있는데 author가 '원본: … / 수정: …' 모양이 아님")
    assert not bad, "\n".join(bad)


def test_license_values_have_text():
    used = set().union(*(licenses(d) for _, d in docs()))
    assert used <= set(LICENSE_TEXT), f"라이선스 전문 파일이 없는 값: {used - set(LICENSE_TEXT)}"
    for spdx in used:
        assert os.path.isfile(os.path.join(RULES_DIR, "licenses", LICENSE_TEXT[spdx])), spdx


def test_original_authors():
    assert original_authors("원본: A, B (X); Elastic / 수정: 클로드") == ["A, B (X)", "Elastic"]
    assert original_authors("SDW-2000") == []
    assert original_authors("") == []


def test_alert_credits_from_rule_files(monkeypatch):
    monkeypatch.setattr(judge, "RULE_CREDITS", {})
    judge.set_rule_credits(detect.load_rules(RULES_DIR))
    assert judge.RULE_CREDITS["xetra_r020_apidoc"] == [MMD]
    assert "xetra_r096_denied" not in judge.RULE_CREDITS          # 직접 작성한 룰
    assert judge.credits_of(["xetra_r096_denied", "xetra_r021_fuzzing", "xetra_r020_apidoc", "xetra_r020_apidoc"]) \
        == [MMD, "Elastic"]
