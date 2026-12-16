import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import judge  # noqa: E402


@pytest.fixture(autouse=True)
def no_bait_plan(tmp_path, monkeypatch):
    """판정 결과가 테스트를 돌리는 곳의 미끼 계획서(bait.json)에 따라 바뀌지 않게: 계획서 없음 = 디코이 모두 켜짐.
    계획서를 쓰는 테스트는 judge.BAIT_PLAN 을 다시 바꿈"""
    monkeypatch.setattr(judge, "BAIT_PLAN", str(tmp_path / "no-plan" / "bait.json"))
    monkeypatch.setitem(judge._plan, "key", None)
    monkeypatch.setitem(judge._plan, "on", {})
