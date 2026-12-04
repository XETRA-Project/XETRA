"""같은 그룹의 요청 시간창에 상관 룰을 적용한다."""
from packages.engine.detection.rules_core import Correlation


def key_of(row, group_by) -> str:
    return "|".join(str(row.get(g) or "") for g in group_by)


def check_correlation(c: Correlation, row: dict, hits_now: set, window: list):
    """row가 들어왔을 때 상관 룰 c가 맞는지.
    hits_now: row가 맞은 단일 룰 이름들
    window: 같은 ip의 [row.t - timespan, row.t] 안 요청들 (row 포함). 각 요소는 (t, row, 맞은 룰 이름 set)
    맞으면 {"window_start", "observed", "threshold"}, 아니면 None"""
    trigger = c.rules[0] if c.type in ("event_count", "value_count") else c.rules[1]
    if trigger not in hits_now:
        return None
    t = row["time_unix_s"]
    k = key_of(row, c.group_by)
    same = [(tt, r, h) for tt, r, h in window if t - c.timespan <= tt <= t and key_of(r, c.group_by) == k]
    if c.type in ("event_count", "value_count"):
        base = c.rules[0]
        lst = [(tt, r) for tt, r, h in same if base in h]
        if c.type == "event_count":
            n = len(lst)
        else:
            n = len({str(r.get(c.field)) for _, r in lst})
        if n >= c.gte:
            return {"window_start": min(tt for tt, _ in lst), "observed": n, "threshold": c.gte}
        return None
    a = c.rules[0]
    me = row.get("id")
    firsts = [tt for tt, r, h in same if a in h and r is not row and (me is None or r.get("id") != me)]
    if firsts:
        return {"window_start": min(firsts), "observed": 2, "threshold": 2}
    return None
