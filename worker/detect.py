"""③ 탐지: rules/sigma/*.yml을 새 logs 줄에 실행해 detections에 쓰기

- 룰 판정은 rules_core.py (DB 없이 도는 순수 함수)
- 단일 룰: 줄마다 바로 판정. 상관 룰: 같은 IP의 최근 요청(timespan 안)을 DB에서 다시 읽어 판정
  같은 (룰, 묶음 값)은 timespan 안에 한 번만 씀 (검증 숫자의 "알림 단위"와 같음).
  단, 복제 서버·nginx 직접 응답·진짜 앱 응답은 서로 따로 셈 (2026-12-17)
- kind/grade/detector: 꼬리표(xetra.signal) → docs/CONTRACTS.md 4절 대응표
- level이 informational인 룰(재료)은 detections에 쓰지 않음
- 뼈대 디코이 토큰으로 원래 IP(linked_ip) 찾기
- 앞뒤 요청을 봐야 아는 필드(differential_probe, redirect_bypass_retry)는 같은 IP의 최근 logs를 읽어 계산
- detections INSERT와 커서 갱신은 한 트랜잭션
"""
import os
import re
from datetime import datetime, timedelta, timezone

from psycopg.types.json import Jsonb

import rules_core as rc
from rules_core import RuleError, classify, load_rules as _load  # noqa: F401 (테스트에서 씀)

RULES_DIR = os.environ.get("RULES_DIR", "/app/rules/sigma")
DECOY_PATH = os.environ.get("DECOY_PATH", "/api/internal/v3-k9x2/")
BATCH = 1000
WINDOW_CACHE_MAX = 50_000   # _window가 적어 두는 줄 수 상한 (줄 요약 하나 수백 바이트, 다 차도 수십 MB)


class Rules:
    """단일 룰 + 상관 룰 묶음"""

    def __init__(self, singles, corrs):
        self.singles, self.corrs = singles, corrs
        self.max_span = max((c.timespan for c in corrs), default=0)
        self.window_cache = {}   # logs.id → (t, 줄 요약, 맞은 단일 룰 이름들). _window가 씀
        # 상관 룰이 창 안의 다른 줄에서 읽는 칸만 남김 (메모리 절약). check_correlation은 id·group_by·field만 읽음
        self.window_keys = {"id"} | {g for c in corrs for g in c.group_by} | {c.field for c in corrs if c.field}

    def __len__(self):
        return len(self.singles) + len(self.corrs)

    @property
    def names(self):
        return [r.name for r in self.singles] + [c.name for c in self.corrs]


def load_rules(rules_dir: str = RULES_DIR) -> Rules:
    return Rules(*_load(rules_dir))


def match_row(rules, row: dict) -> list:
    """요청 한 줄(dict) → 맞은 단일 룰 [(Rule, matched), ...] (detections에 안 쓰는 재료 룰 포함)"""
    singles = rules.singles if isinstance(rules, Rules) else rules
    r = rc.prepare(row)
    return [(rule, m) for rule in singles if (m := rule.match(r)) is not None]


def decoy_token(path, prefix: str = DECOY_PATH):
    """/api/internal/v3-k9x2/<토큰>/users → 토큰"""
    if not path or not path.startswith(prefix):
        return None
    match = re.fullmatch(r"([0-9a-f]{32})/users", path[len(prefix):])
    return match.group(1) if match else None


# ---------------------------------------------------------------- DB

LOG_COLUMNS = ["id", "time", "source", "ip", "method", "path", "query", "status", "user_agent", "referer",
               "host", "response_size", "response_time", "forwarded_ip", "request_bytes", "token_header",
               "token_unsigned", "body", "used_bait_token", "decoy", "request_id", "testbed", "run_id", "raw"]

INSERT_SQL = """
INSERT INTO detections (log_id, ip, time, detector, rule_id, title, grade, kind, signal, matched, linked_ip,
                        window_start, window_end, observed, threshold)
VALUES (%(log_id)s, %(ip)s, %(time)s, %(detector)s, %(rule_id)s, %(title)s, %(grade)s, %(kind)s, %(signal)s,
        %(matched)s, %(linked_ip)s, %(window_start)s, %(window_end)s, %(observed)s, %(threshold)s)
ON CONFLICT DO NOTHING
RETURNING id
"""

# 미끼 주소 장부: dedupe로 근거를 10분에 1건만 써도, 그동안 두드린 미끼 주소는 경로마다 한 줄씩 전부 남김
DECOY_HIT_SQL = """
INSERT INTO decoy_hits (detection_id, path, hits, first_seen, last_seen)
VALUES (%(detection_id)s, %(path)s, 1, %(time)s, %(time)s)
ON CONFLICT (detection_id, path) DO UPDATE SET hits = decoy_hits.hits + 1,
    first_seen = LEAST(decoy_hits.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(decoy_hits.last_seen, EXCLUDED.last_seen)
"""


def _row(t: tuple) -> dict:
    d = dict(zip(LOG_COLUMNS, t))
    d["ip_obj"] = d["ip"]
    d["ip"] = str(d["ip"]) if d["ip"] is not None else ""
    d["time_unix_s"] = d["time"].timestamp()
    return rc.prepare(d)


def _linked_ip(cur, row: dict):
    token = decoy_token(row.get("path"))
    if not token:
        return None
    if not row.get("host"):
        return None
    cur.execute("SELECT ip FROM logs WHERE request_id = %s AND source = 'web' "
                "AND host = %s AND testbed IS NOT DISTINCT FROM %s "
                "AND method = 'GET' AND status = 200 AND decoy = false "
                "AND time >= %s AND time <= %s AND id < %s",
                (token, row["host"], row.get("testbed"),
                 row["time"] - timedelta(minutes=10), row["time"], row["id"]))
    found = cur.fetchone()
    if found and found[0] is not None and found[0] != row["ip_obj"]:
        return found[0]
    return None


# 토큰 속 안 보이는 글자 ZWJ(U+200D)의 세 모양: 그대로 / URL 인코딩 / JSON 이스케이프 (docs/CONTRACTS.md 3절 bait_token_form)
# 발급 토큰에 넣어 준 글자라 빼고 대조함. 다시 쓴 모양은 nginx가 bait_token_form 에 따로 남김
TOKEN_MARK = re.compile(r"\u200d|%e2%80%8d|\\u200d", re.IGNORECASE)


def plain_token(token: str) -> str:
    return TOKEN_MARK.sub("", token)


def verify_bait(cur, row: dict):
    """같은 호스트의 실제 발급 로그와 일치하는 재사용만 검증한다.
    발급 응답은 nginx가 직접 만들어 앱으로 넘기지 않으므로 target(testbed)이 비어 있을 수 있음 (테스트베드).
    그때는 host와 전체 토큰만으로 대조. testbed가 적혀 있으면 지금 줄과 같아야 함.
    발급 줄은 시각이 같아도(같은 밀리초) 지금 줄보다 먼저 쌓인 줄(id가 작음)이면 앞선 것으로 봄"""
    row["bait_reuse_verified"] = False
    raw = row.get("raw") or {}
    token = raw.get("bait_token")
    if (raw.get("bait_event") != "token_reused" or not row.get("host")
            or not isinstance(token, str)):
        return None
    # 접두어 변경을 허용하되, 전체 토큰을 발급 로그와 정확히 대조한다.
    token = plain_token(token)
    match = re.fullmatch(r"[A-Za-z0-9_-]+_([0-9a-f]{32})", token)
    if not match:
        return None
    cur.execute("SELECT id, request_id, time, raw FROM logs WHERE request_id = %s "
                "AND source = 'web' AND method = 'GET' AND status = 200 "
                "AND host = %s AND (testbed IS NULL OR testbed IS NOT DISTINCT FROM %s) "
                "AND time >= %s AND time <= %s AND id < %s "
                "AND raw->>'bait_event' = 'token_issued'",
                (match.group(1), row["host"], row.get("testbed"),
                 row["time"] - timedelta(minutes=10), row["time"], row["id"]))
    issued = cur.fetchone()
    if not issued:
        return None
    log_id, request_id, issued_at, issued_raw = issued
    if issued_raw.get("bait_token") != token:
        return None
    row["bait_reuse_verified"] = True
    return {"field": "bait_reuse_verified", "value": True,
            "issued_log_id": log_id, "issued_request_id": request_id,
            "elapsed_seconds": (row["time"] - issued_at).total_seconds()}


def window_fields(cur, row: dict) -> None:
    """differential_probe·redirect_bypass_retry·think_rhythm 채우기 (판정 함수는 rules_core, 로그 파일 도구와 같음).
    지금 줄과 같은 IP의 앞선 요청만 봄 (id <= 지금 줄)"""
    cur.execute("SELECT status FROM logs WHERE source = 'web' AND ip = %s AND path = %s "
                "AND time >= %s AND time <= %s AND id <= %s",
                (row["ip_obj"], row.get("path") or "", row["time"] - timedelta(seconds=rc.DIFF_PROBE_SPAN),
                 row["time"], row["id"]))
    row["differential_probe"] = rc.differential_probe([{"status": s} for (s,) in cur.fetchall()])
    row["think_rhythm"] = False
    if rc.rhythm_eligible(row):
        cur.execute("SELECT time, path, raw->>'sec_fetch_mode' FROM logs WHERE source = 'web' AND ip = %s "
                    "AND time >= %s AND time <= %s AND id <= %s ORDER BY time, id",
                    (row["ip_obj"], row["time"] - timedelta(seconds=rc.THINK_SPAN), row["time"], row["id"]))
        recent = [{"time_unix_s": t.timestamp(), "path": p, "sec_fetch_mode": m} for t, p, m in cur.fetchall()]
        row["think_rhythm"] = rc.think_rhythm(recent)
    row["redirect_bypass_retry"] = False
    if not (rc.is_redirect_to(row) and row.get("status") == 302):
        return
    cur.execute("SELECT path, query, status FROM logs WHERE source = 'web' AND ip = %s AND path = ANY(%s) "
                "AND time >= %s AND time <= %s AND id <= %s",
                (row["ip_obj"], list(rc.REDIRECT_PATHS), row["time"] - timedelta(seconds=rc.REDIRECT_SPAN),
                 row["time"], row["id"]))
    recent = [{"path": p, "query": q, "status": s} for p, q, s in cur.fetchall()]
    row["redirect_bypass_retry"] = rc.redirect_bypass_retry(row, recent)


def _window(cur, rules: Rules, row: dict) -> list:
    """같은 IP의 [t - 가장 긴 timespan, t] 요청들 (row 포함) → [(t, row, 맞은 룰 이름 set)]

    logs 줄은 한 번 들어오면 바뀌지 않으므로, 한 번 읽고 룰을 돌린 줄은 rules.window_cache에 적어 두고
    다음 창에서는 처음 보는 줄만 DB에서 읽어 룰을 돌림. 결과는 매번 다시 계산할 때와 같음.
    (한 IP가 15분에 수천 번 요청하면 줄마다 수천 줄 × 룰 84개를 다시 돌려 탐지가 밀렸음)"""
    start = row["time"] - timedelta(seconds=rules.max_span)
    cur.execute("SELECT id FROM logs WHERE source = 'web' AND ip = %s "
                "AND time >= %s AND time <= %s AND id <= %s ORDER BY time, id",
                (row["ip_obj"], start, row["time"], row["id"]))
    ids = [i for (i,) in cur.fetchall()]
    cache = rules.window_cache
    missing = [i for i in ids if i not in cache]
    if missing:
        cur.execute(f"SELECT {', '.join(LOG_COLUMNS)} FROM logs WHERE id = ANY(%s)", (missing,))
        for t in cur.fetchall():
            r = _row(t)
            hits = frozenset(s.name for s in rules.singles if s.match(r) is not None)
            cache[r["id"]] = (r["time_unix_s"], {k: r.get(k) for k in rules.window_keys}, hits)
    out = [cache[i] for i in ids]
    if len(cache) > WINDOW_CACHE_MAX:   # 먼저 넣은 절반을 버림. 버린 줄이 다시 필요하면 DB에서 다시 읽음
        for i in list(cache)[:len(cache) // 2]:
            del cache[i]
    return out


def _recent_single(cur, rule, row: dict):
    """xetra.dedupe가 있는 단건 룰: 같은 룰·같은 IP로 dedupe초 안에 이미 쓴 근거의 id (없으면 None).
    미끼 경로 밑을 수천 번 두드려도 근거는 10분에 1건"""
    cur.execute("SELECT id FROM detections WHERE rule_id = %s AND ip = %s AND time >= %s AND time <= %s "
                "ORDER BY time DESC, id DESC LIMIT 1",
                (rule.name, row["ip_obj"], row["time"] - timedelta(seconds=rule.dedupe), row["time"]))
    r = cur.fetchone()
    return r[0] if r else None


def _note_decoy_path(cur, rule, m: dict, row: dict, detection_id) -> None:
    """dedupe 룰이 주소(path)로 잡은 요청이면 그 주소를 근거 한 건 밑의 decoy_hits에 남김.
    근거를 건너뛴 요청의 주소도 남기므로 사건 화면이 미끼 주소를 전부 보여 줄 수 있음 (docs/CONTRACTS.md 4절)"""
    if not rule.dedupe or detection_id is None or m.get("field") != "path" or not row.get("path"):
        return
    cur.execute(DECOY_HIT_SQL, {"detection_id": detection_id, "path": row["path"], "time": row["time"]})


def _recent_alert(cur, c, row: dict, key: str) -> bool:
    """같은 (상관 룰, 묶음 값)으로 timespan 안에 이미 쓴 근거가 있는가.
    응답을 만든 곳(복제 서버 shadow·nginx 직접 응답 nginx_reply)이 같은 근거만 봄. 판정이 이 둘의 성공을 빼므로,
    디코이 응답 근거가 먼저 있어도 뒤따른 진짜 앱 근거는 따로 씀 (2026-12-17, docs/CONTRACTS.md 4절)"""
    cur.execute("SELECT 1 FROM detections WHERE rule_id = %s AND ip = %s AND matched->>'value' = %s "
                "AND time >= %s AND time <= %s "
                "AND COALESCE((matched->>'nginx_reply')::boolean, false) = %s "
                "AND COALESCE((matched->>'shadow')::boolean, false) = %s LIMIT 1",
                (c.name, row["ip_obj"], key, row["time"] - timedelta(seconds=c.timespan), row["time"],
                 _nginx_reply(row), _shadow(row)))
    return cur.fetchone() is not None


def detect(conn, rules: Rules) -> int:
    """cursors('detect') 이후 logs를 한 묶음 처리. 넣은 detections 수 반환."""
    inserted = 0
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT last_id FROM cursors WHERE name = 'detect' FOR UPDATE")
        r = cur.fetchone()
        last_id = (r[0] or 0) if r else 0
        cur.execute(f"SELECT {', '.join(LOG_COLUMNS)} FROM logs WHERE id > %s ORDER BY id LIMIT %s",
                    (last_id, BATCH))
        rows = cur.fetchall()
        if not rows:
            return 0
        for t in rows:
            row = _row(t)
            if row["source"] != "web" or row["ip_obj"] is None:
                continue
            try:
                with conn.transaction():   # savepoint: 이 줄만 되돌림
                    inserted += _detect_row(cur, rules, row)
            except Exception as e:   # 룰 하나 때문에 탐지가 멈추지 않게
                print(f"[탐지 오류] logs.id={row['id']}: {type(e).__name__}: {e}")
        cur.execute(
            "INSERT INTO cursors (name, last_id, updated_at) VALUES ('detect', %s, now()) "
            "ON CONFLICT (name) DO UPDATE SET last_id = EXCLUDED.last_id, updated_at = now()",
            (rows[-1][0],),
        )
    return inserted


def _insert(cur, rule, row, matched, linked=None, win=None) -> int:
    detector, kind, grade = rule.meta
    if _shadow(row) and isinstance(matched, dict):
        matched = {**matched, "shadow": True}   # 복제 서버가 처리한 요청 (docs/CONTRACTS.md 4절)
    if _nginx_reply(row) and isinstance(matched, dict):
        matched = {**matched, "nginx_reply": True}   # 앱이 아니라 nginx가 직접 답한 요청 (docs/CONTRACTS.md 4절)
    cur.execute(INSERT_SQL, {
        "log_id": row["id"], "ip": row["ip_obj"], "time": row["time"],
        "detector": detector, "rule_id": rule.name, "title": rule.title, "grade": grade, "kind": kind,
        "signal": rule.signal or None, "matched": Jsonb(matched), "linked_ip": linked,
        "window_start": win and datetime.fromtimestamp(win["window_start"], tz=timezone.utc),
        "window_end": win and row["time"],
        "observed": win and win["observed"], "threshold": win and win["threshold"],
    })
    return cur.rowcount


def _shadow(row: dict) -> bool:
    """nginx raw의 shadow 칸: 복제 서버로 넘긴 요청이면 1"""
    v = (row.get("raw") or {}).get("shadow")
    return v in (1, "1", True)


# nginx가 직접 답하는 미끼 장소 (CONTRACTS.md 3절 bait_id). note-1은 앱이 만든 첫 화면에 메모를 붙인 것이라 뺌
NGINX_BAIT_PLACES = frozenset({"admin-1", "diag-1", "ops-1", "pkg-1", "robots-1"})


def _nginx_reply(row: dict) -> bool:
    """앱(업스트림)이 아니라 nginx가 직접 답한 요청인가 (docs/CONTRACTS.md 4절, 2026-12-17)
    raw에 upstream_status 칸이 있으면 빈 값일 때. 칸이 없는 로그는 미끼 표시로 (미끼 장소이거나 열쇠 발급)"""
    raw = row.get("raw") or {}
    if "upstream_status" in raw:
        return str(raw.get("upstream_status") or "").strip() in ("", "-")
    return raw.get("bait_id") in NGINX_BAIT_PLACES or raw.get("bait_event") == "token_issued"


def _insert_id(cur, rule, row, matched, linked=None):
    """_insert 하고 새 근거 id (이미 있어 안 넣었으면 None)"""
    if not _insert(cur, rule, row, matched, linked):
        return None
    r = cur.fetchone()
    return r[0] if r else None


def _detect_row(cur, rules: Rules, row: dict) -> int:
    inserted = 0
    hits = {}
    bait_evidence = verify_bait(cur, row)
    window_fields(cur, row)
    for rule in rules.singles:
        m = rule.match(row)
        if m is not None:
            hits[rule.name] = m
            if rule.meta is not None:
                if rule.dedupe:
                    kept = _recent_single(cur, rule, row)
                    if kept is None:
                        linked = _linked_ip(cur, row) if rule.kind == "decoy" else None
                        kept = _insert_id(cur, rule, row, m, linked)
                        inserted += kept is not None
                    _note_decoy_path(cur, rule, m, row, kept)
                    continue
                linked = _linked_ip(cur, row) if rule.kind == "decoy" else None
                if rule.name == "xetra_r094_verified_bait_reuse":
                    m = bait_evidence
                inserted += _insert(cur, rule, row, m, linked)
    todo = [c for c in rules.corrs if c.meta is not None and set(c.rules) & hits.keys()]
    if not todo:
        return inserted
    window = _window(cur, rules, row)
    # DB에서 다시 읽은 지금 줄에는 앞뒤 요청 필드(differential_probe 등)가 없어 재료 룰이 안 맞으므로 지금 계산한 것으로 바꿈
    window = [(t, row, set(hits)) if r.get("id") == row["id"] else (t, r, h) for t, r, h in window]
    for c in todo:
        win = rc.check_correlation(c, row, set(hits), window)
        if not win:
            continue
        key = rc.key_of(row, c.group_by)
        if _recent_alert(cur, c, row, key):
            continue
        inserted += _insert(cur, c, row, {"field": ",".join(c.group_by), "value": key}, None, win)
    return inserted
