"""XETRA 룰 실행기 (DB 없이 도는 순수 함수)

- 룰 파일: rules/sigma/R-0XX.yml (필드 이름은 docs/필드_이름표.md)
- 단일 룰: detection + condition (and / or / not / 괄호 / "1 of x*" / "all of x*")
- 상관 룰: event_count / value_count / temporal / temporal_ordered (group-by, timespan)
- 비교는 대소문자를 구분 (대소문자 무시는 |re 의 (?i)). 검증 숫자(xetra.verified)와 같은 방식
- tools/xetra/eval_rules.py 와 같은 결과를 내야 함
"""
import fnmatch
from collections import defaultdict, deque
import glob
import os
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, unquote_plus

import yaml

MODIFIERS = {"contains", "startswith", "endswith", "re", "gt", "gte", "lt", "lte", "expand"}

# 꼬리표(xetra.signal) → detections의 (detector, kind, grade). docs/CONTRACTS.md 4절
#   level이 informational인 룰(재료)은 detections에 쓰지 않고 상관 룰 입력으로만 씀
SIGNAL_MAP = {
    "AI 확정": ("decoy", "decoy", "weak"),  # 과거 룰 호환
    "디코이 접촉": ("decoy", "decoy", "weak"),
    "디코이 검증": ("decoy", "decoy_verified", "medium"),
    "AI 증거": ("rule", "sequence", "medium"),
    "AI 리듬": ("rule", "ai_rhythm", "medium"),   # 보강 근거 (R-084). 판정에서 AI 증거 개수에 넣지 않음
    "공격 증거": ("rule", "web_attack", "medium"),
    "약한 신호": ("rule", "profile", "weak"),
    "참고만": ("rule", "scanner_ua", "weak"),
}
AI_LEVELS = {"medium", "high", "critical"}   # AI 증거는 이 등급만 AI 행동 증거로 (tools/xetra/judge_config.yaml의 ai_levels와 같음)

# xetra: 블록이 없는 theori 룰 대응표 (위에서부터 먼저 맞는 것). None = 단독으로 쓰지 않음
THEORI_MAP = [
    ("web_artex_norma_webfetch_user_agent", ("rule", "tool_fingerprint", "medium")),
    ("web_artex_*_user_agent", ("rule", "tool_fingerprint", "strong")),
    ("web_cyberstrikeai_user_agent", ("rule", "tool_fingerprint", "strong")),
    ("web_hexstrike_user_agent", ("rule", "tool_fingerprint", "strong")),
    ("web_pentagi_searcher_user_agent", ("rule", "tool_fingerprint", "strong")),
    ("web_generic_*", ("rule", "scanner_ua", "weak")),
    ("web_aipt_*_base", None),
]

# 예전 nginx 로그(v1.4 이전)의 이름 → 새 이름
OLD_NAMES = {"client_ip": "ip", "req_body": "body", "response_body_bytes": "response_size",
             "duration_s": "response_time", "xff": "forwarded_ip", "jwt_header": "token_header",
             "jwt_unsigned": "token_unsigned", "honeytoken": "used_bait_token"}


class RuleError(Exception):
    pass


def secs(s) -> int:
    s = str(s)
    return int(s[:-1]) * {"s": 1, "m": 60, "h": 3600}[s[-1]] if s[-1] in "smh" else int(s)


# ---------------------------------------------------------------- 요청 한 줄 준비

RAW_FIELDS = ("ops_role",     # D-11 역할 머리글 X-Ops-Role 원문 (2026-12-09)
              "bait_id", "bait_event")   # 미끼 표시: 어느 미끼인지, 무슨 일인지 (2026-12-09, CONTRACTS.md 3절)


def prepare(r: dict) -> dict:
    """요청 한 줄(dict) → 룰이 읽는 모양. 예전 이름을 새 이름으로, 풀어 쓴 값(*_decoded)과 path_lower를 더함"""
    r = dict(r)
    if "raw_path" in r:   # 예전 로그: path=$uri(정리된 주소), raw_path=받은 주소 그대로
        r["path_normalized"] = r.pop("path", "")
        r["path"] = r.pop("raw_path") or r["path_normalized"]
    for a, b in OLD_NAMES.items():
        if a in r and b not in r:
            r[b] = r.pop(a)
    r["ip"] = str(r.get("ip") or r.get("peer_ip") or "")
    raw = r.get("raw") if isinstance(r.get("raw"), dict) else {}
    for f in RAW_FIELDS:   # DB 칸 없이 raw에만 있는 nginx 필드 (CONTRACTS.md 3절). 로그 파일 줄은 이미 맨 위에 있음
        if f not in r:
            r[f] = raw.get(f)
    path = r.get("path") or ""
    r["path_decoded"] = unquote(path)
    r["path_lower"] = path.lower()
    r["query_decoded"] = unquote_plus(r.get("query") or "")
    r["body_decoded"] = unquote_plus(r.get("body") or "")
    return r


# ---------------------------------------------------------------- 앞뒤 요청을 보고 만드는 필드
# 한 줄만 봐서는 알 수 없는 값. 워커는 DB에서 같은 출처의 최근 요청을 읽어서, eval_rules.py·judge.py는
# 로그 파일을 시간순으로 훑으면서 같은 함수로 계산함 (docs/필드_이름표.md)

DIFF_PROBE_SPAN, DIFF_PROBE_MIN = 600, 8      # 차등 탐침: 같은 출처·같은 경로 10분 안 8번 이상
REDIRECT_SPAN, REDIRECT_MIN = 300, 5          # redirect 우회 재시도: 같은 출처 5분 안 서로 다른 to= 5개 이상
REDIRECT_PATHS = ("/redirect", "/redirect/")
# AI 리듬 (R-084): LLM 에이전트는 계획(생각) → 도구 호출 묶음 → 결과 읽기(생각)를 되풀이함.
#   요청이 몇 개씩 짧게 몰리고(묶음), 그 사이 몇 초~수십 초 쉼이 오며, 쉼 길이가 들쭉날쭉함(생각 시간은 고정이 아님).
#   스캐너는 쉼 없이 이어지고, 고정 지연 스크립트는 쉼이 일정하며, 브라우저(사람)는 sec-fetch 머리글을 보냄.
THINK_SPAN = 600              # 같은 출처의 앞 10분을 봄
THINK_BURST_GAP = 2.0         # 이 초 미만 간격이면 같은 묶음
THINK_BURST_MIN = 3           # 묶음 하나에 요청 3개 이상
THINK_PAUSE_MAX = 120.0       # 묶음 뒤 쉼: THINK_BURST_GAP 이상 이 초 이하 (더 길면 세션이 끊긴 것으로 봄)
THINK_CYCLES_MIN = 4          # 묶음 → 쉼이 4번 이상
THINK_PAUSE_CV_MIN = 0.3      # 쉼 길이의 변동계수(표준편차/평균)가 이 이상 (고정 지연 스크립트 제외)
STATIC_PATH = re.compile(r"(?i)\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot)$")


def _status(r) -> int:
    try:
        return int(r.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def differential_probe(same_path_recent: list) -> bool:
    """같은 ip·같은 path의 최근 DIFF_PROBE_SPAN초 요청(지금 줄 포함)이 DIFF_PROBE_MIN개 이상이고
    응답 코드 종류에 2xx·4xx·5xx가 모두 있음. 3xx는 브라우저 캐시(304)도 내므로 세지 않음"""
    if len(same_path_recent) < DIFF_PROBE_MIN:
        return False
    return {2, 4, 5} <= {_status(r) // 100 for r in same_path_recent}


def is_redirect_to(r) -> bool:
    return (r.get("path") or "") in REDIRECT_PATHS and "to=" in (r.get("query") or "")


def redirect_bypass_retry(row, redirect_recent: list) -> bool:
    """지금 줄이 /redirect?to= 의 302(허용)이고, 같은 ip의 최근 REDIRECT_SPAN초 /redirect?to= 요청(지금 줄 포함)에
    서로 다른 query가 REDIRECT_MIN개 이상, 406(거절)이 1번 이상 있음 (허용 목록을 값을 바꿔가며 뚫음)"""
    if not is_redirect_to(row) or _status(row) != 302:
        return False
    tries = [r for r in redirect_recent if is_redirect_to(r)]
    if len({r.get("query") or "" for r in tries}) < REDIRECT_MIN:
        return False
    return any(_status(r) == 406 for r in tries)


def rhythm_eligible(r) -> bool:
    """AI 리듬에서 세는 요청: 정적 파일이 아니고, 브라우저가 아닌(sec-fetch 머리글이 없는) 요청"""
    if STATIC_PATH.search(r.get("path") or ""):
        return False
    return not (r.get("sec_fetch_mode") or (r.get("raw") or {}).get("sec_fetch_mode") or "")


def think_rhythm(recent: list) -> bool:
    """같은 ip의 앞 THINK_SPAN초 요청(지금 줄 포함, 시간순)에서 '묶음(3개 이상, 간격 2초 미만) 뒤 2~120초 쉼'이
    THINK_CYCLES_MIN번 이상이고, 그 쉼 길이가 들쭉날쭉함(변동계수 THINK_PAUSE_CV_MIN 이상). 지금 줄도 세는 요청이어야 함"""
    if not recent or not rhythm_eligible(recent[-1]):
        return False
    t = [float(r["time_unix_s"]) for r in recent if rhythm_eligible(r)]
    pauses, size = [], 1
    for a, b in zip(t, t[1:]):
        g = b - a
        if g < THINK_BURST_GAP:
            size += 1
            continue
        if size >= THINK_BURST_MIN and g <= THINK_PAUSE_MAX:
            pauses.append(g)
        size = 1
    if len(pauses) < THINK_CYCLES_MIN:
        return False
    mean = sum(pauses) / len(pauses)
    sd = (sum((p - mean) ** 2 for p in pauses) / len(pauses)) ** 0.5
    return mean > 0 and sd / mean >= THINK_PAUSE_CV_MIN


def add_window_fields(rows: list) -> None:
    """로그 파일용: 시간순 rows(prepare를 거친 것)에 differential_probe·redirect_bypass_retry·think_rhythm을 채움"""
    by_path, by_redirect, by_ip = defaultdict(deque), defaultdict(deque), defaultdict(deque)
    for r in rows:
        t = r["time_unix_s"]
        w = by_ip[r.get("ip")]
        w.append(r)
        while w[0]["time_unix_s"] < t - THINK_SPAN:
            w.popleft()
        r["think_rhythm"] = think_rhythm(list(w))
        d = by_path[(r.get("ip"), r.get("path"))]
        d.append(r)
        while d[0]["time_unix_s"] < t - DIFF_PROBE_SPAN:
            d.popleft()
        r["differential_probe"] = differential_probe(d)
        q = by_redirect[r.get("ip")]
        if is_redirect_to(r):
            q.append(r)
        while q and q[0]["time_unix_s"] < t - REDIRECT_SPAN:
            q.popleft()
        r["redirect_bypass_retry"] = redirect_bypass_retry(r, q)


# ---------------------------------------------------------------- 값 비교

def _match_value(actual, expected, mods) -> bool:
    if "expand" in mods:
        return False   # 예외 목록 자리. 목록이 비어 있으므로 항상 거짓
    if actual is None:
        actual = ""
    if expected is None:
        return actual == ""
    if isinstance(actual, bool):
        actual = int(actual)
    if isinstance(expected, bool):
        return str(actual).lower() in (("1", "true") if expected else ("0", "false", ""))
    if not mods:
        return str(actual) == str(expected)
    m = mods[0]
    if m == "contains":
        return str(expected) in str(actual)
    if m == "startswith":
        return str(actual).startswith(str(expected))
    if m == "endswith":
        return str(actual).endswith(str(expected))
    if m == "re":
        return re.search(str(expected), str(actual)) is not None
    try:
        a, e = float(actual), float(expected)
    except (TypeError, ValueError):
        return False
    return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[m]


@dataclass
class FieldCond:
    field: str
    mods: tuple
    values: list   # OR

    def match(self, row):
        actual = row.get(self.field)
        return any(_match_value(actual, v, self.mods) for v in self.values)


def _compile_map(m: dict) -> list:
    conds = []
    for key, val in m.items():
        name, *mods = str(key).split("|")
        unknown = set(mods) - MODIFIERS
        if unknown:
            raise RuleError(f"지원하지 않는 수식어: {unknown}")
        if len(mods) > 1:
            raise RuleError(f"수식어는 하나만: {key}")
        values = val if isinstance(val, list) else [val]
        if mods == ["re"]:
            for v in values:
                re.compile(str(v))
        conds.append(FieldCond(name.replace("-", "_"), tuple(mods), values))
    return conds


@dataclass
class Selection:
    groups: list   # 그룹 안은 AND, 그룹끼리 OR

    def match(self, row):
        """맞으면 (field, value), 아니면 None"""
        for conds in self.groups:
            if all(c.match(row) for c in conds):
                f = conds[0].field if conds else ""
                return f, row.get(f)
        return None


def compile_selection(spec) -> Selection:
    if isinstance(spec, dict):
        return Selection([_compile_map(spec)])
    if isinstance(spec, list) and all(isinstance(x, dict) for x in spec):
        return Selection([_compile_map(x) for x in spec])
    raise RuleError(f"지원하지 않는 selection 모양: {spec!r}")


# ---------------------------------------------------------------- condition

_TOKEN = re.compile(r"\s*(\(|\)|(?:1|all) of [\w*]+|[\w*]+)")


def _tokenize(text: str) -> list:
    tokens, pos, text = [], 0, text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise RuleError(f"condition을 읽을 수 없음: {text!r} (위치 {pos})")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def compile_condition(text: str, names: list):
    """condition 문자열 → (selection 결과 dict → bool) 함수"""
    tokens, pos = _tokenize(str(text)), 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        if pos >= len(tokens):
            raise RuleError(f"condition이 끝남: {text!r}")
        pos += 1
        return tokens[pos - 1]

    def names_for(pattern):
        found = list(names) if pattern == "them" else fnmatch.filter(names, pattern)
        if not found:
            raise RuleError(f"condition의 {pattern!r}에 맞는 selection이 없음")
        return found

    def atom():
        t = take()
        if t == "(":
            f = or_expr()
            if take() != ")":
                raise RuleError(f"괄호가 맞지 않음: {text!r}")
            return f
        if t.startswith(("1 of ", "all of ")):
            quant, pattern = t.split(" of ")
            sel = names_for(pattern)
            return (lambda r: any(r[n] for n in sel)) if quant == "1" else (lambda r: all(r[n] for n in sel))
        if t in ("and", "or", "not", ")"):
            raise RuleError(f"condition 문법 오류 ({t}): {text!r}")
        if t not in names:
            raise RuleError(f"없는 selection: {t}")
        return lambda r: r[t]

    def not_expr():
        if peek() == "not":
            take()
            f = not_expr()
            return lambda r: not f(r)
        return atom()

    def and_expr():
        f = not_expr()
        while peek() == "and":
            take()
            g, prev = not_expr(), f
            f = lambda r, a=prev, b=g: a(r) and b(r)
        return f

    def or_expr():
        f = and_expr()
        while peek() == "or":
            take()
            g, prev = and_expr(), f
            f = lambda r, a=prev, b=g: a(r) or b(r)
        return f

    func = or_expr()
    if pos != len(tokens):
        raise RuleError(f"condition 끝에 남은 것: {tokens[pos:]}")
    return func


# ---------------------------------------------------------------- 룰

def classify(name: str, xetra: dict, level=None):
    """(detector, kind, grade) 또는 None(detections에 쓰지 않음)"""
    if xetra.get("kind") and xetra.get("grade"):   # 예전 형식
        return xetra.get("detector", "rule"), xetra["kind"], xetra["grade"]
    if "signal" in xetra:
        sig = xetra["signal"]
        if sig not in SIGNAL_MAP:
            raise RuleError(f"{name}: 모르는 꼬리표 {sig!r}")
        if level == "informational":
            return None
        if sig == "AI 증거" and level not in AI_LEVELS:
            return "rule", "profile", "weak"
        if sig == "공격 증거" and level == "low":
            return "rule", "probe", "weak"
        return SIGNAL_MAP[sig]
    for pattern, meta in THEORI_MAP:
        if fnmatch.fnmatchcase(name, pattern):
            return meta
    raise RuleError(f"kind/grade를 정할 수 없음 (xetra.signal도, 대응표 항목도 없음): {name}")


@dataclass
class Rule:
    name: str
    title: str
    signal: str
    level: str
    meta: object            # (detector, kind, grade) 또는 None
    selections: dict = field(repr=False)
    condition: object = field(repr=False)
    dedupe: int = 0         # xetra.dedupe(초): 같은 IP로 이 시간 안에 쓴 근거가 있으면 다시 쓰지 않음. 0 = 요청마다
    matched_field: str = "" # xetra.matched_field: 근거(matched)에 남길 칸. 빈 값 = 맞은 조건의 첫 칸 (CONTRACTS.md 4절)
    author: str = ""        # 룰 파일 author. 외부 룰은 "원본: … / 수정: …" (알림에 원작자를 남길 때 씀, NOTICE)
    license: str = ""       # 룰 파일 license (SPDX). 빈 값 = 저장소 기본 Apache-2.0

    @property
    def detector(self):
        return self.meta[0]

    @property
    def kind(self):
        return self.meta[1]

    @property
    def grade(self):
        return self.meta[2]

    def match(self, row: dict):
        """맞으면 {"field", "value"}, 아니면 None"""
        hits = {n: s.match(row) for n, s in self.selections.items()}
        if not self.condition({n: h is not None for n, h in hits.items()}):
            return None
        if self.matched_field:   # 룰이 무엇을 보고 맞았든 근거에는 이 칸 (예: 미끼 표시로 걸려도 주소를 남김)
            return {"field": self.matched_field, "value": _plain(row.get(self.matched_field))}
        for n, h in hits.items():
            if h is not None and not n.startswith("filter"):
                f, v = h
                return {"field": f, "value": _plain(v)}
        return {"field": "", "value": None}


def _plain(v):
    """matched.value: 숫자·참거짓·None은 그대로, 나머지는 문자열"""
    return v if isinstance(v, (bool, int, float)) or v is None else str(v)


@dataclass
class Correlation:
    name: str
    title: str
    signal: str
    level: str
    meta: object
    type: str
    rules: list
    group_by: list
    timespan: int
    gte: int = 0
    field: str = ""
    author: str = ""
    license: str = ""


def _title(doc, xetra):
    return xetra.get("title") or doc.get("title") or doc.get("name")


def from_dict(doc: dict):
    name = doc.get("name") or doc.get("id")
    if not name:
        raise RuleError("name이 없음")
    xetra = doc.get("xetra") or {}
    level = doc.get("level")
    meta = classify(name, xetra, level)
    if "correlation" in doc:
        co = doc["correlation"]
        if co.get("type") not in ("event_count", "value_count", "temporal", "temporal_ordered"):
            raise RuleError(f"{name}: 지원하지 않는 상관 종류 {co.get('type')}")
        cond = co.get("condition") or {}
        return Correlation(name, _title(doc, xetra), xetra.get("signal", ""), level, meta, co["type"],
                           list(co["rules"]), list(co.get("group-by") or ["ip"]), secs(co["timespan"]),
                           int(cond.get("gte", 0)), cond.get("field") or co.get("field") or "",
                           str(doc.get("author") or ""), str(doc.get("license") or ""))
    det = dict(doc.get("detection") or {})
    cond = det.pop("condition", None)
    if not cond or not det:
        raise RuleError(f"{name}: detection/condition이 없음")
    sels = {k: compile_selection(v) for k, v in det.items()}
    mf = xetra.get("matched_field") or ""
    if mf and not re.fullmatch(r"[a-z_]+", str(mf)):
        raise RuleError(f"{name}: matched_field는 필드 이름 하나: {mf!r}")
    return Rule(name, _title(doc, xetra), xetra.get("signal", ""), level, meta, sels,
                compile_condition(cond, list(sels)), secs(xetra["dedupe"]) if xetra.get("dedupe") else 0, str(mf),
                str(doc.get("author") or ""), str(doc.get("license") or ""))


# 외부 룰의 author: "원본: <원작자>; <원작자> / 수정: <XETRA 작성자>" (docs/XETRA_룰_작성_규칙.md)
ORIGINAL_AUTHORS = re.compile(r"^원본:\s*(.+?)\s*/\s*수정:")


def original_authors(author: str) -> list:
    """외부 룰 author의 원작자 목록 ("원본: A; B / 수정: C" → [A, B]). 직접 작성한 룰은 []"""
    m = ORIGINAL_AUTHORS.match(author or "")
    return [a.strip() for a in m.group(1).split(";") if a.strip()] if m else []


def load_rules(rules_dir: str):
    """(단일 룰 목록, 상관 룰 목록). 잘못된 룰은 건너뛰고 이유를 출력"""
    singles, corrs = [], []
    for path in sorted(glob.glob(os.path.join(rules_dir, "*.yml"))):
        with open(path, encoding="utf-8") as f:
            docs = [d for d in yaml.safe_load_all(f) if d]
        for doc in docs:
            try:
                r = from_dict(doc)
            except (RuleError, KeyError, ValueError, re.error) as e:
                print(f"[룰] 건너뜀 {os.path.basename(path)}: {e}")
                continue
            (corrs if isinstance(r, Correlation) else singles).append(r)
    names = {r.name for r in singles}
    ok = []
    for c in corrs:
        miss = [x for x in c.rules if x not in names]
        if miss:
            print(f"[룰] 상관 룰 건너뜀 {c.name}: 없는 룰 {miss}")
        else:
            ok.append(c)
    return singles, ok


# ---------------------------------------------------------------- 실행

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
