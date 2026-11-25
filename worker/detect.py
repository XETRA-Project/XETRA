"""③ 탐지: rules/sigma/*.yml을 새 logs 줄에 실행해 detections에 쓰기

- Sigma 실행기 (docs/SKELETON.md "Sigma 실행기 최소 요구"): 룰 판정은 DB 없이 도는 순수 함수
- kind/grade/detector/title: 룰의 xetra: 블록 → docs/CONTRACTS.md 4절 대응표·제목 표 → Sigma title
- 디코이 토큰으로 원래 IP(linked_ip) 찾기
- detections INSERT와 커서 갱신은 한 트랜잭션
"""
import fnmatch
import glob
import os
import re
from dataclasses import dataclass, field

import yaml
from psycopg.types.json import Jsonb

RULES_DIR = os.environ.get("RULES_DIR", "/app/rules/sigma")
DECOY_PATH = os.environ.get("DECOY_PATH", "/api/internal/v3-k9x2/")
BATCH = 1000

MODIFIERS = {"contains", "startswith", "endswith", "expand"}

# CONTRACTS.md 4절: theori 룰 대응표 (xetra: 블록이 없을 때). 위에서부터 먼저 맞는 것.
#   값 None = 단독으로 detections에 쓰지 않음
THEORI_MAP = [
    ("web_artex_norma_webfetch_user_agent", ("rule", "tool_fingerprint", "medium")),
    ("web_artex_*_user_agent", ("rule", "tool_fingerprint", "strong")),
    ("web_cyberstrikeai_user_agent", ("rule", "tool_fingerprint", "strong")),
    ("web_hexstrike_user_agent", ("rule", "tool_fingerprint", "strong")),
    ("web_pentagi_searcher_user_agent", ("rule", "tool_fingerprint", "strong")),
    ("web_generic_*", ("rule", "scanner_ua", "weak")),
    ("web_aipt_*_base", None),
]

# CONTRACTS.md 4절 "제목" 표
TITLE_BY_RULE = [
    ("web_generic_scanner_user_agents", "스캐너 UA"),
    ("web_artex_*_user_agent", "ARTEX 도구 지문"),
    ("web_cyberstrikeai_user_agent", "CyberStrikeAI 도구 지문"),
    ("web_hexstrike_user_agent", "HexStrike 도구 지문"),
    ("web_pentagi_searcher_user_agent", "PentAGI 도구 지문"),
]
TITLE_BY_KIND = {
    "404_burst": "404 응답 급증",
    "path_burst": "경로 탐색 급증",
    "request_burst": "요청 폭주",
    "repeat": "같은 요청 반복",
    "empty_ua": "UA 없는 요청 폭주",
    "ua_rotation": "UA 교체",
}


class RuleError(Exception):
    pass


# ---------------------------------------------------------------- 필드 비교

def _field_name(sigma_field: str) -> str:
    return sigma_field.replace("-", "_")


def _match_value(actual, expected, mods) -> bool:
    if "expand" in mods:
        return False  # 예외 목록 자리. 목록이 비어 있으므로 항상 거짓
    if expected is None:
        return actual is None
    if actual is None:
        return False
    if isinstance(expected, bool) or isinstance(actual, bool):
        return actual is expected if isinstance(actual, bool) else str(actual).lower() == str(expected).lower()
    a, e = str(actual).lower(), str(expected).lower()
    if "contains" in mods:
        return e in a
    if "startswith" in mods:
        return a.startswith(e)
    if "endswith" in mods:
        return a.endswith(e)
    return a == e


@dataclass
class FieldCond:
    field: str          # logs 칸 이름 (밑줄)
    mods: tuple
    values: list        # OR

    def match(self, row: dict):
        actual = row.get(self.field)
        for v in self.values:
            if _match_value(actual, v, self.mods):
                return True
        return False


def _compile_map(m: dict) -> list:
    conds = []
    for key, val in m.items():
        name, *mods = str(key).split("|")
        unknown = set(mods) - MODIFIERS
        if unknown:
            raise RuleError(f"지원하지 않는 수식어: {unknown}")
        values = val if isinstance(val, list) else [val]
        conds.append(FieldCond(_field_name(name), tuple(mods), values))
    return conds


@dataclass
class Selection:
    groups: list  # [[FieldCond, ...], ...]  그룹 안은 AND, 그룹끼리 OR

    def match(self, row: dict):
        """맞으면 (field, value) 반환, 아니면 None"""
        for conds in self.groups:
            if all(c.match(row) for c in conds):
                first = conds[0] if conds else None
                return (first.field, row.get(first.field)) if first else ("", None)
        return None


def compile_selection(spec) -> Selection:
    if isinstance(spec, dict):
        return Selection([_compile_map(spec)])
    if isinstance(spec, list) and all(isinstance(x, dict) for x in spec):
        return Selection([_compile_map(x) for x in spec])  # 맵의 목록: 맵끼리 OR
    raise RuleError(f"지원하지 않는 selection 모양: {spec!r}")


# ---------------------------------------------------------------- condition

_TOKEN = re.compile(r"\s*(\(|\)|(?:1|all) of [\w*]+|[\w*]+)")


def _tokenize(text: str) -> list:
    tokens, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise RuleError(f"condition을 읽을 수 없음: {text!r} (위치 {pos})")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def compile_condition(text: str, names: list):
    """condition 문자열 → (selection 결과 dict → bool) 함수"""
    tokens = _tokenize(text)
    pos = 0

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
        if t.startswith("1 of ") or t.startswith("all of "):
            quant, pattern = t.split(" of ")
            sel = names_for(pattern)
            if quant == "1":
                return lambda r: any(r[n] for n in sel)
            return lambda r: all(r[n] for n in sel)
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

def classify(name: str, xetra: dict):
    """(detector, kind, grade) 또는 None(단독으로 쓰지 않음)"""
    if xetra:
        return xetra.get("detector", "rule"), xetra["kind"], xetra["grade"]
    for pattern, meta in THEORI_MAP:
        if fnmatch.fnmatchcase(name, pattern):
            return meta
    raise RuleError(f"kind/grade를 정할 수 없음 (xetra: 블록도, 대응표 항목도 없음): {name}")


def resolve_title(name: str, kind: str, xetra: dict, sigma_title: str) -> str:
    """xetra.title → 제목 표(룰 이름, kind) → Sigma title"""
    if xetra and xetra.get("title"):
        return xetra["title"]
    for pattern, title in TITLE_BY_RULE:
        if fnmatch.fnmatchcase(name, pattern):
            return title
    return TITLE_BY_KIND.get(kind) or sigma_title or name


@dataclass
class Rule:
    name: str
    title: str
    detector: str
    kind: str
    grade: str
    selections: dict = field(repr=False)
    condition: object = field(repr=False)

    @classmethod
    def from_dict(cls, doc: dict):
        """룰 YAML 한 문서 → Rule. 단독으로 쓰지 않는 룰이면 None"""
        name = doc.get("name") or doc.get("id")
        if not name:
            raise RuleError("name이 없음")
        det = dict(doc.get("detection") or {})
        cond = det.pop("condition", None)
        if not cond or not det:
            raise RuleError(f"{name}: detection/condition이 없음")
        xetra = doc.get("xetra") or {}
        meta = classify(name, xetra)
        if meta is None:
            return None
        detector, kind, grade = meta
        selections = {k: compile_selection(v) for k, v in det.items()}
        return cls(
            name=name,
            title=resolve_title(name, kind, xetra, doc.get("title")),
            detector=detector, kind=kind, grade=grade,
            selections=selections,
            condition=compile_condition(cond, list(selections)),
        )

    def match(self, row: dict):
        """맞으면 matched dict {"field", "value"}, 아니면 None"""
        hits = {n: s.match(row) for n, s in self.selections.items()}
        if not self.condition({n: h is not None for n, h in hits.items()}):
            return None
        # 근거로 보일 값: 맞은 selection 중 filter가 아닌 첫 번째
        for n, h in hits.items():
            if h is not None and not n.startswith("filter"):
                f, v = h
                return {"field": f, "value": v if isinstance(v, (bool, int, float)) or v is None else str(v)}
        return {"field": "", "value": None}


def load_rules(rules_dir: str = RULES_DIR) -> list:
    rules = []
    for path in sorted(glob.glob(os.path.join(rules_dir, "*.yml"))):
        with open(path, encoding="utf-8") as f:
            docs = [d for d in yaml.safe_load_all(f) if d]
        for doc in docs:
            if "detection" not in doc:
                continue  # 상관 룰 등 (뼈대에서는 실행 안 함)
            try:
                rule = Rule.from_dict(doc)
            except RuleError as e:
                print(f"[탐지] 룰 건너뜀 {os.path.basename(path)}: {e}")
                continue
            if rule:
                rules.append(rule)
    return rules


def match_row(rules: list, row: dict) -> list:
    """logs 한 줄(dict) → [(Rule, matched), ...]"""
    out = []
    for rule in rules:
        m = rule.match(row)
        if m is not None:
            out.append((rule, m))
    return out


def decoy_token(path, prefix: str = DECOY_PATH):
    """/api/internal/v3-k9x2/<토큰>/users → 토큰"""
    if not path or not path.startswith(prefix):
        return None
    token = path[len(prefix):].split("/", 1)[0]
    return token or None


# ---------------------------------------------------------------- DB

LOG_COLUMNS = ["id", "time", "source", "c_ip", "cs_method", "cs_uri_stem", "cs_uri_query",
               "sc_status", "cs_user_agent", "cs_referer", "cs_host", "bytes", "req_time",
               "decoy", "request_id", "testbed", "run_id", "ja3", "ja4"]

INSERT_SQL = """
INSERT INTO detections (log_id, c_ip, time, detector, rule_id, title, grade, kind, matched, linked_ip)
VALUES (%(log_id)s, %(c_ip)s, %(time)s, %(detector)s, %(rule_id)s, %(title)s, %(grade)s, %(kind)s,
        %(matched)s, %(linked_ip)s)
ON CONFLICT DO NOTHING
"""


def _linked_ip(cur, row: dict):
    token = decoy_token(row.get("cs_uri_stem"))
    if not token:
        return None
    cur.execute("SELECT c_ip FROM logs WHERE request_id = %s", (token,))
    found = cur.fetchone()
    if found and found[0] is not None and found[0] != row["c_ip"]:
        return found[0]
    return None


def detect(conn, rules: list) -> int:
    """cursors('detect') 이후 logs를 한 묶음 처리. 넣은 detections 수 반환."""
    inserted = 0
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT last_id FROM cursors WHERE name = 'detect' FOR UPDATE")
        r = cur.fetchone()
        last_id = (r[0] or 0) if r else 0
        cur.execute(f"SELECT {', '.join(LOG_COLUMNS)} FROM logs WHERE id > %s ORDER BY id LIMIT %s",
                    (last_id, BATCH))
        rows = [dict(zip(LOG_COLUMNS, t)) for t in cur.fetchall()]
        if not rows:
            return 0
        for row in rows:
            if row["source"] != "web" or row["c_ip"] is None:
                continue
            try:
                with conn.transaction():  # savepoint: 이 줄만 되돌림
                    inserted += _detect_row(cur, rules, row)
            except Exception as e:  # 룰 하나 때문에 탐지가 멈추지 않게
                print(f"[탐지 오류] logs.id={row['id']}: {type(e).__name__}: {e}")
        cur.execute(
            "INSERT INTO cursors (name, last_id, updated_at) VALUES ('detect', %s, now()) "
            "ON CONFLICT (name) DO UPDATE SET last_id = EXCLUDED.last_id, updated_at = now()",
            (rows[-1]["id"],),
        )
    return inserted


def _detect_row(cur, rules: list, row: dict) -> int:
    inserted = 0
    for rule, matched in match_row(rules, row):
        linked = _linked_ip(cur, row) if rule.kind == "decoy" else None
        cur.execute(INSERT_SQL, {
            "log_id": row["id"], "c_ip": row["c_ip"], "time": row["time"],
            "detector": rule.detector, "rule_id": rule.name, "title": rule.title,
            "grade": rule.grade, "kind": rule.kind, "matched": Jsonb(matched),
            "linked_ip": linked,
        })
        inserted += cur.rowcount
    return inserted
