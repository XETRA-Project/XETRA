"""수집 룰(drop_paths, drop_ips) 테스트. DB 없이."""
import contextlib
import ipaddress
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import collect  # noqa: E402
import normalize  # noqa: E402

WORKER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 저장소에서는 <루트>/config, 컨테이너에서는 /app/config (마운트)
REPO_CONFIG = next((p for p in (os.path.join(os.path.dirname(WORKER), "config", "collect_rules.yml"),
                                collect.DEFAULT_RULES_PATH) if os.path.exists(p)), None)

REC = {
    "method": "GET", "path": "/", "query": "", "status": 200, "time_unix_s": 1795583403.239,
    "request_id": "abc", "user_agent": "Mozilla/5.0", "peer_ip": "172.22.0.1", "xff": "10.0.0.10",
}


def ruled(rec, rules, ip_field="xff"):
    return collect.is_ruled_out(rec, normalize.client_ip(rec, ip_field), rules)


# --- 경로 ---

@pytest.mark.parametrize("path, expected", [
    ("/health", True),          # 정확히 일치
    ("/health/live", True),     # "접두사/"로 시작
    ("/ping", True),
    ("/healthz", False),        # 경계가 아님
    ("/api/health", False),     # 중간에 있는 건 아님
    ("/HEALTH", False),         # 대소문자 구분 (값을 바꾸지 않음)
    ("/%68ealth", False),       # URL 디코딩 안 함
    ("/", False),
    ("/health/", True),
    ("/health/v1.2/db_main", True),
    # 다른 주소로 바뀔 수 있는 모양은 숨기지 않음
    ("/health/../rest/user/login", False),
    ("/health/..", False),
    ("/health/./x", False),
    ("/health/%2e%2e/ftp", False),
    ("/health/..;/ftp", False),
    ("/health/..\\ftp", False),
    ("/health//x", False),
    ("/ping/a'or'1", False),
])
def test_drop_paths_default(path, expected):
    assert ruled({**REC, "path": path}, collect.Rules()) is expected


@pytest.mark.parametrize("change", [
    {"query": "q=' or 1=1--"},                                  # 쿼리에 공격
    {"method": "POST"},                                         # 본문에 공격
    {"used_bait_token": 1}, {"used_bait_token": "1"}, {"honeytoken": "1"},   # 디코이 토큰을 든 요청
    {"bait_event": "token_reused"},
    {"raw_path": "/rest/x%2f..%2f..%2fhealth"},                 # 예전 로그: path는 nginx가 정리한 주소
    {"raw_path": "/rest/../health"},
])
def test_drop_path_keeps_requests_that_can_carry_an_attack(change):
    rec = {**REC, "path": "/health"}
    assert ruled(rec, collect.Rules())
    assert not ruled({**rec, **change}, collect.Rules())


def test_drop_path_plain_requests_still_dropped():
    for change in ({"method": "HEAD"}, {"query": "-"}, {"used_bait_token": 0}, {"used_bait_token": "0"},
                   {"bait_event": ""}, {"raw_path": "/health/live"}):
        assert ruled({**REC, "path": "/health", **change}, collect.Rules()), change


def test_drop_path_rule_with_trailing_slash():
    rules = collect.parse_rules({"drop_paths": ["/metrics/"]})
    assert ruled({**REC, "path": "/metrics"}, rules)
    assert ruled({**REC, "path": "/metrics/x"}, rules)
    assert not ruled({**REC, "path": "/metricsx"}, rules)


def test_empty_path_not_dropped():
    assert not ruled({**REC, "path": ""}, collect.Rules())
    assert not ruled({**REC, "path": "-"}, collect.Rules())


# --- IP ---

def test_drop_ips_single_and_cidr():
    rules = collect.parse_rules({"drop_paths": [], "drop_ips": ["10.0.0.10", "192.168.0.0/24", "::1"]})
    assert ruled(REC, rules)                                    # 10.0.0.10 (xff)
    assert ruled({**REC, "xff": "192.168.0.77"}, rules)         # CIDR 안
    assert not ruled({**REC, "xff": "192.168.1.1"}, rules)      # CIDR 밖
    assert ruled({**REC, "xff": "::1"}, rules)                  # IPv6
    assert not ruled({**REC, "xff": "10.0.0.11"}, rules)


def test_drop_ips_uses_client_ip_field():
    """c_ip와 같은 IP로 비교: CLIENT_IP_FIELD=peer_ip면 xff는 보지 않음"""
    rules = collect.parse_rules({"drop_ips": ["10.0.0.10"]})
    assert not ruled(REC, rules, ip_field="peer_ip")
    # xff가 IP가 아니면 peer_ip로 물러남
    rules = collect.parse_rules({"drop_ips": ["172.22.0.0/16"]})
    assert ruled({**REC, "xff": "garbage"}, rules)


def test_no_ip_not_dropped():
    rules = collect.parse_rules({"drop_ips": ["0.0.0.0/0"]})
    assert not ruled({**REC, "xff": "", "peer_ip": "garbage"}, rules)


def test_default_has_no_ips():
    assert collect.Rules().drop_ips == ()
    assert not ruled(REC, collect.Rules())


# --- 파일 읽기 ---

@pytest.mark.skipif(REPO_CONFIG is None, reason="config/collect_rules.yml을 찾을 수 없음")
def test_repo_config_file_matches_defaults():
    rules = collect.load_rules(REPO_CONFIG)
    assert rules.drop_paths == ("/health", "/ping")
    assert rules.drop_ips == ()


def test_missing_keys_use_defaults():
    rules = collect.parse_rules({})
    assert rules.drop_paths == ("/health", "/ping")
    assert rules.drop_ips == ()
    assert collect.parse_rules(None) == collect.Rules()


def test_parse_ips_to_networks():
    rules = collect.parse_rules({"drop_ips": ["10.0.0.5", "10.1.0.0/16"]})
    assert rules.drop_ips == (ipaddress.ip_network("10.0.0.5/32"), ipaddress.ip_network("10.1.0.0/16"))


@pytest.mark.parametrize("data", [
    [],                                   # 최상위가 맵이 아님
    {"drop_paths": "/health"},            # 목록이 아님
    {"drop_paths": ["health"]},           # '/'로 시작 안 함
    {"drop_ips": ["not-an-ip"]},
    {"drop_ips": [10]},
    {"drop_path": ["/x"]},                # 오타 (모르는 항목)
])
def test_parse_rejects_bad_format(data):
    with pytest.raises(ValueError):
        collect.parse_rules(data)


def test_load_missing_file_warns_and_defaults(tmp_path, capsys):
    rules = collect.load_rules(str(tmp_path / "nope.yml"))
    assert rules == collect.Rules()
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "[수집 경고]" in out


@pytest.mark.parametrize("text", [
    "drop_paths: [/health\n",             # YAML 문법 오류
    "drop_ips: [nope]\n",                 # 값 오류
])
def test_load_bad_file_warns_and_defaults(tmp_path, capsys, text):
    p = tmp_path / "rules.yml"
    p.write_text(text, encoding="utf-8")
    assert collect.load_rules(str(p)) == collect.Rules()
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "[수집 경고]" in out


def test_load_valid_file(tmp_path):
    p = tmp_path / "rules.yml"
    p.write_text("drop_paths: [/status]\ndrop_ips: [10.9.0.0/16]\n", encoding="utf-8")
    rules = collect.load_rules(str(p))
    assert rules.drop_paths == ("/status",)
    assert rules.drop_ips == (ipaddress.ip_network("10.9.0.0/16"),)


# --- collect()에서 버린 줄도 커서가 넘어가는지 (가짜 DB) ---

class FakeDb:
    """collect()가 쓰는 만큼만 흉내 낸 연결"""
    def __init__(self):
        self.cursor_row = None   # cursors 테이블의 (inode, offset)
        self.logs = []

    def cursor(self):
        return FakeCursor(self)

    def transaction(self):
        return contextlib.nullcontext()


class FakeCursor:
    def __init__(self, db):
        self.db = db
        self.rowcount = 0
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        if sql.startswith("SELECT"):
            self._row = self.db.cursor_row
        elif "INTO cursors" in sql:
            self.db.cursor_row = (params[1], params[2])
        elif "INTO logs" in sql:
            self.db.logs.append(params)
            self.rowcount = 1

    def fetchone(self):
        return self._row


def test_collect_skips_ruled_lines_and_advances_cursor(tmp_path, capsys):
    lines = [
        {**REC, "request_id": "a", "path": "/"},
        {**REC, "request_id": "b", "path": "/health"},                       # 룰(경로)
        {**REC, "request_id": "c", "path": "/x", "xff": "10.9.9.9"},         # 룰(IP)
        {**REC, "request_id": "d", "user_agent": "healthcheck"},             # 노이즈 (내부 peer_ip + "/")
        {**REC, "request_id": "", "path": "/y"},                             # 노이즈
        {**REC, "request_id": "e", "path": "/healthz"},
        {**REC, "request_id": "f", "user_agent": "healthcheck",              # UA·XFF를 속인 외부 요청: 저장
         "peer_ip": "203.0.113.9", "xff": "127.0.0.1"},
    ]
    f = tmp_path / "access.jsonl"
    data = "".join(json.dumps(r) + "\n" for r in lines).encode()
    f.write_bytes(data)

    db = FakeDb()
    rules = collect.parse_rules({"drop_ips": ["10.9.0.0/16"]})
    res = collect.collect(db, str(f), "xff", rules)

    assert (res.read, res.inserted, res.noise, res.ruled, res.failed) == (7, 3, 2, 2, 0)
    assert [p["request_id"] for p in db.logs] == ["a", "e", "f"]
    assert db.cursor_row[1] == len(data)                                     # 버린 줄 포함 끝까지
    assert "[수집] 읽음 7 / 버림 4 (노이즈 2, 룰 2)" in capsys.readouterr().out


def test_collect_all_lines_ruled_still_advances_cursor(tmp_path):
    f = tmp_path / "access.jsonl"
    data = (json.dumps({**REC, "path": "/ping"}) + "\n").encode()
    f.write_bytes(data)
    db = FakeDb()
    res = collect.collect(db, str(f), "xff", collect.Rules())
    assert (res.inserted, res.ruled) == (0, 1)
    assert db.cursor_row[1] == len(data)
