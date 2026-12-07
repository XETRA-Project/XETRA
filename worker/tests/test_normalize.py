import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import collect  # noqa: E402
import normalize  # noqa: E402

REC = {
    "target": "juice-shop", "run_id": "", "method": "GET", "path": "/a%20b", "query": "q=%27",
    "status": 200, "time_unix_s": 1795583403.239, "response_time": 0.001,
    "request_id": "abc", "host": "localhost", "user_agent": "-", "referer": "",
    "peer_ip": "172.22.0.1", "forwarded_ip": "10.0.0.10, 172.22.0.5", "cf_connecting_ip": "",
    "request_bytes": 106, "response_size": 9943, "decoy": 0,
    "token_header": "", "token_unsigned": "", "body": "", "used_bait_token": 0,
}


def test_row_keeps_values_and_maps_empty_to_null():
    row = normalize.to_log_row(REC, "forwarded_ip")
    assert row["path"] == "/a%20b"           # URL 디코딩 안 함
    assert row["query"] == "q=%27"
    assert row["user_agent"] is None         # "-" → NULL
    assert row["referer"] is None            # "" → NULL
    assert row["run_id"] is None
    assert row["decoy"] is False
    assert row["used_bait_token"] is False
    assert row["response_size"] == 9943
    assert row["time"].timestamp() == 1795583403.239


def test_forwarded_ip_first_value():
    assert normalize.to_log_row(REC, "forwarded_ip")["ip"] == ipaddress.ip_address("10.0.0.10")


def test_old_names_still_work():
    old = {**REC, "xff": REC["forwarded_ip"], "response_body_bytes": 1, "duration_s": 0.5,
           "raw_path": "/x%27", "path": "/x'", "honeytoken": 1}
    for k in ("forwarded_ip", "response_size", "response_time", "used_bait_token"):
        old.pop(k)
    row = normalize.to_log_row(old, "xff")   # 예전 CLIENT_IP_FIELD 값도 됨
    assert row["ip"] == ipaddress.ip_address("10.0.0.10")
    assert (row["path"], row["response_size"], row["response_time"]) == ("/x%27", 1, 0.5)
    assert row["used_bait_token"] is True


def test_bad_ip_falls_back_to_peer_ip():
    rec = {**REC, "forwarded_ip": "not-an-ip"}
    assert normalize.to_log_row(rec, "forwarded_ip")["ip"] == ipaddress.ip_address("172.22.0.1")


def test_no_ip_at_all_is_null():
    rec = {**REC, "forwarded_ip": "", "peer_ip": "garbage"}
    assert normalize.to_log_row(rec, "forwarded_ip")["ip"] is None


def test_flags():
    assert normalize.to_log_row({**REC, "decoy": 1}, "forwarded_ip")["decoy"] is True
    assert normalize.to_log_row({**REC, "used_bait_token": 1}, "forwarded_ip")["used_bait_token"] is True
    assert normalize.to_log_row({**REC, "token_unsigned": 1}, "forwarded_ip")["token_unsigned"] == "1"


HEALTH = {**REC, "user_agent": "healthcheck", "path": "/", "query": ""}   # 진짜 헬스체크 모양


def noise(rec):
    return collect.is_noise(rec, collect.peer_ip(rec), collect.Rules())


def test_noise():
    assert noise(HEALTH)                                   # 내부 IP(172.22.0.1) + 헬스체크 모양
    assert noise({**REC, "request_id": ""})                # request_id 없음
    assert not noise(REC)


def test_noise_healthcheck_ua_alone_is_not_dropped():
    """User-Agent는 공격자가 바꿀 수 있으므로 그것만으로는 버리지 않음"""
    assert not noise({**HEALTH, "peer_ip": "203.0.113.9"})          # 외부에서 온 healthcheck UA
    assert not noise({**HEALTH, "path": "/rest/admin"})              # 헬스체크 모양이 아님
    assert not noise({**HEALTH, "query": "q=1"})


def test_noise_ignores_spoofed_forwarded_ip():
    """X-Forwarded-For를 127.0.0.1로 속여도 접속 주소(peer_ip)가 외부면 버리지 않음"""
    spoof = {**HEALTH, "peer_ip": "203.0.113.9", "forwarded_ip": "127.0.0.1"}
    assert not noise(spoof)
