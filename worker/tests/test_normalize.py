import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import collect  # noqa: E402
import normalize  # noqa: E402

REC = {
    "target": "juice-shop", "run_id": "", "method": "GET", "path": "/a%20b", "query": "q=%27",
    "status": 200, "time_unix_s": 1795583403.239, "duration_s": 0.001,
    "request_id": "abc", "host": "localhost", "user_agent": "-", "referer": "",
    "peer_ip": "172.22.0.1", "xff": "10.0.0.10, 172.22.0.5", "cf_connecting_ip": "",
    "request_bytes": 106, "response_body_bytes": 9943, "decoy": 0,
}


def test_row_keeps_values_and_maps_empty_to_null():
    row = normalize.to_log_row(REC, "xff")
    assert row["cs_uri_stem"] == "/a%20b"      # URL 디코딩 안 함
    assert row["cs_uri_query"] == "q=%27"
    assert row["cs_user_agent"] is None        # "-" → NULL
    assert row["cs_referer"] is None           # "" → NULL
    assert row["run_id"] is None
    assert row["decoy"] is False
    assert row["time"].timestamp() == 1795583403.239


def test_xff_first_value():
    assert normalize.to_log_row(REC, "xff")["c_ip"] == ipaddress.ip_address("10.0.0.10")


def test_bad_ip_falls_back_to_peer_ip():
    rec = {**REC, "xff": "not-an-ip"}
    assert normalize.to_log_row(rec, "xff")["c_ip"] == ipaddress.ip_address("172.22.0.1")


def test_no_ip_at_all_is_null():
    rec = {**REC, "xff": "", "peer_ip": "garbage"}
    assert normalize.to_log_row(rec, "xff")["c_ip"] is None


def test_decoy_flag():
    assert normalize.to_log_row({**REC, "decoy": 1}, "xff")["decoy"] is True


def test_noise():
    assert collect.is_noise({**REC, "user_agent": "healthcheck"})
    assert collect.is_noise({**REC, "request_id": ""})
    assert not collect.is_noise(REC)
