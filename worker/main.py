"""worker: 1초마다 수집 (→ 탐지 → 판정은 다음 단계에서)"""
import os
import signal
import sys
import time

import psycopg

import collect
import db

LOG_DIR = os.environ.get("LOG_DIR", "/logs")
ACCESS_LOG = os.path.join(LOG_DIR, "access.jsonl")
CLIENT_IP_FIELD = os.environ.get("CLIENT_IP_FIELD", "peer_ip")


def _stop(*_):
    print("[worker] 종료")
    sys.exit(0)


def main():
    signal.signal(signal.SIGTERM, _stop)
    print(f"[worker] 시작: {ACCESS_LOG}, CLIENT_IP_FIELD={CLIENT_IP_FIELD}")
    conn = db.connect()
    while True:
        try:
            r = collect.collect(conn, ACCESS_LOG, CLIENT_IP_FIELD)
            if r.inserted or r.dropped or r.failed:
                print(f"수집 {r.inserted} (버림 {r.dropped}, 실패 {r.failed})")
        except psycopg.OperationalError as e:
            print(f"[worker] DB 연결 끊김, 다시 연결: {e}")
            conn = db.connect()
        time.sleep(1)


if __name__ == "__main__":
    main()
