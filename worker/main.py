"""worker: 1초마다 수집 → 탐지 → 판정 (→ 알림)"""
import os
import signal
import sys
import time

import psycopg

import collect
import db
import detect
import judge

LOG_DIR = os.environ.get("LOG_DIR", "/logs")
ACCESS_LOG = os.path.join(LOG_DIR, os.environ.get("LOG_FILE", "access.jsonl"))
CLIENT_IP_FIELD = os.environ.get("CLIENT_IP_FIELD", "peer_ip")
COLLECT_RULES = os.environ.get("COLLECT_RULES", collect.DEFAULT_RULES_PATH)


def _stop(*_):
    print("[worker] 종료")
    sys.exit(0)


def main():
    signal.signal(signal.SIGTERM, _stop)
    print(f"[worker] 시작: {ACCESS_LOG}, CLIENT_IP_FIELD={CLIENT_IP_FIELD}")
    collect_rules = collect.load_rules(COLLECT_RULES)
    print(f"[worker] 수집 룰: drop_paths={list(collect_rules.drop_paths)}, "
          f"drop_ips={[str(n) for n in collect_rules.drop_ips]}")
    rules = detect.load_rules()
    print(f"[worker] 탐지 룰 {len(rules)}개 (단일 {len(rules.singles)}, 상관 {len(rules.corrs)})")
    judge.set_rule_credits(rules)   # 알림에 외부 룰 원작자를 남김 (NOTICE)
    db.apply_schema()   # 새로 더한 표(예: decoy_hits)가 기존 DB에도 생기게 (모두 IF NOT EXISTS)
    conn = db.connect()
    while True:
        try:
            collect.collect(conn, ACCESS_LOG, CLIENT_IP_FIELD, collect_rules)   # 배치 로그는 collect가 출력
            d = detect.detect(conn, rules)
            j, k = judge.judge(conn)
            if d or j:
                print(f"탐지 {d} / 사건 {k}")
            judge.send_alerts(conn)
        except psycopg.OperationalError as e:
            print(f"[worker] DB 연결 끊김, 다시 연결: {e}")
            conn = db.connect()
        time.sleep(1)


if __name__ == "__main__":
    main()
