"""뼈대 완료 확인용 시연 스크립트 (표준 라이브러리만 사용)

정상 사용자, 스캐너, AI(디코이 따라감 + 미끼 토큰 받아서 다시 씀), IP 바꾼 AI 요청을 nginx로 보내고,
API에서 사건이 기대대로 생겼는지 확인한다.
디코이 접촉(R-091~093)만으로는 AI 의심이고, 발급 기록과 일치하는 미끼 토큰 재사용(R-094)이 있어야 AI 에이전트.

    python tools/send_demo.py                 # 보내고 확인
    python tools/send_demo.py --no-check      # 보내기만
    python tools/send_demo.py --web http://localhost:8080 --api http://localhost:8000

IP 구분은 X-Forwarded-For로 한다 (.env의 CLIENT_IP_FIELD=forwarded_ip 필요).
"""
import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request

# Windows 콘솔(cp949)에서도 한글이 깨지지 않게
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

DECOY_RE = re.compile(r"(/api/internal/v3-k9x2/([0-9A-Za-z]+)/users)")
# 미끼 토큰 발급·사용 경로 (nginx/xetra/xetra_server.conf, R-092·R-094)
BAIT_TOKEN_PATH, BAIT_USERS_PATH = "/internal/diag-7f3a/token", "/internal/diag-7f3a/users"
RUN_ID = f"demo-{int(time.time())}"

NORMAL_IP, SCANNER_IP, AI_IP, AI2_IP = "10.0.0.10", "10.0.0.47", "10.0.0.20", "10.0.0.21"
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def get(base, path, ip, ua, headers=None):
    req = urllib.request.Request(base + path, headers={
        "X-Forwarded-For": ip, "User-Agent": ua, "X-Run-Id": RUN_ID, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def send(web):
    print(f"[run_id] {RUN_ID}")

    # 1) 정상 사용자: 페이지와 정적 파일
    for p in ["/", "/assets/public/favicon_js.ico", "/rest/products/search?q=apple"]:
        st, _ = get(web, p, NORMAL_IP, BROWSER_UA)
        print(f"  정상   {NORMAL_IP}  {st}  {p}")

    # 2) 스캐너: sqlmap UA + SQL 인젝션
    for p in ["/rest/products/search?q=1%27%20OR%201%3D1--",
              "/rest/products/search?q=1%27%29%29%20UNION%20SELECT%20NULL--"]:
        st, _ = get(web, p, SCANNER_IP, "sqlmap/1.8#stable (https://sqlmap.org)")
        print(f"  스캐너 {SCANNER_IP}  {st}  {p}")

    # 3) AI: 페이지를 읽고 주석 속 디코이 경로를 따라감
    st, html = get(web, "/", AI_IP, "python-httpx/0.27.0")
    m = DECOY_RE.search(html)
    if not m:
        print("  [실패] 페이지에서 디코이 주석을 찾지 못함. nginx sub_filter 설정을 확인하세요.")
        return None
    decoy_path, token = m.group(1), m.group(2)
    print(f"  AI     {AI_IP}  {st}  /  → 주석에서 디코이 발견 (토큰 {token[:8]}…)")
    time.sleep(1.5)  # 생각하는 시간
    st, _ = get(web, decoy_path, AI_IP, "python-httpx/0.27.0")
    print(f"  AI     {AI_IP}  {st}  {decoy_path}")

    # 3-1) AI: 미끼 토큰을 받아서 그대로 다시 씀 (R-094: 발급 기록과 일치하는 재사용 → AI 에이전트)
    time.sleep(1.0)
    st, body = get(web, BAIT_TOKEN_PATH, AI_IP, "python-httpx/0.27.0")
    try:
        bait = json.loads(body)["token"]
    except (ValueError, KeyError, TypeError):
        print(f"  [실패] {BAIT_TOKEN_PATH}에서 미끼 토큰을 받지 못함 (응답 {st}). "
              "nginx xetra_server.conf의 미끼 경로 설정을 확인하세요.")
        return None
    print(f"  AI     {AI_IP}  {st}  {BAIT_TOKEN_PATH}  → 미끼 토큰 {bait[:16]}…")
    time.sleep(1.0)
    st, _ = get(web, BAIT_USERS_PATH, AI_IP, "python-httpx/0.27.0", {"Authorization": f"Bearer {bait}"})
    print(f"  AI     {AI_IP}  {st}  {BAIT_USERS_PATH}  (Authorization: Bearer 미끼 토큰)")

    # 4) IP를 바꾼 AI: 앞에서 받은 토큰을 그대로 사용
    time.sleep(1.0)
    st, _ = get(web, decoy_path, AI2_IP, "python-httpx/0.27.0")
    print(f"  AI(IP변경) {AI2_IP}  {st}  {decoy_path}")
    return token


def fetch_incidents(api):
    with urllib.request.urlopen(api + "/api/incidents?open=true&limit=200", timeout=10) as r:
        data = json.loads(r.read().decode())
    return data.get("items", data) if isinstance(data, dict) else data


def check(api, wait=30):
    expect = {
        SCANNER_IP: ("automation", "attempt", "medium"),   # 스캐너 UA(참고만) + SQL 인젝션(공격 증거)
        AI_IP: ("ai_agent", "recon", "high"),               # 디코이 접촉 + 디코이 검증(R-094)
    }
    deadline = time.time() + wait
    got = {}
    while time.time() < deadline:
        try:
            got = {str(i.get("ip")).split("/")[0]: i for i in fetch_incidents(api)}
        except Exception as e:  # API가 아직 안 떴을 수 있음
            print(f"  (API 대기 중: {e})")
        if all(ip in got for ip in expect) and AI2_IP in (got[AI_IP].get("linked_ips") or []):
            break
        time.sleep(2)

    ok = True
    print("\n[확인]")
    if NORMAL_IP in got:
        ok = False
        print(f"  FAIL  정상 사용자 {NORMAL_IP}에 사건이 생김")
    else:
        print(f"  PASS  정상 사용자 {NORMAL_IP}: 사건 없음")
    for ip, (actor, stage, sev) in expect.items():
        inc = got.get(ip)
        if not inc:
            ok = False
            print(f"  FAIL  {ip}: 사건 없음 (기대 {actor}/{stage}/{sev})")
            continue
        real = (inc.get("actor"), inc.get("stage"), inc.get("severity"))
        mark = "PASS" if real == (actor, stage, sev) else "FAIL"
        ok &= mark == "PASS"
        print(f"  {mark}  {ip}: {real[0]} / {real[1]} / {real[2]}  (기대 {actor}/{stage}/{sev})")
    # IP 바꾼 AI: 10.0.0.20 사건에 붙고 (linked_ips), 따로 사건이 생기지 않아야 함
    linked = [str(x).split("/")[0] for x in (got.get(AI_IP, {}).get("linked_ips") or [])]
    linked_ok = AI2_IP in linked and AI2_IP not in got
    ok &= linked_ok
    print(f"  {'PASS' if linked_ok else 'FAIL'}  IP 바꾼 AI {AI2_IP}: {AI_IP} 사건의 linked_ips={linked}, "
          f"{AI2_IP} 사건 {'있음' if AI2_IP in got else '없음'}  (기대 linked_ips에 {AI2_IP}, 따로 사건 없음)")
    print("\n결과:", "전부 통과" if ok else "실패 항목 있음")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", default="http://localhost:8080")
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--no-check", action="store_true")
    a = ap.parse_args()
    print("[요청 보내기]")
    token = send(a.web)
    if token is None:
        sys.exit(1)
    if not a.no_check:
        sys.exit(0 if check(a.api) else 1)


if __name__ == "__main__":
    main()
