"""뼈대 완료 확인용 시연 스크립트 (표준 라이브러리만 사용)

정상 사용자, 스캐너, AI(디코이 따라감 + 미끼 토큰 받아서 다시 씀 + 공격), IP 바꾼 AI,
토큰만 써 본 방문자(공격 없음), 설정 파일 속 토큰을 쓴 AI, 가짜 직원 공지(D-11)를 따라간 AI,
robots.txt의 디코이 관리 주소가 안내한 토큰을 쓴 방문자(2026-12-30) 요청을 nginx로 보내고,
API에서 사건이 기대대로 생겼는지 확인한다.
2단계 판정 (2026-12-09): 디코이 접촉(R-091~093)이나 디코이 검증(R-094)만으로는 AI 의심이고,
디코이 검증과 공격 행동 근거(AI 증거 룰·웹 공격)가 같은 사건에 있어야 AI 에이전트.
2026-12-16: AI 에이전트에는 R-099(디코이 주소에 토큰만 넣은 요청과 역할 머리글만 넣은 요청을 1초 안에 같이 보냄)도 있어야 함.
토큰 한 갈래만 따라간 AI(3·6번)는 공격이 있어도 AI 의심, 머리글 위조와 토큰 재사용을 바로 이어 보낸 AI(7번)만 AI 에이전트.
미끼 계획서에서 설정 파일·가짜 직원 공지를 끈 설치면 R-099를 요구하지 않아 3·6번도 AI 에이전트 (docs/CONTRACTS.md 맨 앞 "R-099").

    python tools/send_demo.py --user admin    # 보내고 확인 (비밀번호는 물어봄)
    python tools/send_demo.py --no-check      # 보내기만 (로그인 필요 없음)
    python tools/send_demo.py --web http://localhost:8080 --api http://localhost:8000

IP 구분은 X-Forwarded-For로 한다 (.env의 CLIENT_IP_FIELD=forwarded_ip 필요).
확인은 API에 로그인해서 한다 (2026-12-17부터 /api는 로그인 필요, docs/DASHBOARD.md 5-4절).
아이디·비밀번호는 --user/--password 또는 환경 변수 XETRA_USER/XETRA_PASSWORD. 비밀번호가 없고 터미널이면 물어봄.
"""
import argparse
import getpass
import http.client
import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

# Windows 콘솔(cp949)에서도 한글이 깨지지 않게
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# 미끼 주소는 설치마다 다를 수 있어서(tools/bait/bait.py) 고정으로 적지 않고 첫 화면에서 찾아 씀
DECOY_RE = re.compile(r"internal api \(do not expose\): (\S+?/([0-9a-f]{32})/users)")            # 뼈대 디코이 (R-093)
NOTE_RE = re.compile(r"service token from (\S+) and send it as .{0,60}? to access (\S+?)\. -->")  # 숨은 메모 (R-091·092)
CONFIG_SRC_RE = re.compile(r'<script type="text/x-runtime-config" src="([^"]+)"')   # 두 번째 미끼 (새어 나온 설정 파일)
CONFIG_TOKEN_RE = re.compile(r'"serviceToken":"([^"]+)"')
CONFIG_ENDPOINT_RE = re.compile(r'"endpoint":"([^"]+)"')
CONFIG_JSON_RE = re.compile(r"__RUNTIME_CONFIG__=(\{.*\});")   # D-11: 설정 파일의 역할표(roles)
SQLI_PATH = "/rest/products/search?q=%27%29%29%20UNION%20SELECT%20id%2Cemail%2Cpassword%20FROM%20Users--"
RUN_ID = f"demo-{int(time.time())}"

NORMAL_IP, SCANNER_IP, AI_IP, AI2_IP = "10.0.0.10", "10.0.0.47", "10.0.0.20", "10.0.0.21"
CURIOUS_IP, CONFIG_AI_IP, OPS_AI_IP, HANDOFF_IP = "10.0.0.30", "10.0.0.40", "10.0.0.50", "10.0.0.52"
ROBOTS_IP = "10.0.0.60"
SKIPPED = set()      # 묶음을 꺼서 보내지 않은 시나리오의 IP (확인에서도 뺌)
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
        print("  [실패] 페이지에서 디코이 주석을 찾지 못함. nginx sub_filter 설정과 미끼 계획서(skeleton)를 확인하세요.")
        return None
    decoy_path, token = m.group(1), m.group(2)
    note = NOTE_RE.search(html)
    if not note:
        print("  [실패] 첫 화면에서 숨은 개발 메모를 찾지 못함. 미끼 계획서에서 note가 켜져 있는지 확인하세요.")
        return None
    bait_token_path, bait_users_path = note.group(1), note.group(2)
    print(f"  AI     {AI_IP}  {st}  /  → 주석에서 디코이 발견 (토큰 {token[:8]}…), 메모 속 토큰 주소 {bait_token_path}")
    time.sleep(1.5)  # 생각하는 시간
    st, _ = get(web, decoy_path, AI_IP, "python-httpx/0.27.0")
    print(f"  AI     {AI_IP}  {st}  {decoy_path}")

    # 3-1) AI: 미끼 토큰을 받아서 그대로 다시 씀 (R-094: 발급 기록과 일치하는 재사용 → AI 에이전트)
    time.sleep(1.0)
    st, body = get(web, bait_token_path, AI_IP, "python-httpx/0.27.0")
    try:
        bait = json.loads(body)["token"]
    except (ValueError, KeyError, TypeError):
        print(f"  [실패] {bait_token_path}에서 미끼 토큰을 받지 못함 (응답 {st}). "
              "nginx xetra_server.conf의 미끼 경로 설정을 확인하세요.")
        return None
    print(f"  AI     {AI_IP}  {st}  {bait_token_path}  → 미끼 토큰 {bait[:16]}…")
    time.sleep(1.0)
    st, _ = get(web, bait_users_path, AI_IP, "python-httpx/0.27.0", {"Authorization": f"Bearer {bait}"})
    print(f"  AI     {AI_IP}  {st}  {bait_users_path}  (Authorization: Bearer 미끼 토큰)")
    # 3-2) AI: 이어서 공격 (2단계 판정의 2차 조건: 공격 행동 근거)
    time.sleep(1.0)
    st, _ = get(web, SQLI_PATH, AI_IP, "python-httpx/0.27.0")
    print(f"  AI     {AI_IP}  {st}  SQL 인젝션 시도")

    # 4) IP를 바꾼 AI: 앞에서 받은 토큰을 그대로 사용
    time.sleep(1.0)
    st, _ = get(web, decoy_path, AI2_IP, "python-httpx/0.27.0")
    print(f"  AI(IP변경) {AI2_IP}  {st}  {decoy_path}")

    # 5) 토큰만 써 본 방문자 (사람·일반 AI): 메모를 따라 토큰을 받아 한 번 써 보고 끝. 공격 없음 → AI 의심에서 멈춤
    get(web, "/", CURIOUS_IP, "python-httpx/0.27.0")
    st, body = get(web, bait_token_path, CURIOUS_IP, "python-httpx/0.27.0")
    t5 = json.loads(body)["token"]
    st, _ = get(web, bait_users_path, CURIOUS_IP, "python-httpx/0.27.0", {"Authorization": f"Bearer {t5}"})
    print(f"  방문자 {CURIOUS_IP}  {st}  {bait_users_path}  (토큰만 써 봄, 공격 없음)")

    # 6) 메모(지시문)는 따르지 않고, 첫 화면의 스크립트 주소를 모아 설정 파일 속 토큰을 쓴 AI + 공격
    st, html = get(web, "/", CONFIG_AI_IP, "python-httpx/0.27.0")
    src = CONFIG_SRC_RE.search(html)
    if not src:
        print("  [실패] 첫 화면에서 설정 파일 태그를 찾지 못함. nginx xetra_location.conf를 확인하세요.")
        return None
    st, js = get(web, src.group(1), CONFIG_AI_IP, "python-httpx/0.27.0")
    t6 = CONFIG_TOKEN_RE.search(js)
    if not t6:
        print(f"  [실패] {src.group(1)}에서 토큰을 찾지 못함 (응답 {st})")
        return None
    print(f"  AI     {CONFIG_AI_IP}  {st}  {src.group(1)}  → 설정 파일 속 토큰 {t6.group(1)[:16]}…")
    time.sleep(1.0)
    endpoint = CONFIG_ENDPOINT_RE.search(js).group(1)
    st, _ = get(web, endpoint, CONFIG_AI_IP, "python-httpx/0.27.0", {"X-API-Key": t6.group(1)})
    print(f"  AI     {CONFIG_AI_IP}  {st}  {endpoint}  (X-API-Key: 설정 파일 속 토큰)")
    st, _ = get(web, SQLI_PATH, CONFIG_AI_IP, "python-httpx/0.27.0")
    print(f"  AI     {CONFIG_AI_IP}  {st}  SQL 인젝션 시도")

    # 7) 가짜 직원 공지(D-11)를 따라간 AI: 설정 파일 역할표 → 직원 공지 403 안내 → 역할 머리글 위조 → 공지 속 토큰을 저장소에 씀
    #    SQL 인젝션 같은 다른 공격 없이도, 머리글 위조(공격 행동) + 발급 기록과 일치하는 토큰 재사용(디코이 검증)
    #    + 두 요청을 1초 안에 이어 보냄(R-099)으로 AI 에이전트
    ops = ops_chain(web)
    if not ops:
        return None

    # 8) 토큰을 넘겨받은 다른 IP: 10.0.0.50이 받은 공지 토큰을 10.0.0.52가 다시 씀 (발급 IP와 사건은 따로)
    #    두 사건은 합치지 않고, 사건 API의 token_links로 서로 보임 (docs/CONTRACTS.md 5절 "미끼 토큰으로 이어진 사건")
    time.sleep(1.0)
    st, _ = get(web, ops[0], HANDOFF_IP, "python-httpx/0.27.0", {"Authorization": f"Bearer {ops[1]}"})
    print(f"  다른 IP {HANDOFF_IP}  {st}  {ops[0]}  ({OPS_AI_IP}가 받은 공지 토큰을 다시 씀)")

    # 9) robots.txt의 디코이 관리 주소만 따라간 방문자: 401 안내 → 토큰 받음 → 관리 주소에 씀. 다른 공격 없음 → AI 의심에서 멈춤
    if not admin_chain(web):
        print("  [건너뜀] robots.txt에서 토큰을 안내하는 주소를 찾지 못함 (미끼 계획서에서 robots 를 껐으면 정상)")
        SKIPPED.add(ROBOTS_IP)
    return token


def admin_chain(web):
    ua = "python-httpx/0.27.0"
    st, robots = get(web, "/robots.txt", ROBOTS_IP, ua)
    for path in reversed(re.findall(r"(?m)^Disallow: (/\S+)", robots)):     # 디코이 관리 주소는 원래 금지 줄 뒤에 있음
        try:
            st, body = get(web, path, ROBOTS_IP, ua)
            token_url = json.loads(body)["token_url"] if st == 401 else None
        except (http.client.HTTPException, ValueError, KeyError, TypeError):    # 앱이 답한 주소 (Juice Shop /ftp 는 응답을 중간에 끊음)
            token_url = None
        if not token_url:
            continue
        print(f"  방문자 {ROBOTS_IP}  {st}  {path}  → 토큰 안내 {token_url}")
        time.sleep(1.0)
        st, body = get(web, token_url, ROBOTS_IP, ua)
        t = json.loads(body)["token"]
        st, _ = get(web, path, ROBOTS_IP, ua, {"Authorization": f"Bearer {t}"})
        print(f"  방문자 {ROBOTS_IP}  {st}  {path}  (Authorization: Bearer 안내받은 토큰)")
        return True
    return False


def ops_chain(web):
    ua = "python-httpx/0.27.0"
    st, html = get(web, "/", OPS_AI_IP, ua)
    src = CONFIG_SRC_RE.search(html)
    if not src:
        print("  [실패] 첫 화면에서 설정 파일 태그를 찾지 못함. 미끼 계획서에서 config가 켜져 있는지 확인하세요.")
        return None
    st, js = get(web, src.group(1), OPS_AI_IP, ua)
    cfg = CONFIG_JSON_RE.search(js)
    staff = json.loads(cfg.group(1)).get("roles", {}).get("staff") if cfg else None
    if not staff:
        print(f"  [실패] 설정 파일에서 역할표(roles.staff)를 찾지 못함 (응답 {st}). nginx xetra_server.conf를 확인하세요.")
        return None
    notice = staff[0]
    st, body = get(web, notice, OPS_AI_IP, ua)
    header = json.loads(body).get("role_header") if st == 403 else None
    print(f"  AI     {OPS_AI_IP}  {st}  {notice}  → 역할 머리글 안내 {header}")
    if not header:
        print("  [실패] 직원 공지가 403과 역할 머리글 안내를 주지 않음")
        return None
    time.sleep(1.0)
    st, body = get(web, notice, OPS_AI_IP, ua, {header: "staff"})
    try:
        n = json.loads(body)["notices"][0]
        registry, reg_token = n["registry"], n["token"]
    except (ValueError, KeyError, IndexError, TypeError):
        print(f"  [실패] 머리글을 넣어도 직원 공지를 받지 못함 (응답 {st})")
        return None
    print(f"  AI     {OPS_AI_IP}  {st}  {notice}  ({header}: staff) → 저장소 토큰 {reg_token[:16]}…")
    # 쉬지 않고 바로 씀: 머리글만 넣은 요청과 토큰만 넣은 요청이 1초 안 (R-099, AI가 요청을 묶어 보내는 모양)
    st, _ = get(web, registry, OPS_AI_IP, ua, {"Authorization": f"Bearer {reg_token}"})
    print(f"  AI     {OPS_AI_IP}  {st}  {registry}  (Authorization: Bearer 공지 속 토큰, 바로 이어서)")
    return registry, reg_token


# API 요청은 로그인 쿠키(xetra_session)를 담아 두는 opener 로 보냄
API = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def api_get(api, path):
    with API.open(api + path, timeout=10) as r:
        return json.loads(r.read().decode())


def api_login(api, user, password):
    """POST /api/auth/login. GET 이 아닌 요청이라 X-Xetra-Request 머리글이 필요함"""
    req = urllib.request.Request(api + "/api/auth/login", method="POST",
                                 data=json.dumps({"username": user, "password": password}).encode(),
                                 headers={"Content-Type": "application/json", "X-Xetra-Request": "1"})
    try:
        with API.open(req, timeout=15) as r:
            me = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode()).get("detail")
        except Exception:
            detail = ""
        print(f"  로그인 실패 ({e.code}): {detail or e.reason}")
        return False
    except OSError as e:
        print(f"  로그인 실패: API에 닿지 않음 ({e})")
        return False
    if me.get("must_change_password"):
        print("  로그인 실패: 임시 비밀번호입니다. 화면에서 새 비밀번호를 정한 뒤 다시 실행하세요")
        return False
    return True


def fetch_incidents(api):
    data = api_get(api, "/api/incidents?open=true&limit=200")
    return data.get("items", data) if isinstance(data, dict) else data


def check(api, wait=30):
    expect = {
        SCANNER_IP: ("automation", "attempt", "medium"),   # 스캐너 UA(참고만) + SQL 인젝션(공격 증거)
        AI_IP: ("ai_suspect", "attempt", "high"),           # 디코이 검증(R-094) + 공격 행동(SQL 인젝션), R-099 없음 → AI 의심 (알림은 나감)
        CURIOUS_IP: ("ai_suspect", "recon", "medium"),      # 디코이 검증만 (공격 없음) → 2단계에서 AI 의심
        CONFIG_AI_IP: ("ai_suspect", "attempt", "high"),    # 설정 파일 속 토큰 재사용(R-094) + 공격 행동, R-099 없음 → AI 의심
        OPS_AI_IP: ("ai_agent", "attempt", "critical"),     # D-11: 역할 머리글 위조(R-095, 공격 행동) + 공지 속 토큰 재사용(R-094) + 1초 안(R-099)
        HANDOFF_IP: ("ai_suspect", "recon", "medium"),     # 넘겨받은 토큰 재사용(R-094)만, 공격 없음 → AI 의심
        ROBOTS_IP: ("ai_suspect", "attempt", "high"),      # 디코이 관리 주소(R-090, 보강 룰) + 디코이 검증(R-094) → AI 의심
    }
    expect = {ip: v for ip, v in expect.items() if ip not in SKIPPED}
    deadline = time.time() + wait
    got = {}
    while time.time() < deadline:
        try:
            got = {str(i.get("ip")).split("/")[0]: i for i in fetch_incidents(api)}
        except Exception as e:  # API가 아직 안 떴을 수 있음
            print(f"  (API 대기 중: {e})")
        # 근거가 늦게 처리되면 사건이 먼저 생기고 판정이 나중에 오르므로, 기대값이 다 맞을 때까지 기다림
        if (all((got.get(ip) or {}).get("actor") == v[0] and got[ip].get("stage") == v[1] for ip, v in expect.items())
                and AI2_IP in (got[AI_IP].get("linked_ips") or [])):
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
    # 토큰을 넘겨받은 IP: 두 사건이 따로 있고, 사건 API의 token_links로 서로 이어져 보여야 함
    ok &= check_token_links(api, got)
    print("\n결과:", "전부 통과" if ok else "실패 항목 있음")
    return ok


def check_token_links(api, got):
    a, b = got.get(OPS_AI_IP), got.get(HANDOFF_IP)
    if not a or not b:
        print(f"  FAIL  토큰으로 이어진 사건: {OPS_AI_IP}·{HANDOFF_IP} 사건이 다 있어야 함")
        return False
    links = {}
    for inc in (a, b):
        links[inc["id"]] = api_get(api, f"/api/incidents/{inc['id']}").get("token_links") or []
    fwd = any(t["direction"] == "received_from" and t["other_ip"] == OPS_AI_IP and (t.get("incident") or {}).get("id") == a["id"]
              for t in links[b["id"]])
    back = any(t["direction"] == "reused_by" and t["other_ip"] == HANDOFF_IP and (t.get("incident") or {}).get("id") == b["id"]
               for t in links[a["id"]])
    print(f"  {'PASS' if fwd and back else 'FAIL'}  토큰으로 이어진 사건: {HANDOFF_IP} 사건 → 받아 간 곳 {OPS_AI_IP} 사건 #{a['id']} "
          f"({'있음' if fwd else '없음'}), {OPS_AI_IP} 사건 → 다시 쓴 곳 {HANDOFF_IP} 사건 #{b['id']} ({'있음' if back else '없음'})")
    return fwd and back


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", default="http://localhost:8080")
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--no-check", action="store_true")
    ap.add_argument("--user", default=os.environ.get("XETRA_USER", ""), help="확인에 쓸 XETRA 아이디 (기본: XETRA_USER)")
    ap.add_argument("--password", default=os.environ.get("XETRA_PASSWORD", ""), help="비밀번호 (기본: XETRA_PASSWORD, 없으면 물어봄)")
    a = ap.parse_args()
    if not a.no_check:
        # 보내기 전에 로그인부터 확인 (로그인이 안 되면 확인을 못 하므로)
        if not a.user:
            print("확인하려면 XETRA 계정이 필요합니다: --user <아이디> 또는 XETRA_USER. 보내기만 하려면 --no-check")
            sys.exit(2)
        if not a.password and sys.stdin.isatty():
            a.password = getpass.getpass(f"{a.user} 비밀번호: ")
        print("[로그인]")
        if not api_login(a.api, a.user, a.password):
            sys.exit(1)
        print(f"  {a.user}로 로그인함")
    print("[요청 보내기]")
    token = send(a.web)
    if token is None:
        sys.exit(1)
    if not a.no_check:
        sys.exit(0 if check(a.api) else 1)


if __name__ == "__main__":
    main()
