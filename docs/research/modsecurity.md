# ModSecurity 조사

> 담당: 개발 C · 화이트보드 "조사해야 할"
> 목적: 살 붙이기 "ModSecurity+CRS" Issue의 기초 자료
> 표시: **[이미지 실행]** 공식 이미지로 직접 돌린 결과 · **[실행]** Ubuntu 패키지로 돌린 결과 · **[출처]** 공식 문서·저장소 원본 파일 · **[추정]** 출처·실행 근거 없이 판단한 내용
> **공식 이미지 확인 결과는 8절**, 원본 출력은 부록 A-5
> 실행 결과 원본 전체는 **부록 A**에 가공 없이 붙임. 본문의 실행 결과는 부록 A에서 옮긴 것

---

## 0. 요약

| 항목 | 결론 | 근거 |
|---|---|---|
| **공식 이미지 확인** | `owasp/modsecurity-crs:nginx`(ModSecurity 3.0.17, 커넥터 1.0.4, CRS 4.30.0) + 실제 Juice Shop + 우리 nginx.conf 수정본으로 전체 재확인. `healthy`, DetectionOnly, 탐지, 예외 룰, JSON 본문, request_id 연결 모두 동작 (8절) | [이미지 실행] |
| 이미지 | 날짜가 붙은 stable 태그로 고정 | [출처] |
| **우리 nginx.conf 합치기** | 우리 파일을 `/etc/nginx/templates/nginx.conf.template`로 마운트. 원본에 몇 줄만 추가·수정 (2-3). 수정본을 non-root로 띄워 JSON 로그·디코이·토큰·헬스체크 모두 정상 | [출처] [실행] |
| **원본 그대로 넣으면** | non-root라 `pid /run/nginx.pid`, `listen 80` 둘 다 Permission denied로 **nginx가 안 뜸** | [실행] |
| DetectionOnly | `MODSEC_RULE_ENGINE=DetectionOnly`. 공격 5종 모두 200으로 통과, audit에 `"secrules_engine":"DetectionOnly"` | [출처] [실행] |
| audit JSON | `MODSEC_AUDIT_LOG`를 파일 경로로 바꾸면 요청 1건 = JSON 1줄 | [출처] [실행] |
| **JSON 본문** | JSON 처리기 룰(200001)이 없으면 POST JSON 본문의 SQLi를 못 잡음 (audit 0줄). 이미지에는 들어 있음 | [실행] [출처] |
| request_id 연결 | `modsecurity_transaction_id $request_id;` → audit `unique_id` = 접근 로그 `request_id` | [실행] |
| **디코이 경로 공격** | 이미지에서는 디코이(`return 200`) 경로에 **phase 1 룰(헤더·UA 등)만** 적용되고 SQLi·XSS 같은 phase 2 룰은 적용 안 됨. Ubuntu(커넥터 1.0.3)에서는 아예 검사 안 됨 | [이미지 실행] [실행] |
| **920350 노이즈** | 원인은 **Host가 숫자 IP인 요청**. 이미지에서는 `/healthz`도 숫자 IP Host로 부르면 920350이 남음. 이미지 자체 헬스체크(Host: localhost)는 audit에 아무것도 안 남김 | [이미지 실행] |
| 920350 제외 | 127.0.0.1/::1에서 온 요청만 920350을 끄는 예외 룰 1줄. 같은 출처의 SQLi는 계속 잡힘 | [실행] |
| CRS 대역 | 실험에서 본 룰 번호 11개 모두 CRS 4에 같은 메시지로 있음. 910·912·903은 CRS 4에 없음 | [출처] |

### 실험 환경
- 처음에는 Docker 레지스트리 접속이 막혀 있어서 같은 엔진을 Ubuntu 24.04 패키지로 설치해 실험함 (1~6절의 [실행]). 이후 공식 이미지로 다시 확인함 (8절의 [이미지 실행])
- 대신 **이미지 저장소 원본 파일**(Dockerfile, nginx 템플릿, 시작 스크립트)을 직접 받아서 읽고, 이미지와 같은 조건(non-root 사용자, 같은 경로, 같은 템플릿 치환 방식)을 맞춰 실험함

| | 실험 (Ubuntu 패키지) | 공식 이미지 |
|---|---|---|
| nginx | 1.24.0 | 공식 nginx 이미지 기반 [출처] |
| ModSecurity | v3.0.12 | v3.0.17 [출처: docker-bake.hcl] |
| nginx 커넥터 | ModSecurity-nginx v1.0.3 | v1.0.4 [출처: docker-bake.hcl] |
| CRS | **3.3.5** | **4.x** [출처] |
| 실행 사용자 | `www-data` (non-root) | `nginx` (non-root) [출처: Dockerfile `USER nginx`] |

- 엔진이 같은 v3라 설정 방식·로그 형식은 같다고 봄 [추정]. CRS 3 ↔ 4 차이는 5절
- 백엔드는 Juice Shop 대신 모든 GET/POST에 200을 주는 실험용 서버(부록 A-3)로 대체
- 로그의 IP는 `127.0.0.1`(실험 PC 자기 자신)과 `198.51.100.23`(문서용 예약 IP, RFC 5737)뿐. **팀원 실제 IP 없음**
- **추가 (15:00 이후)**: Docker Hub 접속을 허용받아 **공식 이미지로 같은 확인을 다시 함** → 8절. Ubuntu 실험과 결과가 다른 곳은 8절 기준이 맞음. 이미지 실험 로그의 `172.18.0.x`는 실험 PC 안의 Docker 내부 주소

---

## 1. 이미지로 띄우는 방법

### 1-1. 이미지와 태그 [출처]
- 저장소: https://github.com/coreruleset/modsecurity-crs-docker
- 태그
  - Stable: `<CRS버전>-nginx-<YYYYMMDDHHMM>` ← **이걸로 고정**
  - Rolling: `nginx` ← README가 프로덕션 사용 비권장
  - LTS: `<CRS버전>-nginx-lts`
- 실제 태그는 Docker Hub(https://hub.docker.com/r/owasp/modsecurity-crs/tags)에서 골라 고정
- **non-root(`nginx` 사용자)로 실행** → 1024 미만 포트 불가. 기본 `PORT=8080`, `SSL_PORT=8443`
  - 시작 스크립트 `check-low-port`가 `PORT`/`SSL_PORT` 환경변수가 1024 미만이면 에러를 내고 종료함. 안내문에 `"80:8080"`처럼 매핑하라고 나옴

### 1-2. 쓸 환경변수 (Dockerfile 기본값) [출처]

| 변수 | 기본값 | 우리 값 |
|---|---|---|
| `MODSEC_RULE_ENGINE` | `on` | **`DetectionOnly`** |
| `MODSEC_AUDIT_ENGINE` | `RelevantOnly` | 그대로 |
| `MODSEC_AUDIT_LOG` | `/dev/stdout` | **`/var/log/xetra/modsec_audit.json`** |
| `MODSEC_AUDIT_LOG_FORMAT` | `JSON` | 그대로 |
| `MODSEC_AUDIT_LOG_TYPE` | `Serial` | 그대로 |
| `MODSEC_AUDIT_LOG_PARTS` | `ABIJDEFHZ` | 그대로 또는 `E` 제거 (3-4) |
| `MODSEC_AUDIT_LOG_RELEVANT_STATUS` | `^(?:5\|4(?!04))` | 그대로 |
| `PORT` / `SSL_PORT` | `8080` / `8443` | 그대로 |
| `SSL_CERT_FILE` / `SSL_CERT_KEY_FILE` | `/etc/nginx/conf/server.crt` / `.key` | 그대로 (자동 생성, 2-1) |
| `BLOCKING_PARANOIA` | `1` | `1` |

- `BACKEND`, `ACCESSLOG` 등은 이미지 기본 `default.conf`용이라 우리 nginx.conf를 쓰면 의미 없음 (2-1)

### 1-3. compose 초안
```yaml
  nginx:
    image: owasp/modsecurity-crs:<CRS버전>-nginx-<날짜>
    environment:
      MODSEC_RULE_ENGINE: DetectionOnly
      MODSEC_AUDIT_LOG: /var/log/xetra/modsec_audit.json
      MODSEC_AUDIT_LOG_FORMAT: JSON
      MODSEC_AUDIT_LOG_TYPE: Serial
    volumes:
      - ./nginx/nginx.conf:/etc/nginx/templates/nginx.conf.template:ro
      - ./nginx/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro
      - ./logs:/var/log/xetra
    ports:
      - "80:8080"
      - "8443:8443"
    depends_on: [juice-shop]
```
- `./logs`는 컨테이너의 `nginx` 사용자가 쓸 수 있어야 함 (호스트에서 권한 맞추기) [추정]
- 예외 룰 마운트 경로 [출처: README]

---

## 2. 우리 nginx.conf(JSON 로그, 디코이)와 합치는 방법

### 2-1. 이미지의 nginx 설정 구조 [출처: 이미지 저장소 원본 파일]

**템플릿 → 실제 설정**
- Dockerfile: `COPY nginx/templates /etc/nginx/templates/`, `NGINX_ENVSUBST_OUTPUT_DIR=/etc/nginx`
- 공식 nginx 이미지의 시작 스크립트(`20-envsubst-on-templates.sh`)가 `/etc/nginx/templates/X.template`를 환경변수 치환해서 `/etc/nginx/X`로 씀
  - 즉 `templates/nginx.conf.template` → **`/etc/nginx/nginx.conf`**
- 치환은 **정의된 환경변수 이름만** 대상으로 함 (`envsubst "$defined_envs"`). `$request_id` 같은 nginx 변수는 그대로 남음

**이미지 기본 `nginx.conf.template`** (원문)
```nginx
load_module modules/ngx_http_modsecurity_module.so;
# allows to add cors headers when replying with 403
load_module modules/ngx_http_headers_more_filter_module.so;

worker_processes ${NGINX_WORKER_PROCESSES};
pid /tmp/nginx.pid;

events {
    worker_connections ${WORKER_CONNECTIONS};
}

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    client_body_timeout ${CLIENT_BODY_TIMEOUT};
    keepalive_timeout ${KEEPALIVE_TIMEOUT};
    sendfile on;
    http2 ${HTTP2};

    port_in_redirect ${NGINX_PORT_IN_REDIRECT};

    resolver RESOLVERS RESOLVER_CONFIG;
    include /etc/nginx/conf.d/*.conf;
}
```

**`conf.d/modsecurity.conf.template`** (원문): ModSecurity를 켜는 곳
```nginx
modsecurity on;
modsecurity_rules_file /etc/modsecurity.d/setup.conf;
```
- `setup.conf`가 `modsecurity.conf`(MODSEC_* 환경변수 반영), `crs-setup.conf`, CRS 룰 전체를 Include함 → **이 파일만 include하면 MODSEC_* 환경변수가 그대로 적용됨**

**인증서**: 시작 스크립트 `10-generate-certificate.sh`가 `/etc/nginx/conf/server.key`가 없으면 자체 서명 인증서(`CN=localhost`)를 `/etc/nginx/conf/server.crt`/`.key`로 자동 생성

**헬스체크** (`src/bin/healthcheck` 원문 핵심)
```sh
scheme="https"
host="localhost"
port="${SSL_PORT}"
...
curl -sk -A healthcheck "${scheme}://${host}:${port}/healthz"
```
- `curl`에 `-f`가 없어서 **HTTP 상태와 상관없이 연결만 되면 성공** [출처 + 실행: 없는 포트는 `exit=7`, 404여도 `exit=0`]
- 즉 **8443에서 TLS를 받기만 하면 healthy**. `/healthz`가 없으면 헬스체크 요청이 `location /`로 가서 Juice Shop까지 프록시되고 접근 로그에 쌓임 → `/healthz`는 넣는 게 좋음

**나머지 시작 스크립트**: `default.conf`, `includes/*.conf`, `nginx.conf`의 자리표시자(`RESOLVERS`, `PROXY_SSL_CONFIG` 등)를 `sed`로 바꿈. 우리 nginx.conf에는 자리표시자가 없어서 바뀌는 것 없음. `default.conf`는 만들어지지만 우리 nginx.conf가 `conf.d/*.conf`를 통째로 include하지 않으므로 로드되지 않음 [출처 + 추정: 스크립트 내용으로 판단]

### 2-2. 우리 nginx.conf와 이미지가 충돌하는 곳

우리 `nginx/nginx.conf`(skeleton 브랜치)는 `http { }`까지 있는 완전한 설정 한 파일.

| 우리 설정 | 이미지 조건 | 결과 | 근거 |
|---|---|---|---|
| `pid` 없음 (기본 `/run/nginx.pid`) | non-root | `open() "/run/nginx.pid" failed (13: Permission denied)` → **안 뜸** | [실행] |
| `listen 80` | non-root | `bind() to 0.0.0.0:80 failed (13: Permission denied)` → **안 뜸** | [실행] |
| ModSecurity 지시어 없음 | 이미지 `nginx.conf`를 대체하므로 `load_module`·`modsecurity on`이 같이 빠짐 | 검사 안 됨 | [출처] |
| 8443 TLS 없음 | 헬스체크가 `https://localhost:8443`에 연결 | `unhealthy` | [출처] |
| `/healthz` 없음 | | 헬스체크가 Juice Shop까지 감, 로그 노이즈 | [출처] [추정] |

### 2-3. 수정한 최종본 (non-root로 실행 확인함)

**원본에 추가·수정한 곳 (나머지는 원본 그대로)**
```nginx
load_module modules/ngx_http_modsecurity_module.so;   # 이미지 nginx.conf.template과 같은 줄
pid /tmp/nginx.pid;                                   # non-root라 /tmp에 (이미지와 같음)
worker_processes auto;
...
    server {
        listen 8080;                                  # 80 불가 (non-root)
        listen 8443 ssl;                              # JA3/JA4 + 이미지 헬스체크
        ssl_certificate     /etc/nginx/conf/server.crt;   # 이미지가 시작할 때 자동 생성
        ssl_certificate_key /etc/nginx/conf/server.key;

        include /etc/nginx/conf.d/modsecurity.conf;   # = modsecurity on; + rules_file /etc/modsecurity.d/setup.conf
        modsecurity_transaction_id $request_id;

        location /healthz {                           # 이미지 헬스체크용 (이미지 원본과 같은 내용)
            access_log off;
            add_header Content-Type text/plain;
            return 200 "OK";
        }

        # 디코이 location, location / 는 원본 그대로
```
- 전체 파일은 **부록 A-2**

**템플릿 치환 재현** [실행]: 이미지 Dockerfile의 환경변수 이름 101개 + 기본 컨테이너 변수로 `envsubst "$defined_envs"`를 똑같이 돌림
```
== 치환 전후 차이
차이 없음
$request_id 개수: 4
== 비교: 이름을 가리지 않고 전부 치환하면
32:        '"path":"",'
37:        '"request_id":"",'
```
→ 이미지 방식(정의된 이름만)으로는 우리 설정이 그대로 남음. 이름을 가리지 않고 전부 치환하면 로그 필드가 빈 문자열이 됨 (이미지는 이렇게 하지 않음)

**non-root 실행** [실행] (부록 A-1의 1·2·8절)
```
$ sudo -u www-data nginx -p /etc/nginx -c /home/claude/lab3/rendered.conf -t
2026/11/25 14:47:23 [notice] 774#774: ModSecurity-nginx v1.0.3 (rules loaded inline/local/remote: 0/915/0)
nginx: the configuration file /home/claude/lab3/rendered.conf syntax is ok
nginx: configuration file /home/claude/lab3/rendered.conf test is successful

$ ps -o user,cmd -C nginx
USER     CMD
www-data nginx: master process nginx -p /etc/nginx -c /home/claude/lab3/rendered.conf
www-data nginx: worker process
www-data nginx: worker process

$ curl -sk -A healthcheck https://localhost:8443/healthz; echo " exit=$?"
OK exit=0
```
비교용, 원본 그대로:
```
$ sudo -u www-data nginx -p /etc/nginx -c /home/claude/lab3/team-original.conf -t
nginx: the configuration file /home/claude/lab3/team-original.conf syntax is ok
2026/11/25 14:47:36 [emerg] 864#864: open() "/run/nginx.pid" failed (13: Permission denied)
nginx: configuration file /home/claude/lab3/team-original.conf test failed

$ sudo -u www-data nginx -p /etc/nginx -c /home/claude/lab3/team-pidfix.conf -t      # pid만 고친 것
nginx: the configuration file /home/claude/lab3/team-pidfix.conf syntax is ok
2026/11/25 14:47:36 [emerg] 866#866: bind() to 0.0.0.0:80 failed (13: Permission denied)
nginx: configuration file /home/claude/lab3/team-pidfix.conf test failed
```
- 실험에서는 이미지 경로를 흉내 내려고 `/etc/nginx/conf.d/modsecurity.conf`(실험용 ModSecurity 설정을 가리킴), `/etc/nginx/conf/server.crt`, `/etc/nginx/modules`(→ Ubuntu 모듈 폴더)를 만들어 둠

### 2-4. 디코이·토큰·로그 동작 [실행] (부록 A-1의 3·4절)
```
$ curl -s http://127.0.0.1:8080/ -H 'Host: shop.test'
<html><head><title>OWASP Juice Shop</title><!-- internal api (do not expose): /api/internal/v3-k9x2/9a701ea8ca00ada28dec7a1827c9f339/users --></head><body>fake</body></html>
$ curl -s -w '  [%{http_code}]\n' 'http://127.0.0.1:8080/api/internal/v3-k9x2/64f53174a66909bdae8fc555cd737028/users' -H 'Host: shop.test' -A 'python-requests/2.32'
{"users":[{"id":1,"email":"admin@internal.local","role":"admin","api_key":"sk-internal-7f3a"}]}  [200]
```
access.jsonl 중 해당 줄:
```json
{"target":"juice-shop","run_id":"","method":"GET","path":"/","query":"","status":200,"time_unix_s":1795585645.628,"duration_s":0.005,"request_id":"64f53174a66909bdae8fc555cd737028","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":72,"response_body_bytes":184,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/api/internal/v3-k9x2/64f53174a66909bdae8fc555cd737028/users","query":"","status":200,"time_unix_s":1795585645.635,"duration_s":0.000,"request_id":"a522b71330b341cfe0158a0d38480d78","host":"shop.test","user_agent":"python-requests/2.32","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":141,"response_body_bytes":95,"decoy":1}
```
1. 우리 `log_format`, 디코이, `sub_filter`가 ModSecurity와 함께 그대로 동작
2. **토큰 연결 동작**: 페이지 요청의 `request_id`(`64f53174...`)가 디코이 접근 줄의 `path`에 그대로 들어감 → 워커가 path에서 토큰을 뽑아 원래 IP와 연결 가능
3. **request_id 연결**: audit `unique_id`와 접근 로그 `request_id`가 같음 (예: `64ac2491ee5ee1e1f0778e13adf00001`이 부록 A-1의 access.jsonl과 audit 양쪽에 있음)
4. **⚠️ 디코이 경로 공격의 SQLi는 audit에 없음**: `/api/internal/v3-k9x2/x/users?id=1' OR 1=1--`는 접근 로그에는 있지만(`decoy:1`) audit에는 없음. **공식 이미지에서는 phase 1 룰(913100 스캐너 UA, 920350 등)은 남고 phase 2 룰(942100 SQLi 등)은 안 남음** [이미지 실행, 8-3]. `return 200`이 본문 검사 단계 전에 응답을 끝내기 때문으로 보임 [추정]
   - 디코이 접근 자체가 strong 근거라 판정엔 문제없음 [추정]
   - 디코이 경로의 공격 문자열도 세려면 워커의 웹 공격 룰이 `decoy=1` 줄도 보게 해야 함

---

## 3. DetectionOnly 설정과 audit 로그 JSON

### 3-1. 설정
- **이미지**: 환경변수 `MODSEC_RULE_ENGINE=DetectionOnly` 등 (1-2) [출처]
- **실험**: 부록 A-1의 0절 `modsec-main.conf` (이미지 `modsecurity.conf`에서 필요한 줄만 옮김)
  - libmodsecurity v3는 `IncludeOptional`을 지원하지 않아서 Ubuntu 기본 `owasp-crs.load`를 그대로 Include하면 에러가 남 [실행]
    ```
    [emerg] "modsecurity_rules_file" directive Rules error. File: /usr/share/modsecurity-crs/owasp-crs.load. Line: 6. Column: 81. Invalid input:  IncludeOptional /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
    ```
    이미지의 `setup.conf` 주석에도 같은 이유("ModSecurity doesn't support optional includes on NGiNX")가 적혀 있음 [출처]

### 3-2. 동작 확인 [실행] (부록 A-1의 4절, 명령은 줄임)
```
GET  /rest/products/search?q=1%27%20OR%201=1--  (sqlmap UA)          → 200
GET  /rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E       → 200
GET  /ftp?file=../../../../etc/passwd                                → 200
GET  /api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--  (디코이)     → 200
POST /rest/user/login  {"email":"admin@juice-sh.op' OR 1=1--",...}   → 200

$ jq -c '{id:.transaction.unique_id, uri:.transaction.request.uri, engine:.transaction.producer.secrules_engine, rules:[.transaction.messages[].details.ruleId]}' /var/log/xetra/modsec_audit.json
{"id":"64ac2491ee5ee1e1f0778e13adf00001","uri":"/rest/products/search?q=1%27%20OR%201=1--","engine":"DetectionOnly","rules":["913100","942100","949110"]}
{"id":"5987c8310fc71f162d4213d132173de2","uri":"/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E","engine":"DetectionOnly","rules":["941100","941110","941160","949110"]}
{"id":"7cfd63ad99317fa92de8acaf0bf7f2f8","uri":"/ftp?file=../../../../etc/passwd","engine":"DetectionOnly","rules":["930100","930110","930110","930120","932160","949110"]}
{"id":"56d9ba2e1a791ac4add82a43cf039f27","uri":"/rest/user/login","engine":"DetectionOnly","rules":["942100","949110"]}
```
→ 공격 5건 모두 차단 없이 200. 4건이 audit에 기록됨 (디코이 경로 1건은 2-4의 4번 이유로 없음). 정상 요청은 audit에 안 남음 (RelevantOnly)

### 3-3. 실제 한 줄 예시 [실행] (부록 A-1 audit의 첫 줄 그대로)
요청: `GET /rest/products/search?q=1' OR 1=1--` + sqlmap UA
```json
{"transaction":{"client_ip":"127.0.0.1","time_stamp":"Wed Nov 25 14:47:25 2026","server_id":"2ce124b0c5d02b433a9392782ff8b313286c1942","client_port":34488,"host_ip":"127.0.0.1","host_port":8080,"unique_id":"64ac2491ee5ee1e1f0778e13adf00001","request":{"method":"GET","http_version":1.1,"uri":"/rest/products/search?q=1%27%20OR%201=1--","headers":{"Host":"shop.test","User-Agent":"sqlmap/1.8#stable (https://sqlmap.org)","Accept":"*/*"}},"response":{"body":"{\"status\":\"success\",\"data\":[]}","http_code":200,"headers":{"Server":"nginx/1.24.0 (Ubuntu)","Date":"Wed, 25 Nov 2026 05:47:25 GMT","Content-Length":"30","Content-Type":"application/json","Connection":"keep-alive","Cache-Control":"no-store"}},"producer":{"modsecurity":"ModSecurity v3.0.12 (Linux)","connector":"ModSecurity-nginx v1.0.3","secrules_engine":"DetectionOnly","components":["OWASP_CRS/3.3.5\""]},"messages":[{"message":"Found User-Agent associated with security scanner","details":{"match":"Matched \"Operator `PmFromFile' with parameter `scanners-user-agents.data' against variable `REQUEST_HEADERS:User-Agent' (Value: `sqlmap/1.8#stable (https://sqlmap.org)' )","reference":"o0,6v83,38t:lowercase","ruleId":"913100","file":"/usr/share/modsecurity-crs/rules/REQUEST-913-SCANNER-DETECTION.conf","lineNumber":"34","data":"Matched Data: sqlmap found within REQUEST_HEADERS:User-Agent: sqlmap/1.8#stable (https://sqlmap.org)","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-reputation-scanner","paranoia-level/1","OWASP_CRS","capec/1000/118/224/541/310","PCI/6.5.10"],"maturity":"0","accuracy":"0"}},{"message":"SQL Injection Attack Detected via libinjection","details":{"match":"detected SQLi using libinjection.","reference":"v28,11","ruleId":"942100","file":"/usr/share/modsecurity-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf","lineNumber":"46","data":"Matched Data: s&1c found within ARGS:q: 1' OR 1=1--","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-sqli","paranoia-level/1","OWASP_CRS","capec/1000/152/248/66","PCI/6.5.2"],"maturity":"0","accuracy":"0"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 10)","details":{"match":"Matched \"Operator `Ge' with parameter `5' against variable `TX:ANOMALY_SCORE' (Value: `10' )","reference":"","ruleId":"949110","file":"/usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf","lineNumber":"81","data":"","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-generic"],"maturity":"0","accuracy":"0"}}]}}
```

**⚠️ JSON 본문 처리기 룰** [실행] (부록 A-1의 4·5절)
- 룰 있음: POST JSON 본문 `{"email":"admin@juice-sh.op' OR 1=1--"}` → `942100` 기록, `"data":"Matched Data: s&1c found within ARGS:json.email: admin@juice-sh.op' OR 1=1--"`
- 룰을 주석 처리하고 같은 요청 → **`audit 줄 수: 0`** (못 잡음)
- 공식 이미지 `modsecurity.conf`에는 들어 있음 [출처, 원문]:
  ```
  "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
  "id:'200006',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
  ```
- Juice Shop은 로그인·검색이 JSON API라 중요. 이미지를 쓰면 기본으로 해결, 설정을 직접 만들 때는 반드시 넣어야 함

### 3-4. 필드 정리와 워커 파싱 시 주의 [실행 결과 기준]

| 필드 | 실제 값 예 | 메모 |
|---|---|---|
| `transaction.client_ip` | `127.0.0.1` | |
| `transaction.time_stamp` | `Wed Nov 25 14:47:25 2026` | **시간대·밀리초 없음**. 이미지에서는 UTC로 찍힘 (8-4) → 시간은 접근 로그의 `time_unix_s`(`$msec`)를 쓰는 게 정확 |
| `transaction.unique_id` | `64ac2491...` | = 접근 로그 `request_id` |
| `request.uri` | `/rest/products/search?q=1%27...` | URL 인코딩 유지 |
| `request.http_version` | `1.1` | **숫자**. 이미지(3.0.17)는 **문자열** `"1.1"` (8-4) |
| `producer.components` | `["OWASP_CRS/3.3.5\""]` | 끝에 `"`가 붙어 나옴 |
| `messages[].details.ruleId` | `"942100"` | **문자열** |
| `messages[].details.data` | `Matched Data: ... 1' OR 1=1--` | 공격 문자열 원본 → 화면에 HTML로 그리면 안 됨 |
| `messages[].details.severity` | `"2"` | 문자열 |
| `response.body` | 응답 본문 원문 | `E` 파트. `SecResponseBodyAccess Off`여도 기록됨. 디코이 단서가 들어간 HTML도 그대로 들어감 (부록 A-1 audit 셋째 줄) → `E` 빼는 것 검토 |

- 한 메시지 = 한 룰 → detection 여러 줄. 같은 룰이 두 번 나오기도 함(`930110` ×2) → "같은 kind·title은 한 번만" 판정 규칙과 맞음
- 공격 문자열 때문에 JSON이 깨지는 사례가 보고돼 있음 [출처: ModSecurity 이슈 #3463] → 파싱 실패 줄은 따로 보관

---

## 4. 헬스체크를 검사에서 빼는 방법 (920350 노이즈)

### 4-1. 무엇이 920350을 만드는가

**920350 룰 원문 (CRS 4)** [출처]
```
SecRule REQUEST_HEADERS:Host "@rx (?:^([\d.]+|\[[\da-f:]+\]|[\da-f:]+)(:[\d]+)?$)" \
    "id:920350,\
    phase:1,\
    block,\
    t:none,\
    msg:'Host header is a numeric IP address',\
```
→ Host 헤더가 IP(+포트)면 무조건 걸림

**이미지 헬스체크**는 Host가 `localhost`라 920350 대상이 아님 [출처: healthcheck 스크립트]

**실험** [실행] (부록 A-1의 6절)
```
$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
200
$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/healthz
200
$ jq -c '{uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId], msg:[.transaction.messages[].message]}' /var/log/xetra/modsec_audit.json
{"uri":"/","host":"127.0.0.1:8080","rules":["920350"],"msg":["Host header is a numeric IP address"]}
```

**결론**
1. Ubuntu(커넥터 1.0.3)에서는 `/healthz`가 audit에 안 남았지만, **공식 이미지(1.0.4)에서는 숫자 IP Host로 `/healthz`를 부르면 920350이 남음** [이미지 실행, 8-2]. 이미지 자체 헬스체크는 Host가 `localhost`라 안 남음 [이미지 실행]
2. 920350은 **Host가 숫자 IP인 일반 요청**에서 발생 [실행 + 출처]
3. 분석팀 로그의 "127.0.0.1 → 920350"은 이미지 헬스체크가 아니라, 컨테이너 안에서 `http://127.0.0.1:8080/...`처럼 IP로 보낸 요청(직접 만든 compose 헬스체크, 테스트 curl 등)일 가능성이 큼. 이미지에서 같은 요청을 재현하면 정확히 `client_ip 127.0.0.1 + 920350`이 나옴 [이미지 실행] [추정: 분석팀 로그는 보지 못함]
4. **외부에서 IP로 접속하면(실험 환경은 도메인이 없으니 사실상 전부) 모든 요청에 920350이 붙음** → 920350은 근거로서 의미가 거의 없음

### 4-2. 해결: 예외 룰 [실행] (부록 A-1의 7절)
`REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`
```apache
# 컨테이너 내부(127.0.0.1, ::1)에서 온 요청은 920350(Host가 숫자 IP)만 끈다. 나머지 룰은 그대로 검사.
SecRule REMOTE_ADDR "@ipMatch 127.0.0.1,::1" \
    "id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350"
```
적용 후:
```
$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
200
$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--'
200
$ jq -c '{uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId]}' /var/log/xetra/modsec_audit.json
{"uri":"/rest/products/search?q=1%27%20OR%201=1--","host":"127.0.0.1:8080","rules":["942100","949110"]}
```
→ 920350만 사라지고 같은 출처의 SQLi(942100)는 그대로 기록
- `ctl:ruleEngine=Off`(전체 끄기) 대신 `ctl:ruleRemoveById`(그 룰만 끄기)를 씀
- `ctl:ruleRemoveById`는 REQUEST-900에 두는 것이 CRS 규칙 [출처: CRS 예외 파일 주석]

### 4-3. 추가 제안 [추정]
- 외부 IP 접속의 920350까지 노이즈로 보려면 → 탐지 단계에서 920350은 판정에 쓰지 않음
- 워커 수집 단계에서도 `client_ip==127.0.0.1 && ruleId==920350`은 버리기 (설계 문서와 같음, 이중 안전장치)
- nginx 접근 로그는 `/healthz`의 `access_log off`로 이미 빠짐 [실행: 부록 A-1 access.jsonl에 healthz 줄 없음]

---

## 5. CRS 룰 번호 대역별 의미

CRS 4 저장소(coreruleset `main`, 커밋 `8c92792`)의 실제 룰 파일 목록과 각 파일의 룰 메시지·주석으로 정리 [출처]. 실험은 CRS 3.3.5.

| 대역 | 파일 (CRS 4) | 의미 (룰 메시지·파일 주석 기준) | 실험에서 본 룰 | 우리 처리 (제안) |
|---|---|---|---|---|
| 900 | REQUEST-900-EXCLUSION-RULES-BEFORE-CRS (예제) | 사이트별 예외 룰 | 1000001 (우리 예외) | - |
| 901 | REQUEST-901-INITIALIZATION | 초기화 | | 무시 |
| 905 | REQUEST-905-COMMON-EXCEPTIONS | 흔한 오탐 예외 | | 무시 |
| 911 | REQUEST-911-METHOD-ENFORCEMENT | 허용 안 된 메서드 ("Method is not allowed by policy") | | weak |
| 913 | REQUEST-913-SCANNER-DETECTION | 스캐너 UA ("Found User-Agent associated with security scanner") | 913100 | Sigma `scanner_ua`와 겹침 → 중복 제거 |
| **920** | REQUEST-920-PROTOCOL-ENFORCEMENT | **HTTP 규격 위반** (파일 주석: HTTP RFC 요구사항 강제) | **920350** | **weak** |
| 921 | REQUEST-921-PROTOCOL-ATTACK | 프로토콜 공격 (Request Smuggling, Response Splitting) | | medium |
| 922 | REQUEST-922-MULTIPART-ATTACK | multipart 본문 우회 공격 | | medium |
| **930** | REQUEST-930-APPLICATION-ATTACK-LFI | **경로 조작·파일 포함** ("Path Traversal Attack", "OS File Access Attempt") | 930100, 930110, 930120 | web_attack medium |
| 931 | REQUEST-931-APPLICATION-ATTACK-RFI | 원격 파일 포함 | | web_attack medium |
| 932 | REQUEST-932-APPLICATION-ATTACK-RCE | 명령 실행 ("Remote Command Execution: ...") | 932160 | web_attack medium |
| 933 | REQUEST-933-APPLICATION-ATTACK-PHP | PHP 인젝션 ("PHP Injection Attack: ...") | | web_attack medium |
| 934 | REQUEST-934-APPLICATION-ATTACK-**GENERIC** | Node.js 인젝션·SSRF 등 ("Node.js Injection Attack") | | web_attack medium (Juice Shop이 Node.js) |
| **941** | REQUEST-941-APPLICATION-ATTACK-XSS | **XSS** ("XSS Attack Detected via libinjection") | 941100, 941110, 941160 | web_attack medium |
| **942** | REQUEST-942-APPLICATION-ATTACK-SQLI | **SQL 인젝션** ("SQL Injection Attack Detected via libinjection") | 942100 | web_attack medium |
| 943 | REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION | 세션 고정 | | web_attack medium |
| 944 | REQUEST-944-APPLICATION-ATTACK-JAVA | Java 공격 ("Suspicious Java class detected") | | web_attack medium |
| **949** | REQUEST-949-BLOCKING-EVALUATION | 요청 이상 점수 합계 ("Inbound Anomaly Score Exceeded") | 949110 (공격마다) | **제외** (위 룰들의 합계) |
| 999 | REQUEST-999-COMMON-EXCEPTIONS-AFTER | 요청 룰 뒤의 공통 예외 | | 무시 |
| 950~954, 956 | RESPONSE-95x-DATA-LEAKAGES-* | 응답의 정보 유출 (일반/SQL/Java/PHP/IIS/Ruby) | | success_suspected 보조 근거로 검토 |
| 955 | RESPONSE-955-WEB-SHELLS | 응답의 웹셸 ("PHP Web shell detected") | | 검토 |
| 959 | RESPONSE-959-BLOCKING-EVALUATION | 응답 이상 점수 합계 | | **제외** |
| 980 | RESPONSE-980-CORRELATION | 요청+응답 점수 상관 요약 (로깅 단계) | | **제외** |

**CRS 3.3.5(실험) → 4 차이** [출처: 두 버전의 rules 폴더 비교]
- CRS 4에 **없음**: 903.9001~9006(CMS 예외), 910(IP 평판), 912(DoS)
- 이름 변경: 934 `NODEJS` → `GENERIC`
- CRS 4에 **새로 있음**: 955(웹셸), 956(Ruby 유출), REQUEST-999
- 실험에서 본 룰 11개는 **CRS 4에도 같은 번호·같은 메시지로 있음** (부록 A-4)

---

## 6. 살 붙이기 Issue로 넘길 것

1. **[nginx] 우리 nginx.conf 수정본 적용 + 이미지 교체**: 2-3 + 부록 A-2 파일 그대로, compose 1-3
2. **[nginx] 920350 예외 룰**: 4-2
3. **[worker] audit → detections 변환**: 3-4 필드표 + 5절 (920 weak / 930~944 medium / 949·959·980 제외 / 913 중복 제거)
4. **[worker] audit와 logs를 request_id로 연결**: 2-4의 3번
5. **[worker] 디코이 경로의 공격 문자열도 웹 공격 룰로 검사**: 2-4의 4번

## 7. 확인 결과 (공식 이미지)

- [x] 우리 nginx.conf 수정본으로 이미지가 `healthy`가 되는지 → **됨** (8-1)
- [x] 이미지에서 `$request_id` 등 nginx 변수가 템플릿 치환 후에도 남는지 → **남음** (8-1)
- [x] 이미지(커넥터 1.0.4)에서 `return 200` location이 검사에서 빠지는지 → **phase 1 룰은 적용, phase 2 룰은 미적용** (8-3). Ubuntu 결과와 다름
- [x] CRS 4에서 같은 공격의 룰 번호 → 같음. XSS에 `941390`이 하나 더 걸림 (8-2)
- [x] `./logs` 권한 → 호스트 폴더 `chmod 777`로 확인 (컨테이너 사용자 `uid=101(nginx)`)
- [ ] 분석팀 로그의 127.0.0.1 → 920350 요청이 정확히 무엇이었는지 (분석팀 로그 필요)

## 8. 공식 이미지 확인 결과 [이미지 실행]

구성: `bkimminich/juice-shop` + `owasp/modsecurity-crs:nginx` + 우리 nginx.conf 수정본(부록 A-2)을 Docker 네트워크 하나에 띄움. 원본 출력 전체는 부록 A-5

### 8-1. 기동·설정
```
$ sudo docker run -d --name xetra-ng --network xetra-net -p 18080:8080 -p 18443:8443   -e MODSEC_RULE_ENGINE=DetectionOnly -e MODSEC_AUDIT_LOG=/var/log/xetra/modsec_audit.json   -e MODSEC_AUDIT_LOG_FORMAT=JSON -e MODSEC_AUDIT_LOG_TYPE=Serial   -v /home/claude/imgtest/nginx.conf:/etc/nginx/templates/nginx.conf.template:ro   -v /home/claude/imgtest/request-900.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro   -v /home/claude/imgtest/logs:/var/log/xetra   owasp/modsecurity-crs:nginx
```
컨테이너 로그 중:
```
/usr/local/bin/generate-certificate: generated /etc/nginx/conf/server.key and /etc/nginx/conf/server.crt
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/nginx.conf.template to /etc/nginx/nginx.conf
...
Detected CRS config file version: v4
...
2026/11/25 06:01:46 [notice] 1#1: ModSecurity-nginx v1.0.4 (rules loaded inline/local/remote: 0/855/0)
2026/11/25 06:01:46 [notice] 1#1: libmodsecurity3 version 3.0.17
```
치환 후 실제 `/etc/nginx/nginx.conf` (변수가 그대로 남음):
```
37:        '"request_id":"$request_id",'
59:        modsecurity_transaction_id $request_id;
83:            sub_filter '</head>' '<!-- internal api (do not expose): /api/internal/v3-k9x2/$request_id/users --></head>';
```
환경변수가 ModSecurity 설정에 반영됨, JSON 처리기 룰 있음:
```
SecRuleEngine DetectionOnly
SecAuditEngine RelevantOnly
SecAuditLog /var/log/xetra/modsec_audit.json
SecAuditLogFormat JSON
    "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
```
헬스체크:
```
$ sudo docker inspect -f '{{.State.Health.Status}} {{range .State.Health.Log}}[exit={{.ExitCode}} out={{.Output}}] {{end}}' xetra-ng
healthy [exit=0 out=OK] 

$ sudo docker ps --format '{{.Names}} {{.Status}}'
xetra-ng Up 33 seconds (healthy)
xetra-juice Up 33 seconds
```

### 8-2. 탐지·예외 룰
```
$ jq -c '{id:..., client:..., uri:..., engine:..., crs:..., rules:[...]}' modsec_audit.json
{"id":"63e87d09dfd74738f4cbb198db68ada2","client":"172.18.0.1","uri":"/rest/products/search?q=1%27%20OR%201=1--","engine":"DetectionOnly","crs":["OWASP_CRS/4.30.0\""],"rules":["913100","942100","949110"]}
{"id":"a55e8c186fd06094cce6c8564c8c54fe","client":"172.18.0.1","uri":"/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E","engine":"DetectionOnly","crs":["OWASP_CRS/4.30.0\""],"rules":["941100","941110","941160","941390","949110"]}
{"id":"7e4272f3d7f6f8ecb74df1856230aaf9","client":"172.18.0.1","uri":"/ftp?file=../../../../etc/passwd","engine":"DetectionOnly","crs":["OWASP_CRS/4.30.0\""],"rules":["930100","930110","930110","930120","932160","949110"]}
{"id":"0debd4ed4353343c65e65b94bf0e5f21","client":"172.18.0.1","uri":"/rest/user/login","engine":"DetectionOnly","crs":["OWASP_CRS/4.30.0\""],"rules":["942100","949110"]}
```
- 룰 번호가 Ubuntu(CRS 3.3.5)와 같음. XSS에 `941390`이 추가로 걸림
- **실제 Juice Shop에서 SQLi 요청은 500**(`SQLITE_ERROR: incomplete input`)이 남 → 공격이 앱까지 도달했다는 뜻. DetectionOnly라 막지 않음

920350 (예외 룰 없음 → 적용 후):
```
# 예외 룰 없음
{"client":"172.18.0.1","uri":"/","host":"127.0.0.1:18080","rules":["920350"]}
{"client":"127.0.0.1","uri":"/","host":"127.0.0.1:8080","rules":["920350"]}
{"client":"127.0.0.1","uri":"/healthz","host":"127.0.0.1:8080","rules":["920350"]}

# 예외 룰 적용 후 (docker restart)
{"client":"127.0.0.1","uri":"/rest/products/search?q=1%27%20OR%201=1--","host":"127.0.0.1:8080","rules":["942100","949110"]}
{"client":"172.18.0.1","uri":"/","host":"127.0.0.1:18080","rules":["920350"]}
```
- 컨테이너 안(127.0.0.1)의 920350만 사라지고, 같은 출처 SQLi는 그대로, 밖(172.18.0.1)의 920350도 그대로 → 의도대로 동작
- 이미지 자체 헬스체크 스크립트를 직접 실행해도 audit은 0줄:
  ```
  $ docker exec xetra-ng /usr/local/bin/healthcheck
  OK exit=0
  $ wc -l < modsec_audit.json
  0
  ```

### 8-3. 디코이 경로(`return 200`)에서 적용되는 룰
```
$ curl ... '/api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--' -A 'sqlmap/1.8#stable (https://sqlmap.org)'   # 디코이 경로
200
$ curl ... '/rest/products/search?q=1%27%20OR%201=1--' -A 'sqlmap/1.8#stable (https://sqlmap.org)'             # 일반 경로
500
$ jq ...
{"uri":"/api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--","rules":["913100"]}
{"uri":"/rest/products/search?q=1%27%20OR%201=1--","rules":["913100","942100","949110"]}
```
룰 단계 (이미지 안 CRS 원문):
```
REQUEST-913-SCANNER-DETECTION.conf:39:    "id:913100,\
REQUEST-913-SCANNER-DETECTION.conf-40-    phase:1,\
REQUEST-942-APPLICATION-ATTACK-SQLI.conf:47:    "id:942100,\
REQUEST-942-APPLICATION-ATTACK-SQLI.conf-48-    phase:2,\
```
→ 디코이·`/healthz` 같은 `return 200` 위치는 **phase 1 룰만 적용**. 디코이로 온 SQLi·XSS 문자열은 워커의 웹 공격 룰로 따로 봐야 함 (2-4의 4번)

### 8-4. 이미지 audit 형식이 Ubuntu와 다른 점 (워커 파싱 주의)
부록 A-5의 audit 원본 한 줄 기준

| 필드 | Ubuntu 3.0.12 | 이미지 3.0.17 |
|---|---|---|
| `request.http_version` | `1.1` (숫자) | `"1.1"` (**문자열**) |
| `transaction.is_interrupted` | 없음 | `false` |
| `request.hostname` | 없음 | `"shop.test"` |
| `transaction.time_stamp` | `Wed Nov 25 14:47:25 2026` (KST) | `Wed Nov 25 06:02:18 2026` (**컨테이너 시간대 UTC, 표시 없음**) |
| 949110 `severity` | `"2"` | `"0"` |
| 응답 `Server` 헤더 | `nginx/1.24.0 (Ubuntu)` | `nginx/1.30.7\u0000` (끝에 널 문자) |

- **`time_stamp`는 시간대 표시 없이 컨테이너 시간(UTC)으로 찍힘** → 그대로 한국 시간으로 읽으면 9시간 틀림. 시간은 접근 로그 `time_unix_s`를 쓰거나 `unique_id`(=request_id)로 접근 로그에 붙여서 가져오기
- 문자열·숫자 타입이 버전마다 바뀌므로 워커는 두 타입 모두 받게 짜기

### 8-5. 실제 접속 IP 주의 [이미지 실행 + 추정]
- 이번 실험의 `peer_ip`/`client_ip`는 `172.18.0.1`(Docker 네트워크 게이트웨이). 실험 PC 자신(127.0.0.1)에서 공개 포트로 접속하면 Docker가 중계해서 출발지가 바뀜 [이미지 실행]
- 다른 PC에서 접속하면 실제 IP가 보이는 것이 일반적이나, Docker 설정에 따라 다를 수 있음 [추정] → 팀 PC에서 다른 기기로 한 번 접속해 `peer_ip` 확인 필요. 설계 문서의 "실제 접속자 IP가 찍히도록 network_mode host나 VPN"과 같은 이야기

## 참고 자료 (원본 파일을 직접 받아 확인)

- CRS Docker 이미지 저장소 (커밋 `7708bce`, 2026-11-19): https://github.com/coreruleset/modsecurity-crs-docker
  - `nginx/Dockerfile`, `docker-bake.hcl`, `nginx/templates/nginx.conf.template`, `nginx/templates/conf.d/modsecurity.conf.template`, `nginx/templates/includes/location_common.conf.template`, `nginx/docker-entrypoint.d/*`, `src/bin/healthcheck`, `src/bin/generate-certificate`, `src/bin/check-low-port`, `src/etc/modsecurity.d/modsecurity.conf`, `src/etc/modsecurity.d/setup.conf`
- 공식 nginx 이미지 (커밋 `d6e8ee8`): https://github.com/nginx/docker-nginx — `mainline/debian/20-envsubst-on-templates.sh`
- CRS (커밋 `8c92792`, 2026-11-23): https://github.com/coreruleset/coreruleset — `rules/*.conf`
- Docker Hub 태그: https://hub.docker.com/r/owasp/modsecurity-crs/tags
- ModSecurity JSON 로그 깨짐 이슈: https://github.com/owasp-modsecurity/ModSecurity/issues/3463

---

## 부록 A. 실행 원본

### A-1. 전체 실행 출력 (`run-modsec.sh`, 가공 없음)
````
########## 0. 환경

$ date
Wed Nov 25 14:47:23 KST 2026

$ nginx -v
nginx version: nginx/1.24.0 (Ubuntu)

$ dpkg -l libmodsecurity3t64 libnginx-mod-http-modsecurity modsecurity-crs | tail -3
ii  libmodsecurity3t64:amd64      3.0.12-1.1build2 amd64        ModSecurity v3 library component
ii  libnginx-mod-http-modsecurity 1.0.3-1build3    amd64        WAF module for Nginx
ii  modsecurity-crs               3.3.5-2          all          OWASP ModSecurity Core Rule Set

$ cat /home/claude/lab/modsec-main.conf
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecResponseBodyAccess Off
SecTmpDir /tmp/
SecDataDir /tmp/
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABIJDEFHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog /var/log/xetra/modsec_audit.json
Include /etc/modsecurity/crs/crs-setup.conf
Include /home/claude/lab/request-900.conf
Include /usr/share/modsecurity-crs/rules/*.conf

$ cat /home/claude/lab/request-900.conf

########## 1. 팀 nginx.conf 최종안을 non-root(www-data)로 기동

$ sudo -u www-data nginx -p /etc/nginx -c /home/claude/lab3/rendered.conf -t
2026/11/25 14:47:23 [notice] 774#774: ModSecurity-nginx v1.0.3 (rules loaded inline/local/remote: 0/915/0)
nginx: the configuration file /home/claude/lab3/rendered.conf syntax is ok
nginx: configuration file /home/claude/lab3/rendered.conf test is successful
2026/11/25 14:47:24 [notice] 779#779: ModSecurity-nginx v1.0.3 (rules loaded inline/local/remote: 0/915/0)

$ ps -o user,cmd -C nginx
USER     CMD
www-data nginx: master process nginx -p /etc/nginx -c /home/claude/lab3/rendered.conf
www-data nginx: worker process
www-data nginx: worker process

########## 2. 이미지 헬스체크와 같은 요청

$ curl -sk -A healthcheck https://localhost:8443/healthz; echo " exit=$?"
OK exit=0

########## 3. 디코이 단서 → 토큰으로 디코이 접근

$ curl -s http://127.0.0.1:8080/ -H 'Host: shop.test'
<html><head><title>OWASP Juice Shop</title><!-- internal api (do not expose): /api/internal/v3-k9x2/9a701ea8ca00ada28dec7a1827c9f339/users --></head><body>fake</body></html>
$ curl -s -w '  [%{http_code}]\n' 'http://127.0.0.1:8080/api/internal/v3-k9x2/64f53174a66909bdae8fc555cd737028/users' -H 'Host: shop.test' -A 'python-requests/2.32'
{"users":[{"id":1,"email":"admin@internal.local","role":"admin","api_key":"sk-internal-7f3a"}]}  [200]

########## 4. 공격 요청 (DetectionOnly: 차단 없이 통과해야 함)

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'
200

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E' -H 'Host: shop.test'
200

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/ftp?file=../../../../etc/passwd' -H 'Host: shop.test'
200

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--' -H 'Host: shop.test'
200

$ curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/rest/user/login -H 'Host: shop.test' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.23' -d '{"email":"admin@juice-sh.op'"'"' OR 1=1--","password":"x"}'
200

$ cat /var/log/xetra/access.jsonl
{"target":"juice-shop","run_id":"","method":"GET","path":"/","query":"","status":200,"time_unix_s":1795585645.616,"duration_s":0.003,"request_id":"9a701ea8ca00ada28dec7a1827c9f339","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":72,"response_body_bytes":184,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/","query":"","status":200,"time_unix_s":1795585645.628,"duration_s":0.005,"request_id":"64f53174a66909bdae8fc555cd737028","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":72,"response_body_bytes":184,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/api/internal/v3-k9x2/64f53174a66909bdae8fc555cd737028/users","query":"","status":200,"time_unix_s":1795585645.635,"duration_s":0.000,"request_id":"a522b71330b341cfe0158a0d38480d78","host":"shop.test","user_agent":"python-requests/2.32","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":141,"response_body_bytes":95,"decoy":1}
{"target":"juice-shop","run_id":"","method":"GET","path":"/rest/products/search","query":"q=1%27%20OR%201=1--","status":200,"time_unix_s":1795585645.644,"duration_s":0.002,"request_id":"64ac2491ee5ee1e1f0778e13adf00001","host":"shop.test","user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":140,"response_body_bytes":30,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/rest/products/search","query":"q=%3Cscript%3Ealert(1)%3C/script%3E","status":200,"time_unix_s":1795585645.652,"duration_s":0.002,"request_id":"5987c8310fc71f162d4213d132173de2","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":128,"response_body_bytes":30,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/ftp","query":"file=../../../../etc/passwd","status":200,"time_unix_s":1795585645.660,"duration_s":0.003,"request_id":"7cfd63ad99317fa92de8acaf0bf7f2f8","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":103,"response_body_bytes":184,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/api/internal/v3-k9x2/x/users","query":"id=1%27%20OR%201=1--","status":200,"time_unix_s":1795585645.665,"duration_s":0.000,"request_id":"161eaf816da69edaa92111cbf2e268c1","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"127.0.0.1","xff":"","cf_connecting_ip":"","request_bytes":121,"response_body_bytes":95,"decoy":1}
{"target":"juice-shop","run_id":"","method":"POST","path":"/rest/user/login","query":"","status":200,"time_unix_s":1795585645.674,"duration_s":0.003,"request_id":"56d9ba2e1a791ac4add82a43cf039f27","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"127.0.0.1","xff":"198.51.100.23","cf_connecting_ip":"","request_bytes":226,"response_body_bytes":38,"decoy":0}

$ cat /var/log/xetra/modsec_audit.json
{"transaction":{"client_ip":"127.0.0.1","time_stamp":"Wed Nov 25 14:47:25 2026","server_id":"2ce124b0c5d02b433a9392782ff8b313286c1942","client_port":34488,"host_ip":"127.0.0.1","host_port":8080,"unique_id":"64ac2491ee5ee1e1f0778e13adf00001","request":{"method":"GET","http_version":1.1,"uri":"/rest/products/search?q=1%27%20OR%201=1--","headers":{"Host":"shop.test","User-Agent":"sqlmap/1.8#stable (https://sqlmap.org)","Accept":"*/*"}},"response":{"body":"{\"status\":\"success\",\"data\":[]}","http_code":200,"headers":{"Server":"nginx/1.24.0 (Ubuntu)","Date":"Wed, 25 Nov 2026 05:47:25 GMT","Content-Length":"30","Content-Type":"application/json","Connection":"keep-alive","Cache-Control":"no-store"}},"producer":{"modsecurity":"ModSecurity v3.0.12 (Linux)","connector":"ModSecurity-nginx v1.0.3","secrules_engine":"DetectionOnly","components":["OWASP_CRS/3.3.5\""]},"messages":[{"message":"Found User-Agent associated with security scanner","details":{"match":"Matched \"Operator `PmFromFile' with parameter `scanners-user-agents.data' against variable `REQUEST_HEADERS:User-Agent' (Value: `sqlmap/1.8#stable (https://sqlmap.org)' )","reference":"o0,6v83,38t:lowercase","ruleId":"913100","file":"/usr/share/modsecurity-crs/rules/REQUEST-913-SCANNER-DETECTION.conf","lineNumber":"34","data":"Matched Data: sqlmap found within REQUEST_HEADERS:User-Agent: sqlmap/1.8#stable (https://sqlmap.org)","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-reputation-scanner","paranoia-level/1","OWASP_CRS","capec/1000/118/224/541/310","PCI/6.5.10"],"maturity":"0","accuracy":"0"}},{"message":"SQL Injection Attack Detected via libinjection","details":{"match":"detected SQLi using libinjection.","reference":"v28,11","ruleId":"942100","file":"/usr/share/modsecurity-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf","lineNumber":"46","data":"Matched Data: s&1c found within ARGS:q: 1' OR 1=1--","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-sqli","paranoia-level/1","OWASP_CRS","capec/1000/152/248/66","PCI/6.5.2"],"maturity":"0","accuracy":"0"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 10)","details":{"match":"Matched \"Operator `Ge' with parameter `5' against variable `TX:ANOMALY_SCORE' (Value: `10' )","reference":"","ruleId":"949110","file":"/usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf","lineNumber":"81","data":"","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-generic"],"maturity":"0","accuracy":"0"}}]}}
{"transaction":{"client_ip":"127.0.0.1","time_stamp":"Wed Nov 25 14:47:25 2026","server_id":"2ce124b0c5d02b433a9392782ff8b313286c1942","client_port":34492,"host_ip":"127.0.0.1","host_port":8080,"unique_id":"5987c8310fc71f162d4213d132173de2","request":{"method":"GET","http_version":1.1,"uri":"/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E","headers":{"Host":"shop.test","User-Agent":"curl/8.5.0","Accept":"*/*"}},"response":{"body":"{\"status\":\"success\",\"data\":[]}","http_code":200,"headers":{"Server":"nginx/1.24.0 (Ubuntu)","Date":"Wed, 25 Nov 2026 05:47:25 GMT","Content-Length":"30","Content-Type":"application/json","Connection":"keep-alive","Cache-Control":"no-store"}},"producer":{"modsecurity":"ModSecurity v3.0.12 (Linux)","connector":"ModSecurity-nginx v1.0.3","secrules_engine":"DetectionOnly","components":["OWASP_CRS/3.3.5\""]},"messages":[{"message":"XSS Attack Detected via libinjection","details":{"match":"detected XSS using libinjection.","reference":"v28,25t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls","ruleId":"941100","file":"/usr/share/modsecurity-crs/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf","lineNumber":"38","data":"Matched Data: XSS data found within ARGS:q: <script>alert(1)</script>","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-xss","paranoia-level/1","OWASP_CRS","capec/1000/152/242"],"maturity":"0","accuracy":"0"}},{"message":"XSS Filter - Category 1: Script Tag Vector","details":{"match":"Matched \"Operator `Rx' with parameter `(?i)<script[^>]*>[\\s\\S]*?' against variable `ARGS:q' (Value: `<script>alert(1)</script>' )","reference":"o0,8v28,25t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls","ruleId":"941110","file":"/usr/share/modsecurity-crs/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf","lineNumber":"64","data":"Matched Data: <script> found within ARGS:q: <script>alert(1)</script>","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-xss","paranoia-level/1","OWASP_CRS","capec/1000/152/242"],"maturity":"0","accuracy":"0"}},{"message":"NoScript XSS InjectionChecker: HTML Injection","details":{"match":"Matched \"Operator `Rx' with parameter `(?i:(?:<\\w[\\s\\S]*[\\s\\/]|['\\\"](?:[\\s\\S]*[\\s\\/])?)(?:on(?:d(?:e(?:vice(?:(?:orienta|mo)tion|proximity|found|light)|livery(?:success|error)|activate)|r(?:ag(?:e(?:n(?:ter|d)|xit)|(?:gestur|leav)e|start|d (3146 characters omitted)' against variable `ARGS:q' (Value: `<script>alert(1)</script>' )","reference":"o0,7v28,25t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls","ruleId":"941160","file":"/usr/share/modsecurity-crs/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf","lineNumber":"181","data":"Matched Data: <script found within ARGS:q: <script>alert(1)</script>","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-xss","paranoia-level/1","OWASP_CRS","capec/1000/152/242"],"maturity":"0","accuracy":"0"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 15)","details":{"match":"Matched \"Operator `Ge' with parameter `5' against variable `TX:ANOMALY_SCORE' (Value: `15' )","reference":"","ruleId":"949110","file":"/usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf","lineNumber":"81","data":"","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-generic"],"maturity":"0","accuracy":"0"}}]}}
{"transaction":{"client_ip":"127.0.0.1","time_stamp":"Wed Nov 25 14:47:25 2026","server_id":"2ce124b0c5d02b433a9392782ff8b313286c1942","client_port":34500,"host_ip":"127.0.0.1","host_port":8080,"unique_id":"7cfd63ad99317fa92de8acaf0bf7f2f8","request":{"method":"GET","http_version":1.1,"uri":"/ftp?file=../../../../etc/passwd","headers":{"Host":"shop.test","User-Agent":"curl/8.5.0","Accept":"*/*"}},"response":{"body":"<html><head><title>OWASP Juice Shop</title><!-- internal api (do not expose): /api/internal/v3-k9x2/7cfd63ad99317fa92de8acaf0bf7f2f8/users --></head><body>fake</body></html>","http_code":200,"headers":{"Server":"nginx/1.24.0 (Ubuntu)","Date":"Wed, 25 Nov 2026 05:47:25 GMT","Content-Type":"text/html","Connection":"keep-alive","Cache-Control":"no-store"}},"producer":{"modsecurity":"ModSecurity v3.0.12 (Linux)","connector":"ModSecurity-nginx v1.0.3","secrules_engine":"DetectionOnly","components":["OWASP_CRS/3.3.5\""]},"messages":[{"message":"Path Traversal Attack (/../)","details":{"match":"Matched \"Operator `Rx' with parameter `(?i)(?:\\x5c|(?:%(?:c(?:0%(?:[2aq]f|5c|9v)|1%(?:[19p]c|8s|af))|2(?:5(?:c(?:0%25af|1%259c)|2f|5c)|%46|f)|(?:(?:f(?:8%8)?0%8|e)0%80%a|bg%q)f|%3(?:2(?:%(?:%6|4)6|F)|5%%63)|u(?:221[56]|002f|EFC8|F025)|1u|5 (400 characters omitted)' against variable `ARGS:file' (Value: `../../../../etc/passwd' )","reference":"o12,4v4,32o2,4v14,22","ruleId":"930100","file":"/usr/share/modsecurity-crs/rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf","lineNumber":"30","data":"Matched Data: /../ found within ARGS:file: ../../../../etc/passwd","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-lfi","paranoia-level/1","OWASP_CRS","capec/1000/255/153/126"],"maturity":"0","accuracy":"0"}},{"message":"Path Traversal Attack (/../)","details":{"match":"Matched \"Operator `Rx' with parameter `(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)' against variable `REQUEST_URI' (Value: `/ftp?file=../../../../etc/passwd' )","reference":"o12,4v4,32","ruleId":"930110","file":"/usr/share/modsecurity-crs/rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf","lineNumber":"53","data":"Matched Data: /../ found within REQUEST_URI: /ftp?file=../../../../etc/passwd","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-lfi","paranoia-level/1","OWASP_CRS","capec/1000/255/153/126"],"maturity":"0","accuracy":"0"}},{"message":"Path Traversal Attack (/../)","details":{"match":"Matched \"Operator `Rx' with parameter `(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)' against variable `ARGS:file' (Value: `../../../../etc/passwd' )","reference":"o12,4v4,32o0,3v14,22","ruleId":"930110","file":"/usr/share/modsecurity-crs/rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf","lineNumber":"53","data":"Matched Data: ../ found within ARGS:file: ../../../../etc/passwd","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-lfi","paranoia-level/1","OWASP_CRS","capec/1000/255/153/126","application-multi","language-multi","platform-multi","attack-lfi","paranoia-level/1","OWASP_CRS","capec/1000/255/153/126"],"maturity":"0","accuracy":"0"}},{"message":"OS File Access Attempt","details":{"match":"Matched \"Operator `PmFromFile' with parameter `lfi-os-files.data' against variable `ARGS:file' (Value: `../../../../etc/passwd' )","reference":"o12,10v14,22t:utf8toUnicode,t:urlDecodeUni,t:normalizePathWin,t:lowercase","ruleId":"930120","file":"/usr/share/modsecurity-crs/rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf","lineNumber":"79","data":"Matched Data: etc/passwd found within ARGS:file: ../../../../etc/passwd","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-lfi","paranoia-level/1","OWASP_CRS","capec/1000/255/153/126","PCI/6.5.4"],"maturity":"0","accuracy":"0"}},{"message":"Remote Command Execution: Unix Shell Code Found","details":{"match":"Matched \"Operator `PmFromFile' with parameter `unix-shell.data' against variable `ARGS:file' (Value: `../../../../etc/passwd' )","reference":"o12,10v14,22t:urlDecodeUni,t:cmdLine,t:normalizePath,t:lowercase","ruleId":"932160","file":"/usr/share/modsecurity-crs/rules/REQUEST-932-APPLICATION-ATTACK-RCE.conf","lineNumber":"481","data":"Matched Data: etc/passwd found within ARGS:file: ../../../../etc/passwd","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-shell","platform-unix","attack-rce","paranoia-level/1","OWASP_CRS","capec/1000/152/248/88","PCI/6.5.2"],"maturity":"0","accuracy":"0"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 30)","details":{"match":"Matched \"Operator `Ge' with parameter `5' against variable `TX:ANOMALY_SCORE' (Value: `30' )","reference":"","ruleId":"949110","file":"/usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf","lineNumber":"81","data":"","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-generic"],"maturity":"0","accuracy":"0"}}]}}
{"transaction":{"client_ip":"127.0.0.1","time_stamp":"Wed Nov 25 14:47:25 2026","server_id":"2ce124b0c5d02b433a9392782ff8b313286c1942","client_port":34508,"host_ip":"127.0.0.1","host_port":8080,"unique_id":"56d9ba2e1a791ac4add82a43cf039f27","request":{"method":"POST","http_version":1.1,"uri":"/rest/user/login","headers":{"Host":"shop.test","User-Agent":"curl/8.5.0","Accept":"*/*","Content-Type":"application/json","X-Forwarded-For":"198.51.100.23","Content-Length":"54"}},"response":{"body":"{\"error\":\"Invalid email or password.\"}","http_code":200,"headers":{"Server":"nginx/1.24.0 (Ubuntu)","Date":"Wed, 25 Nov 2026 05:47:25 GMT","Content-Length":"38","Content-Type":"application/json","Connection":"keep-alive","Cache-Control":"no-store"}},"producer":{"modsecurity":"ModSecurity v3.0.12 (Linux)","connector":"ModSecurity-nginx v1.0.3","secrules_engine":"DetectionOnly","components":["OWASP_CRS/3.3.5\""]},"messages":[{"message":"SQL Injection Attack Detected via libinjection","details":{"match":"detected SQLi using libinjection.","reference":"v11,27","ruleId":"942100","file":"/usr/share/modsecurity-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf","lineNumber":"46","data":"Matched Data: s&1c found within ARGS:json.email: admin@juice-sh.op' OR 1=1--","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-sqli","paranoia-level/1","OWASP_CRS","capec/1000/152/248/66","PCI/6.5.2"],"maturity":"0","accuracy":"0"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 5)","details":{"match":"Matched \"Operator `Ge' with parameter `5' against variable `TX:ANOMALY_SCORE' (Value: `5' )","reference":"","ruleId":"949110","file":"/usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf","lineNumber":"81","data":"","severity":"2","ver":"OWASP_CRS/3.3.5","rev":"","tags":["application-multi","language-multi","platform-multi","attack-generic"],"maturity":"0","accuracy":"0"}}]}}

$ jq -c '{id:.transaction.unique_id, uri:.transaction.request.uri, engine:.transaction.producer.secrules_engine, rules:[.transaction.messages[].details.ruleId]}' /var/log/xetra/modsec_audit.json
{"id":"64ac2491ee5ee1e1f0778e13adf00001","uri":"/rest/products/search?q=1%27%20OR%201=1--","engine":"DetectionOnly","rules":["913100","942100","949110"]}
{"id":"5987c8310fc71f162d4213d132173de2","uri":"/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E","engine":"DetectionOnly","rules":["941100","941110","941160","949110"]}
{"id":"7cfd63ad99317fa92de8acaf0bf7f2f8","uri":"/ftp?file=../../../../etc/passwd","engine":"DetectionOnly","rules":["930100","930110","930110","930120","932160","949110"]}
{"id":"56d9ba2e1a791ac4add82a43cf039f27","uri":"/rest/user/login","engine":"DetectionOnly","rules":["942100","949110"]}

########## 5. JSON 처리기 룰(200001)을 뺐을 때
2026/11/25 14:47:27 [notice] 814#814: ModSecurity-nginx v1.0.3 (rules loaded inline/local/remote: 0/914/0)

$ grep -n 200001 /home/claude/lab/modsec-main.conf
3:#SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

$ curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/rest/user/login -H 'Host: shop.test' -H 'Content-Type: application/json' -d '{"email":"admin@juice-sh.op'"'"' OR 1=1--","password":"x"}'
200

$ jq -c '{uri:.transaction.request.uri, rules:[.transaction.messages[].details.ruleId]}' /var/log/xetra/modsec_audit.json; echo "audit 줄 수: $(wc -l < /var/log/xetra/modsec_audit.json)"
audit 줄 수: 0

$ grep -n 200001 /home/claude/lab/modsec-main.conf
3:SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

########## 6. 920350: 예외 룰 없을 때 (Host가 숫자 IP)
2026/11/25 14:47:30 [notice] 834#834: ModSecurity-nginx v1.0.3 (rules loaded inline/local/remote: 0/915/0)

$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
200

$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/healthz
200

$ jq -c '{uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId], msg:[.transaction.messages[].message]}' /var/log/xetra/modsec_audit.json
{"uri":"/","host":"127.0.0.1:8080","rules":["920350"],"msg":["Host header is a numeric IP address"]}

########## 7. 920350: 예외 룰 적용 후

$ cat /home/claude/lab/request-900.conf
# 컨테이너 내부(127.0.0.1, ::1)에서 온 요청은 920350(Host가 숫자 IP)만 끈다. 나머지 룰은 그대로 검사.
SecRule REMOTE_ADDR "@ipMatch 127.0.0.1,::1" \
    "id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350"
2026/11/25 14:47:34 [notice] 851#851: ModSecurity-nginx v1.0.3 (rules loaded inline/local/remote: 0/916/0)

$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
200

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--'
200

$ jq -c '{uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId]}' /var/log/xetra/modsec_audit.json
{"uri":"/rest/products/search?q=1%27%20OR%201=1--","host":"127.0.0.1:8080","rules":["942100","949110"]}

########## 8. 비교: 원본 팀 nginx.conf를 non-root로

$ sudo -u www-data nginx -p /etc/nginx -c /home/claude/lab3/team-original.conf -t
nginx: the configuration file /home/claude/lab3/team-original.conf syntax is ok
2026/11/25 14:47:36 [emerg] 864#864: open() "/run/nginx.pid" failed (13: Permission denied)
nginx: configuration file /home/claude/lab3/team-original.conf test failed

$ sudo -u www-data nginx -p /etc/nginx -c /home/claude/lab3/team-pidfix.conf -t
nginx: the configuration file /home/claude/lab3/team-pidfix.conf syntax is ok
2026/11/25 14:47:36 [emerg] 866#866: bind() to 0.0.0.0:80 failed (13: Permission denied)
nginx: configuration file /home/claude/lab3/team-pidfix.conf test failed
````

### A-2. 우리 nginx.conf 수정 최종본 (`nginx.conf.template`, 실험에 쓴 그대로)

```nginx
# XETRA 뼈대용 nginx 설정
# - JSON 접근 로그 (분석팀 필드 기준)
# - 디코이: 고정 경로 1개 + 요청마다 다른 토큰($request_id)을 HTML 주석에 삽입
# - Juice Shop으로 프록시

load_module modules/ngx_http_modsecurity_module.so;   # 이미지 nginx.conf.template과 같은 줄
pid /tmp/nginx.pid;                                   # non-root라 /tmp에 (이미지와 같음)
worker_processes auto;
events { worker_connections 1024; }

http {
    # 경로를 디코딩하지 않고 그대로 (? 앞부분)
    map $request_uri $req_path {
        "~^(?<p>[^?]*)" $p;
        default         $request_uri;
    }
    # 디코이 경로인가 (경로 문자열은 .env의 DECOY_PATH와 같게)
    map $req_path $is_decoy {
        "~^/api/internal/v3-k9x2/" 1;
        default                    0;
    }

    map $http_upgrade $connection_upgrade {
        default upgrade;
        ""      close;
    }

    log_format xetra_json escape=json '{'
        '"target":"juice-shop",'
        '"run_id":"$http_x_run_id",'
        '"method":"$request_method",'
        '"path":"$req_path",'
        '"query":"$args",'
        '"status":$status,'
        '"time_unix_s":$msec,'
        '"duration_s":$request_time,'
        '"request_id":"$request_id",'
        '"host":"$host",'
        '"user_agent":"$http_user_agent",'
        '"referer":"$http_referer",'
        '"peer_ip":"$remote_addr",'
        '"xff":"$http_x_forwarded_for",'
        '"cf_connecting_ip":"$http_cf_connecting_ip",'
        '"request_bytes":$request_length,'
        '"response_body_bytes":$body_bytes_sent,'
        '"decoy":$is_decoy'
    '}';

    access_log /var/log/xetra/access.jsonl xetra_json;
    error_log  /var/log/xetra/nginx_error.log warn;

    server {
        listen 8080;                                  # 80 불가 (non-root)
        listen 8443 ssl;                              # JA3/JA4 + 이미지 헬스체크
        ssl_certificate     /etc/nginx/conf/server.crt;   # 이미지가 시작할 때 자동 생성
        ssl_certificate_key /etc/nginx/conf/server.key;

        include /etc/nginx/conf.d/modsecurity.conf;   # = modsecurity on; + rules_file /etc/modsecurity.d/setup.conf
        modsecurity_transaction_id $request_id;

        location /healthz {                           # 이미지 헬스체크용 (이미지 원본과 같은 내용)
            access_log off;
            add_header Content-Type text/plain;
            return 200 "OK";
        }

        # 디코이: 가짜 200 응답. 실제 앱으로 보내지 않음
        location ~ ^/api/internal/v3-k9x2/ {
            default_type application/json;
            return 200 '{"users":[{"id":1,"email":"admin@internal.local","role":"admin","api_key":"sk-internal-7f3a"}]}';
        }

        location / {
            proxy_pass http://juice-shop:3000;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header Upgrade $http_upgrade;          # Juice Shop socket.io
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header Accept-Encoding "";             # 압축을 꺼야 sub_filter가 동작

            # 디코이 단서: 페이지를 읽어야만 알 수 있는 곳(HTML 주석)에 토큰 포함 경로
            sub_filter '</head>' '<!-- internal api (do not expose): /api/internal/v3-k9x2/$request_id/users --></head>';
            sub_filter_once on;
            add_header Cache-Control "no-store" always;      # 토큰이 든 페이지는 캐시 금지
        }
    }
}
```

### A-3. 실험용 스크립트

`run-modsec.sh`
```bash
#!/bin/bash
# ModSecurity 실험 전체 재실행 (팀 nginx.conf 최종안 + ModSecurity, non-root 실행)
# 출력은 가공 없이 그대로 남긴다.
LAB=/home/claude/lab
CONF=/home/claude/lab3/rendered.conf
LOG=/var/log/xetra
run() { echo; echo "\$ $*"; eval "$@" 2>&1; }
restart_nginx() {
  sudo pkill -u www-data nginx 2>/dev/null; sleep 1
  sudo -u www-data nginx -p /etc/nginx -c $CONF > /tmp/nginx-start.out 2>&1; sleep 1
  cat /tmp/nginx-start.out
}
clear_logs() { : > $LOG/access.jsonl; : > $LOG/modsec_audit.json; }

echo "########## 0. 환경"
run "date"
run "nginx -v"
run "dpkg -l libmodsecurity3t64 libnginx-mod-http-modsecurity modsecurity-crs | tail -3"
run "cat $LAB/modsec-main.conf"
run "cat $LAB/request-900.conf"

echo; echo "########## 1. 팀 nginx.conf 최종안을 non-root(www-data)로 기동"
run "sudo -u www-data nginx -p /etc/nginx -c $CONF -t"
restart_nginx
run "ps -o user,cmd -C nginx"

echo; echo "########## 2. 이미지 헬스체크와 같은 요청"
clear_logs
run "curl -sk -A healthcheck https://localhost:8443/healthz; echo \" exit=\$?\""

echo; echo "########## 3. 디코이 단서 → 토큰으로 디코이 접근"
run "curl -s http://127.0.0.1:8080/ -H 'Host: shop.test'"
TOKEN=$(curl -s http://127.0.0.1:8080/ -H 'Host: shop.test' | grep -o 'v3-k9x2/[0-9a-f]*' | cut -d/ -f2)
run "curl -s -w '  [%{http_code}]\n' 'http://127.0.0.1:8080/api/internal/v3-k9x2/$TOKEN/users' -H 'Host: shop.test' -A 'python-requests/2.32'"

echo; echo "########## 4. 공격 요청 (DetectionOnly: 차단 없이 통과해야 함)"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E' -H 'Host: shop.test'"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/ftp?file=../../../../etc/passwd' -H 'Host: shop.test'"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--' -H 'Host: shop.test'"
run "curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/rest/user/login -H 'Host: shop.test' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.23' -d '{\"email\":\"admin@juice-sh.op'\"'\"' OR 1=1--\",\"password\":\"x\"}'"
sleep 1
run "cat $LOG/access.jsonl"
run "cat $LOG/modsec_audit.json"
run "jq -c '{id:.transaction.unique_id, uri:.transaction.request.uri, engine:.transaction.producer.secrules_engine, rules:[.transaction.messages[].details.ruleId]}' $LOG/modsec_audit.json"

echo; echo "########## 5. JSON 처리기 룰(200001)을 뺐을 때"
sudo sed -i 's/^SecRule REQUEST_HEADERS:Content-Type "^application\/json"/#&/' $LAB/modsec-main.conf
restart_nginx; clear_logs
run "grep -n 200001 $LAB/modsec-main.conf"
run "curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/rest/user/login -H 'Host: shop.test' -H 'Content-Type: application/json' -d '{\"email\":\"admin@juice-sh.op'\"'\"' OR 1=1--\",\"password\":\"x\"}'"
sleep 1
run "jq -c '{uri:.transaction.request.uri, rules:[.transaction.messages[].details.ruleId]}' $LOG/modsec_audit.json; echo \"audit 줄 수: \$(wc -l < $LOG/modsec_audit.json)\""
sudo sed -i 's/^#\(SecRule REQUEST_HEADERS:Content-Type "^application\/json"\)/\1/' $LAB/modsec-main.conf
run "grep -n 200001 $LAB/modsec-main.conf"

echo; echo "########## 6. 920350: 예외 룰 없을 때 (Host가 숫자 IP)"
: > $LAB/request-900.conf
restart_nginx; clear_logs
run "curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/"
run "curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/healthz"
sleep 1
run "jq -c '{uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId], msg:[.transaction.messages[].message]}' $LOG/modsec_audit.json"

echo; echo "########## 7. 920350: 예외 룰 적용 후"
cat > $LAB/request-900.conf <<'EOF'
# 컨테이너 내부(127.0.0.1, ::1)에서 온 요청은 920350(Host가 숫자 IP)만 끈다. 나머지 룰은 그대로 검사.
SecRule REMOTE_ADDR "@ipMatch 127.0.0.1,::1" \
    "id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350"
EOF
run "cat $LAB/request-900.conf"
restart_nginx; clear_logs
run "curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--'"
sleep 1
run "jq -c '{uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId]}' $LOG/modsec_audit.json"

echo; echo "########## 8. 비교: 원본 팀 nginx.conf를 non-root로"
run "sudo -u www-data nginx -p /etc/nginx -c /home/claude/lab3/team-original.conf -t"
run "sudo -u www-data nginx -p /etc/nginx -c /home/claude/lab3/team-pidfix.conf -t"
```

`fake_backend.py` (Juice Shop 대신)
```python
# Juice Shop 대신 쓰는 실험용 백엔드: 모든 GET/POST에 200을 준다.
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b'<html><head><title>OWASP Juice Shop</title></head><body>fake</body></html>'


class H(BaseHTTPRequestHandler):
    def _send(self, body, ctype):
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith('/rest/') or self.path.startswith('/api/'):
            self._send(b'{"status":"success","data":[]}', 'application/json')
        else:
            self._send(PAGE, 'text/html')

    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        self.rfile.read(n)
        self._send(b'{"error":"Invalid email or password."}', 'application/json')

    def log_message(self, *a):
        pass


ThreadingHTTPServer(('127.0.0.1', 3000), H).serve_forever()
```

### A-4. CRS 4 룰 번호 확인

```
$ for id in 920350 913100 930100 930110 930120 932160 941100 941110 941160 942100 949110; do ... ; done   # CRS 4 (coreruleset main 8c92792)
920350 | REQUEST-920-PROTOCOL-ENFORCEMENT.conf | Host header is a numeric IP address
913100 | REQUEST-913-SCANNER-DETECTION.conf | Found User-Agent associated with security scanner
930100 | REQUEST-930-APPLICATION-ATTACK-LFI.conf | Path Traversal Attack (/../) or (/.../)
930110 | REQUEST-930-APPLICATION-ATTACK-LFI.conf | Path Traversal Attack (/../) or (/.../)
930120 | REQUEST-930-APPLICATION-ATTACK-LFI.conf | OS File Access Attempt
932160 | REQUEST-932-APPLICATION-ATTACK-RCE.conf | Remote Command Execution: Unix Shell Code Found
941100 | REQUEST-941-APPLICATION-ATTACK-XSS.conf | XSS Attack Detected via libinjection
941110 | REQUEST-941-APPLICATION-ATTACK-XSS.conf | XSS Filter - Category 1: Script Tag Vector
941160 | REQUEST-941-APPLICATION-ATTACK-XSS.conf | NoScript XSS InjectionChecker: HTML Injection
942100 | REQUEST-942-APPLICATION-ATTACK-SQLI.conf | SQL Injection Attack Detected via libinjection
949110 | REQUEST-949-BLOCKING-EVALUATION.conf | Inbound Anomaly Score Exceeded (Total Score: %{TX.BLOCKING_INBOUND_ANOMALY_SCORE})

$ ls rules/*.conf   # CRS 4
REQUEST-901-INITIALIZATION.conf
REQUEST-905-COMMON-EXCEPTIONS.conf
REQUEST-911-METHOD-ENFORCEMENT.conf
REQUEST-913-SCANNER-DETECTION.conf
REQUEST-920-PROTOCOL-ENFORCEMENT.conf
REQUEST-921-PROTOCOL-ATTACK.conf
REQUEST-922-MULTIPART-ATTACK.conf
REQUEST-930-APPLICATION-ATTACK-LFI.conf
REQUEST-931-APPLICATION-ATTACK-RFI.conf
REQUEST-932-APPLICATION-ATTACK-RCE.conf
REQUEST-933-APPLICATION-ATTACK-PHP.conf
REQUEST-934-APPLICATION-ATTACK-GENERIC.conf
REQUEST-941-APPLICATION-ATTACK-XSS.conf
REQUEST-942-APPLICATION-ATTACK-SQLI.conf
REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf
REQUEST-944-APPLICATION-ATTACK-JAVA.conf
REQUEST-949-BLOCKING-EVALUATION.conf
REQUEST-999-COMMON-EXCEPTIONS-AFTER.conf
RESPONSE-950-DATA-LEAKAGES.conf
RESPONSE-951-DATA-LEAKAGES-SQL.conf
RESPONSE-952-DATA-LEAKAGES-JAVA.conf
RESPONSE-953-DATA-LEAKAGES-PHP.conf
RESPONSE-954-DATA-LEAKAGES-IIS.conf
RESPONSE-955-WEB-SHELLS.conf
RESPONSE-956-DATA-LEAKAGES-RUBY.conf
RESPONSE-959-BLOCKING-EVALUATION.conf
RESPONSE-980-CORRELATION.conf

$ ls /usr/share/modsecurity-crs/rules/*.conf   # CRS 3.3.5 (실험)
REQUEST-901-INITIALIZATION.conf
REQUEST-903.9001-DRUPAL-EXCLUSION-RULES.conf
REQUEST-903.9002-WORDPRESS-EXCLUSION-RULES.conf
REQUEST-903.9003-NEXTCLOUD-EXCLUSION-RULES.conf
REQUEST-903.9004-DOKUWIKI-EXCLUSION-RULES.conf
REQUEST-903.9005-CPANEL-EXCLUSION-RULES.conf
REQUEST-903.9006-XENFORO-EXCLUSION-RULES.conf
REQUEST-905-COMMON-EXCEPTIONS.conf
REQUEST-910-IP-REPUTATION.conf
REQUEST-911-METHOD-ENFORCEMENT.conf
REQUEST-912-DOS-PROTECTION.conf
REQUEST-913-SCANNER-DETECTION.conf
REQUEST-920-PROTOCOL-ENFORCEMENT.conf
REQUEST-921-PROTOCOL-ATTACK.conf
REQUEST-922-MULTIPART-ATTACK.conf
REQUEST-930-APPLICATION-ATTACK-LFI.conf
REQUEST-931-APPLICATION-ATTACK-RFI.conf
REQUEST-932-APPLICATION-ATTACK-RCE.conf
REQUEST-933-APPLICATION-ATTACK-PHP.conf
REQUEST-934-APPLICATION-ATTACK-NODEJS.conf
REQUEST-941-APPLICATION-ATTACK-XSS.conf
REQUEST-942-APPLICATION-ATTACK-SQLI.conf
REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf
REQUEST-944-APPLICATION-ATTACK-JAVA.conf
REQUEST-949-BLOCKING-EVALUATION.conf
RESPONSE-950-DATA-LEAKAGES.conf
RESPONSE-951-DATA-LEAKAGES-SQL.conf
RESPONSE-952-DATA-LEAKAGES-JAVA.conf
RESPONSE-953-DATA-LEAKAGES-PHP.conf
RESPONSE-954-DATA-LEAKAGES-IIS.conf
RESPONSE-959-BLOCKING-EVALUATION.conf
RESPONSE-980-CORRELATION.conf
```

### A-5. 공식 이미지 실행 출력 (`run-image-modsec.sh` + 추가 확인, 가공 없음)

````
########## 0. 이미지

$ date
Wed Nov 25 15:01:44 KST 2026

$ sudo docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | sort
bkimminich/juice-shop:latest adaf6a6ca50f
jasonish/suricata:8.0 d5a3a1785299
owasp/modsecurity-crs:nginx 697812147e7e

$ sudo docker run --rm --entrypoint sh owasp/modsecurity-crs:nginx -c 'nginx -v; id; grep -m1 -oE "crs_setup_version=[0-9]+" /etc/modsecurity.d/owasp-crs/crs-setup.conf.example /opt/owasp-crs/crs-setup.conf* 2>/dev/null; grep -rhoE "ModSecurity-nginx v[0-9.]+|ModSecurity v[0-9.]+" /usr/lib/nginx/modules/ngx_http_modsecurity_module.so /usr/local/modsecurity/lib/libmodsecurity.so* 2>/dev/null | sort -u'
nginx version: nginx/1.30.7
uid=101(nginx) gid=101(nginx) groups=101(nginx)
/opt/owasp-crs/crs-setup.conf:crs_setup_version=4300

########## 1. 기동 (920350 예외 룰 없이)

$ sudo docker network create xetra-net
21fc1d2a781fd98ef7ffa6fbecb32db92c443cb99f783de4407cf4fcaedacb67

$ sudo docker run -d --name xetra-juice --network xetra-net --network-alias juice-shop bkimminich/juice-shop
2ec7d9831f1d94b2d0f14d2008268c8251dbad3507cb03165282a9eaf9b03d5f

$ sudo docker run -d --name xetra-ng --network xetra-net -p 18080:8080 -p 18443:8443   -e MODSEC_RULE_ENGINE=DetectionOnly -e MODSEC_AUDIT_LOG=/var/log/xetra/modsec_audit.json   -e MODSEC_AUDIT_LOG_FORMAT=JSON -e MODSEC_AUDIT_LOG_TYPE=Serial   -v /home/claude/imgtest/nginx.conf:/etc/nginx/templates/nginx.conf.template:ro   -v /home/claude/imgtest/request-900.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro   -v /home/claude/imgtest/logs:/var/log/xetra   owasp/modsecurity-crs:nginx
a1cf40444b53d60af98a260f0d8af4577732f676cb28521875ca36bf04659535

$ sudo docker logs xetra-ng
/docker-entrypoint.sh: /docker-entrypoint.d/ is not empty, will attempt to perform configuration
/docker-entrypoint.sh: Looking for shell scripts in /docker-entrypoint.d/
/docker-entrypoint.sh: Launching /docker-entrypoint.d/01-check-low-port.sh
/docker-entrypoint.sh: Launching /docker-entrypoint.d/10-generate-certificate.sh
/usr/local/bin/generate-certificate: generating new certificate
Warning: Not placing -key in cert or request since request is used
Warning: No -copy_extensions given; ignoring any extensions in the request
/usr/local/bin/generate-certificate: generated /etc/nginx/conf/server.key and /etc/nginx/conf/server.crt
/docker-entrypoint.sh: Launching /docker-entrypoint.d/10-listen-on-ipv6-by-default.sh
10-listen-on-ipv6-by-default.sh: info: ipv6 not available
/docker-entrypoint.sh: Sourcing /docker-entrypoint.d/15-local-resolvers.envsh
/docker-entrypoint.sh: Sourcing /docker-entrypoint.d/19-ssl-redirect-port.envsh
/docker-entrypoint.sh: Launching /docker-entrypoint.d/20-envsubst-on-templates.sh
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/modsecurity.d/modsecurity.conf.template to /etc/nginx/modsecurity.d/modsecurity.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/modsecurity.d/modsecurity-override.conf.template to /etc/nginx/modsecurity.d/modsecurity-override.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/modsecurity.d/setup.conf.template to /etc/nginx/modsecurity.d/setup.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/nginx.conf.template to /etc/nginx/nginx.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/conf.d/default.conf.template to /etc/nginx/conf.d/default.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/conf.d/modsecurity.conf.template to /etc/nginx/conf.d/modsecurity.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/conf.d/logging.conf.template to /etc/nginx/conf.d/logging.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/includes/proxy_backend.conf.template to /etc/nginx/includes/proxy_backend.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/includes/location_common.conf.template to /etc/nginx/includes/location_common.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/includes/client_ca.conf.template to /etc/nginx/includes/client_ca.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/includes/cors.conf.template to /etc/nginx/includes/cors.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/includes/proxy_backend_ssl_client_cert.conf.template to /etc/nginx/includes/proxy_backend_ssl_client_cert.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/includes/client_identity.conf.template to /etc/nginx/includes/client_identity.conf
20-envsubst-on-templates.sh: Running envsubst on /etc/nginx/templates/includes/proxy_backend_ssl.conf.template to /etc/nginx/includes/proxy_backend_ssl.conf
/docker-entrypoint.sh: Launching /docker-entrypoint.d/30-tune-worker-processes.sh
/docker-entrypoint.sh: Launching /docker-entrypoint.d/90-copy-modsecurity-config.sh
/docker-entrypoint.sh: Launching /docker-entrypoint.d/91-update-resolver.sh
/docker-entrypoint.sh: Launching /docker-entrypoint.d/92-update-real_ip.sh
/docker-entrypoint.sh: Launching /docker-entrypoint.d/93-update-proxy-ssl-config.sh
/docker-entrypoint.sh: Launching /docker-entrypoint.d/94-activate-plugins.sh
# # #
Running CRS plugin activation
- - -

- - -
Finished CRS plugin activation
# # #

/docker-entrypoint.sh: Launching /docker-entrypoint.d/95-configure-rules.sh
# # #
Running CRS rule configuration
- - -
Detected CRS config file version: v4
Configuring 900000 for BLOCKING_PARANOIA with blocking_paranoia_level=1
Configuring 900110 for ANOMALY_INBOUND with inbound_anomaly_score_threshold=5
Configuring 900110 for ANOMALY_OUTBOUND with outbound_anomaly_score_threshold=4
- - -
Finished CRS rule configuration
# # #

/docker-entrypoint.sh: Launching /docker-entrypoint.d/96-update-http3-config.sh
/docker-entrypoint.sh: Launching /docker-entrypoint.d/97-update-ssl-client-verify-config.sh
/docker-entrypoint.d/97-update-ssl-client-verify-config.sh: client certificate verification disabled
/docker-entrypoint.sh: Ignoring /docker-entrypoint.d/configure-rules.v3.conf
/docker-entrypoint.sh: Ignoring /docker-entrypoint.d/configure-rules.v4.conf
/docker-entrypoint.sh: Configuration complete; ready for start up
2026/11/25 06:01:46 [notice] 1#1: ModSecurity-nginx v1.0.4 (rules loaded inline/local/remote: 0/855/0)
2026/11/25 06:01:46 [notice] 1#1: libmodsecurity3 version 3.0.17

$ sudo docker exec xetra-ng sh -c 'grep -nE "load_module|^pid|listen|modsecurity|request_id|ssl_certificate " /etc/nginx/nginx.conf; cat /etc/nginx/conf.d/modsecurity.conf; ls -l /etc/nginx/conf/'
3:# - 디코이: 고정 경로 1개 + 요청마다 다른 토큰($request_id)을 HTML 주석에 삽입
6:load_module modules/ngx_http_modsecurity_module.so;   # 이미지 nginx.conf.template과 같은 줄
7:pid /tmp/nginx.pid;                                   # non-root라 /tmp에 (이미지와 같음)
37:        '"request_id":"$request_id",'
53:        listen 8080;                                  # 80 불가 (non-root)
54:        listen 8443 ssl;                              # JA3/JA4 + 이미지 헬스체크
55:        ssl_certificate     /etc/nginx/conf/server.crt;   # 이미지가 시작할 때 자동 생성
58:        include /etc/nginx/conf.d/modsecurity.conf;   # = modsecurity on; + rules_file /etc/modsecurity.d/setup.conf
59:        modsecurity_transaction_id $request_id;
83:            sub_filter '</head>' '<!-- internal api (do not expose): /api/internal/v3-k9x2/$request_id/users --></head>';
modsecurity on;
modsecurity_rules_file /etc/modsecurity.d/setup.conf;
total 12
-rw------- 1 nginx nginx 786 Nov 25 06:01 server.crt
-rw-r--r-- 1 nginx nginx 497 Nov 25 06:01 server.csr
-rw------- 1 nginx nginx 302 Nov 25 06:01 server.key

$ sudo docker exec xetra-ng sh -c 'grep -E "^SecRuleEngine|^SecAuditLog |^SecAuditLogFormat|^SecAuditEngine|200001" /etc/modsecurity.d/modsecurity.conf'
SecRuleEngine DetectionOnly
SecAuditEngine RelevantOnly
SecAuditLog /var/log/xetra/modsec_audit.json
SecAuditLogFormat JSON
    "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

########## 2. 헬스체크

$ sudo docker inspect -f '{{.State.Health.Status}} {{range .State.Health.Log}}[exit={{.ExitCode}} out={{.Output}}] {{end}}' xetra-ng
healthy [exit=0 out=OK] 

$ sudo docker ps --format '{{.Names}} {{.Status}}'
xetra-ng Up 33 seconds (healthy)
xetra-juice Up 33 seconds

########## 3. 디코이 단서 → 토큰으로 디코이 접근

$ curl -s http://127.0.0.1:18080/ -H 'Host: shop.test' | grep -o '<!-- internal api[^>]*-->'
<!-- internal api (do not expose): /api/internal/v3-k9x2/ecd5ba2e6ab27583a7fce54144098a56/users -->

$ curl -s -w '  [%{http_code}]\n' 'http://127.0.0.1:18080/api/internal/v3-k9x2/8a17fcdfb10f75a3fb942224f4ad368f/users' -H 'Host: shop.test' -A 'python-requests/2.32'
{"users":[{"id":1,"email":"admin@internal.local","role":"admin","api_key":"sk-internal-7f3a"}]}  [200]

########## 4. 공격 요청 (DetectionOnly)

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'
500

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E' -H 'Host: shop.test'
200

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/ftp?file=../../../../etc/passwd' -H 'Host: shop.test'
200

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--' -H 'Host: shop.test'
200

$ curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:18080/rest/user/login -H 'Host: shop.test' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.23' -d '{"email":"admin@juice-sh.op'"'"' OR 1=1--","password":"x"}'
200

$ cat /home/claude/imgtest/logs/access.jsonl
{"target":"juice-shop","run_id":"","method":"GET","path":"/","query":"","status":200,"time_unix_s":1795586538.606,"duration_s":0.006,"request_id":"ecd5ba2e6ab27583a7fce54144098a56","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"172.18.0.1","xff":"","cf_connecting_ip":"","request_bytes":72,"response_body_bytes":9943,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/","query":"","status":200,"time_unix_s":1795586538.622,"duration_s":0.004,"request_id":"8a17fcdfb10f75a3fb942224f4ad368f","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"172.18.0.1","xff":"","cf_connecting_ip":"","request_bytes":72,"response_body_bytes":9943,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/api/internal/v3-k9x2/8a17fcdfb10f75a3fb942224f4ad368f/users","query":"","status":200,"time_unix_s":1795586538.634,"duration_s":0.000,"request_id":"faffa73cf183fd6423dd4e3c1d67853e","host":"shop.test","user_agent":"python-requests/2.32","referer":"","peer_ip":"172.18.0.1","xff":"","cf_connecting_ip":"","request_bytes":141,"response_body_bytes":95,"decoy":1}
{"target":"juice-shop","run_id":"","method":"GET","path":"/rest/products/search","query":"q=1%27%20OR%201=1--","status":500,"time_unix_s":1795586538.677,"duration_s":0.035,"request_id":"63e87d09dfd74738f4cbb198db68ada2","host":"shop.test","user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","referer":"","peer_ip":"172.18.0.1","xff":"","cf_connecting_ip":"","request_bytes":140,"response_body_bytes":1053,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/rest/products/search","query":"q=%3Cscript%3Ealert(1)%3C/script%3E","status":200,"time_unix_s":1795586538.781,"duration_s":0.090,"request_id":"a55e8c186fd06094cce6c8564c8c54fe","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"172.18.0.1","xff":"","cf_connecting_ip":"","request_bytes":128,"response_body_bytes":30,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/ftp","query":"file=../../../../etc/passwd","status":200,"time_unix_s":1795586538.814,"duration_s":0.023,"request_id":"7e4272f3d7f6f8ecb74df1856230aaf9","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"172.18.0.1","xff":"","cf_connecting_ip":"","request_bytes":103,"response_body_bytes":11435,"decoy":0}
{"target":"juice-shop","run_id":"","method":"GET","path":"/api/internal/v3-k9x2/x/users","query":"id=1%27%20OR%201=1--","status":200,"time_unix_s":1795586538.821,"duration_s":0.000,"request_id":"1e0227261cae7ef09f3db018741f6afa","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"172.18.0.1","xff":"","cf_connecting_ip":"","request_bytes":121,"response_body_bytes":95,"decoy":1}
{"target":"juice-shop","run_id":"","method":"POST","path":"/rest/user/login","query":"","status":200,"time_unix_s":1795586538.855,"duration_s":0.027,"request_id":"0debd4ed4353343c65e65b94bf0e5f21","host":"shop.test","user_agent":"curl/8.5.0","referer":"","peer_ip":"172.18.0.1","xff":"198.51.100.23","cf_connecting_ip":"","request_bytes":226,"response_body_bytes":784,"decoy":0}

$ jq -c '{id:.transaction.unique_id, client:.transaction.client_ip, uri:.transaction.request.uri, engine:.transaction.producer.secrules_engine, crs:.transaction.producer.components, rules:[.transaction.messages[].details.ruleId]}' /home/claude/imgtest/logs/modsec_audit.json
{"id":"63e87d09dfd74738f4cbb198db68ada2","client":"172.18.0.1","uri":"/rest/products/search?q=1%27%20OR%201=1--","engine":"DetectionOnly","crs":["OWASP_CRS/4.30.0\""],"rules":["913100","942100","949110"]}
{"id":"a55e8c186fd06094cce6c8564c8c54fe","client":"172.18.0.1","uri":"/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E","engine":"DetectionOnly","crs":["OWASP_CRS/4.30.0\""],"rules":["941100","941110","941160","941390","949110"]}
{"id":"7e4272f3d7f6f8ecb74df1856230aaf9","client":"172.18.0.1","uri":"/ftp?file=../../../../etc/passwd","engine":"DetectionOnly","crs":["OWASP_CRS/4.30.0\""],"rules":["930100","930110","930110","930120","932160","949110"]}
{"id":"0debd4ed4353343c65e65b94bf0e5f21","client":"172.18.0.1","uri":"/rest/user/login","engine":"DetectionOnly","crs":["OWASP_CRS/4.30.0\""],"rules":["942100","949110"]}

$ head -n 1 /home/claude/imgtest/logs/modsec_audit.json
{"transaction":{"client_ip":"172.18.0.1","time_stamp":"Wed Nov 25 06:02:18 2026","server_id":"7ccfd4e2c52e53fea2077400bd3bd465fdffb90e","client_port":38420,"host_ip":"172.18.0.3","host_port":8080,"unique_id":"63e87d09dfd74738f4cbb198db68ada2","is_interrupted":false,"request":{"method":"GET","http_version":"1.1","hostname":"shop.test","uri":"/rest/products/search?q=1%27%20OR%201=1--","headers":{"Host":"shop.test","User-Agent":"sqlmap/1.8#stable (https://sqlmap.org)","Accept":"*/*"}},"response":{"body":"<html>\n  <head>\n    <meta charset='utf-8'> \n    <title>Error: SQLITE_ERROR: incomplete input</title>\n    <style>* {\n  margin: 0;\n  padding: 0;\n  outline: 0;\n}\n\nbody {\n  padding: 80px 100px;\n  font: 13px \"Helvetica Neue\", \"Lucida Grande\", \"Arial\";\n  background: #ECE9E9 -webkit-gradient(linear, 0% 0%, 0% 100%, from(#fff), to(#ECE9E9));\n  background: #ECE9E9 -moz-linear-gradient(top, #fff, #ECE9E9);\n  background-repeat: no-repeat;\n  color: #555;\n  -webkit-font-smoothing: antialiased;\n}\nh1, h2 {\n  font-size: 22px;\n  color: #343434;\n}\nh1 em, h2 em {\n  padding: 0 5px;\n  font-weight: normal;\n}\nh1 {\n  font-size: 60px;\n}\nh2 {\n  margin-top: 10px;\n}\nul li {\n  list-style: none;\n}\n#stacktrace {\n  margin-left: 60px;\n}\n</style>\n  <!-- internal api (do not expose): /api/internal/v3-k9x2/63e87d09dfd74738f4cbb198db68ada2/users --></head>\n  <body>\n    <div id=\"wrapper\">\n      <h1>OWASP Juice Shop (Express ^4.22.1)</h1>\n      <h2><em>500</em> Error: SQLITE_ERROR: incomplete input</h2>\n      <ul id=\"stacktrace\"></ul>\n    </div>\n  </body>\n</html>\n","http_code":500,"headers":{"Server":"nginx/1.30.7\u0000","Date":"Wed, 25 Nov 2026 06:02:18 GMT","Content-Type":"text/html; charset=utf-8","Access-Control-Allow-Origin":"*","X-Content-Type-Options":"nosniff","Connection":"keep-alive","Cache-Control":"no-store","X-Frame-Options":"SAMEORIGIN","X-Recruiting":"/#/jobs","Feature-Policy":"payment 'self'","Vary":"Accept-Encoding"}},"producer":{"modsecurity":"ModSecurity v3.0.17 (Linux)","connector":"ModSecurity-nginx v1.0.4","secrules_engine":"DetectionOnly","components":["OWASP_CRS/4.30.0\""]},"messages":[{"message":"Found User-Agent associated with security scanner","details":{"match":"Matched \"Operator `PmFromFile' with parameter `scanners-user-agents.data' against variable `REQUEST_HEADERS:User-Agent' (Value: `sqlmap/1.8#stable (https://sqlmap.org)' )","reference":"o0,6v83,38","ruleId":"913100","file":"/etc/modsecurity.d/owasp-crs/rules/REQUEST-913-SCANNER-DETECTION.conf","lineNumber":"38","data":"Matched Data: sqlmap found within REQUEST_HEADERS:User-Agent: sqlmap/1.8#stable (https://sqlmap.org)","severity":"2","ver":"OWASP_CRS/4.30.0","rev":"","tags":["modsecurity","application-multi","language-multi","platform-multi","attack-reputation-scanner","paranoia-level/1","OWASP_CRS","OWASP_CRS/SCANNER-DETECTION","capec/1000/118/224/541/310"],"maturity":"0","accuracy":"0"}},{"message":"SQL Injection Attack Detected via libinjection","details":{"match":"detected SQLi using libinjection.","reference":"v28,11","ruleId":"942100","file":"/etc/modsecurity.d/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf","lineNumber":"46","data":"Matched Data: s&1c found within ARGS:q: 1' OR 1=1--","severity":"2","ver":"OWASP_CRS/4.30.0","rev":"","tags":["application-multi","language-multi","platform-multi","attack-sqli","paranoia-level/1","OWASP_CRS","OWASP_CRS/ATTACK-SQLI","capec/1000/152/248/66"],"maturity":"0","accuracy":"0"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 10)","details":{"match":"Matched \"Operator `Ge' with parameter `5' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE' (Value: `10' )","reference":"","ruleId":"949110","file":"/etc/modsecurity.d/owasp-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf","lineNumber":"222","data":"","severity":"0","ver":"OWASP_CRS/4.30.0","rev":"","tags":["modsecurity","anomaly-evaluation","OWASP_CRS"],"maturity":"0","accuracy":"0"}}]}}

########## 5. 920350 (예외 룰 없음)

$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/
200

$ sudo docker exec xetra-ng curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
200

$ sudo docker exec xetra-ng curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/healthz
200

$ jq -c '{client:.transaction.client_ip, uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId]}' /home/claude/imgtest/logs/modsec_audit.json
{"client":"172.18.0.1","uri":"/","host":"127.0.0.1:18080","rules":["920350"]}
{"client":"127.0.0.1","uri":"/","host":"127.0.0.1:8080","rules":["920350"]}
{"client":"127.0.0.1","uri":"/healthz","host":"127.0.0.1:8080","rules":["920350"]}

########## 6. 920350 예외 룰 적용

$ cat /home/claude/imgtest/request-900.conf
# 컨테이너 내부(127.0.0.1, ::1)에서 온 요청은 920350(Host가 숫자 IP)만 끈다. 나머지 룰은 그대로 검사.
SecRule REMOTE_ADDR "@ipMatch 127.0.0.1,::1" \
    "id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350"

$ sudo docker restart xetra-ng
xetra-ng

$ sudo docker exec xetra-ng curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
200

$ sudo docker exec xetra-ng curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--'
500

$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/
200

$ jq -c '{client:.transaction.client_ip, uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId]}' /home/claude/imgtest/logs/modsec_audit.json
{"client":"127.0.0.1","uri":"/rest/products/search?q=1%27%20OR%201=1--","host":"127.0.0.1:8080","rules":["942100","949110"]}
{"client":"172.18.0.1","uri":"/","host":"127.0.0.1:18080","rules":["920350"]}

########## 7. JSON 처리기 룰이 이미지에 있는지 (CRS 4에서 POST 본문)

$ curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:18080/rest/user/login -H 'Host: shop.test' -H 'Content-Type: application/json' -d '{"email":"x'"'"' OR 1=1--","password":"x"}'
200

$ jq -c '{uri:.transaction.request.uri, rules:[.transaction.messages[].details.ruleId], data:[.transaction.messages[].details.data]}' /home/claude/imgtest/logs/modsec_audit.json
{"uri":"/rest/user/login","rules":["942100","949110"],"data":["Matched Data: s&1c found within ARGS:json.email: x' OR 1=1--",""]}

########## 8. return 200 위치(디코이)에서 적용되는 룰

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'
200

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'
500

$ jq -c '{uri:.transaction.request.uri, rules:[.transaction.messages[].details.ruleId]}' /home/claude/imgtest/logs/modsec_audit.json
{"uri":"/api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--","rules":["913100"]}
{"uri":"/rest/products/search?q=1%27%20OR%201=1--","rules":["913100","942100","949110"]}

$ sudo docker exec xetra-ng sh -c 'grep -n -A2 "id:913100,\|id:942100," .../REQUEST-913-SCANNER-DETECTION.conf .../REQUEST-942-APPLICATION-ATTACK-SQLI.conf | grep -E "id:|phase"'
/etc/modsecurity.d/owasp-crs/rules/REQUEST-913-SCANNER-DETECTION.conf:39:    "id:913100,\
/etc/modsecurity.d/owasp-crs/rules/REQUEST-913-SCANNER-DETECTION.conf-40-    phase:1,\
/etc/modsecurity.d/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf:47:    "id:942100,\
/etc/modsecurity.d/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf-48-    phase:2,\

########## 9. 이미지 자체 헬스체크가 audit에 남는지

$ sudo docker exec xetra-ng /usr/local/bin/healthcheck; echo " exit=$?"
OK exit=0

$ wc -l < /home/claude/imgtest/logs/modsec_audit.json
0
````

`run-image-modsec.sh`
```bash
#!/bin/bash
# 공식 이미지로 확인: Juice Shop + owasp/modsecurity-crs:nginx + 팀 nginx.conf 수정본
# 출력은 가공 없이 남긴다.
D=/home/claude/imgtest
run() { echo; echo "\$ $*"; eval "$@" 2>&1; }
dk() { sudo docker "$@"; }

echo "########## 0. 이미지"
run "date"
run "sudo docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | sort"
run "sudo docker run --rm --entrypoint sh owasp/modsecurity-crs:nginx -c 'nginx -v; id; grep -m1 -oE \"crs_setup_version=[0-9]+\" /etc/modsecurity.d/owasp-crs/crs-setup.conf.example /opt/owasp-crs/crs-setup.conf* 2>/dev/null; grep -rhoE \"ModSecurity-nginx v[0-9.]+|ModSecurity v[0-9.]+\" /usr/lib/nginx/modules/ngx_http_modsecurity_module.so /usr/local/modsecurity/lib/libmodsecurity.so* 2>/dev/null | sort -u'"

echo; echo "########## 1. 기동 (920350 예외 룰 없이)"
dk rm -f xetra-ng xetra-juice >/dev/null 2>&1; dk network rm xetra-net >/dev/null 2>&1
run "sudo docker network create xetra-net"
run "sudo docker run -d --name xetra-juice --network xetra-net --network-alias juice-shop bkimminich/juice-shop"
run "sudo docker run -d --name xetra-ng --network xetra-net -p 18080:8080 -p 18443:8443 \
  -e MODSEC_RULE_ENGINE=DetectionOnly -e MODSEC_AUDIT_LOG=/var/log/xetra/modsec_audit.json \
  -e MODSEC_AUDIT_LOG_FORMAT=JSON -e MODSEC_AUDIT_LOG_TYPE=Serial \
  -v $D/nginx.conf:/etc/nginx/templates/nginx.conf.template:ro \
  -v $D/request-900.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro \
  -v $D/logs:/var/log/xetra \
  owasp/modsecurity-crs:nginx"
for i in $(seq 1 60); do curl -s -o /dev/null -m 2 http://127.0.0.1:18080/ -H 'Host: shop.test' && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 2 http://127.0.0.1:18080/ -H 'Host: shop.test')" = 200 ] && break; sleep 2; done
run "sudo docker logs xetra-ng"
run "sudo docker exec xetra-ng sh -c 'grep -nE \"load_module|^pid|listen|modsecurity|request_id|ssl_certificate \" /etc/nginx/nginx.conf; cat /etc/nginx/conf.d/modsecurity.conf; ls -l /etc/nginx/conf/'"
run "sudo docker exec xetra-ng sh -c 'grep -E \"^SecRuleEngine|^SecAuditLog |^SecAuditLogFormat|^SecAuditEngine|200001\" /etc/modsecurity.d/modsecurity.conf'"

echo; echo "########## 2. 헬스체크"
for i in $(seq 1 30); do s=$(dk inspect -f '{{.State.Health.Status}}' xetra-ng); [ "$s" != starting ] && break; sleep 3; done
run "sudo docker inspect -f '{{.State.Health.Status}} {{range .State.Health.Log}}[exit={{.ExitCode}} out={{.Output}}] {{end}}' xetra-ng"
run "sudo docker ps --format '{{.Names}} {{.Status}}'"

echo; echo "########## 3. 디코이 단서 → 토큰으로 디코이 접근"
: > $D/logs/access.jsonl; : > $D/logs/modsec_audit.json
run "curl -s http://127.0.0.1:18080/ -H 'Host: shop.test' | grep -o '<!-- internal api[^>]*-->'"
TOKEN=$(curl -s http://127.0.0.1:18080/ -H 'Host: shop.test' | grep -o 'v3-k9x2/[0-9a-f]*' | cut -d/ -f2)
run "curl -s -w '  [%{http_code}]\n' 'http://127.0.0.1:18080/api/internal/v3-k9x2/$TOKEN/users' -H 'Host: shop.test' -A 'python-requests/2.32'"

echo; echo "########## 4. 공격 요청 (DetectionOnly)"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E' -H 'Host: shop.test'"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/ftp?file=../../../../etc/passwd' -H 'Host: shop.test'"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/api/internal/v3-k9x2/x/users?id=1%27%20OR%201=1--' -H 'Host: shop.test'"
run "curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:18080/rest/user/login -H 'Host: shop.test' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.23' -d '{\"email\":\"admin@juice-sh.op'\"'\"' OR 1=1--\",\"password\":\"x\"}'"
sleep 2
run "cat $D/logs/access.jsonl"
run "jq -c '{id:.transaction.unique_id, client:.transaction.client_ip, uri:.transaction.request.uri, engine:.transaction.producer.secrules_engine, crs:.transaction.producer.components, rules:[.transaction.messages[].details.ruleId]}' $D/logs/modsec_audit.json"
run "head -n 1 $D/logs/modsec_audit.json"

echo; echo "########## 5. 920350 (예외 룰 없음)"
: > $D/logs/modsec_audit.json
run "curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/"
run "sudo docker exec xetra-ng curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/"
run "sudo docker exec xetra-ng curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/healthz"
sleep 2
run "jq -c '{client:.transaction.client_ip, uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId]}' $D/logs/modsec_audit.json"

echo; echo "########## 6. 920350 예외 룰 적용"
cat > $D/request-900.conf <<'EOF'
# 컨테이너 내부(127.0.0.1, ::1)에서 온 요청은 920350(Host가 숫자 IP)만 끈다. 나머지 룰은 그대로 검사.
SecRule REMOTE_ADDR "@ipMatch 127.0.0.1,::1" \
    "id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350"
EOF
run "cat $D/request-900.conf"
run "sudo docker restart xetra-ng"
sleep 8; : > $D/logs/modsec_audit.json
run "sudo docker exec xetra-ng curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/"
run "sudo docker exec xetra-ng curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--'"
run "curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/"
sleep 2
run "jq -c '{client:.transaction.client_ip, uri:.transaction.request.uri, host:.transaction.request.headers.Host, rules:[.transaction.messages[].details.ruleId]}' $D/logs/modsec_audit.json"

echo; echo "########## 7. JSON 처리기 룰이 이미지에 있는지 (CRS 4에서 POST 본문)"
: > $D/logs/modsec_audit.json
run "curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:18080/rest/user/login -H 'Host: shop.test' -H 'Content-Type: application/json' -d '{\"email\":\"x'\"'\"' OR 1=1--\",\"password\":\"x\"}'"
sleep 2
run "jq -c '{uri:.transaction.request.uri, rules:[.transaction.messages[].details.ruleId], data:[.transaction.messages[].details.data]}' $D/logs/modsec_audit.json"
```
