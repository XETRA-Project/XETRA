# 배포 (웹서버에 붙이기·설치 파일)

XETRA를 실제 웹서버에 붙이는 방법과, 나중에 만들 설치 파일의 계획입니다. 환경마다 달라지는 값은 이 문서의 설정 항목 표가 기준입니다.

방향: 환경마다 다른 값은 코드에 박지 않고 설정으로 뺍니다. 범용 설치 파일은 아직 없고 계획만 있습니다(6절).

## 1. 붙이는 방식

XETRA는 웹 서비스 앞에 끼우는 장비가 아니라, **웹서버 옆에서 그 서버의 접근 로그 파일을 읽기만 하는 도구**입니다. 손님 요청은 XETRA를 거치지 않고, XETRA가 멈춰도 웹 서비스에는 영향이 없습니다.

```
사용자 → (CDN) → nginx → 대상 앱          ← 원래 웹 서비스, 그대로
                   │
                   └ access.jsonl (JSON 접근 로그)
                          │ 읽기만 함
                   XETRA: worker → PostgreSQL → API → 상황판 화면
```

웹서버 쪽에 필요한 것은 nginx 설정 두 가지뿐입니다.

1. 접근 로그를 XETRA가 읽는 JSON 형식으로 남기기 (필드 이름은 [필드_이름표.md](필드_이름표.md))
2. 디코이(미끼 경로·미끼 토큰)를 응답에 심기

저장소는 이 두 가지를 `nginx/xetra/`의 세 파일로 나눠 둡니다. 서비스 nginx 설정은 고치지 않고 불러오기(`include`) 세 줄만 넣습니다.

| 파일 | 넣는 곳 | 내용 |
|---|---|---|
| `xetra_http.conf` | `http { }` | 변수(모두 `xetra_`로 시작), 로그 형식, XETRA 로그 |
| `xetra_server.conf` | `server { }` | 미끼 주소 (R-090~094) |
| `xetra_location.conf` | 첫 화면을 내보내는 `location { }` | HTML 주석 속 미끼 단서 |

예시는 로컬 시연용 `nginx/nginx.conf`. 테스트베드(`nginx/testbed/default.conf`)는 서버 배포 방식에 맞춰 한 파일로 둡니다.

세 파일은 미끼 설정 도구(`tools/bait/bait.py`)가 미끼 계획서로 만듭니다. 미끼를 켜고 끄거나 주소·가짜 값을 설치마다 무작위로 정할 때 씁니다([DECOY_SETUP.md](DECOY_SETUP.md)). 저장소의 세 파일은 기본 계획서(`config/bait.default.json`)로 만든 것입니다.

저장소의 `docker-compose.yml`은 로컬 시연용이라 대상 앱(Juice Shop)과 nginx까지 같이 띄웁니다. 실제 웹서버에 붙일 때는 **XETRA 쪽(db, worker, web)만** 띄웁니다.

### 1-1. 설치 순서 (이미 돌고 있는 nginx 서버에 붙이기)

웹서버와 같은 서버에서 합니다. 2026-12-22에 로컬 Docker에서 이 순서로 확인했습니다(nginx 공식 이미지 1.27은 ①~⑥ 모두, Ubuntu 24.04 패키지 nginx 1.24는 디코이 적용과 로그까지). 인터넷에 나갈 수 없는 서버는 이미지를 밖에서 만들어 올립니다(4-3).

**준비물**: nginx, Docker(Compose v2), Python 3(디코이 도구, 표준 라이브러리만 사용), 여유 메모리 640MB(컨테이너 상한의 합)

**① 받고 디코이 이름 뽑기**

```sh
git clone https://github.com/XETRA-Project/XETRA-Tools.git && cd XETRA-Tools
cp .env.example .env
python3 tools/bait/bait.py plan --random --out config/bait.json
```

저장소에 든 기본 이름은 누구나 볼 수 있으므로 실제 서비스에는 쓰지 않고, 위처럼 설치마다 새로 뽑습니다. 켜고 끌 묶음은 [DECOY_SETUP.md](DECOY_SETUP.md) 2절.

`robots` 묶음을 켜면 `robots.txt`를 XETRA가 대신 답합니다. `config/bait.json`의 `robots_keep`(기본 `["/ftp"]`)을 서비스 `robots.txt`에 원래 있던 금지 주소 목록으로 바꿉니다. 금지 주소 말고 다른 줄(`Sitemap` 등)이 있으면 그 줄은 빠지므로 `--off robots`로 끕니다.

**② `.env` 채우기**

| 항목 | 값 |
|---|---|
| `DB_PASSWORD` | `openssl rand -hex 24`로 만든 값 |
| `LOG_DIR` | `/var/log/xetra` (XETRA 접근 로그가 쌓일 폴더) |
| `XETRA_NGINX_DIR` | `/etc/nginx/xetra` (디코이 설정 폴더) |
| `DECOY_PATH` | `config/bait.json`의 `skeleton_path` |
| `CLIENT_IP_FIELD` | `peer_ip`. 앞에 CDN이나 프록시가 있으면 nginx의 `set_real_ip_from`·`real_ip_header`로 접속자 IP부터 맞춤. 예시 파일의 `forwarded_ip`는 로컬 시연용이라 그대로 두면 접속자가 IP를 꾸밀 수 있음 |

**③ 점검하고 적용하기**

```sh
python3 tools/bait/bait.py check --plan config/bait.json --nginx-conf <서비스 nginx 설정 파일> --url http://localhost --env-file .env
sudo mkdir -p /etc/nginx/xetra /var/log/xetra
sudo python3 tools/bait/bait.py apply --plan config/bait.json --dir /etc/nginx/xetra
```

점검은 디코이 주소가 서비스의 진짜 주소와 겹치는지 봅니다. 문제가 나오면 ①의 `plan`을 다시 합니다.

**④ nginx 설정에 세 줄 넣기**

```nginx
http {
    include /etc/nginx/xetra/xetra_http.conf;            # XETRA
    server {
        include /etc/nginx/xetra/xetra_server.conf;      # XETRA
        location / {
            # … 원래 있던 proxy_pass 등 …
            include /etc/nginx/xetra/xetra_location.conf;    # XETRA
        }
    }
}
```

```sh
sudo nginx -t && sudo systemctl reload nginx
```

- `server`나 `location`에 `access_log`가 따로 있으면 그 블록에는 `access_log /var/log/xetra/access.jsonl xetra_json;`도 넣습니다. 넣지 않으면 그 블록의 요청이 XETRA에 보이지 않습니다.
- `location /` 바깥에서 `proxy_set_header`를 쓰고 있었다면 그 줄들을 `location /` 안에도 넣습니다(nginx가 물려받지 않음).
- nginx가 컨테이너면 `/etc/nginx/xetra`(읽기 전용)와 `/var/log/xetra`를 컨테이너의 같은 경로에 **폴더째** 붙여 다시 만들고, 컨테이너 안에서 `nginx -t`와 `nginx -s reload`를 합니다.

**⑤ XETRA 띄우기**

```sh
docker compose -f docker-compose.attach.yml up -d --build
docker compose -f docker-compose.attach.yml exec web python users_cli.py admin <아이디>    # 관리자 계정 (비밀번호를 두 번 입력)
```

상황판은 서버 안의 `127.0.0.1:5173`에만 열립니다. 내 컴퓨터에서 `ssh -L 5173:127.0.0.1:5173 <서버>`를 켜 두고 `http://localhost:5173`으로 봅니다(3절).

**⑥ 확인**

| 할 일 | 기대 결과 |
|---|---|
| `curl -s http://localhost/ \| grep 'dev note'` | 첫 화면에 숨은 메모가 보임 (`note` 묶음을 켰을 때) |
| `sudo tail -1 /var/log/xetra/access.jsonl` | 방금 보낸 요청 한 줄 |
| `docker compose -f docker-compose.attach.yml logs --tail 20 worker` | `탐지 룰 …개`, `[수집] 읽음 …` |
| 상황판 왼쪽 "처리 상태" | "밀림 없음", 마지막 로그가 방금 시각 |
| 휴대폰 등 다른 곳에서 접속 | 로그의 `peer_ip`가 CDN·내부 IP가 아니라 실제 접속자 IP |

디코이가 모두 응답하는지는 `bait.py verify`로 봅니다. 공격을 흉내 내는 요청이라 사건과 알림이 생깁니다([DECOY_SETUP.md](DECOY_SETUP.md) 4절).

**설치한 뒤**

- **디코이를 끄거나 이름을 바꿀 때**: `plan --base config/bait.json …` → `apply` → nginx 다시 읽기. worker는 켜짐·꺼짐을 알아서 다시 읽습니다. `skeleton_path`가 바뀌면 `.env`의 `DECOY_PATH`도 바꾸고 ⑤의 `up -d --build`를 다시 합니다(화면은 빌드할 때 이 값을 넣음).
- **XETRA를 새 버전으로 올릴 때**: `git pull` 뒤 ⑤의 `up -d --build`. DB는 남습니다. `down -v`는 DB를 지웁니다.
- **로그 회전**: 파일이 바뀌거나 비워지면 수집기가 처음부터 다시 읽습니다. 서버의 logrotate에 `/var/log/xetra/access.jsonl`을 더해 둡니다(Ubuntu는 `/etc/logrotate.d/nginx`의 경로에 추가).
- **디스코드 알림**(선택): `.env`의 `DISCORD_WEBHOOK_URL`을 채우고 worker를 다시 띄웁니다(4-5).
- **복제 서버**(선택): 디코이 토큰을 쓴 IP를 격리된 복제 서버로 보냅니다. 서비스와 nginx가 모두 컨테이너로 돌고 nginx가 1.27.3 이상일 때만 됩니다. nginx 설정 맨 위(`http` 바깥)에 `load_module modules/ngx_http_js_module.so;`를 넣은 뒤 [SHADOW.md](SHADOW.md) 5절을 따릅니다.

## 2. 설정 항목

설치 파일은 결국 이 표를 채우는 프로그램입니다. 새 항목이 생기면 여기에 먼저 적습니다.

| 항목 | 뜻 | 기본값 (로컬 시연) | 테스트베드 | 바꾸는 곳 |
|---|---|---|---|---|
| `LOG_DIR` | 접근 로그 폴더 | `./logs` | `/var/log/xetra` | `.env` |
| `LOG_FILE` | 그 폴더 안의 접근 로그 파일 이름 | `access.jsonl` | 그대로 | `.env` |
| `CLIENT_IP_FIELD` | 접속자 IP로 쓸 로그 칸 (`ip`, `peer_ip`, `forwarded_ip`, `cf_connecting_ip` 등). 값이 IP가 아니면 `peer_ip` | `forwarded_ip` | `ip` (4-1 참고) | `.env` |
| `DECOY_PATH` | 토큰 디코이 경로 (IP를 바꾼 AI를 이어 붙이는 데 씀). 화면은 **빌드할 때** 이 값을 넣음 | `/api/internal/v3-k9x2/` | 없음 (4-5 참고) | `.env`, nginx 설정 |
| 미끼 계획서 | 켤 미끼, 미끼 주소·가짜 값 (`tools/bait/bait.py plan`, [DECOY_SETUP.md](DECOY_SETUP.md)). 적용하면 XETRA nginx 폴더에 `bait.json`으로 남음 | `config/bait.default.json` (다섯 묶음 모두 켬) | 그대로 (테스트베드는 아직 도구로 만들지 않음) | `config/bait.json` (커밋 금지) |
| `XETRA_NGINX_DIR` | 서비스 nginx가 불러오는 디코이 설정 폴더. worker는 켜짐·꺼짐을 읽고, 화면은 지금 적용된 디코이를 보여 줌. 로컬 시연 compose는 nginx에도 이 폴더를 붙이고 화면에서 바꿀 수 있음 (`docker-compose.attach.yml`은 읽기 전용) | `./nginx/xetra` | 쓰지 않음 | `.env` |
| `LOCAL_BIND` | 로컬 시연 compose의 포트(8080·8000·5173)를 여는 주소. DB(5432)는 늘 `127.0.0.1` | `127.0.0.1` | 쓰지 않음 (`WEB_BIND`) | `.env` |
| `XETRA_BAIT_PLAN` | worker가 읽는 미끼 계획서(컨테이너 안 경로). 설정 파일·가짜 직원 공지 디코이가 꺼져 있으면 AI 에이전트에 R-099를 요구하지 않음 ([CONTRACTS.md](CONTRACTS.md) 맨 앞 "R-099"). 파일이 없으면 디코이가 모두 켜진 것으로 봄 | `/app/nginx-xetra/bait.json` | 없음 (손으로 쓴 nginx라 모두 켜짐으로 봄. 디코이를 끄면 `CONFIG_DIR`의 `judge.yml`에서 `agent_required_rules: []`) | worker 환경 변수 |
| `drop_paths`, `drop_ips` | 수집 단계에서 버릴 노이즈 (모니터링 서버 등). 헬스체크는 여기 넣지 않아도 노이즈 규칙이 버림 (CONTRACTS.md 2절) | `/health`, `/ping` | 그대로 | `CONFIG_DIR`의 `collect_rules.yml` |
| `internal_ips` | 서버 내부로 믿는 접속 주소(`peer_ip`) 대역. 헬스체크 판별에 씀 | `127.0.0.0/8`, `172.16.0.0/12` | 그대로 | `CONFIG_DIR`의 `collect_rules.yml` |
| `CONFIG_DIR` | 수집 룰 파일이 있는 폴더 (`docker-compose.attach.yml`) | `./config` | `/opt/xetra/server-config` | `.env` |
| `INCIDENT_CLOSE_MINUTES` | 근거가 없으면 사건을 닫는 시간(분) | `10` | 그대로 | `.env` |
| `DB_PASSWORD` | DB 비밀번호 (`docker-compose.attach.yml`은 이 값이 없으면 시작하지 않음) | 로컬 시연은 `xetra` 고정 | 설치할 때 무작위 생성 | `.env` |
| `WEB_BIND`, `WEB_PORT` | 상황판(화면 + API)을 여는 주소와 포트 | `127.0.0.1`, `5173` | 그대로 (SSH 터널로 봄) | `.env` |
| `XETRA_COOKIE_SECURE` | 로그인 쿠키(`xetra_session`)의 Secure 표시. `auto`는 https로 들어온 요청(`X-Forwarded-Proto: https` 포함)만, `1`은 늘, `0`은 붙이지 않음 ([DASHBOARD.md](DASHBOARD.md) 5-4절) | `auto` | `auto` (SSH 터널은 http) | `.env` |
| `API_PORT` | 로컬 시연용 compose에서만 쓰는 API 포트 | `8000` | 쓰지 않음 | `.env` |
| `CORS_ORIGINS` | 화면을 개발 서버로 따로 띄울 때 허용할 화면 주소 (쉼표로 여러 개) | `http://localhost:5173` | 쓰지 않음 (같은 주소) | API 환경 변수 |
| `STATIC_DIR` | API가 내보낼 빌드한 화면 폴더. 비우면 화면을 내보내지 않음 | 비움 | `/app/web` (이미지에 들어 있음) | `api/Dockerfile.web` |
| `DB_MEM`, `WORKER_MEM`, `WEB_MEM` | 컨테이너 메모리 상한. 작은 서버에서 웹서버 몫을 뺏지 않게 | `256m`, `192m`, `192m` | 그대로 | `.env` |
| `DISCORD_WEBHOOK_URL` | 알림을 보낼 디스코드 주소 (비우면 콘솔 출력) | 비움 | 비움 | `.env` |
| `XETRA_B_LOGIN_USER`, `XETRA_B_LOGIN_PASSWORD` | 복제 서버(선택 기능)의 문지기가 복제 서버에 로그인할 관리자 계정. 복제 서버 설치기 적용(`apply --env-file`)이 읽음. 비우면 토큰을 바꿔 끼우지 않음 ([SHADOW.md](SHADOW.md) 4-2, 5-5) | 비움 | 쓰지 않음 | `.env` (커밋 금지) |
| `RULES_DIR` | 탐지 룰 폴더. worker는 탐지에, API(`web`)는 룰 정보(`/api/rules`)에 씀. 둘 다 저장소 `./rules`를 `/app/rules`에 붙임 | `/app/rules/sigma` | 그대로 | worker·API 환경 변수 |
| 시간대 | DB 시간대. 지금은 `db/schema.sql`과 compose에 `Asia/Seoul`로 고정 | `Asia/Seoul` | 그대로 | 아직 설정 아님 |

## 3. 상황판 화면 띄우기

`docker-compose.attach.yml`의 `web` 하나가 **화면과 API를 같은 포트(5173)로** 내보냅니다. 화면은 빌드한 파일(`api/Dockerfile.web`)이고, API는 `/api/...`입니다. DB는 바깥에 포트를 열지 않습니다.

- 기본은 서버 안(`127.0.0.1:5173`)에만 열고, **SSH 터널**로 내 컴퓨터의 `localhost`에서 봅니다. 방화벽을 바꾸지 않아도 됩니다.
- 터널 없이 보려면 `WEB_BIND=0.0.0.0`으로 바꾸고 방화벽(AWS는 보안 그룹)에서 **팀원 IP만** 허용합니다. 로그인은 있지만 HTTPS가 없으면 비밀번호가 평문으로 오가므로 전체 공개는 하지 않습니다.
- 상황판을 감시 대상 웹서버의 도메인이나 경로(`/xetra/` 등)에 붙이지 않습니다. 상황판을 보는 요청이 **감시 대상 로그에 같이 찍혀 분석에 섞이고**, 로그인 창이 공개 도메인에 노출됩니다.
- 처음 띄우면 계정이 없어 로그인 창이 관리자 계정 만드는 명령을 안내합니다. 서버에서 `sudo docker compose -f docker-compose.attach.yml exec web python users_cli.py admin <아이디>`로 만들고(비밀번호를 두 번 입력), 일반 사용자는 관리자가 화면의 Users에서 만듭니다([DASHBOARD.md](DASHBOARD.md) 5-4절). 같은 명령으로 관리자 비밀번호를 다시 정하고 잠금도 풉니다.

## 4. 서버에서 운영하기

### 4-6. 코드를 바꾼 뒤 서버에 반영하기

서버 안의 명령은 `/opt/xetra`에서 실행합니다.

| # | 할 일 | 확인 |
|---|---|---|
| 1 | 되돌릴 준비: 지금 이미지와 파일을 남겨 둠 (아래 명령) | 디스크 남은 공간(`df -h /`). 새 이미지와 예전 이미지가 함께 있어야 함 |
| 2 | 내 컴퓨터에서 `xetra-web`·`xetra-worker` 이미지 만들기 (`postgres`는 다시 올리지 않아도 됨) | |
| 3 | 저장소 파일과 이미지 올리기 | |
| 4 | **worker를 먼저** 새로 띄움 | worker 로그에 `[db] 스키마 적용` |
| 5 | **web을 다음에** 새로 띄움 (서버용 compose에서는 `web`이 API와 화면을 함께 내보냄) | |
| 6 | 확인 | 처리 상태 "밀림 없음", 요청 하나가 "마지막 로그"에 뜸, Decoys의 현황·설정 탭이 열림 |
| 7 | 문제가 있으면 되돌림 (아래 명령) | 6과 같음 |

```sh
# 1. 되돌릴 준비
sudo docker tag xetra-web xetra-web:prev
sudo docker tag xetra-worker xetra-worker:prev
sudo cp -a /opt/xetra /opt/xetra.prev

# 4. worker 먼저 (새 DB 표를 worker가 시작할 때 만듦)
sudo docker compose -f docker-compose.attach.yml up -d --pull never --force-recreate worker
sudo docker compose -f docker-compose.attach.yml logs --tail 20 worker

# 5. web 다음
sudo docker compose -f docker-compose.attach.yml up -d --pull never --force-recreate web

# 7. 되돌리기 (필요할 때만)
sudo docker tag xetra-web:prev xetra-web
sudo docker tag xetra-worker:prev xetra-worker
sudo mv /opt/xetra /opt/xetra.failed && sudo mv /opt/xetra.prev /opt/xetra && cd /opt/xetra
sudo docker compose -f docker-compose.attach.yml up -d --pull never --force-recreate worker web
```

- `--force-recreate`를 꼭 붙입니다. 이미지가 예전과 같으면 `up -d`만으로는 worker가 다시 시작하지 않습니다. 그러면 새 DB 표가 생기지 않아 Decoys 설정 탭이 계속 500 오류를 냅니다.
- 로그인이 들어간 이미지(2026-12-17 이후)를 처음 올리면 worker가 `users`·`user_sessions` 표를 만든 뒤, 3절의 명령으로 관리자 계정을 만들어야 화면에 들어갑니다. 표가 생기기 전에 로그인하면 API가 503으로 worker를 다시 띄우라고 알립니다.
- 되돌릴 때 새 DB 표는 그대로 둡니다. 예전 코드는 쓰지 않습니다. `down -v`는 DB를 지우므로 쓰지 않습니다.
- `/opt/xetra.prev`가 이미 있으면 먼저 다른 이름으로 옮깁니다(있는 채로 `cp -a` 하면 그 안에 복사됨). 문제가 없으면 나중에 `:prev` 이미지와 함께 정리합니다.

## 5. 지금부터 범용으로 해 둘 것 (발표 전)

- [ ] 환경마다 다른 값은 전부 설정으로 (2절 표). 코드에 테스트베드 값을 박지 않기
- [x] `docker-compose.attach.yml`: 웹서버 없이 XETRA만 띄우는 설정. DB는 안쪽에만, 상황판은 `127.0.0.1`에만
- [x] 화면을 빌드한 정적 파일로 띄우고 API가 함께 내보내기 (`api/Dockerfile.web`, `STATIC_DIR`)
- [ ] 설정을 파일 하나(예: `xetra.yaml`)로 모으기. 설치 파일은 이 파일을 채우게 됨
- [ ] `.env.example`에 새 항목과 설명 추가
- [x] 테스트베드에서 바꾼 값과 이유를 7절에 기록 (계속)

## 6. 설치 파일 계획 (발표 뒤)

목표: 컨테이너·온프레미스·클라우드 어디서든 붙여 쓰기. Windows Server는 `.exe`(또는 `.msi`), Linux는 apt(`.deb`) 등으로 설치하고, 설치하면서 환경 점검과 미끼 설정을 고르게 합니다.

### 6-1. 구조

```
              ┌─ Windows Server : .exe / .msi    (Windows 서비스로 등록)
XETRA 본체 ───┼─ Linux          : .deb / .rpm    (systemd 서비스)
(실행 파일 +  └─ 컨테이너 환경   : Docker 이미지 + compose
 설정 파일)
```

- 본체: worker와 API를 실행 파일 하나로 묶고, 상황판 화면은 API가 함께 내보냄. 띄울 것이 프로그램 하나와 DB뿐이 됨
- DB: 설치할 때 "같이 설치(내장 PostgreSQL)" 또는 "이미 있는 PostgreSQL" 선택
- Docker만으로 하지 않는 이유: Windows Server에서는 Docker 설치가 까다로움
- 도구 후보 (아직 시험 안 함): PyInstaller(실행 파일 묶기), Inno Setup·WiX(Windows), nfpm(.deb·.rpm)

### 6-2. 설치 화면 단계

| 단계 | 하는 일 |
|---|---|
| 1. 환경 점검 | 관리자 권한, 디스크, 포트. 웹서버 종류(nginx, Apache, IIS)와 로그 파일 위치 자동 탐색 |
| 2. 로그 확인 | 로그 몇 줄을 읽어 형식 판별, 접속자 IP로 쓸 칸 선택 (앞단 CDN·프록시 여부에 따라) |
| 3. 미끼 설정 | 켤 디코이 선택(HTML 주석 속 숨긴 경로, robots.txt 금지 경로, 미끼 토큰). 경로 이름은 **설치마다 무작위** (고정이면 공격 도구가 외워서 피함). 도구는 만들어 둠: `tools/bait/bait.py` 계획 → 점검 → 적용 → 확인 ([DECOY_SETUP.md](DECOY_SETUP.md)) |
| 4. 웹서버에 적용 | "자동 적용"(설정 백업 → 미끼 설정 추가 → 문법 검사 → 다시 읽기, 실패하면 되돌림) 또는 "설정 조각만 보여주기" |
| 5. 화면·접근 | 상황판 포트, 접속 허용 IP, 관리자 계정 |
| 6. 마무리 | 서비스 시작, 시험 요청 한 번으로 로그 수집 확인, 상황판 주소 안내 |

복제 서버(가짜 열쇠를 든 요청 격리)는 **선택 기능**으로 이 단계들 사이에 붙입니다. 대상 서비스가 컨테이너로 돌 때만 켤 수 있고, 복제 서버 설치기(조사 → 계획 → 점검 → 적용 → 확인)를 단계별로 불러 씁니다. 설계와 쓰는 법은 [SHADOW.md](SHADOW.md) 5절. 적용은 서비스 nginx를 다시 읽기 전에 `nginx -t`로 검사하고, 실패하면 넣은 설정을 지워 되돌립니다(4단계와 같은 방식).

### 6-3. 먼저 풀어야 할 것

1. **로그 형식**: 지금은 nginx JSON 로그만 읽음. Windows Server는 대개 IIS라 IIS 로그(W3C 형식) 변환기가 필요. 가장 큰 일
2. **IIS 미끼 심기**: nginx는 설정 몇 줄이지만 IIS는 URL Rewrite 모듈의 응답 규칙으로 HTML에 주석을 넣어야 함
3. **로그인**: 관리자·일반 사용자와 사용자마다 권한 셋은 구현함(2026-12-17, [DASHBOARD.md](DASHBOARD.md) 5-4절). 남은 것: 설치 파일이 첫 관리자 계정을 만들게 하기, HTTPS
4. **서명**: Windows 설치 파일 코드 서명(없으면 "알 수 없는 게시자" 경고), apt 저장소 서명 키
5. **운영**: 웹서버 여러 대, 로그 회전, DB 백업, HTTPS

### 6-4. 순서

1. 발표 전: 5절
2. 발표 뒤: Linux `.deb` 먼저 (nginx 환경이라 지금 코드 그대로) → 설치할 때 첫 관리자 계정 만들기 → IIS 로그 변환기·미끼 심기 → Windows `.exe`
3. 그다음: 다른 환경(온프레미스, 다른 클라우드)에 붙여 보며 범용화

