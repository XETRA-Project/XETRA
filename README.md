# XETRA

AI 공격 우선 대응 시스템. 읽기 유도형 디코이와 흐름 판정으로 AI 침투 도구와 일반 스캐너를 구분한다.

![XETRA 대시보드: 열린 AI 사건 수, 근거 추이, 사건 스토리라인, 열린 사건](docs/images/dashboard.png)

대시보드는 AI 사건을 자동화 도구와 나눠 보여 주고, 급한 사건부터 정렬합니다. (이 문서의 화면은 모두 시연용 가짜 데이터입니다)

```
nginx 로그 파일 → worker(수집 → 정규화 → 탐지 → 판정, 1초마다) → PostgreSQL → api(FastAPI) → frontend(React)
```

## 화면

### 사건 상세: 왜 AI로 판정했는지

한 IP의 판정이 자동화 도구 → AI 의심 → AI 에이전트로 바뀐 과정과 그 이유를 보여 줍니다.

![사건 상세: 판정 이유와 4단계로 바뀐 판정](docs/images/incident.png)

### 디코이: 어디까지 따라왔는지

디코이마다 주소에 들어온 IP, 토큰을 받아 간 IP, 그 토큰을 다시 쓴 IP를 단계별로 셉니다.

![디코이 현황: 디코이 4종의 단계별 IP 수](docs/images/decoys.png)

[실행](#실행)한 뒤 http://localhost:5173/?mock#/ 를 열면 같은 가짜 데이터로 화면을 직접 볼 수 있습니다.

## 준비물

- Docker Desktop (Docker Compose v2)
- Python 3.11 이상 (`tools/send_demo.py` 실행용, 표준 라이브러리만 사용)
- 포트 8080(대상 앱), 8000(API), 5173(화면), 5432(DB)가 비어 있어야 함. 네 포트 모두 이 컴퓨터 안(`127.0.0.1`)에만 열림

## 실행

아래는 대상 앱(Juice Shop)까지 함께 띄우는 로컬 시연입니다. 이미 돌고 있는 nginx 서버에 붙이려면 [docs/DEPLOY.md](docs/DEPLOY.md) 1-1절의 설치 순서를 따릅니다.

```
cp .env.example .env
docker compose up -d --build
docker compose exec api python users_cli.py admin admin    # 관리자 계정 만들기 (비밀번호를 두 번 입력)
python tools/send_demo.py --user admin                    # 비밀번호를 물어봄
```

화면과 API는 로그인해야 씁니다(관리자·일반 사용자, [docs/DASHBOARD.md](docs/DASHBOARD.md) 5-4절). 관리자는 위 명령으로만 만들고, 일반 사용자는 관리자가 화면의 Users에서 만듭니다.
`send_demo.py`는 정상 사용자, 스캐너, AI(디코이를 따라감), IP를 바꾼 AI 요청을 보내고 API에 로그인해 결과를 확인합니다.
끝에 **"결과: 전부 통과"**가 나오면 수집부터 화면까지 끝까지 동작하는 것입니다. 보내기만 하려면 `--no-check`(로그인 필요 없음). 아이디·비밀번호는 환경 변수 `XETRA_USER`·`XETRA_PASSWORD`로도 줄 수 있습니다.

| 주소 | 내용 |
|---|---|
| http://localhost:5173 | 화면: 로그인 뒤 대시보드, 사건 목록·상세, 디코이, Users |
| http://localhost:5173/?mock#/ | 시연용 목업 모드 (API·DB 없이 가짜 데이터로 화면 표시, 로그인 없이 관리자로 보임) |
| http://localhost:8000/api/incidents | 사건 API (로그인 쿠키 필요) |
| http://localhost:8080 | 대상 앱 (Juice Shop, nginx 경유. 이 요청이 로그에 남음) |

자주 쓰는 명령:

```
docker compose logs -f worker                    # 수집·탐지·판정 진행과 [알림]
docker compose exec worker pytest -q             # 정규화·Sigma·판정 단위 테스트
docker compose exec db psql -U xetra -d xetra    # DB 직접 보기
docker compose exec api python users_cli.py list # 계정 목록. admin <아이디> 로 관리자 비밀번호를 다시 정하고 잠금도 풂
```

## 초기화

```
docker compose down -v      # 컨테이너와 DB 삭제
: > logs/access.jsonl       # nginx 로그 비우기 (PowerShell: Clear-Content logs\access.jsonl)
docker compose up -d --build
```

`down -v`는 DB만 지웁니다(계정도 지워지므로 관리자 계정을 다시 만듭니다). `logs/access.jsonl`은 호스트 폴더에 남아 있어서, 비우지 않으면 worker가 예전 요청을 처음부터 다시 읽어 사건을 다시 만듭니다.

## 알아 둘 것

- **대시보드**는 5초마다 새로고침합니다(갱신 멈춤 단추로 멈춤). 화면 구성과 API 형식은 [docs/DASHBOARD.md](docs/DASHBOARD.md).
- **목업 모드**: 주소 끝에 `?mock`을 붙이면 서버를 부르지 않고 `frontend/src/mock.ts`의 가짜 데이터로 화면을 보여줍니다. 모든 화면 위에 "목업 데이터" 줄이 나오며, 그 줄에서 끌 수 있습니다. 발표장 네트워크가 불안할 때 씁니다.
- **사건 상세 화면**도 5초마다 새로고침합니다. 닫힌 사건(10분 동안 새 근거가 없는 사건)은 새로고침하지 않습니다.
- **Git Bash에서 curl로 시험할 때 경로 변환에 주의합니다.** Git Bash는 `/`로 시작하는 인자를 Windows 경로로 바꿉니다. 예: UA의 `</script>`가 `<C:/Program Files/Git/script>`로 바뀌어 로그에 남음. 공격 문자열을 그대로 보내려면 앞에 `MSYS_NO_PATHCONV=1`을 붙입니다.
  ```
  MSYS_NO_PATHCONV=1 curl -H 'X-Forwarded-For: 10.0.0.66' -A 'sqlmap/1.8 <script>alert(1)</script>' http://localhost:8080/
  ```
- Windows 터미널에서 한글 JSON을 볼 때는 `python -X utf8 -m json.tool --no-ensure-ascii`를 씁니다. Git Bash에서 `curl -d`로 한글 본문을 보내면 cp949로 넘어가 API가 400을 돌려줍니다.
- 다른 프로그램이 8000 포트를 쓰면 `.env`에 `API_PORT=8001`처럼 넣고, `python tools/send_demo.py --user admin --api http://localhost:8001`로 실행합니다. 화면(5173)은 컨테이너 안에서 API에 붙으므로 바꿀 필요 없습니다.
- `db/schema.sql`은 워커가 시작할 때마다 적용됩니다(모두 `IF NOT EXISTS`라 기존 데이터는 그대로). 새 표는 `docker compose up -d --build`만으로 생깁니다. 이미 있는 표의 칸을 바꾼 경우에만 `docker compose down -v` 후 다시 띄웁니다.
- 로그 파일(`logs/access.jsonl`)에 손으로 줄을 덧붙이지 않습니다. Windows 바인드 마운트에서 nginx 쓰기와 겹쳐 사라질 수 있습니다. 시험 줄은 `docker compose exec nginx sh -c '... >> /var/log/xetra/access.jsonl'`로 넣습니다.
- 다른 컴퓨터에서 공격 도구로 시험하려면 `.env`에 `LOCAL_BIND=0.0.0.0`을 넣고 다시 띄웁니다. Juice Shop은 일부러 취약하게 만든 앱이므로 믿는 네트워크에서만 엽니다.
- 시연은 `X-Forwarded-For`로 가짜 IP를 넣어 공격자를 구분합니다 (`.env`의 `CLIENT_IP_FIELD=forwarded_ip`). 실제 환경에서는 믿을 수 있는 프록시 뒤에서만 forwarded_ip를 씁니다.

## 문서

- [docs/CONTRACTS.md](docs/CONTRACTS.md) 필드 이름, 탐지 결과 형식, 판정 규칙, 화면 표시 이름 (기준 문서)
- [docs/DASHBOARD.md](docs/DASHBOARD.md) 대시보드 화면 구성, API 응답 형식, 목업 모드
- [docs/DEPLOY.md](docs/DEPLOY.md) 실제 웹서버에 붙이는 설치 순서, 설정 항목, 서버 운영, 설치 파일 계획
- [docs/SHADOW.md](docs/SHADOW.md) 복제 서버(선택 기능): 가짜 열쇠 든 요청만 격리된 복제 서버로. 설치기 `python3 shadow/installer.py` (조사·계획·점검·적용·확인·지우기)
- [docs/research/modsecurity.md](docs/research/modsecurity.md), [docs/research/suricata.md](docs/research/suricata.md) ModSecurity·Suricata 조사 기록 (2026-11-25, 뼈대 단계 nginx 설정 기준. 두 탐지기 연동은 보류)
- [db/schema.sql](db/schema.sql) DB 구조
- [rules/sigma/README.md](rules/sigma/README.md) 탐지 룰과 출처

## 탐지 룰 출처

`rules/sigma/R-*.yml` 가운데 공개 룰을 가져와 고친 룰은 파일의 `references`에 원본 링크를, `description`에 "원본: … / 바꾼 점: …"을, `author`에 원작자(`원본: … / 수정: …`)를, `license`에 원래 라이선스를 적었습니다. 라이선스 조건은 [NOTICE](NOTICE)와 [docs/XETRA_룰_작성_규칙.md](docs/XETRA_룰_작성_규칙.md) 1-3-1.
나머지 24개 항목(R-012, 013, 022, 023, 031, 040, 042, 053, 062, 073, 074, 082, 083, 084, 090~099)은 XETRA에서 직접 작성했습니다.

| 출처 | 저장소 | 라이선스 | 가져온 원본 |
|---|---|---|---:|
| MalwareMustDie ARTEX 묶음 | [unixfreaxjp/malwaremustdie](https://github.com/unixfreaxjp/malwaremustdie/tree/master/etc/artex-stix-osquery-sigma-kql-snort-suricata-yara) | DRL 1.1 | 파일 21개 |
| Elastic Detection Rules | [elastic/detection-rules](https://github.com/elastic/detection-rules) | Elastic License 2.0 | 룰 10개 |
| SigmaHQ | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | DRL 1.1 | 룰 6개 |
| ThreatDefence 공개 지표 | [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | MIT | 도메인·경로·표식·UA 목록 |
| Wazuh 룰셋 (v4.14.11) | [wazuh/wazuh](https://github.com/wazuh/wazuh/tree/v4.14.11/ruleset/rules) | (숫자 기준만 참고, 문구 복사 없음) | 룰 4개 |

### MalwareMustDie ARTEX 묶음

| 원본 룰 | 쓰는 항목 |
|---|---|
| mmd_artex_b1_sourcemap_config, b1_recon_chain | R-010 |
| mmd_artex_b1_backup_config_download, b1_backup_sweep | R-011 |
| mmd_artex_b1_apidoc, b1_api_authz_failures, b1_a2b_route_discovery | R-020 |
| mmd_artex_b2_nosql_injection | R-032 |
| mmd_artex_k07_b2_differential_probing (KQL) | R-043 |
| mmd_artex_b1_ssrf_metadata | R-050 |
| mmd_artex_b2_record_read, b2_low_slow_enumeration | R-051 |
| mmd_artex_b2_sso_route_probe, b2_sso_route_burst, b2_jwt_alg_none | R-052 |
| mmd_artex_b5_webshell_foothold | R-057 |
| mmd_artex_t4_oob_callback_services | R-058 |
| mmd_artex_t2_dropped_script_access 안의 web_http_422, web_write_success, self_correction_422_retry, b5_upload_request 등 | R-057, R-060, R-070 |
| mmd_artex_t2_control404_probe | R-061 |
| mmd_artex_t2_probe_markers | R-070 |
| mmd_artex_t4_generic_user_agents | R-071, R-080 |

### Elastic Detection Rules

| 원본 룰 | 쓰는 항목 |
|---|---|
| Web Server Discovery or Fuzzing Activity | R-021 |
| Web Server Potential SQL Injection Request | R-030, R-033 |
| Web Server Potential Remote File Inclusion Activity | R-041 |
| Web Server Cloud Metadata SSRF Request | R-050 |
| Multiple Elastic Defend Alerts from an Agentic Attack | R-070 |
| Potential Agentic Offensive Frameworks User Agent | R-071 |
| Web Server Suspicious User Agent Requests | R-072 |
| OpenAI ChatGPT Enterprise Authentication from a Suspicious User Agent | R-072 |
| Curl and Multiple HTTP Client Families from One External IP | R-080 |
| Web Server Potential Spike in Error Response Codes | R-081 |

### SigmaHQ

| 원본 룰 | 쓰는 항목 |
|---|---|
| web_source_code_enumeration | R-011 |
| web_sql_injection_in_access_logs | R-030, R-033 |
| web_ssti_in_access_logs | R-054 |
| web_xss_in_access_logs | R-055 |
| web_path_traversal_exploitation_attempt | R-056 |
| web_susp_useragents | R-072 |

### ThreatDefence 공개 지표

| 가져온 것 | 쓰는 항목 |
|---|---|
| 외부 콜백 도메인 (interactsh 등) | R-058 |
| AI 도구 설정 파일·LLM API 경로 | R-059 |
| 다른 AI 침투 도구 표식 | R-070 |
| 실제 침해 UA (ReconProbe/1.0) | R-071 |

### Wazuh 룰셋

숫자 기준(횟수·시간)만 참고했고 룰 문구는 옮기지 않았습니다.

| 원본 룰 | 쓰는 항목 |
|---|---|
| 31151 (웹 400대 응답 반복) | R-081 |
| 31152 (SQL 주입 반복) | R-030 |
| 31315 (Nginx 웹 인증 실패) | R-052 |
| 31316 (Nginx 웹 인증 실패 반복) | R-052 |

## 브랜치

```
dev/이름  ──PR(리뷰 1명)──▶  test  ──send_demo.py 전부 통과──▶  main
```

1. 각자 `dev/이름` 브랜치에서 작업하고 `test`로 PR을 올립니다. 리뷰 1명 후 합칩니다.
2. `test`에서 초기화 후 `python tools/send_demo.py`를 돌려 **"결과: 전부 통과"**가 나오면 `test` → `main` PR을 올립니다.
3. `main`에 직접 올리지 않습니다. `main`은 언제나 `docker compose up`으로 돌아가고 `send_demo.py`를 통과합니다.
4. 평소에는 `dev/이름` 하나를 쓰고, 동시에 진행하는 작업이 있을 때만 `dev/이름-작업`을 따로 만듭니다. 합친 `dev/` 브랜치는 지우고, 다음 작업은 최신 `test`에서 다시 만듭니다.
5. 커밋이 1개인 PR은 스쿼시로, 커밋이 여러 개인 PR과 `test` → `main`은 병합 커밋으로 합칩니다.

## 규칙

- `.env`, `logs/`, 실제 로그 파일은 올리지 않는다.
- 외부 룰을 가져온 문서는 원작자(`author`)·라이선스(`license`)·원본 링크(`references`)를 지우지 않는다 (위 "탐지 룰 출처").

## 라이선스

XETRA는 [Apache License 2.0](LICENSE)으로 공개합니다. Copyright 2026 XETRA Project.

`rules/sigma/` 가운데 외부 룰을 가져와 고친 문서는 원래 라이선스를 따릅니다. 문서마다 `license` 칸에 적혀 있고, 전문은 `rules/sigma/licenses/`에 있습니다.

| 라이선스 | 해당 룰 | 지킬 것 |
|---|---|---|
| DRL 1.1 | MalwareMustDie·SigmaHQ를 가져온 문서 | 원작자(`author`)·원본 링크·라이선스 표기 유지. 룰로 잡은 결과를 보여 줄 때도 원작자 표기 (룰 툴팁·Rules 화면·디스코드 알림) |
| Elastic License 2.0 | Elastic 룰을 가져온 문서 | 라이선스 전문 함께 배포, 고친 사실 표기. 이 부분을 제3자에게 호스팅·관리형 서비스로 제공 금지 |
| MIT | ThreatDefence 지표를 넣은 문서 | 저작권 표시와 허가 문구 유지 |

자세한 목록은 [NOTICE](NOTICE)에 있습니다.
