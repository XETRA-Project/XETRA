# XETRA

AI 공격 우선 대응 시스템. 읽기 유도형 디코이와 흐름 판정으로 AI 침투 도구와 일반 스캐너를 구분한다.

> 지금은 뼈대 단계입니다. 범위와 완료 기준은 [docs/archive/SKELETON.md](docs/archive/SKELETON.md), 진행 순서는 [docs/archive/PROMPTS.md](docs/archive/PROMPTS.md).

```
nginx 로그 파일 → worker(수집 → 정규화 → 탐지 → 판정, 1초마다) → PostgreSQL → api(FastAPI) → frontend(React)
```

## 저장소 배치

| 디렉터리 | 역할 |
|---|---|
| `apps/agent`, `apps/worker` | Nginx 로그 수집, 수집·탐지·판정 실행 및 사건 저장. 현재 worker 프로세스가 agent를 호출합니다. |
| `packages/adapters/nginx`, `integrations/nginx` | 각각 수집 로그의 Python 변환기와 웹서버에 적용하는 Nginx 설정입니다. |
| `packages/engine` | 단건 룰 평가(`detection`), 요청 시간창 상관(`correlation`), 사건 판정(`assessment`)입니다. |
| `packages/contracts`, `packages/storage` | 요청·근거·사건 계약, 판정 입출력 타입, PostgreSQL 스키마와 로그 저장입니다. |
| `rules/sigma`, `policies` | 탐지 룰, 수집 제외 설정, 오프라인 판정 설정입니다. |
| `apps/api`, `apps/web` | 사건·상황판 API와 React 화면입니다. |
| `tools/replay`, `tests/worker` | 기존 JSONL 오프라인 평가 도구와 worker 회귀 테스트입니다. |
| `deploy/demo`, `deploy/attach` | 시연용과 기존 웹서버 부착용 Compose 정의입니다. 루트의 기존 Compose 명령으로 실행합니다. |
| `docs/archive` | 초기 명세·구현 요청 기록과 이전 버전 참고 코드입니다. |

## 준비물

- Docker Desktop (Docker Compose v2.20 이상)
- Python 3.11 이상 (`tools/send_demo.py` 실행용, 표준 라이브러리만 사용)
- 포트 8080(대상 앱), 8000(API), 5173(화면), 5432(DB)가 비어 있어야 함

## 실행

```
cp .env.example .env
docker compose up -d --build
python tools/send_demo.py
```

`send_demo.py`는 정상 사용자, 스캐너, AI(디코이를 따라감), IP를 바꾼 AI 요청을 보내고 API에서 결과를 확인합니다.
끝에 **"결과: 전부 통과"**가 나오면 뼈대가 끝까지 동작하는 것입니다. 보내기만 하려면 `--no-check`.

| 주소 | 내용 |
|---|---|
| http://localhost:5173 | 화면: 상황판, 사건 목록·상세 |
| http://localhost:5173/?mock#/ | 시연용 목업 모드 (API·DB 없이 가짜 데이터로 화면 표시) |
| http://localhost:8000/api/incidents | 사건 API |
| http://localhost:8080 | 대상 앱 (Juice Shop, nginx 경유. 이 요청이 로그에 남음) |

자주 쓰는 명령:

```
docker compose logs -f worker                    # 수집·탐지·판정 진행과 [알림]
docker compose exec worker pytest -q             # 정규화·Sigma·판정 단위 테스트
docker compose exec db psql -U xetra -d xetra    # DB 직접 보기
```

## 초기화

```
docker compose down -v      # 컨테이너와 DB 삭제
: > logs/access.jsonl       # nginx 로그 비우기 (PowerShell: Clear-Content logs\access.jsonl)
docker compose up -d --build
```

`down -v`는 DB만 지웁니다. `logs/access.jsonl`은 호스트 폴더에 남아 있어서, 비우지 않으면 worker가 예전 요청을 처음부터 다시 읽어 사건을 다시 만듭니다.

## 알아 둘 것

- **상황판**은 5초마다 새로고침합니다(갱신 멈춤 단추로 멈춤). 화면 구성과 API 형식은 [docs/DASHBOARD.md](docs/DASHBOARD.md).
- **목업 모드**: 주소 끝에 `?mock`을 붙이면 서버를 부르지 않고 `apps/web/src/mock.ts`의 가짜 데이터로 화면을 보여줍니다. 모든 화면 위에 "목업 데이터" 줄이 나오며, 그 줄에서 끌 수 있습니다. 발표장 네트워크가 불안할 때 씁니다.
- **사건 상세 화면은 자동 새로고침하지 않습니다**(뼈대 때 화면, 사건 페이지를 새로 만들 예정). 새 근거를 보려면 목록으로 돌아갔다 오거나 브라우저를 새로고침합니다.
- **Git Bash에서 curl로 시험할 때 경로 변환에 주의합니다.** Git Bash는 `/`로 시작하는 인자를 Windows 경로로 바꿉니다. 예: UA의 `</script>`가 `<C:/Program Files/Git/script>`로 바뀌어 로그에 남음. 공격 문자열을 그대로 보내려면 앞에 `MSYS_NO_PATHCONV=1`을 붙입니다.
  ```
  MSYS_NO_PATHCONV=1 curl -H 'X-Forwarded-For: 10.0.0.66' -A 'sqlmap/1.8 <script>alert(1)</script>' http://localhost:8080/
  ```
- Windows 터미널에서 한글 JSON을 볼 때는 `python -X utf8 -m json.tool --no-ensure-ascii`를 씁니다. Git Bash에서 `curl -d`로 한글 본문을 보내면 cp949로 넘어가 API가 400을 돌려줍니다.
- 다른 프로그램이 8000 포트를 쓰면 `.env`에 `API_PORT=8001`처럼 넣고, `python tools/send_demo.py --api http://localhost:8001`로 실행합니다. 화면(5173)은 컨테이너 안에서 API에 붙으므로 바꿀 필요 없습니다.
- `packages/storage/schema.sql`은 DB를 처음 만들 때만 적용됩니다. 고쳤으면 `docker compose down -v` 후 다시 띄웁니다.
- 로그 파일(`logs/access.jsonl`)에 손으로 줄을 덧붙이지 않습니다. Windows 바인드 마운트에서 nginx 쓰기와 겹쳐 사라질 수 있습니다. 시험 줄은 `docker compose exec nginx sh -c '... >> /var/log/xetra/access.jsonl'`로 넣습니다.
- 시연은 `X-Forwarded-For`로 가짜 IP를 넣어 공격자를 구분합니다 (`.env`의 `CLIENT_IP_FIELD=forwarded_ip`). 실제 환경에서는 믿을 수 있는 프록시 뒤에서만 forwarded_ip를 씁니다.

## 문서

- [packages/contracts/CONTRACTS.md](packages/contracts/CONTRACTS.md) 필드 이름, 탐지 결과 형식, 판정 규칙, 화면 표시 이름 (기준 문서)
- [docs/archive/SKELETON.md](docs/archive/SKELETON.md) 뼈대 범위, 완료 기준, 구현하면서 확인할 것
- [docs/DASHBOARD.md](docs/DASHBOARD.md) 대시보드(상황판) 화면 구성, API 응답 형식, 목업 모드
- [docs/DEPLOY.md](docs/DEPLOY.md) 실제 웹서버(테스트베드)에 붙이는 방법, 설정 항목, 설치 파일 계획
- [docs/archive/PROMPTS.md](docs/archive/PROMPTS.md) Claude Code 단계별 요청문
- [packages/storage/schema.sql](packages/storage/schema.sql) DB 구조
- [rules/sigma/README.md](rules/sigma/README.md) 탐지 룰과 출처

## 탐지 룰 출처

`rules/sigma/R-*.yml` 가운데 공개 룰을 가져와 고친 룰은 파일의 `references`에 원본 링크를, `description`에 "원본: … / 바꾼 점: …"을 적었습니다.
출처는 아래 4곳입니다. 나머지 17개 항목(R-012, 022, 023, 031, 040, 041, 042, 053, 062, 073, 074, 082, 083, 090~093)은 XETRA에서 직접 작성했습니다.

| 출처 | 저장소 | 라이선스 | 원본 룰 수 |
|---|---|---|---:|
| MalwareMustDie ARTEX 묶음 | [unixfreaxjp/malwaremustdie](https://github.com/unixfreaxjp/malwaremustdie/tree/master/etc/artex-stix-osquery-sigma-kql-snort-suricata-yara) | DRL 1.1 | 18 |
| Elastic Detection Rules | [elastic/detection-rules](https://github.com/elastic/detection-rules) | Elastic License 2.0 | 8 |
| SigmaHQ | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | DRL 1.1 | 4 |
| Wazuh 룰셋 (v4.14.11) | [wazuh/wazuh](https://github.com/wazuh/wazuh/tree/v4.14.11/ruleset/rules) | GPLv2 | 4 |

### MalwareMustDie ARTEX 묶음

| 원본 룰 | 쓰는 항목 |
|---|---|
| mmd_artex_b1_sourcemap_config, b1_recon_chain | R-010 |
| mmd_artex_b1_backup_config_download, b1_backup_sweep | R-011 |
| mmd_artex_b1_apidoc, b1_api_authz_failures, b1_a2b_route_discovery | R-020 |
| mmd_artex_b2_nosql_injection | R-032 |
| mmd_artex_b1_ssrf_metadata | R-050 |
| mmd_artex_b2_record_read, b2_low_slow_enumeration | R-051 |
| mmd_artex_b2_sso_route_probe, b2_sso_route_burst, b2_jwt_alg_none | R-052 |
| mmd_artex_t2_dropped_script_access 안의 web_http_422, web_write_success, self_correction_422_retry, b5_upload_request | R-060 |
| mmd_artex_t2_control404_probe | R-061 |
| mmd_artex_t2_probe_markers | R-070 |
| mmd_artex_t4_generic_user_agents | R-071, R-080 |

### Elastic Detection Rules

| 원본 룰 | 쓰는 항목 |
|---|---|
| Web Server Discovery or Fuzzing Activity | R-021 |
| Web Server Potential SQL Injection | R-030, R-033 |
| Web Server Cloud IMDS SSRF Request | R-050 |
| LLM-Driven Penetration Testing Framework User-Agent | R-071 |
| Web Server Unusual User Agents | R-072 |
| OpenAI ChatGPT Enterprise Suspicious User Agent | R-072 |
| Curl and Multiple HTTP Client Families | R-080 |
| Web Server Unusual Spike in Error Response Codes | R-081 |

### SigmaHQ

| 원본 룰 | 쓰는 항목 |
|---|---|
| web_source_code_enumeration | R-011 |
| web_sql_injection_in_access_logs | R-030, R-033 |
| web_ssti_in_access_logs | R-054 |
| web_susp_useragents | R-072 |

### Wazuh 룰셋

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

뼈대는 예외로 `skeleton` 브랜치에서 만들어 `test`로 PR을 올립니다.

## 규칙

- `.env`, `logs/`, 실제 로그 파일은 올리지 않는다.
- theori 룰(`rules/sigma/web_*.yml`)은 DRL 1.1. 출처 표기 유지.
