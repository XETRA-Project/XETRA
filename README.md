# XETRA

AI 공격 우선 대응 시스템. 읽기 유도형 디코이와 흐름 판정으로 AI 침투 도구와 일반 스캐너를 구분한다.

> 지금은 뼈대 단계입니다. 범위와 완료 기준은 [docs/SKELETON.md](docs/SKELETON.md), 진행 순서는 [docs/PROMPTS.md](docs/PROMPTS.md).

```
nginx 로그 파일 → worker(수집 → 정규화 → 탐지 → 판정, 1초마다) → PostgreSQL → api(FastAPI) → frontend(React)
```

## 준비물

- Docker Desktop (Docker Compose v2)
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
| http://localhost:5173 | 화면 (사건 목록·상세) |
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

- **상세 화면은 자동 새로고침하지 않습니다.** 목록만 5초마다 새로고침합니다. 상세는 열 때와 상태를 바꾼 뒤에만 다시 불러오므로, 새 근거를 보려면 목록으로 돌아갔다 오거나 브라우저를 새로고침합니다.
- **Git Bash에서 curl로 시험할 때 경로 변환에 주의합니다.** Git Bash는 `/`로 시작하는 인자를 Windows 경로로 바꿉니다. 예: UA의 `</script>`가 `<C:/Program Files/Git/script>`로 바뀌어 로그에 남음. 공격 문자열을 그대로 보내려면 앞에 `MSYS_NO_PATHCONV=1`을 붙입니다.
  ```
  MSYS_NO_PATHCONV=1 curl -H 'X-Forwarded-For: 10.0.0.66' -A 'sqlmap/1.8 <script>alert(1)</script>' http://localhost:8080/
  ```
- Windows 터미널에서 한글 JSON을 볼 때는 `python -X utf8 -m json.tool --no-ensure-ascii`를 씁니다. Git Bash에서 `curl -d`로 한글 본문을 보내면 cp949로 넘어가 API가 400을 돌려줍니다.
- 다른 프로그램이 8000 포트를 쓰면 `.env`에 `API_PORT=8001`처럼 넣고, `python tools/send_demo.py --api http://localhost:8001`로 실행합니다. 화면(5173)은 컨테이너 안에서 API에 붙으므로 바꿀 필요 없습니다.
- `db/schema.sql`은 DB를 처음 만들 때만 적용됩니다. 고쳤으면 `docker compose down -v` 후 다시 띄웁니다.
- 로그 파일(`logs/access.jsonl`)에 손으로 줄을 덧붙이지 않습니다. Windows 바인드 마운트에서 nginx 쓰기와 겹쳐 사라질 수 있습니다. 시험 줄은 `docker compose exec nginx sh -c '... >> /var/log/xetra/access.jsonl'`로 넣습니다.
- 시연은 `X-Forwarded-For`로 가짜 IP를 넣어 공격자를 구분합니다 (`.env`의 `CLIENT_IP_FIELD=forwarded_ip`). 실제 환경에서는 믿을 수 있는 프록시 뒤에서만 forwarded_ip를 씁니다.

## 문서

- [docs/CONTRACTS.md](docs/CONTRACTS.md) 필드 이름, 탐지 결과 형식, 판정 규칙, 화면 표시 이름 (기준 문서)
- [docs/SKELETON.md](docs/SKELETON.md) 뼈대 범위, 완료 기준, 구현하면서 확인할 것
- [docs/PROMPTS.md](docs/PROMPTS.md) Claude Code 단계별 요청문
- [db/schema.sql](db/schema.sql) DB 구조
- [rules/sigma/README.md](rules/sigma/README.md) 탐지 룰과 출처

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
