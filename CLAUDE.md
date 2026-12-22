# XETRA (AI-WebDR 팀 프로젝트)

웹 로그로 AI 침투 도구(ARTEX 등)와 일반 스캐너를 구분해, 보안 담당자가 AI 공격을 가장 먼저 대응하게 하는 탐지·판정 도구.
발표: 2026-12-18.

## 먼저 읽을 것
1. `docs/CONTRACTS.md` — 필드 이름, 탐지 결과 형식, 판정 규칙. **이 문서가 기준.**
2. `docs/SKELETON.md` — 뼈대 범위, 폴더 구조, 완료 기준
3. `db/schema.sql` — DB 구조 (logs, detections, incidents, incident_history, cursors, decoy_hits)
4. `docs/DASHBOARD.md` — 대시보드(상황판) 화면 구성과 API 응답 형식. 화면 작업은 이 문서를 따름
5. `docs/DEPLOY.md` — 웹서버에 붙이는 방법과 환경마다 바뀌는 설정 항목. 배포·설치 작업은 이 문서를 따름
6. `docs/SHADOW.md` — 복제 서버(선택 기능, 가짜 열쇠 든 요청 격리)와 복제 서버 설치기(`shadow/installer.py`). 복제 서버 작업은 이 문서를 따름
7. `docs/DECOY_SETUP.md` — 미끼 켜고 끄기·설치마다 다른 미끼 이름(`tools/bait/bait.py`). `nginx/xetra/` 세 파일은 이 도구가 만든 것이라 손으로 고치지 않음

## 구조
nginx 로그 파일 → worker(① 수집 → ② 정규화 → ③ 탐지 → ④ 판정, 1초마다) → PostgreSQL → api(FastAPI) → frontend(React)
각 단계는 서로 직접 주고받지 않고 DB에서 꺼내 쓰고, 처리 위치를 `cursors`에 남긴다.

## 기술
- Python 3.11, psycopg 3, PyYAML, FastAPI, uvicorn
- PostgreSQL 16
- React 18 + Vite + TypeScript (UI 라이브러리 없이)
- Docker Compose (`docker-compose.yml`)
- LLM 사용 안 함

## 규칙
- 계약(CONTRACTS.md)에 없는 필드 이름·값을 새로 만들지 않는다. 필요하면 문서부터 고친다.
- 정규화에서 값을 바꾸지 않는다 (URL 디코딩 금지). 이름과 형식만.
- 판정은 판단에 detections만 쓴다. 화면에 보일 정보(경로, 응답 코드 등)는 근거의 log_id로 그 줄만 가져올 수 있다. 로그를 뒤지는 일은 탐지에서.
- 모든 단계는 재시작해도 중복이 생기지 않게 (cursors, 고유 인덱스, ON CONFLICT DO NOTHING).
- SQL은 항상 파라미터 바인딩.
- 화면에 로그 값을 출력할 때 텍스트로만 (dangerouslySetInnerHTML 금지). 로그에는 공격 문자열이 들어 있다.
- `rules/sigma/`에서 외부 룰을 가져온 문서(DRL 1.1·Elastic License 2.0·MIT)는 원래 표기(author의 원작자, license, references)를 지우지 않는다. 새로 가져올 때는 docs/XETRA_룰_작성_규칙.md 1-3-1과 NOTICE를 따른다.
- `.env`, `logs/`, 실제 로그 파일은 커밋하지 않는다.
- 작게 만들고 바로 확인한다. 각 단계 끝에 SKELETON.md의 확인 방법을 실행한다.
- `reference/`는 예전 코드. 참고만 하고 새 스키마(actor/stage/severity)에 맞게 다시 쓴다.

## 커밋과 push
- 자기 브랜치(`dev/이름`)에 커밋한다. 브랜치를 새로 만드는 기준과 PR을 합치는 방식은 README.md "브랜치"를 따른다.
- 커밋 메시지는 한글로, 첫 줄만 봐도 무엇을 바꿨는지 알 수 있게 쓴다. 예: `대시보드 API: 상황판 집계와 사건 스토리라인 추가`
- push는 하기 전에 사용자에게 커밋 목록을 보여주고 물어본다. 허락을 받은 뒤에만 push한다.

## 자주 쓰는 명령
```
cp .env.example .env
docker compose up -d --build
docker compose logs -f worker
docker compose exec db psql -U xetra -d xetra
docker compose exec api python users_cli.py admin <아이디>   # 관리자 계정 (로그인, docs/DASHBOARD.md 5-4절)
python tools/send_demo.py --user <아이디>
python3 shadow/installer.py -h   # 복제 서버 설치기 (선택 기능, docs/SHADOW.md 5절)
python3 tools/bait/bait.py -h    # 미끼 설정 도구 (켜고 끄기, 무작위 이름, docs/DECOY_SETUP.md)
docker compose down -v          # DB까지 초기화
```
