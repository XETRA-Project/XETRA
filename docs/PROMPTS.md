# Claude Code에 넣을 단계별 요청문

한 단계씩 넣고, **확인 방법이 통과하면 커밋**한 뒤 다음 단계로 갑니다. 한 번에 다 시키지 않습니다.
각 요청문은 그대로 복사해 붙여 넣으면 됩니다.

브랜치: `dev/이름` → `test`(PR, 리뷰 1명) → `send_demo.py` 전부 통과 → `main`. 뼈대만 예외로 `skeleton` 브랜치에서 만들어 `test`로 PR을 올립니다.
`main`에는 직접 올리지 않습니다 (README.md "브랜치").

---

## 0단계: 계획 확인 (코드 작성 전)

```
CLAUDE.md, docs/CONTRACTS.md, docs/SKELETON.md, db/schema.sql, docker-compose.yml, nginx/nginx.conf를 읽어줘.
아직 코드는 쓰지 말고, 뼈대를 만들기 위한 작업 순서와 만들 파일 목록을 정리해줘.
문서끼리 서로 안 맞거나 빠진 게 보이면 알려줘.
```

확인: 계획이 SKELETON.md의 범위와 같은지 보고, 이상한 점이 있으면 여기서 바로잡습니다.

---

## 1단계: 환경 띄우기 (db, juice-shop, nginx)

```
1단계만 해줘. worker, api, frontend는 아직 만들지 마.
docker-compose.yml에서 db, juice-shop, nginx만 띄울 수 있게 해줘. worker, api, frontend는 profiles로 잠시 빼줘
(각 단계에서 만들 때 profiles를 풀기).
.env.example을 .env로 복사하고 logs/ 폴더를 만들어줘. .gitignore는 이미 있으니 .env, logs/가 들어 있는지만 확인.
띄운 다음 curl로 http://localhost:8080/ 을 X-Forwarded-For: 10.0.0.10 헤더와 함께 요청하고,
logs/access.jsonl 마지막 줄이 JSON으로 잘 찍히는지, 응답 HTML에 디코이 주석이 들어갔는지 확인해줘.
```

확인:
- `tail -1 logs/access.jsonl` → JSON 한 줄, `forwarded_ip`가 10.0.0.10, `query`, `time_unix_s`, `request_id` 있음
- `curl -s http://localhost:8080/ | grep internal` → `/api/internal/v3-k9x2/<토큰>/users` 주석이 보임
- `curl -s http://localhost:8080/api/internal/v3-k9x2/abc/users` → 가짜 JSON, 로그의 `decoy`가 1
- `docker compose exec db psql -U xetra -d xetra -c '\dt'` → 테이블 5개
- `docker compose exec db psql -U xetra -d xetra -c '\di'` → `uq_detection` 인덱스가 만들어져 있음

커밋: `feat: 뼈대 1단계 - db, juice-shop, nginx`

---

## 2단계: 수집 + 정규화 (worker)

```
2단계: worker를 만들어줘. 지금은 collect와 normalize만.
- worker/Dockerfile (python:3.11-slim), requirements.txt (psycopg[binary], PyYAML, pytest)
- worker/db.py: DATABASE_URL로 연결
- worker/collect.py: LOG_DIR/access.jsonl을 cursors('collect:<경로>')의 offset부터 읽기.
  끝에 줄바꿈 없는 줄은 다음으로 미룸. inode가 바뀌거나 파일이 작아지면 처음부터 (둘 다 확인).
  user_agent == "healthcheck"이거나 request_id가 없는 줄은 버림.
  한 줄이 JSON 파싱·변환·INSERT에 실패하면 worker 로그에 오류로 남기고 건너뛴 뒤 커서를 넘김 (수집이 멈추면 안 됨).
  logs INSERT와 커서 갱신은 한 트랜잭션.
- worker/normalize.py: docs/CONTRACTS.md 3절 표대로 logs 행으로 변환. CLIENT_IP_FIELD 반영.
  CLIENT_IP_FIELD 값이 IP로 해석되지 않으면 peer_ip, 그것도 안 되면 NULL.
  URL 디코딩하지 말 것. INSERT ... ON CONFLICT DO NOTHING (request_id 고유).
- worker/main.py: 1초마다 수집 → 처리 건수를 "수집 N" 한 줄로 출력.
docker compose에 worker를 넣고 띄운 뒤, curl로 요청 몇 개를 보내 logs에 들어가는지 확인해줘.
worker를 재시작해서 중복이 안 생기는지도 확인해줘.
```

확인:
- `SELECT time, ip, method, path, query, status, decoy FROM logs ORDER BY id DESC LIMIT 5;`
- `docker compose restart worker` 후 `SELECT count(*) FROM logs;`가 그대로
- `curl -H "X-Forwarded-For: not-an-ip" localhost:8080/` 후 그 줄의 ip가 peer_ip(도커 내부 IP)이고, 다음 요청도 계속 들어옴

커밋: `feat: 뼈대 2단계 - 수집, 정규화`

---

## 3단계: 탐지 (Sigma 실행기 + 디코이 토큰)

```
3단계: worker/detect.py를 만들어줘.
- rules/sigma/*.yml을 읽는 Sigma 실행기. docs/SKELETON.md의 "Sigma 실행기 최소 요구"를 모두 지원.
  특히 theori 스캐너 룰의 condition "1 of selection* and not (A and B)"가 돌아가야 함.
  맵의 목록인 selection(맵끼리 OR), boolean 칸(decoy: true)도 지원.
  룰 판정은 DB 없이 도는 순수 함수로 (logs 한 줄 dict → 걸린 룰 목록).
- 대상: cursors('detect') 이후의 source='web' logs 줄. ip가 NULL인 줄은 건너뜀 (커서는 넘김).
- 걸리면 detections에 한 줄. kind/grade/detector는 룰 파일의 xetra: 블록, 없으면 CONTRACTS.md 4절 대응표.
  title은 xetra.title → CONTRACTS.md 4절 "제목" 표 → Sigma title 순서.
  matched에 걸린 필드와 값. ON CONFLICT DO NOTHING. detections INSERT와 커서 갱신은 한 트랜잭션.
- 디코이 룰에 걸리면 경로에서 토큰을 꺼내 logs.request_id로 찾아, 그 줄의 ip(원래 IP)가 지금 IP와 다르면 linked_ip에 넣기.
- Sigma 실행기 단위 테스트(pytest)를 worker/tests/에 만들어줘: 스캐너 UA, 정상 UA, 디코이(boolean), expand, null,
  맵 목록 OR, 제목 정하는 순서.
main.py 순서를 수집 → 탐지로 바꾸고 "수집 N / 탐지 M"을 출력.
```

확인:
- `docker compose exec worker pytest -q` 통과
- `python tools/send_demo.py --no-check` 후
  `SELECT ip, detector, rule_id, kind, grade, linked_ip FROM detections ORDER BY id;`
  → 10.0.0.47 scanner_ua/weak + web_attack/medium + probe/weak, 10.0.0.20 decoy/strong, 10.0.0.21 decoy/strong + linked_ip 10.0.0.20

커밋: `feat: 뼈대 3단계 - Sigma 탐지, 디코이 토큰`

---

## 4단계: 판정

```
4단계: worker/judge.py를 만들어줘. docs/CONTRACTS.md 5절 그대로.
- cursors('judge') 이후의 detections를 id 순서로 읽기.
- 같은 ip(또는 그 IP가 linked_ips에 있는 사건)의 열린 사건에 넣고, 없으면 만들기. detections.incident_id 채우기.
- linked_ip(원래 IP)가 있고 그 IP의 열린 사건이 있으면: 근거를 그 사건에 붙이고 linked_ips에 근거의 ip(새 IP) 추가.
  원래 IP의 열린 사건이 없으면 평소처럼 지금 ip로 사건을 찾거나 만듦. 따로 있는 사건 두 개를 합치지는 않음.
- 행위자·진행 단계·심각도·점수 계산 (CONTRACTS.md 5절의 새 행위자 규칙, observe 포함).
  이 계산은 DB 없이 도는 순수 함수로 (근거 목록 → actor/stage/severity/score).
- targets: 근거 요청의 path을 중복 없이 [{"path": ...}]로.
- 사건을 새로 만들 때 incident_history에 한 줄(prev_* NULL), 그 뒤로는 바뀔 때마다 한 줄.
- 알림 (CONTRACTS.md 5절 순위 기준): 새 severity가 high 이상일 때만.
  새 사건은 처음 severity가 high 이상이면, 기존 사건은 high 이상 첫 진입이거나 high 이상에서 행위자·단계 순위가 오르면.
  DISCORD_WEBHOOK_URL이 비어 있으면 콘솔에 "[알림] ..." 출력, 보낸 시각을 그 history 줄의 alerted_at에.
- INCIDENT_CLOSE_MINUTES 동안 근거가 없는 사건은 닫기 (기준 시각은 가장 최근 detection 시각, 재생 테스트를 위해).
- 판정 이유 문장 만들기.
- 사건·history 쓰기와 커서 갱신은 한 트랜잭션.
- 판정 규칙 단위 테스트(pytest): decoy만 → ai_agent/recon/high, 스캐너 UA 룰(xetra_r072_recon_ua) + SQL 인젝션 → automation/attempt/medium,
  스캐너 UA 룰만 → automation/recon/low, 다른 scanner_ua(참고만)만 → observe,
  서로 다른 AI 증거 룰 2개 → ai_suspect, 같은 AI 증거 룰 여러 번 → observe, 스캐너 UA 요청에서 나온 AI 증거는 세지 않음,
  think_act + 404_burst → ai_suspect, think_act만 → observe, profile만 → observe, success_suspected만 → automation/success_suspected/high,
  알림 조건 (새 사건 high → 알림, 새 사건 low → 없음, high 유지·순위 그대로 → 없음, high에서 단계 상승 → 알림).
main.py 순서를 수집 → 탐지 → 판정으로, "수집 N / 탐지 M / 사건 K" 출력.
```

확인:
- `docker compose exec worker pytest -q` 통과
- `docker compose down -v && docker compose up -d --build` 후 `python tools/send_demo.py --no-check`
- `SELECT id, ip, linked_ips, actor, stage, severity, targets, reason FROM incidents;`
  → 10.0.0.47 automation/attempt/medium, 10.0.0.20 ai_agent/recon/high + linked_ips {10.0.0.21}, 10.0.0.21 사건은 없음
- `SELECT * FROM incident_history ORDER BY id;` 와 worker 로그의 `[알림]` (10.0.0.20 사건 1번만)
- worker 재시작 후 알림이 다시 나오지 않음

커밋: `feat: 뼈대 4단계 - 판정`

---

## 5단계: API

```
5단계: api/를 만들어줘 (FastAPI, psycopg). reference/api/incidents.py를 참고하되 새 스키마로.
- GET /api/health
- GET /api/incidents?severity=&actor=&status=&open=&limit=&offset=
  정렬: 열린 사건 먼저 → severity(critical>high>medium>low>info) → score 내림차순 → last_seen 최근.
  observe 사건은 기본 제외. 응답은 {"items":[...], "total": n}. 각 항목에 actor, stage, severity, linked_ips 포함.
- GET /api/incidents/{id}: 사건 + 근거(detections WHERE incident_id) + history + 근거 로그(logs, raw 포함)
- PATCH /api/incidents/{id}: {"status","note"} (status는 CONTRACTS.md 6절 값만 허용: new, investigating, resolved, false_positive)
- CORS: http://localhost:5173
docker compose에 api를 넣고 띄운 뒤 curl로 확인해줘.
```

확인:
- `curl -s localhost:8000/api/incidents | python -m json.tool`
- `python tools/send_demo.py` → **"결과: 전부 통과"**

커밋: `feat: 뼈대 5단계 - 사건 API`

---

## 6단계: 화면

```
6단계: frontend/를 만들어줘 (Vite + React + TS, UI 라이브러리 없이). reference/frontend를 참고하되 새 스키마로.
- 목록: 한 줄 형식 "[심각도] 행위자 · 진행 단계 | 대상 | 핵심 근거 1~2개 | IP · 상대 시간" (CONTRACTS.md 6절 표시 이름)
  ai_agent/ai_suspect는 위에, automation은 접어서 건수만 (high 이상이면 위로). 5초마다 새로고침.
- 상세: 판정 이유 → 근거 목록 → 단계 변화 → 근거 로그(원본). 상태 변경 버튼.
- 로그 값은 반드시 텍스트로만 출력. dangerouslySetInnerHTML 금지.
- 카드형, 밝은 배경, 심각도 색(긴급 빨강, 높음 주황, 보통 노랑, 낮음 회색).
- Dockerfile은 개발 서버(vite --host 0.0.0.0, 5173)로, /api는 api:8000으로 프록시.
```

확인:
- http://localhost:5173 에서 send_demo 결과의 두 사건이 보이고, 10.0.0.20이 맨 위
- 상세에서 근거·단계 변화·원본 로그가 보임
- 로그 값에 `<script>`를 넣은 요청을 보내도 화면에 글자로만 보임

커밋: `feat: 뼈대 6단계 - 화면`

---

## 마무리

```
README.md를 실행 방법 중심으로 정리해줘: 준비물, cp .env.example .env, docker compose up -d --build,
python tools/send_demo.py, 화면 주소, 초기화 방법. docs/ 문서 링크도.
```

PR과 합치기:
1. `skeleton` → `test`로 PR을 올리고 팀원 1명 리뷰 후 합칩니다.
2. `test`에서 초기화(README.md "초기화") 후 `python tools/send_demo.py` → **"결과: 전부 통과"**를 확인합니다.
3. 통과하면 `test` → `main` PR을 올려 합칩니다.

이후 살 붙이기는 GitHub Issue로 나눠, 각자 `dev/이름` 브랜치에서 작업하고 `test`로 PR을 올립니다.
