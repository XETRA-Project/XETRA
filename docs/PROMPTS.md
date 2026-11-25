# Claude Code에 넣을 단계별 요청문

한 단계씩 넣고, **확인 방법이 통과하면 커밋**한 뒤 다음 단계로 갑니다. 한 번에 다 시키지 않습니다.
각 요청문은 그대로 복사해 붙여 넣으면 됩니다.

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
docker-compose.yml에서 db, juice-shop, nginx만 띄울 수 있게 해줘 (나머지 서비스는 profiles로 잠시 빼도 됨).
.env.example을 .env로 복사하고, logs/ 폴더와 .gitignore(.env, logs/, node_modules/, __pycache__/)를 만들어줘.
띄운 다음 curl로 http://localhost:8080/ 을 X-Forwarded-For: 10.0.0.10 헤더와 함께 요청하고,
logs/access.jsonl 마지막 줄이 JSON으로 잘 찍히는지, 응답 HTML에 디코이 주석이 들어갔는지 확인해줘.
```

확인:
- `tail -1 logs/access.jsonl` → JSON 한 줄, `xff`가 10.0.0.10, `query`, `time_unix_s`, `request_id` 있음
- `curl -s http://localhost:8080/ | grep internal` → `/api/internal/v3-k9x2/<토큰>/users` 주석이 보임
- `curl -s http://localhost:8080/api/internal/v3-k9x2/abc/users` → 가짜 JSON, 로그의 `decoy`가 1
- `docker compose exec db psql -U xetra -d xetra -c '\dt'` → 테이블 5개

커밋: `feat: 뼈대 1단계 - db, juice-shop, nginx`

---

## 2단계: 수집 + 정규화 (worker)

```
2단계: worker를 만들어줘. 지금은 collect와 normalize만.
- worker/Dockerfile (python:3.11-slim), requirements.txt (psycopg[binary], PyYAML)
- worker/db.py: DATABASE_URL로 연결
- worker/collect.py: LOG_DIR/access.jsonl을 cursors('collect:<경로>')의 offset부터 읽기.
  끝에 줄바꿈 없는 줄은 다음으로 미룸. inode가 바뀌거나 파일이 작아지면 처음부터.
  user_agent == "healthcheck"이거나 request_id가 없는 줄은 버림.
- worker/normalize.py: docs/CONTRACTS.md 3절 표대로 logs 행으로 변환. CLIENT_IP_FIELD 반영.
  URL 디코딩하지 말 것. INSERT ... ON CONFLICT DO NOTHING (request_id 고유).
- worker/main.py: 1초마다 수집 → 처리 건수를 "수집 N" 한 줄로 출력.
docker compose에 worker를 넣고 띄운 뒤, curl로 요청 몇 개를 보내 logs에 들어가는지 확인해줘.
worker를 재시작해서 중복이 안 생기는지도 확인해줘.
```

확인:
- `SELECT time, c_ip, cs_method, cs_uri_stem, cs_uri_query, sc_status, decoy FROM logs ORDER BY id DESC LIMIT 5;`
- `docker compose restart worker` 후 `SELECT count(*) FROM logs;`가 그대로

커밋: `feat: 뼈대 2단계 - 수집, 정규화`

---

## 3단계: 탐지 (Sigma 실행기 + 디코이 토큰)

```
3단계: worker/detect.py를 만들어줘.
- rules/sigma/*.yml을 읽는 Sigma 실행기. docs/SKELETON.md의 "Sigma 실행기 최소 요구"를 모두 지원.
  특히 theori 스캐너 룰의 condition "1 of selection* and not (A and B)"가 돌아가야 함.
- 대상: cursors('detect') 이후의 source='web' logs 줄.
- 걸리면 detections에 한 줄. kind/grade/title/detector는 룰 파일의 xetra: 블록, 없으면 CONTRACTS.md 4절 대응표.
  matched에 걸린 필드와 값. ON CONFLICT DO NOTHING.
- 디코이 룰에 걸리면 경로에서 토큰을 꺼내 logs.request_id로 찾아, IP가 다르면 linked_ip에 넣기.
- Sigma 실행기 단위 테스트(pytest)를 worker/tests/에 만들어줘: 스캐너 UA, 정상 UA, 디코이, expand, null.
main.py 순서를 수집 → 탐지로 바꾸고 "수집 N / 탐지 M"을 출력.
```

확인:
- `docker compose exec worker pytest -q` 통과
- `python tools/send_demo.py --no-check` 후
  `SELECT c_ip, detector, rule_id, kind, grade, linked_ip FROM detections ORDER BY id;`
  → 10.0.0.47 scanner_ua/weak, 10.0.0.20 decoy/strong, 10.0.0.21 decoy/strong + linked_ip 10.0.0.20

커밋: `feat: 뼈대 3단계 - Sigma 탐지, 디코이 토큰`

---

## 4단계: 판정

```
4단계: worker/judge.py를 만들어줘. docs/CONTRACTS.md 5절 그대로.
- cursors('judge') 이후의 detections를 id 순서로 읽기.
- 같은 c_ip(또는 그 IP가 linked_ips에 있는 사건)의 열린 사건에 넣고, 없으면 만들기. detections.incident_id 채우기.
- linked_ip가 있으면 그 IP의 열린 사건에 합치고 linked_ips에 추가.
- 행위자·진행 단계·심각도·점수 계산. 바뀌면 incident_history에 한 줄.
- high/critical 첫 진입이나 행위자·단계 상승이면 알림: DISCORD_WEBHOOK_URL이 비어 있으면 콘솔에 "[알림] ..." 출력,
  보낸 시각을 그 history 줄의 alerted_at에.
- INCIDENT_CLOSE_MINUTES 동안 근거가 없는 사건은 닫기 (기준 시각은 가장 최근 detection 시각, 재생 테스트를 위해).
- 판정 이유 문장 만들기.
- 판정 규칙 단위 테스트(pytest): decoy만 → ai_agent/recon/high, scanner_ua만 → automation/recon/low,
  think_act + 404_burst → ai_suspect, profile만 → observe.
main.py 순서를 수집 → 탐지 → 판정으로, "수집 N / 탐지 M / 사건 K" 출력.
```

확인:
- `docker compose exec worker pytest -q` 통과
- `docker compose down -v && docker compose up -d --build` 후 `python tools/send_demo.py --no-check`
- `SELECT id, c_ip, linked_ips, actor, stage, severity, reason FROM incidents;`
- `SELECT * FROM incident_history ORDER BY id;` 와 worker 로그의 `[알림]`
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
- PATCH /api/incidents/{id}: {"status","note"} (status는 CONTRACTS 값만 허용)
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

PR을 올리고 팀원 1명 리뷰 후 main에 합칩니다. 이후 살 붙이기는 GitHub Issue로 나눠서 진행합니다.
