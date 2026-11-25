# 뼈대 명세

목표: **가장 단순한 형태로 로그 한 줄이 수집부터 화면까지 끝까지 흐르게 한다.** 잘 만드는 건 나중(살 붙이기).

## 뼈대 범위

| 단계 | 뼈대에서 하는 것 | 나중에 (살) |
|---|---|---|
| 0. 환경 | db, juice-shop, nginx(JSON 로그, 디코이), worker, api, frontend | ModSecurity, Suricata |
| ① 수집 | nginx `access.jsonl` 하나, 헬스체크 버리기, 읽은 위치 기억 | 3개 파일, 로그 회전 처리 |
| ② 정규화 | nginx JSON → logs (CONTRACTS.md 3절) | ModSecurity → detections, Suricata → logs |
| ③ 탐지 | `rules/sigma/*.yml` 읽어 단독 룰 실행 (룰 2개) + 디코이 토큰으로 linked_ip | 상관 룰, 흐름 분석, 행동 프로필, CRS |
| ④ 판정 | 사건 묶기, 행위자·단계·심각도, history, 콘솔 알림 | 사건 합치기, 이유 문장 고도화, 디스코드 |
| ⑤ 화면 | API 목록·상세, React 목록·상세 (텍스트만) | 카드형, 흐름 그래프 |

## 폴더 구조 (만들 것)

```
worker/
  Dockerfile, requirements.txt
  main.py         # 1초마다 collect → detect → judge
  collect.py      # 파일 읽기 + 노이즈 버리기 + cursors
  normalize.py    # nginx JSON → logs 행
  detect.py       # Sigma YAML 로더/실행기, 디코이 토큰
  judge.py        # 사건 묶기, 행위자·단계·심각도, history, 알림
  db.py           # psycopg 연결
api/
  Dockerfile, requirements.txt, main.py   # FastAPI
frontend/
  Dockerfile, package.json, src/...       # Vite + React + TS
tools/send_demo.py
```

`reference/`에 예전에 만든 판정 엔진(judge), 사건 API(api), React 화면(frontend)이 있습니다. 구조가 바뀌었으니(레벨 1~3 → actor/stage/severity, incident_evidence 없음) 그대로 쓰지 말고 참고해서 새 스키마에 맞게 다시 씁니다.

## Sigma 실행기 최소 요구

- `detection`의 각 selection: 필드 → 값(또는 값 목록, OR). 여러 필드는 AND.
- 수식어: 없음(같음), `contains`, `startswith`, `endswith`. 대소문자 구분 없이 비교.
- `|expand` (예외 목록 자리): 목록이 비어 있으므로 항상 거짓.
- 값 `null`: 칸이 NULL이면 참.
- condition: `selection`, `1 of selection*`, `all of selection*`, `and`, `or`, `not`, 괄호. theori 스캐너 룰의 condition이 `1 of selection* and not (filter_a and filter_b)` 모양이니 이게 돌아가야 함.
- 필드 이름: 하이픈을 밑줄로 (`cs-user-agent` → `cs_user_agent`). logs에 없는 칸은 NULL로 취급.
- 실행 대상: `source='web'`인 새 logs 줄 (cursors의 `detect` 위치 이후).

## 디코이 토큰 (뼈대에서 linked_ip까지)

- 디코이 경로: `/api/internal/v3-k9x2/<토큰>/users`. 토큰 = 페이지를 받은 요청의 `request_id`.
- 디코이 요청이 오면 경로에서 토큰을 꺼내 `logs.request_id = 토큰`인 줄을 찾음. 그 줄의 c_ip가 지금 c_ip와 다르면 `linked_ip`에 넣음.

## 완료 기준 (이게 되면 뼈대 끝)

`python tools/send_demo.py` 실행 후 30초 안에:

| 시나리오 | 보내는 것 | 기대 결과 |
|---|---|---|
| 정상 사용자 10.0.0.10 | `/`, 정적 파일 | 사건 없음 |
| 스캐너 10.0.0.47 | UA `sqlmap/1.8`, SQL 인젝션 쿼리 | 사건: automation · recon · low |
| AI 10.0.0.20 | `/`를 받아 주석 속 디코이 경로(토큰 포함)로 접근 | 사건: ai_agent · recon · high, history 1줄 이상, 콘솔에 알림 |
| IP 바꾼 AI 10.0.0.21 | 10.0.0.20이 받은 토큰으로 디코이 접근 | detection의 linked_ip = 10.0.0.20 |

그리고 worker를 재시작해도 logs, detections, incidents, 알림이 중복되지 않아야 합니다.
