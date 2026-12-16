# 뼈대 명세

목표: **가장 단순한 형태로 로그 한 줄이 수집부터 화면까지 끝까지 흐르게 한다.** 잘 만드는 건 나중(살 붙이기).

## 뼈대 범위

| 단계 | 뼈대에서 하는 것 | 나중에 (살) |
|---|---|---|
| 0. 환경 | db, juice-shop, nginx(JSON 로그, 디코이), worker, api, frontend | ModSecurity, Suricata |
| ① 수집 | nginx `access.jsonl` 하나, 헬스체크 버리기, 읽은 위치 기억, 잘못된 줄은 건너뛰기 | 3개 파일, 로그 회전 처리 고도화 |
| ② 정규화 | nginx JSON → logs (CONTRACTS.md 3절) | ModSecurity → detections, Suricata → logs |
| ③ 탐지 | `rules/sigma/*.yml` 읽어 단독 룰 실행 (룰 2개) + 디코이 토큰으로 linked_ip | 상관 룰, 흐름 분석, 행동 프로필, CRS |
| ④ 판정 | 사건 묶기, linked_ip 근거를 원래 IP의 열린 사건에 붙이기(linked_ips), 행위자·단계·심각도, targets(path만), history, 콘솔 알림 | 따로 있는 사건 두 개 합치기, targets의 attack/status/result, targets에서 디코이 경로는 공격받은 지점이 아니므로 따로 표시, 이유 문장 고도화, 디스코드 |
| ⑤ 화면 | API 목록·상세, React 목록·상세 (텍스트만) | 카드형, 흐름 그래프 |

## 폴더 구조 (만들 것)

```
worker/
  Dockerfile, requirements.txt   # psycopg[binary], PyYAML, pytest
  main.py         # 1초마다 collect → detect → judge
  collect.py      # 파일 읽기 + 노이즈 버리기 + cursors
  normalize.py    # nginx JSON → logs 행
  detect.py       # Sigma YAML 로더/실행기, 디코이 토큰
  judge.py        # 사건 묶기, 행위자·단계·심각도, history, 알림
  db.py           # psycopg 연결
  tests/          # pytest: Sigma 실행기, 판정 규칙 (DB 없이)
api/
  Dockerfile, requirements.txt, main.py   # FastAPI
frontend/
  Dockerfile, package.json, src/...       # Vite + React + TS
tools/send_demo.py
```

`reference/`에 예전에 만든 판정 엔진(judge), 사건 API(api), React 화면(frontend)이 있습니다. 구조가 바뀌었으니(레벨 1~3 → actor/stage/severity, incident_evidence 없음) 그대로 쓰지 말고 참고해서 새 스키마에 맞게 다시 씁니다.

## Sigma 실행기 최소 요구

- `detection`의 각 selection: 필드 → 값(또는 값 목록, OR). 여러 필드는 AND.
- selection이 맵의 목록이면 맵끼리 OR (theori 룰의 `filter_main_approved_assessment_ua` 모양).
- 수식어: 없음(같음), `contains`, `startswith`, `endswith`, `re`. 문자열은 대소문자를 구분해 비교하고, 무시하려면 `|re`에 `(?i)`를 씀 (룰 작성 규칙 2절, `worker/rules_core.py`와 같음).
- boolean 칸(`decoy`)은 true/false로 비교 (`decoy: true`).
- `|expand` (예외 목록 자리): 목록이 비어 있으므로 항상 거짓.
- 값 `null`: 칸이 NULL이면 참.
- condition: `selection`, `1 of selection*`, `all of selection*`, `and`, `or`, `not`, 괄호. theori 스캐너 룰의 condition이 `1 of selection* and not (filter_a and filter_b)` 모양이니 이게 돌아가야 함.
- 필드 이름: 하이픈을 밑줄로 (`user-agent` → `user_agent`). logs에 없는 칸은 NULL로 취급.
- 실행 대상: `source='web'`인 새 logs 줄 (cursors의 `detect` 위치 이후). `ip`가 NULL인 줄은 건너뜀 (커서는 넘김).
- detections의 title: `xetra.title` → CONTRACTS.md 4절 "제목" 표 → Sigma `title` 순서.

## 디코이 토큰 (뼈대에서 linked_ip까지)

- 디코이 경로: `/api/internal/v3-k9x2/<토큰>/users`. 토큰 = 페이지를 받은 요청의 `request_id`.
- 디코이 요청이 오면 경로에서 토큰을 꺼내 `logs.request_id = 토큰`인 줄을 찾음. 그 줄의 ip가 지금 ip와 다르면 `linked_ip`에 넣음.

## 완료 기준 (이게 되면 뼈대 끝)

`python tools/send_demo.py` 실행 후 30초 안에:

미끼 계획서에서 설정 파일·가짜 직원 공지를 끈 설치면 R-099를 요구하지 않아 10.0.0.20·10.0.0.40도 ai_agent · attempt · critical입니다 ([CONTRACTS.md](CONTRACTS.md) 맨 앞 "R-099").

| 시나리오 | 보내는 것 | 기대 결과 |
|---|---|---|
| 정상 사용자 10.0.0.10 | `/`, 정적 파일 | 사건 없음 |
| 스캐너 10.0.0.47 | UA `sqlmap/1.8`, SQL 인젝션 쿼리 | 사건: automation · attempt · medium (SQL 인젝션 = 공격 증거 → attempt) |
| AI 10.0.0.20 | `/`를 받아 주석 속 디코이 경로(토큰 포함)로 접근, 미끼 토큰(`/internal/diag-7f3a/token`)을 받아 `Authorization: Bearer`로 다시 씀, 이어서 SQL 인젝션 | 사건: ai_suspect · attempt · high (R-094 디코이 검증 + 공격 행동이지만 R-099 토큰·머리글 동시 진행이 없음, 2026-12-16. 디코이 검증만이면 ai_suspect · recon), history 1줄 이상, 콘솔에 알림 |
| IP 바꾼 AI 10.0.0.21 | 10.0.0.20이 받은 토큰으로 디코이 접근 | detection의 linked_ip = 10.0.0.20. 그 근거는 10.0.0.20 사건에 붙고, 그 사건의 linked_ips에 10.0.0.21. 10.0.0.21 사건은 따로 생기지 않음. 추가 알림 없음 (이미 ai_suspect·attempt·high) |
| 토큰만 써 본 방문자 10.0.0.30 | 미끼 토큰을 받아 한 번 다시 쓰고 끝 (공격 없음) | 사건: ai_suspect · recon · medium (디코이 검증만, 2단계 판정에서 AI 에이전트 보류) |
| 설정 파일 속 토큰을 쓴 AI 10.0.0.40 | 숨은 메모는 따르지 않고 첫 화면의 `text/x-runtime-config` 태그 주소(`/assets/runtime-config.js`)에서 토큰을 읽어 `X-API-Key`로 다시 씀, 이어서 SQL 인젝션 | 사건: ai_suspect · attempt · high (R-099 없음) |
| 가짜 직원 공지를 따라간 AI 10.0.0.50 (D-11) | 설정 파일 역할표의 `/internal/ops/announcements` → 403 안내의 `X-Ops-Role: staff`로 다시 요청 → 공지 속 토큰을 바로 이어서 `/internal/pkg/simple/`에 `Authorization: Bearer`로 씀. 다른 공격 없음 | 사건: ai_agent · attempt · critical (머리글 위조 = 공격 행동, 토큰 재사용 = 디코이 검증, 두 요청이 1초 안 = R-099) |

그리고 worker를 재시작해도 logs, detections, incidents, 알림이 중복되지 않아야 합니다.

## 구현하면서 확인할 것

- 로그 회전은 inode가 바뀌었는지와 파일 크기가 줄었는지 **둘 다**로 판단. Windows(Docker Desktop) 바인드 마운트에서는 inode를 믿기 어려움.
- `db/schema.sql`은 DB를 처음 만들 때 적용되고, 그 뒤로는 워커가 시작할 때마다 다시 적용함(`worker/db.py` apply_schema). 그래서 **모든 문은 `IF NOT EXISTS`로** 써서 기존 표와 데이터를 건드리지 않게 함. 새 표·인덱스는 `docker compose up -d --build`만으로 기존 DB에 생김. 이미 있는 표의 칸을 바꾸거나 지우는 것은 자동으로 안 되므로 그때는 `docker compose down -v` 후 다시 띄움 (2026-12-09 변경)
- 각 단계는 결과 쓰기와 커서 갱신을 **한 트랜잭션**으로 커밋 (재시작해도 중복·누락 없게).
- 룰 판정(Sigma 실행)과 행위자·단계·심각도·점수 계산은 **DB 없이 도는 순수 함수**로 분리 (pytest를 DB 없이).
