# 대시보드 (상황판) 명세

웹 서비스 보안 담당자가 실시간으로 쓰는 화면입니다. 시연용이 아니라 실제 운영용이며, 시연 때는 목업 데이터로 보는 모드를 따로 둡니다.
뼈대 때 만든 `frontend/` 화면(사건 목록·상세)은 시험용이었습니다. 이 문서대로 새로 만들고, 쓸 만한 부분(표시 이름, 텍스트로만 출력하는 처리)만 가져옵니다.

정해진 날: 2026-12-03. 화면 구성은 로컬 시안 `design-examples/g.html`(저장소에 올리지 않음)을 따릅니다.

## 1. 화면 구성 (위에서부터)

| 순서 | 영역 | 내용 |
|---|---|---|
| 왼쪽 | 메뉴 | 상황판 · 사건 · 탐지 룰 · 설정. 아래에 처리 상태(수집·탐지·판정)와 화면 전환(시스템 / 라이트 / 다크) |
| 1 | 보안 상황 요약 | 제목 옆에 전체 상태 표시("즉시 대응 필요" 등). 큰 숫자 네 개: 열린 AI 사건, 긴급·높음, 자동화 도구, 확인 안 한 사건. 오른쪽 위에 실시간 표시, 기간(15분·1시간·24시간·7일), 갱신 멈춤 |
| 2 | 근거 추이 | 선 그래프 하나에 두 선. AI 근거(오른쪽 눈금)와 자동화 근거(왼쪽 눈금). 아래에 "표로 보기" |
| 3 | 사건 스토리라인 + 열린 사건 | 오른쪽 목록에서 고른 사건의 흐름을 왼쪽에 단계로 보여줌. 스토리라인에는 "사건 열기" 단추만 둠 |
| 4 | 아래 세 칸 | 행위자 × 진행 단계, 많이 걸린 근거(AI 신호 / 일반 신호), 판정 변화(최근 5건) |

"AI 사건 N건이 열려 있습니다" 같은 요약 문장은 넣지 않습니다.

### 요약 숫자

| 카드 | 값 | 아래 줄 | 추세선·직전 대비 |
|---|---|---|---|
| 열린 AI 사건 | 열린 사건 중 actor가 ai_agent·ai_suspect | AI 에이전트 N · AI 의심 N | 있음 |
| 긴급 · 높음 | 열린 사건 중 severity가 critical·high | 긴급 N · 높음 N | 있음 |
| 자동화 도구 | 열린 사건 중 actor가 automation | 보통 N · 낮음 N | 있음 |
| 확인 안 한 사건 | 열린 사건 중 status가 new (observe 제외) | 상태가 신규인 사건 | 없음 (숫자만) |

- "확인 안 한 사건"은 상태를 바꾼 기록이 DB에 없어서 추세를 계산할 수 없습니다. 상태 변경 기록은 사건 페이지 작업 때 정합니다(5절).
- 추세선은 기간을 칸으로 나눠 각 칸 끝 시각에 열려 있던 사건 수입니다. actor·severity는 **지금 값**으로 셉니다(그 시각의 값이 아님).
- "열린 사건"은 DB의 `closed = false`입니다. 판정은 **새 근거가 들어올 때** 10분 넘게 조용한 사건을 닫습니다(CONTRACTS.md 5절, 기준 시각이 가장 최근 근거 시각). 그래서 트래픽이 없으면 오래된 사건이 계속 열린 것으로 보일 수 있습니다. 운영에서는 요청이 계속 들어오므로 문제가 작지만, 판정 쪽에서 정할 일입니다.
- 전체 상태 표시: 열린 사건 중 가장 높은 severity가 critical·high이면 "즉시 대응 필요", medium이면 "주의", 그 밖은 "이상 없음".

### 근거 추이

- 칸마다 detections 수를 셉니다. 두 선은 **그 근거가 붙은 사건의 판정**으로 나눕니다: AI 근거 = 사건 actor가 ai_agent·ai_suspect, 자동화 근거 = actor가 automation. observe 사건과 아직 판정 전(incident_id가 NULL)인 근거는 넣지 않습니다.
- 판정이 나중에 바뀌면 지난 칸의 선도 바뀝니다.
- 칸 크기: 15분 → 30초, 1시간 → 2분, 24시간 → 1시간, 7일 → 6시간. 칸 경계는 정각에 맞추고, 마지막 칸이 지금을 포함합니다.
- 그래프 위에 AI 사건이 시작된 시각을 세로 점선으로 표시합니다(기간 안에 생긴 high 이상 AI 사건).

### 열린 사건 목록

- 열린 사건 전부를 우선순위 순(심각도 → 점수 → 마지막 활동)으로 보여주고, 카드 안에서 스크롤합니다. observe는 넣지 않습니다.
- 한 줄: 심각도 · 행위자 · 진행 단계 · 출처 IP · 핵심 근거 1~2개 · 상태 · 마지막 활동.
- 누르면 그 사건이 선택되고 왼쪽 스토리라인이 바뀝니다. 처음에는 1등 사건이 선택됩니다. 위아래 화살표로도 고를 수 있습니다.
- 선택된 줄은 강조하고, 스크롤해도 목록의 위나 아래 가장자리에 붙어 보입니다(`position: sticky; top: 0; bottom: 0`).
- 스크롤 그림자는 넣지 않습니다. 스크롤 바는 가는 둥근 막대로 꾸밉니다.

### 사건 스토리라인

- 그 사건의 근거를 같은 종류(kind + title)끼리 묶어 처음 걸린 시각 순으로 놓고, 판정 변화(incident_history)를 끼워 넣습니다.
- 칸이 좁아지지 않게 근거 묶음은 최대 5개(등급이 높고 횟수가 많은 묶음 우선), 판정 변화는 최근 2개, 모두 7칸까지만 보여주고 시각 순으로 놓습니다.
- 각 단계에 보이는 것: 시각, 점, 한 줄 설명. 세부 값(경로, IP 등)은 **툴팁**으로: 단계에 마우스를 대거나 Tab·터치로 고르면 나오고, 꼬리는 점을 가리키며 카드 밖으로 나가지 않습니다.
- "첫 화면 HTML 받음", "미끼 토큰 받아감" 같은 재료 룰(informational)은 DB에 남지 않으므로 스토리라인에도 나오지 않습니다.
- 상태·메모 고치기는 대시보드에 두지 않습니다. "사건 열기"로 사건 페이지에 가서 고칩니다(5절).

## 2. 화면 공통

- **색**: 초록으로 시작합니다(시안의 네 가지 중 초록). 색은 CSS 변수로만 써서 나중에 바꿀 수 있게 합니다.
- **화면 밝기**: 시스템 / 라이트 / 다크. 기본은 시스템 설정. 고른 값은 브라우저에 저장합니다. 왼쪽 메뉴는 라이트에서도 어둡게, 나머지 카드는 밝기를 따릅니다.
- **글꼴**: Urbanist(영문·숫자), Pretendard(한글), DM Mono(IP·경로·시각). 외부 CDN이 아니라 번들에 넣습니다.
- **라이브러리**: 추가하지 않습니다. 그래프와 아이콘은 SVG로 직접 그립니다(`CLAUDE.md`의 "UI 라이브러리 없이" 유지).
- **보안**: 로그 값(경로, UA, matched 값 등)은 공격 문자열이 그대로 들어 있으므로 JSX 텍스트로만 출력합니다. `dangerouslySetInnerHTML` 금지, 툴팁도 같음.
- **갱신**: 5초마다 `/api/dashboard`와 열린 사건 목록을 다시 부릅니다. "갱신 멈춤"을 누르면 멈춥니다. 선택된 사건은 갱신해도 유지합니다.
- **접근성**: 심각도는 색 + 모양 + 글자, 그래프마다 표 대체물, 키보드로 모든 조작 가능, 글자 대비 4.5:1 이상.
- **좁은 화면**: 375px까지 가로로 넘치지 않게. 왼쪽 메뉴는 위 막대로, 스토리라인 단계는 세로로 바뀝니다.

## 3. API

모두 읽기 전용입니다. DB 구조는 바꾸지 않습니다.

### `GET /api/dashboard?range=1h`

`range`: `15m` · `1h`(기본) · `24h` · `7d`. 기준 시각은 DB의 `now()`입니다.

```json
{
  "generated_at": "2026-12-03T15:42:08+09:00",
  "range": "1h",
  "bucket_seconds": 120,
  "overall": "critical",
  "summary": {
    "ai_open":    {"value": 4,  "ai_agent": 2, "ai_suspect": 2, "prev": 2,  "trend": [0, 1, 2]},
    "urgent":     {"value": 3,  "critical": 1, "high": 2,       "prev": 2,  "trend": [0, 1, 2]},
    "automation": {"value": 17, "high": 0, "medium": 5, "low": 12, "prev": 20, "trend": [9, 12]},
    "unreviewed": {"value": 6}
  },
  "matrix": [{"actor": "ai_agent", "stage": "recon", "count": 1}],
  "observe": 9,
  "timeline": [{"t": "2026-12-03T14:42:00+09:00", "ai": 0, "automation": 12}],
  "marks": [{"t": "2026-12-03T15:21:04+09:00", "incident_id": 1042, "severity": "high"}],
  "top_evidence": {
    "ai":      [{"title": "API 경로 대량 탐색", "signal": "AI 증거", "count": 17}],
    "general": [{"title": "SQL 주입 문자열", "signal": "공격 증거", "count": 412}]
  },
  "changes": [{"id": 31, "incident_id": 1042, "ip": "203.0.113.47", "time": "…",
               "prev_actor": "ai_agent", "prev_stage": "recon", "prev_severity": "high",
               "actor": "ai_agent", "stage": "attempt", "severity": "critical", "alerted_at": "…"}],
  "pipeline": {"now": "…", "last_log_at": "…", "pending_detect": 0, "pending_judge": 0, "open_incidents": 30}
}
```

- `prev`: 기간 시작 시각의 값. 화면의 "직전 대비"는 `value - prev`.
- `trend`: 칸마다 그 칸 끝 시각에 열려 있던 사건 수(1절 요약 숫자 설명 참고).
- `top_evidence`: 기간 안의 detections를 제목별로 셈, 많은 순 4개씩. `ai`는 kind가 decoy·tool_fingerprint·think_act·retry·sequence인 것(판정에서 AI 근거로 쓰는 kind), 나머지는 `general`. 꼬리표가 AI 증거여도 level이 low이면 kind가 profile이라 `general`입니다.
- `changes`: incident_history 최근 5줄(기간과 상관없이).
- `pipeline`: 마지막으로 들어온 로그 시각, 탐지·판정이 아직 처리하지 않은 줄 수. 0이 아니고 늘어나면 처리가 밀리는 것입니다.

### `GET /api/incidents/{id}/storyline?limit=5`

```json
{
  "incident_id": 1042,
  "steps": [
    {"type": "evidence", "time": "…", "last_time": "…", "count": 2, "kind": "decoy", "title": "미끼 문장의 경로로 들어옴",
     "grade": "strong", "signal": "AI 확정", "detector": "decoy",
     "detail": {"field": "path", "value": "/internal/diag-7f3a/status"}, "linked_ip": null},
    {"type": "verdict", "time": "…", "actor": "ai_agent", "stage": "attempt", "severity": "critical"}
  ]
}
```

- `evidence` 단계의 `detail`: 그 묶음의 첫 근거가 가리키는 로그 줄의 경로(없으면 matched 값).
- `limit`: 근거 묶음 수(기본 5). `verdict` 단계: incident_history에서 사건 시작이나 행위자·진행 단계가 바뀐 줄, 최근 2개까지.

### `GET /api/pipeline`

왼쪽 메뉴의 처리 상태와 "사건" 옆 숫자용. 5초마다 부릅니다.

```json
{"now": "…", "last_log_at": "…", "pending_detect": 0, "pending_judge": 0, "open_incidents": 30}
```

`/api/dashboard`의 `pipeline`도 같은 값입니다.

### 기존 API에 더하는 것

- `GET /api/incidents`: 각 항목에 `hits`(그 사건의 근거 수)를 더합니다. 열린 사건 목록은 `?open=true&limit=200`으로 부릅니다.

## 4. 만드는 순서

1. 문서(이 파일) → 2. API(`/api/dashboard`, 스토리라인, `hits`) → 3. 화면 바탕(색 변수, 화면 전환, 글꼴, 왼쪽 메뉴, 화면 이동) → 4. 상황판 위젯 → 5. 갱신·기간·빈 화면·오류 화면 → 6. 시연용 목업 모드 → 7. 확인(`send_demo.py` 전부 통과, 타입 검사, 빌드, 좁은 화면) 후 `test`로 PR.

## 5. 나중에 (사건 페이지)

- 사건 페이지에서 상태(신규·조사 중·해결됨·오탐)와 메모를 고치고 DB에 저장합니다. 저장 API(`PATCH /api/incidents/{id}`)는 이미 있습니다.
- 사건 페이지의 요약은 대시보드보다 자세히 보여줍니다(근거 전부, 근거 로그 원본, 판정 변화 전체 등).
- 상태를 바꾼 기록을 남길지(별도 표 `incident_status_history` 제안)와, 그것으로 "확인 안 한 사건" 추세를 그릴지는 그때 정합니다. 이 기록은 알림이 읽는 `incident_history`와 섞지 않습니다.

## 6. 보류·범위 밖

- 로그인(접근 제한): 보류. 운영 때는 AWS에서 접속 IP를 제한하는 것을 전제로 합니다.
- 로고: 팀에서 정하는 중. 정해질 때까지 임시 표식을 씁니다.
- worker 수정(흐름 지표를 판정에 반영), ModSecurity·Suricata, `run_id`·`testbed` 구분, 설치 파일.
