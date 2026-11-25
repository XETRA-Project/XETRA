# XETRA 약속 문서 (단계 사이의 약속)

이 문서가 기준입니다. 필드 이름, 탐지 결과 형식, 판정 값을 바꾸려면 이 문서를 먼저 고치고 팀에 알립니다.
DB 구조는 `db/schema.sql`이 기준입니다.

## 1. 전체 흐름

```
nginx/ModSecurity/Suricata 로그 파일
  → ① 수집 → ② 정규화 → logs (nginx·Suricata)        ModSecurity 판단 → detections (바로)
  → ③ 탐지 (logs 읽기) → detections
  → ④ 판정 (detections만 읽기) → incidents, incident_history, detections.incident_id
  → ⑤ API·화면 (읽기만), 디스코드 알림
```

- 각 단계는 서로 직접 주고받지 않고 DB에서 꺼내 씁니다. 처리 위치는 `cursors`에 남깁니다.
- 정규화는 탐지 전에 한 번만. 원본은 같은 줄의 `raw`에.
- 모든 요청을 logs에 남깁니다 (노이즈만 수집 단계에서 버림).

## 2. 수집 단계에서 버리는 것

| 로그 | 버리는 조건 |
|---|---|
| nginx | `user_agent == "healthcheck"`, `request_id`가 없는 예전 형식 줄 |
| ModSecurity | 127.0.0.1 요청의 920350 룰 |
| Suricata | `event_type`이 http, tls, alert가 아닌 줄 |

공격처럼 보이는 줄은 수집에서 거르지 않습니다. 판단은 전부 탐지에서.

## 3. 정규화 (nginx JSON → logs)

| logs 칸 | nginx 필드 | 규칙 |
|---|---|---|
| time | time_unix_s | 유닉스 초(소수점 밀리초) → timestamptz |
| source | - | `'web'` |
| c_ip | `.env`의 CLIENT_IP_FIELD | xff면 첫 번째 값. 비어 있으면 peer_ip |
| cs_method | method | |
| cs_uri_stem | path | URL 인코딩을 풀지 않음 |
| cs_uri_query | query | 빈 값이면 NULL |
| sc_status | status | |
| cs_user_agent | user_agent | 빈 값이면 NULL |
| cs_referer | referer | 빈 값이면 NULL |
| cs_host | host | |
| bytes | response_body_bytes | |
| req_time | duration_s | |
| decoy | decoy | 1이면 true |
| request_id | request_id | 중복 방지 키 (같으면 넣지 않음) |
| testbed | target | |
| run_id | run_id | 빈 값이면 NULL |
| raw | 원본 JSON 전체 | |

빈 값은 `""`, `"-"` 모두 NULL. 값 자체는 바꾸지 않고 이름과 형식만 바꿉니다.

Sigma 룰은 하이픈 이름(`cs-user-agent`)을 씁니다. 탐지 엔진은 하이픈을 밑줄로 바꿔 logs 칸(`cs_user_agent`)을 읽습니다. `c-ip` → `c_ip`도 같습니다.

## 4. 탐지 결과 (detections 한 줄)

| 칸 | 값 |
|---|---|
| log_id | 근거가 된 logs.id (상관 룰은 기준을 넘긴 마지막 요청) |
| incident_id | 탐지는 NULL. 판정이 채움 |
| c_ip, time | 그 요청의 IP와 시각 |
| detector | rule / decoy / modsec / suricata / flow / profile |
| rule_id | 룰 이름 (Sigma `name`, CRS 번호 등) |
| title | 화면에 보일 이름. 같은 흔적이면 엔진이 달라도 같은 제목 |
| grade | strong / medium / weak |
| kind | 아래 표 |
| matched | `{"field": "cs_user_agent", "value": "sqlmap/1.8"}` |
| linked_ip | 디코이 토큰으로 찾은 원래 IP (없으면 NULL) |
| window_start, window_end, observed, threshold | 상관 룰일 때만 |

중복 방지: `(rule_id, c_ip, log_id, window_start)`가 같으면 넣지 않음 (`ON CONFLICT DO NOTHING`).

### kind 목록과 종류

| 종류 | kind | grade |
|---|---|---|
| 결정적 증거 | decoy, tool_fingerprint | strong (norma UA만 medium) |
| AI 행동 증거 | think_act, retry, sequence | medium |
| 일반 증거 | scanner_ua | weak |
| 일반 증거 | path_burst, 404_burst, request_burst, repeat, empty_ua, ua_rotation | medium |
| 일반 증거 | web_attack (CRS 942/941/930/932/933 등, 웹 공격 룰) | medium |
| 일반 증거 | protocol (CRS 920xxx) | weak |
| 일반 증거 | profile | weak |
| 진행 단계 | success_suspected | medium |
| 연결 | same_tls_fp | weak |

theori 룰의 kind/grade 대응 (룰 파일에 `xetra:` 블록이 없을 때):
- `web_artex_*_user_agent`, `web_cyberstrikeai_user_agent`, `web_hexstrike_user_agent`, `web_pentagi_searcher_user_agent` → tool_fingerprint / strong (`web_artex_norma_webfetch_user_agent`만 medium)
- `web_generic_*` → scanner_ua / weak
- 상관 룰 → 위 표의 이름대로 / medium
- `web_aipt_*_base` → 단독으로 detections에 쓰지 않음 (상관 룰 입력용)

## 5. 판정

### 사건 묶기
- 같은 c_ip의 근거를 하나의 열린 사건으로. 사건을 찾을 때 `c_ip = IP` 또는 `IP = ANY(linked_ips)`인 열린 사건을 봄. 마지막 근거 후 `INCIDENT_CLOSE_MINUTES`(10분) 동안 근거가 없으면 닫음.
- 근거에 `linked_ip`가 있으면 그 IP의 열린 사건과 합침 (`linked_ips`에 기록, 합쳐진 근거의 incident_id 변경).
- 같은 내용(kind + title)은 엔진이 여러 개라도 한 번만 셈.

### 행위자 (위에서부터 먼저 맞는 것)
```
ai_agent   : 결정적 증거(decoy, tool_fingerprint)가 있음
ai_suspect : AI 행동 증거(think_act, retry, sequence)가 있고 다른 근거가 1개 이상 더 있음
automation : 그 밖에 일반 증거가 있음
observe    : profile 근거 하나뿐 (목록에 올리지 않음)
```
디코이 근거라도 요청 간격이 사람 속도면(직전 요청과 평균 5초 이상) ai_suspect로 둠. (뼈대에서는 생략 가능)

### 진행 단계 (가장 높은 것)
```
success_suspected : success_suspected 근거 있음
attempt           : web_attack 근거 있음
recon             : 그 밖
```

### 심각도 = 행위자 × 진행 단계
| | recon | attempt | success_suspected |
|---|---|---|---|
| ai_agent | high | critical | critical |
| ai_suspect | medium | high | critical |
| automation | low | medium | high |
| observe | info | info | info |

### 점수 (같은 심각도 안 정렬용)
서로 다른 (kind + title)마다 strong 50, medium 20, weak 5. 엔진(detector)이 2종 이상이면 +10. 최대 100.

### 기록과 알림
- 행위자·단계·심각도 중 하나라도 바뀌면 `incident_history`에 한 줄.
- severity가 high·critical에 처음 들어가거나, 행위자·단계가 올라갈 때 알림. 보낸 시각을 그 history 줄의 `alerted_at`에.
- 뼈대에서는 알림을 콘솔 출력으로 대신해도 됨 (`DISCORD_WEBHOOK_URL`이 비어 있으면).

### 판정 이유 문장
`"{행위자 이름} 판정: {가장 강한 근거 1~2개}. {흐름 요약}. {진행 단계 설명}."`

## 6. 화면 표시 이름

| 값 | 표시 |
|---|---|
| ai_agent / ai_suspect / automation | AI 에이전트 / AI 의심 / 자동화 도구 |
| recon / attempt / success_suspected | 탐색 / 공격 시도 / 성공 의심 |
| critical / high / medium / low | 긴급 / 높음 / 보통 / 낮음 |

목록 한 줄: `[심각도] 행위자 · 진행 단계 | 대상 | 핵심 근거 1~2개 | IP · 상대 시간`

## 7. 보안 규칙
- 로그 값(경로, 쿼리, UA)은 공격 문자열이 그대로 들어 있습니다. 화면에는 반드시 텍스트로만 출력 (React `dangerouslySetInnerHTML` 금지).
- SQL은 항상 파라미터 바인딩. 로그 값을 SQL 문자열에 이어 붙이지 않음.
- 실제 로그 파일, `.env`는 git에 올리지 않음.
