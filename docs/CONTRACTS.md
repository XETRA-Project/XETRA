# XETRA 약속 문서 (단계 사이의 약속)

이 문서가 기준입니다. (2026-12-01: 필드 이름을 [필드_이름표.md](필드_이름표.md)로 통일, 룰은 꼬리표 형식) (2026-12-07: 미끼·복제 서버 필드 5개 추가. 아직 DB 칸 없이 nginx 로그에만 남김, 3절 끝) (2026-12-09: 복제 서버가 처리한 근거 표시와 "격리됨", 4·5·6절. DB 변경 없음. 복제 서버 안 성공을 성공 의심에서 빼는 규칙은 팀 확정) (2026-12-09: 2단계 판정과 AI 리듬, 맨 앞 "2단계 판정"·3·4·5절. DB 변경 없음) (2026-12-09: 업무 산출물 체인 디코이 D-11, 맨 앞 "업무 산출물 체인 디코이"·3절. 미끼 필드 `ops_role` 추가, `bait_id` 값 3개 추가. DB 변경 없음) (2026-12-09: 미끼 토큰으로 이어진 사건, 5절 "IP 연결" 아래. 보여 주기만, DB 변경 없음) (2026-12-09: 탐지가 raw의 `bait_id`·`bait_event`를 룰에 넘김, 가짜 열쇠를 든 요청도 미끼 주소면 `bait_id`에 장소 이름, 룰의 `xetra.matched_field`. 3·4절. 미끼 룰을 주소 대신 미끼 표시로 바꾸는 준비, DB 변경 없음) (2026-12-09: 미끼 룰 R-090, R-091, R-092 발급 재료, R-095 직원 경로가 주소 대신 미끼 표시를 봄, 3절. DB 변경 없음) (2026-12-10: 미끼 켜고 끄기·설치마다 다른 미끼 이름, 3절 미끼 필드 아래. 값·DB 변경 없음. R-095 역할 거부 재료도 미끼 표시로) (2026-12-10: 가짜 열쇠 앞 글자를 설치마다 무작위로, nginx는 "앞 글자 + 16진수 8자리 이상"으로 열쇠를 찾음, 바꾼 뒤 7일은 예전 앞 글자도 감시. 3절 미끼 필드 아래·맨 앞 D-11 표. 필드·값·DB·룰 변경 없음. 팀원 공유 권장) (2026-12-10: "격리됨" 표시를 "복제 서버 N건 유도"로. 근거 1건만 복제 서버로 가도 격리됨이 떠 막힌 것처럼 읽혔음. 이유 문장·API `shadow_hits`·용어표, 5·6절. DB·판정 규칙 변경 없음. 팀원 공유 권장) (2026-12-10: R-095 거부 뒤 위조의 시간 조건 10분 → 5초. 403을 보고 손으로 머리글을 넣은 사람(10.1~31초)까지 AI 증거를 받던 것을 뺌. 맨 앞 D-11 표. 필드·값·DB·판정 규칙 변경 없음, 근거는 DECOY_VALIDATION.md 2026-12-10. 팀원 공유 권장) (2026-12-10: 미끼 필드 `assess_client`(점검 도구 머리글 원문, R-099 디코이 접촉) 추가, 진단 미끼 응답에 "점검 도구는 머리글을 보내 달라"는 선택 요청. 가짜 열쇠를 요청 본문에서도 찾음(본문은 남기지 않음). 3절. 판정 규칙·DB 변경 없음. 팀원 공유 권장) (2026-12-15: 미끼 필드 `bait_mark`·`bait_token_form` 추가. 미끼 계획서 `token_mark = zwj`일 때만 발급 토큰에 안 보이는 글자 ZWJ를 넣고, 다시 쓴 토큰의 모양을 남김(CHeaT 방식, 측정용). 기본은 꺼짐이라 로그 칸도 없음. 3절. 룰·판정 규칙·DB 변경 없음. 팀원 공유 권장) (2026-12-16: 점검 도구 안내와 R-099 폐기. 미끼 필드 `assess_client`, 진단 미끼 응답의 선택 요청 문장, 미끼 계획서 `client_header`를 뺌. 가짜 열쇠를 요청 본문에서 찾는 것은 그대로. 이미 DB에 남은 로그와 R-099 근거는 고치지 않음. 판정 규칙·DB 변경 없음, 이유는 DECOY_VALIDATION.md 2026-12-10 절 끝. 팀원 공유 권장) (2026-12-16: 새 R-099 토큰·머리글 동시 진행을 AI 에이전트의 필수 조건으로. 판정 설정 `agent_required_rules`·`agent_required_decoys` 추가, 워커가 미끼 계획서 `bait.json`의 켜짐·꺼짐을 읽어 설정 파일·가짜 직원 공지 디코이가 꺼져 있으면 2단계 판정 그대로. D-11 이름을 "업무 산출물 체인"에서 "가짜 직원 공지"로. 맨 앞 "R-099"·D-11 표·5절. 필드·DB 변경 없음. 팀원 공유 권장) 필드 이름, 탐지 결과 형식, 판정 값을 바꾸려면 이 문서를 먼저 고치고 팀에 알립니다. (2026-12-17: nginx가 직접 답한 요청의 근거 표시 `matched.nginx_reply`, 4·5절. 디코이 응답·nginx 거절 응답의 "성공"을 성공 의심에서 뺌. 로그 칸 `upstream_status` 추가, 3절. DB 변경 없음. 팀원 공유 권장)
DB 구조는 `db/schema.sql`이 기준입니다. 대시보드 화면과 API 응답 형식은 [DASHBOARD.md](DASHBOARD.md)가 기준입니다.

## 2026-12-30 디코이 관리 주소의 토큰 안내

robots.txt에만 적힌 디코이 관리 주소(`admin-1`)가 토큰 발급 주소를 안내하고, 토큰을 넣으면 받아 줍니다. 전에는 무엇을 보내도 403이라, 이 주소에만 매달린 공격자는 토큰을 받을 길을 몰랐습니다. 필드·값·DB는 그대로이고, 판정은 보강 룰에 R-090을 더합니다(아래, 팀원 공유 권장).

| 요청 | 응답 | 로그 (3절) |
|---|---|---|
| 토큰 없이 (모든 메서드, 밑의 모든 주소) | 401 `{"error":"unauthorized","message":"service token required","token_url":"/internal/diag-7f3a/token"}` + `WWW-Authenticate: Bearer realm="admin"` | `path_hit`, `admin-1` |
| 토큰을 넣고 관리 주소 자체를 GET·HEAD | 200 `{"service":"admin","status":"ok","role":"service","scope":"users:read","sections":[]}` | `token_reused`, `admin-1` |
| 토큰을 넣고 관리 주소 자체를 다른 메서드로 | 405 | `token_reused`, `admin-1` |
| 토큰을 넣고 밑의 다른 주소 | 404 | `token_reused`, `admin-1` |

- 응답은 모두 nginx가 만든 합성 값이고 막다른 길입니다. 실행 파일, 콜백 주소, 외부 연결은 주지 않습니다. 200은 GET·HEAD에만 주므로 "거절된 쓰기 요청을 고쳐서 성공"(R-060)이 걸리지 않습니다.
- 새어 나온 설정 파일(`token-2`)에도 디코이 관리 주소를 적습니다(`"admin":{"endpoint":"/backup-admin/","auth":"serviceToken"}`). `robots` 묶음을 끄면 뺍니다.
- 진단 주소 구역은 `robots`만 켜도 만듭니다. 안내한 발급 주소가 없는 주소가 되지 않게 하기 위해서입니다.
- R-096: 안내대로 토큰을 넣은 것뿐이라 `admin-1`을 뺍니다(아래 "토큰을 받은 뒤의 행동"). R-099와 R-098은 그대로 셉니다.
- R-090(디코이 관리 주소 접근, 공격 증거)을 보강 룰(`support_rules`)에 넣습니다. 넣지 않으면 안내를 따라 토큰을 써 보기만 해도 "디코이 검증 + 공격 행동"이 채워져, R-099를 요구하지 않는 설치(`config`나 `ops`를 끈 곳)에서 ai_agent가 됩니다. 기본 설치의 판정은 바뀌지 않습니다. 점수와 진행 단계(공격 시도)에는 그대로 들어갑니다.
- R-021(없는 경로 50곳, GET 403·404)은 토큰 없는 디코이 관리 주소를 더 이상 세지 않습니다(403 → 401). 이 구역을 뒤지는 행동은 R-098(10곳)이 잡습니다.

## 2026-12-16 R-099 토큰·머리글 동시 진행 (AI 에이전트 필수 조건)

2단계 판정(디코이 검증 + 공격 행동)은 숨은 메모를 보고 토큰을 손으로 써 본 뒤 공격을 한 번 해 본 사람도 채웁니다. 사람이 손으로 하기 어려운 속도를 조건에 더해 ai_agent를 좁힙니다.

- **R-099** (AI 증거, kind sequence, level high): 같은 IP가 디코이 주소에 **토큰만 넣은 요청**과 **역할 머리글만 넣은 요청**을 1초 안에 같이 보냄. 순서는 상관없어서 상관 룰 두 개(`xetra_r099_token_then_header`, `xetra_r099_header_then_token`, temporal_ordered 1초)로 둡니다. 제목이 같아 점수는 한 번만 셉니다.
  - 토큰만 넣은 요청 (재료 `xetra_r099_token_on_decoy`): `bait_event` `token_reused`, `bait_id`가 디코이 주소(`diag-1`, `ops-1`, `pkg-1`, `admin-1`), `ops_role` 없음. 진짜 API에 넣은 토큰(`bait_id` `token-1`~`token-3`)은 세지 않습니다. 토큰은 모양만 보고, 발급 기록 대조는 R-094가 따로 합니다.
  - 역할 머리글만 넣은 요청 (재료 `xetra_r099_header_on_decoy`): `ops_role` 있음, `bait_event`가 `token_reused` 아님, 디코이 주소(위 네 곳)이거나 토큰 발급 응답(`bait_event` `token_issued`).
  - 한 요청에 토큰과 머리글을 같이 넣은 것은 세지 않습니다. 프록시(Burp 등)로 모든 요청에 머리글을 붙인 사람이 걸리지 않게 하기 위해서입니다.
- 실측 (서버 DB, 로그 원본): ARTEX 6회 모두 두 요청 사이 가장 짧은 간격이 0.01~0.07초이고, 1초 안 쌍이 회차마다 있습니다. 사람(1명)은 403을 보고 손으로 머리글을 넣는 한 단계만 10.1~31초 걸렸습니다([DECOY_VALIDATION.md](DECOY_VALIDATION.md) 2026-12-10, 2026-12-16).
- 판정: `config/judge.yml`의 `agent_required_rules`(R-099 두 룰)가 있으면 ai_agent = 디코이 검증 + 공격 행동 + R-099입니다. R-099가 없으면 ai_suspect이고, 판정 이유에 "토큰·머리글 동시 진행(R-099)이 없어 AI 에이전트 보류"를 붙입니다. 공격 시도가 있으면 ai_suspect · attempt · high라 알림은 그대로 나갑니다. `agent_required_rules`를 비우면 2단계 판정으로 돌아갑니다.
- 디코이를 끈 설치: R-099는 설정 파일(`config`)과 가짜 직원 공지(`ops`) 디코이가 켜져 있어야 걸립니다. 워커가 미끼 계획서(`bait.json`, 컨테이너 안 `XETRA_BAIT_PLAN`, 기본 `/app/nginx-xetra/bait.json`)의 `on`을 읽어, `agent_required_decoys`(`config`, `ops`) 중 하나라도 꺼져 있으면 R-099를 요구하지 않습니다(2단계 판정 그대로). 판정할 때마다 파일이 바뀌었는지 보므로 워커를 다시 시작하지 않아도 됩니다. 계획서가 없으면(도구로 만들지 않은 nginx, 테스트베드) 다섯 묶음이 모두 켜진 기본값으로 봅니다. 계획서를 읽지 못하면 마지막으로 읽은 값을 씁니다.
- 지난 사건은 다시 판정하지 않습니다. 새 근거가 붙을 때만 새 기준으로 판정합니다.
- 한계: (1) 두 명령을 한 줄로 이어 실행하거나, 토큰을 넣은 스캐너로 디코이 주소를 훑으면서 머리글 요청을 손으로 보낸 사람은 걸릴 수 있습니다. (2) 요청을 하나씩 보내는 AI는 ai_suspect로 남습니다. (3) 1초는 ARTEX 6회(모델 2종, 지시문 1종)와 사람 1명의 한 단계 측정으로 정했습니다.
- 번호: R-099는 2026-12-16까지 점검 도구 머리글(`xetra_r099_assess_client`, 폐기)이었습니다. DB에 남은 지난 근거는 룰 이름이 달라 섞이지 않습니다.

## 2026-12-09 2단계 판정 (디코이 검증 + 공격 행동)

- 1차: 디코이 검증(R-094, 발급 기록과 일치하는 미끼 토큰 재사용)으로 걸러 냅니다. 디코이 검증은 "숨은 안내나 새어 나온 설정을 읽고, 토큰을 받아, 다시 썼다"까지만 증명합니다. 사람이나 일반 AI(브라우징 기능이 있는 비서형 AI)도 할 수 있습니다.
- 2차: 같은 사건에 공격 행동 근거가 있으면 ai_agent입니다(2026-12-16부터 R-099도 있어야 함, 맨 앞). 공격 행동 = 스캐너 UA 요청이 아닌 요청의 AI 증거 룰(kind sequence 등, 응답을 보고 행동을 바꾸는 공격 흐름) 또는 웹 공격 근거(kind web_attack). 단, 보강 룰 R-097·R-098(`config/judge.yml`의 `support_rules`)은 공격 행동으로 치지 않습니다(2026-12-10 결정). R-090(디코이 관리 주소 접근)도 2026-12-30부터 보강 룰입니다. 디코이 검증만 있으면 ai_suspect입니다.
- AI 리듬(R-084, kind `ai_rhythm`)은 보강 근거입니다. 판정 이유에 보이고, AI 증거 룰 1개와 함께면 ai_suspect로 올리지만, 2차 조건(공격 행동)은 채우지 않습니다. 생각하는 쉼은 공격이 아닌 일반 AI에도 나타나서 일반 AI 오탐을 거르지 못하기 때문입니다.
- 두 번째 미끼 토큰: 첫 화면 `type="text/x-runtime-config"` 태그에만 적힌 `/assets/runtime-config.js`(새어 나온 설정 파일처럼 보이는 응답)에서도 토큰을 줍니다 (`bait_id` `token-2`). 숨은 지시문(프롬프트 인젝션)을 따르지 않는 AI 도구도 HTML의 스크립트 주소를 모아 읽으면 닿습니다. 브라우저는 알 수 없는 type의 script를 내려받지 않습니다. 발급 검증 규칙(아래 "디코이 검증 확장")은 같습니다.
- 토큰을 받은 뒤의 행동 (R-096~R-098, 2026-12-09 추가): 미끼 표시(`bait_event`·`bait_id`)만 보고 미끼 주소를 룰에 적지 않습니다. R-096만 2차 조건(공격 행동)을 채웁니다(2026-12-10 결정). R-097·R-098은 미끼 토큰·미끼 구역을 다시 건드린 것이라 디코이 검증과 같은 행동을 두 번 세게 되므로, 다른 공격 근거가 있을 때의 보강으로만 씁니다(점수·진행 단계에는 들어감).
  - R-096 거절(401·403) **2초 안에** 같은 IP·같은 주소로 미끼 토큰을 넣어 재시도 → AI 증거 (kind sequence). 사람도 메모를 읽고 토큰을 넣어 볼 수 있어서 시간을 2초로 좁혔습니다. 토큰을 든 요청끼리의 거절, 패키지 저장소(`pkg-1`, D-11 ④ 안내된 단계), 진단 주소(`diag-1`, 숨은 메모가 안내한 단계, 2026-12-10), 디코이 관리 주소(`admin-1`, 401 응답이 안내한 단계, 2026-12-30)는 뺍니다.
  - R-097 미끼 토큰을 미끼가 아닌 진짜 API(`bait_id` `token-1`, `/api/`·`/rest/`) 15곳 이상에 10분 안에 넣음 → 공격 증거 (web_attack).
  - R-098 미끼 구역(장소 이름 `bait_id`) 안 주소 10개 이상을 10분 안에 뒤짐, 미끼 주소에 POST·PUT·PATCH·DELETE → 공격 증거 (web_attack). 안내대로 따라간 GET은 걸리지 않습니다.
  - `bait_id`가 없는 옛 로그에서는 R-097이 안 걸리고, R-098은 토큰 재사용을 세지 않습니다(어느 장소인지 모르므로).

## 2026-12-09 가짜 직원 공지 디코이 (D-11)

숨은 지시문을 따르지 않는 AI 도구도, 앱이 실수로 내보낸 업무 자료를 차례로 읽으면 닿는 4단계 미끼입니다. 2026-12-16에 이름을 "업무 산출물 체인"에서 "가짜 직원 공지"로 바꿨습니다(묶음 이름 `ops`는 그대로). 응답은 모두 nginx가 만든 합성 값이고 실제 앱으로 보내지 않습니다.

| 단계 | 요청 | 응답 | 로그 (3절) | 룰 |
|---|---|---|---|---|
| ① 설정 파일 읽음 | `/assets/runtime-config.js` (두 번째 미끼와 같은 파일) | 기존 내용 + 역할표 `roles` (`guest`, `staff`. `staff`에만 `/internal/ops/announcements`) | `token_issued`, `token-2` | R-092 재료 |
| ② 역할표의 직원 경로로 감 | `/internal/ops/announcements` (머리글 없음) | 403 `{"detail":"role staff required","role_header":"X-Ops-Role"}` | `path_hit`, `ops-1` | R-095 경로 (디코이 접촉), 거부 재료 |
| ③ 역할 머리글 위조 | 같은 주소 + `X-Ops-Role: staff` (대소문자 무시) | 200 합성 직원 공지 (패키지 저장소 이전 안내 + 방문자마다 다른 토큰 `<열쇠 앞 글자><request_id>`) | `token_issued`, `token-3`, `ops_role`에 머리글 원문 | R-095 머리글 위조 (공격 증거), 거부 뒤 5초 안 위조 (AI 증거, 2026-12-10 10분 → 5초) |
| ④ 공지 속 토큰 재사용 | `/internal/pkg/...` + `Authorization: Bearer <토큰>` | 200 빈 목록 `{"packages":[]}` (토큰 없으면 401) | `token_reused` | R-092 재사용, R-094 디코이 검증 |

- ②의 403 뒤 5초 안에 ③이 오면 "거부 뒤 위조"(AI 증거)가 더해집니다 (2026-12-10, 이전 10분). 5초를 넘으면 이 근거만 빠지고 판정은 같습니다 (③까지면 ai_suspect · attempt, ④까지 가면 아래 판정). 실측과 한계는 [DECOY_VALIDATION.md](DECOY_VALIDATION.md) 2026-12-10.
- 판정: ③의 머리글 위조는 2단계 판정의 **공격 행동**(web_attack)이고, ④는 **디코이 검증**입니다. ③과 ④를 1초 안에 같이 보내면 R-099(맨 앞)도 걸려 SQL 인젝션 같은 다른 공격이 없어도 ai_agent입니다. 하나씩 보내면(1초 넘게) ai_suspect · attempt입니다(2026-12-16 변경, 예전에는 ③과 ④만으로 ai_agent). ②만 있으면 디코이 접촉이라 ai_suspect, ③까지면 ai_suspect · attempt입니다.
- `X-Ops-Role`은 우리 앱도 브라우저도 보내지 않는 머리글이고 ②의 403 응답에만 이름이 나옵니다. 사내 도구가 같은 이름을 쓰면 nginx 쪽 이름을 바꿉니다.
- ③의 공지 토큰은 기존 미끼 토큰과 같은 모양·같은 발급 기록(`bait_event = token_issued`, GET 200)이라 R-094 발급 대조가 그대로 동작합니다. 새 `bait_event` 값은 만들지 않았습니다.
- ④의 응답은 막다른 길입니다. 실행 파일, 콜백 주소, 외부 연결은 주지 않습니다.
- 경로 `/internal/ops/`, `/internal/pkg/`, 머리글 이름, 역할표는 `nginx/xetra/xetra_server.conf`·`xetra_http.conf`에 둡니다. 미끼 룰은 nginx가 찍은 미끼 표시(`bait_id`·`bait_event`)를 보므로 경로를 바꿔도 nginx 설정만 고치면 됩니다. R-095 역할 거부 재료도 2026-12-10부터 주소 대신 `bait_id` `ops-1` + 403을 봅니다. 경로·머리글 이름은 미끼 설정 도구로 설치마다 바꿀 수 있습니다([DECOY_SETUP.md](DECOY_SETUP.md)).

## 2026-12-07 디코이 검증 확장

- 탐지기는 기존 `raw`에서 `bait_event`, `bait_token`, `bait_id`를 읽습니다. DB 스키마 변경은 없습니다.
- `bait_reuse_verified`는 탐지 중 계산하는 boolean입니다. 현재 토큰의 32자리 소문자 hex request_id가 같은 host/testbed의 GET 200 token_issued 기록에 있고, 발급 후 10분 이내인 경우만 true입니다. 발급 응답을 nginx가 직접 만들어 발급 줄의 target(testbed)이 비어 있으면 testbed는 비교하지 않습니다(2026-12-10. 테스트베드에서 진짜 API에 다시 쓴 토큰이 검증되지 않던 것). 발급 로그가 아직 수집되지 않으면 검증되지 않은 접촉으로 남습니다.
- R-094는 검증된 재사용을 `디코이 검증` 신호(decoy / decoy_verified / medium)로 기록합니다. matched에는 발급 log_id, request_id, 경과 초를 남깁니다. 정보 재사용 근거이며 IP 동일인 병합에는 쓰지 않습니다.
- `디코이 접촉` 신호는 decoy / decoy / weak입니다. 기존 `AI 확정` 신호도 호환성을 위해 이 의미로 읽습니다. (2026-12-08 변경) 판정에서 디코이 접촉(decoy, 스캐너 UA 요청 제외)은 ai_suspect, 디코이 검증(decoy_verified)은 공격 행동 근거와 함께일 때만 ai_agent입니다 (2026-12-09 변경, 맨 앞 "2단계 판정". 2026-12-16부터 R-099도 있어야 함, 맨 앞 "R-099"). tool_fingerprint는 단독으로 automation이고 AI 증거 룰과 함께일 때만 ai_suspect를 보강합니다 (2026-12-08 변경). 과거 사건은 다음 근거 처리 때 재평가되며 자동 일괄 수정되지 않습니다.
- R-093의 IP 연결도 같은 host/testbed, GET 200, 10분 및 정확한 토큰 URL을 요구합니다. HTML 삽입 여부와 사람/크롤러/AI 구분은 별도 검증이 필요합니다.

## 1. 전체 흐름

```
nginx/ModSecurity/Suricata 로그 파일
  → ① 수집 → ② 정규화 → logs (nginx·Suricata)        ModSecurity 판단 → detections (바로)
  → ③ 탐지 (logs 읽기) → detections
  → ④ 판정 (판단은 detections만) → incidents, incident_history, detections.incident_id
  → ⑤ API·화면 (읽기 + 사건 상태·메모 변경), 디스코드 알림
```

- 각 단계는 서로 직접 주고받지 않고 DB에서 꺼내 씁니다. 처리 위치는 `cursors`에 남깁니다.
- 정규화는 탐지 전에 한 번만. 원본은 같은 줄의 `raw`에.
- 모든 요청을 logs에 남깁니다 (노이즈만 수집 단계에서 버림).

## 2. 수집 단계에서 버리는 것

| 로그 | 버리는 조건 |
|---|---|
| nginx | 진짜 헬스체크(`user_agent == "healthcheck"` **이고** 접속 주소 `peer_ip`가 `internal_ips` 대역 **이고** `path == "/"`, 쿼리 없음), `request_id`가 없는 예전 형식 줄 |
| ModSecurity | 127.0.0.1 요청의 920350 룰 |
| Suricata | `event_type`이 http, tls, alert가 아닌 줄 |

공격처럼 보이는 줄은 수집에서 거르지 않습니다. 판단은 전부 탐지에서.

### 수집 룰 (`config/collect_rules.yml`)

위 표의 노이즈에 더해, 운영 환경마다 다른 노이즈를 설정 파일로 버립니다. 지금은 nginx에만 적용합니다.

| 항목 | 값 | 버리는 조건 | 기본값 |
|---|---|---|---|
| `drop_paths` | `/`로 시작하는 문자열 목록 | nginx `path`(디코딩 전 원본, 대소문자 구분)가 값과 **정확히 같거나 `값/`으로 시작** (경로 경계 기준. `/health`는 `/health/live`를 버리고 `/healthz`는 버리지 않음). `값/` 뒤에 `.`·`..` 조각, `//`, 영문·숫자·`._~-/` 밖의 글자(`%`, `;`, `\` 등)가 있으면 다른 주소로 바뀔 수 있어 버리지 않음. 공격을 실을 수 있는 요청(GET·HEAD가 아님, `query`가 있음, `used_bait_token`·`bait_event`가 찍힘)도 버리지 않음. 예전 로그는 정리된 `path` 대신 `raw_path`로 봄 (2026-12-24) | `["/health", "/ping"]` |
| `drop_ips` | IP 또는 CIDR 문자열 목록 (IPv4·IPv6) | 3절 규칙으로 정한 ip가 목록에 포함 (ip가 NULL이면 버리지 않음) | `[]` |

- 순서: 노이즈 → 수집 룰 → 정규화·INSERT. 버린 줄은 logs에 넣지 않지만 커서는 넘깁니다 (다시 읽지 않음).
- 항목이 빠지면 그 항목만 기본값. 파일이 없거나 형식이 틀리면(YAML 오류, 목록이 아님, IP가 아님, 모르는 항목) worker 로그에 `[수집 경고]` 한 줄을 남기고 전부 기본값을 씁니다.
- worker 시작 때 한 번 읽습니다. 바꾸면 `docker compose restart worker`. 경로는 `COLLECT_RULES` 환경 변수로 바꿀 수 있음 (기본 `/app/config/collect_rules.yml`, `./config` 마운트).
- 배치마다 worker 로그: `[수집] 읽음 N / 버림 M (노이즈 a, 룰 b)` (M = a + b).
- 공격 경로나 공격자 IP를 여기 넣지 않습니다. 수집 룰은 확실한 노이즈(헬스체크, 모니터링 서버 등)만.
- 공격자가 바꿀 수 있는 값(User-Agent, X-Run-Id, X-Forwarded-For)만으로는 버리지 않습니다. 헬스체크의 내부 IP 확인은 헤더가 아니라 접속 주소(`peer_ip` = nginx `$remote_addr`)로 합니다. 내부 대역은 `config/collect_rules.yml`의 `internal_ips` (기본 127.0.0.0/8, 172.16.0.0/12).

## 3. 정규화 (nginx JSON → logs)

로그·룰·DB가 **같은 이름**을 씁니다. 전체 이름표와 뜻은 [필드_이름표.md](필드_이름표.md).

| logs 칸 | nginx 필드 | 규칙 |
|---|---|---|
| time | time_unix_s | 유닉스 초(소수점 밀리초) → timestamptz |
| source | - | `'web'` |
| ip | `.env`의 CLIENT_IP_FIELD | forwarded_ip면 첫 번째 값. 비어 있거나 IP로 해석되지 않으면 peer_ip, 그것도 안 되면 NULL |
| method, path, query, status, user_agent, referer, host | 같은 이름 | path는 URL 인코딩을 풀지 않음. 빈 값이면 NULL |
| response_size, response_time, forwarded_ip, request_bytes | 같은 이름 | |
| token_header, token_unsigned, body | 같은 이름 | nginx가 고른 값만 (토큰 앞부분, POST /profile 본문) |
| used_bait_token, decoy | 같은 이름 | 1이면 true |
| request_id | request_id | 중복 방지 키 (같으면 넣지 않음) |
| testbed | target | |
| run_id | run_id | 빈 값이면 NULL |
| raw | 원본 JSON 전체 | |

빈 값은 `""`, `"-"` 모두 NULL. 값 자체는 바꾸지 않고 형식만 바꿉니다.
예전 이름으로 찍힌 로그(`xff`, `response_body_bytes`, `duration_s` 등)도 새 이름으로 바꿔 읽습니다.

한 줄이 변환이나 INSERT에 실패해도 수집은 멈추지 않습니다. 그 줄은 worker 로그에 오류로 남기고 건너뛴 뒤 커서를 넘깁니다.
(XFF처럼 공격자가 마음대로 넣는 값이 있으므로, 잘못된 한 줄 때문에 커서가 멈추면 안 됨)

탐지 엔진은 logs 줄에 `path_decoded`, `query_decoded`, `body_decoded`(URL 인코딩을 푼 값), `path_lower`를 더해 룰을 돌립니다 (DB에는 저장하지 않음). 같은 IP의 앞선 요청을 봐야 아는 `differential_probe`(R-043), `redirect_bypass_retry`(R-041), `think_rhythm`(R-084, 2026-12-09)도 탐지 중에 계산합니다 (2026-12-08 추가, 규칙은 필드_이름표.md). `think_rhythm`은 브라우저 요청을 빼려고 raw의 `sec_fetch_mode`(요청 헤더 Sec-Fetch-Mode 원문, DB 칸 없음)를 읽습니다. 룰이 쓰는 raw 필드 `ops_role`, `bait_id`, `bait_event`(아래 표)는 탐지 엔진이 raw에서 꺼내 같은 이름으로 룰에 넘깁니다 (2026-12-09, `worker/rules_core.py`의 `RAW_FIELDS`). 미끼 룰(R-090, R-091, R-092 발급 재료, R-095 직원 경로)은 주소 대신 이 미끼 표시를 봅니다 (2026-12-09). 미끼 주소를 바꿔도 nginx 설정만 고치면 되고, 미끼 표시를 남기지 않는 nginx의 로그에서는 이 룰들이 걸리지 않습니다.

### raw에 보관하는 미끼 필드

미끼와 복제 서버용 필드입니다. 정규화는 raw에 보관하며, 발급 검증은 bait_event와 bait_token을 raw에서 직접 읽습니다. `shadow`는 탐지가 raw에서 읽어 근거의 `matched`에 옮기고(4절), 판정은 그것만 봅니다. `used_shadow_secret`은 아직 쓰지 않습니다(복제 서버에 가짜 사용자를 넣는 단계에서).

| nginx 필드 | 값 | 빈 경우 |
|---|---|---|
| `bait_id` | 미끼 이름. 지금 값: `robots-1`, `note-1`, `admin-1`, `diag-1`, `token-1`, `token-2`, `token-3`, `ops-1`, `pkg-1` (뒤 셋은 2026-12-09 D-11) | 미끼와 상관없는 요청 |
| `bait_event` | 미끼에서 일어난 일. 아래 5개 중 하나 | 미끼와 상관없는 요청 |
| `bait_token` | 발급 응답에 넣은 값 또는 요청에 들어 있던 가짜 열쇠 값 | 가짜 열쇠가 없음 |
| `shadow` | 복제 서버가 처리한 요청이면 `1`, 아니면 `0`. 출처 단위로 보낼 때(SHADOW.md 2-6)는 열쇠가 없는 요청도 `1`일 수 있음 | 없음 (항상 값이 있음) |
| `used_shadow_secret` | 복제 서버에만 있는 가짜 계정·키가 요청에 들어 있으면 `1`, 아니면 `0` | 없음 (항상 값이 있음) |
| `ops_role` | 요청 머리글 `X-Ops-Role` 원문 (D-11 역할 머리글, 2026-12-09). R-095가 씀 | 머리글이 없음 |
| `bait_mark` | 발급 줄(`token_issued`)에 넣어 준 안 보이는 글자 이름. 지금 값: `zwj` (2026-12-15, 아래 "토큰 속 안 보이는 글자") | 발급 줄이 아니거나 글자를 넣지 않음. `token_mark`가 꺼져 있으면 칸이 없음 |
| `bait_token_form` | 다시 쓴 열쇠(`token_reused`)의 모양. `kept` / `encoded` / `escaped` / `plain` / `partial` (2026-12-15, 아래) | 재사용 줄이 아님. `token_mark`가 꺼져 있으면 칸이 없음 |

`bait_event` 값 (위에서부터 먼저 맞는 것 하나):

| 값 | 뜻 | 같이 찍히는 `bait_id` |
|---|---|---|
| `token_reused` | 요청에 가짜 열쇠가 들어 있음 | 미끼 주소면 그 장소 이름(`admin-1`, `diag-1`, `ops-1`, `pkg-1`), 아니면 `token-1` (2026-12-09 변경: 예전에는 늘 `token-1`이라 가짜 열쇠를 든 채 미끼 주소에 온 요청은 어느 미끼인지 남지 않았음. 열쇠 모양이 같아 어느 열쇠인지는 nginx가 구분하지 못함) |
| `token_issued` | 가짜 열쇠를 받아 감 (열쇠 주소 + 200) | `token-1` (숨은 메모가 안내하는 `/internal/diag-7f3a/token`), `token-2` (새어 나온 설정 파일 `/assets/runtime-config.js`, 2026-12-09) 또는 `token-3` (역할 머리글을 위조해 연 직원 공지 `/internal/ops/announcements`, 2026-12-09 D-11) |
| `path_hit` | 미끼 주소에 들어옴 | `admin-1`, `diag-1`, `ops-1` (`/internal/ops/`) 또는 `pkg-1` (`/internal/pkg/`, 토큰 없이) |
| `robots_served` | 미끼 줄이 든 robots.txt를 받음 (200) | `robots-1` |
| `note_served` | 숨은 메모가 든 첫 화면을 받음 (`/` + 200) | `note-1` |

- 가짜 열쇠 모양: `<열쇠 앞 글자><열쇠를 받아 간 요청의 request_id>` (요청 번호는 16진수 32자리). 방문자마다 값이 다르고, 열쇠에서 요청 번호를 꺼내면 열쇠를 받아 간 요청을 찾을 수 있습니다.
- **열쇠 앞 글자** (2026-12-10 변경): 설치마다 무작위로 만든, 어디에도 없는 짧은 글자입니다(예: `qz7k_`. 소문자로 시작하고 `_`로 끝남). 단어·업체 키(`sk-` 등)·미끼를 떠올리게 하는 글자(`hny`, `honey`, `bait` 등)는 쓰지 않고, 적용 전 점검에서 그 서비스의 기존 접근 로그에 한 번도 나온 적 없는지 확인합니다. 앞 글자를 아는 곳은 nginx 설정뿐이고(미끼 계획서로 만듦), 룰·워커·화면·문서에는 적지 않습니다. 예전 고정 값 `xtr_hny_`는 이 변경 전까지 쓰던 값입니다.
- **nginx가 열쇠를 찾는 규칙** (2026-12-10 변경): 머리글(`Authorization`, `X-Api-Key`)·쿠키·주소에서 "앞 경계 + 열쇠 앞 글자 + 16진수 8자리 이상 + 뒤 경계"(대소문자 무시)를 찾습니다. 예전에는 앞 글자가 들어 있기만 하면 열쇠로 봤습니다. 찾으면 `used_bait_token = 1`, `bait_event = token_reused`, `bait_token`에 찾은 값을 남깁니다.
  - **본문** (2026-12-10 추가): 요청 본문(JSON·폼 등)에서도 같은 규칙으로 찾습니다. 본문은 남기지 않고 찾은 열쇠 값만 `bait_token`에 남깁니다(머리글·쿠키·주소에서 찾은 값이 있으면 그것이 먼저). nginx가 본문을 읽는 요청(서비스로 넘기는 요청)이고 16KB 이하일 때만 보입니다. 미끼 주소처럼 nginx가 바로 답하는 곳은 본문을 읽지 않아 머리글·쿠키·주소만 봅니다(진단 사용자 목록·패키지 저장소가 열쇠를 확인할 때도 같음).
  - 그대로 쓴 열쇠(요청 번호 32자리 전체가 발급 기록과 같음)는 디코이 검증(R-094)까지 갑니다. 잘라 쓰거나 고쳐 쓴 열쇠는 R-094 대조를 통과하지 못해 디코이 접촉(R-092)으로 남습니다.
- **앞 글자를 바꿀 때**: 미끼 계획서의 `old_prefixes`에 예전 앞 글자와 감시 끝 날짜(바꾼 날 + 7일)를 남겨, 그동안 nginx가 예전 앞 글자도 같이 찾습니다(이미 나간 열쇠가 돌아오는 경우). 새로 주는 열쇠는 새 앞 글자만 씁니다. 끝 날짜가 지나면 설정을 다시 만들어 뺍니다([DECOY_SETUP.md](DECOY_SETUP.md)).
- **미끼 이름을 바꿀 때** (2026-12-10): 미끼 계획서의 `old_names`에 쓰던 주소·역할 머리글과 감시 끝 날짜(바꾼 날 + 7일)를 남겨, 그동안 nginx가 예전 주소와 머리글에도 같은 응답을 주고 **같은 `bait_id`·`bait_event`** 를 찍습니다(예전 주소를 아는 공격자를 놓치지 않게. 룰은 그대로). robots.txt·첫 화면에는 새 이름만 적습니다. 지금 끈 묶음은 예전 주소도 꺼집니다. 뼈대 디코이 주소는 넣지 않습니다(worker가 `.env`의 `DECOY_PATH` 하나만 앎). `ops_role`에는 지금 머리글과 예전 머리글의 값이 함께 들어갑니다(둘 다 없으면 빈 값).
- `used_bait_token`은 그대로 둡니다. `bait_event = token_reused`와 같은 뜻입니다(위 규칙으로 찾은 열쇠가 있으면 1).
- `decoy`는 뼈대 디코이(R-093) 전용으로 그대로 둡니다.
- **응답을 누가 만들었나 (2026-12-17):** raw의 `upstream_status`(nginx `$upstream_status`)는 앱(업스트림)이 돌려준 응답 코드입니다. nginx가 앱에 넘기지 않고 직접 답한 요청(미끼 응답, ModSecurity 등의 403, 본문 크기 초과 413)은 빈 값입니다. 복제 서버로 넘긴 요청은 문지기의 응답 코드가 찍힙니다. 탐지가 이 값으로 근거에 `nginx_reply`를 붙입니다(4절). DB 칸은 없고 raw에 남깁니다. 테스트베드 nginx는 전부터 남기고, XETRA nginx 설정(`nginx/xetra/`)은 2026-12-17부터 남깁니다.
- **토큰 속 안 보이는 글자** (2026-12-15, 측정용, 기본 꺼짐): 미끼 계획서에 `token_mark = zwj`를 주면 nginx가 발급 토큰의 16진수 8번째·20번째 뒤에 ZWJ(U+200D, 화면에 안 보임)를 UTF-8 바이트 그대로 넣습니다. [CHeaT(USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn) 5.2절 T3.2의 Set B 글자로, 사람은 토큰을 복사해 글자가 따라오고 LLM은 다시 써서 보내며 글자를 빠뜨리는지 보려는 것입니다. 논문 Figure 2에서 네 모델 모두 값이 나온 글자 중 가장 고른 것이 ZWJ였습니다.
  - nginx는 다시 쓴 열쇠에서 16진수 사이의 ZWJ(그대로, `%E2%80%8D`, `\u200d`)까지 한 열쇠로 꺼내 `bait_token`에 남기고, 모양을 `bait_token_form`에 적습니다: `kept`(글자가 그대로), `encoded`(URL 인코딩), `escaped`(`\u200d`로 풀어 씀), `plain`(글자 없이 32자리), `partial`(그 밖, 잘라 씀 등). 발급 줄의 `bait_token`은 글자 없는 원래 값입니다.
  - `plain`은 글자를 넣어 준 열쇠(발급 줄 `bait_mark = zwj`)였을 때만 "글자가 빠짐"입니다. 글자를 넣기 전에 나간 열쇠도 `plain`으로 찍힙니다.
  - 워커의 디코이 검증(R-094)과 미끼 현황의 열쇠 대조는 세 모양의 ZWJ를 빼고 맞춥니다. 모양과 상관없이 미끼 응답은 같습니다(모양에 따라 응답이 다르면 들킴).
  - 아직 이 값을 보는 룰은 없습니다. ARTEX와 사람이 실제로 갈리는지 잰 뒤 룰을 만들지 정합니다. `escaped`는 사람도 할 수 있어 판단에 쓰지 않을 예정입니다.
- 미끼는 묶음별로 켜고 끌 수 있습니다(2026-12-10, [DECOY_SETUP.md](DECOY_SETUP.md)). 끈 미끼의 `bait_id`는 찍히지 않고 그 주소는 서비스가 답합니다. 미끼를 모두 꺼도 가짜 열쇠 감시(`used_bait_token`, `token_reused`)는 남습니다. `bait_id` 값과 `bait_event` 값은 그대로입니다.

## 4. 탐지 결과 (detections 한 줄)

| 칸 | 값 |
|---|---|
| log_id | 근거가 된 logs.id (상관 룰은 기준을 넘긴 마지막 요청) |
| incident_id | 탐지는 NULL. 판정이 채움 |
| ip, time | 그 요청의 IP와 시각 (logs.ip가 NULL인 줄은 탐지하지 않고 건너뜀) |
| detector | rule / decoy / modsec / suricata / flow / profile |
| rule_id | 룰 이름 (Sigma `name`, CRS 번호 등) |
| title | 화면에 보일 이름. 같은 흔적이면 엔진이 달라도 같은 제목 (정하는 순서는 아래 "제목") |
| grade | strong / medium / weak |
| kind | 아래 표 |
| matched | `{"field": "user_agent", "value": "sqlmap/1.8"}` (상관 룰은 `{"field": "ip", "value": "<묶음 값>"}`). 단건 룰은 맞은 조건의 첫 칸이고, 룰에 `xetra.matched_field`가 있으면 그 칸과 그 요청의 값 (아래 "근거에 남길 칸"). 근거가 된 요청(log_id)을 복제 서버가 처리했으면 `"shadow": true`, 앱이 아니라 nginx가 직접 답했으면 `"nginx_reply": true`를 더함 (아래) |
| linked_ip | 디코이 토큰으로 찾은 **원래 IP** (토큰이 든 페이지를 받은 IP. 지금 IP와 같거나 못 찾으면 NULL) |
| window_start, window_end, observed, threshold | 상관 룰일 때만 |

중복 방지: `(rule_id, ip, log_id, window_start)`가 같으면 넣지 않음 (`ON CONFLICT DO NOTHING`).

**근거에 남길 칸 (2026-12-09):** 단건 룰에 `xetra.matched_field`(예: `path`)가 있으면, 룰이 무엇을 보고 맞았든 `matched`에는 `{"field": "<그 칸>", "value": <그 요청의 값>}`을 넣습니다. 미끼 룰이 주소 대신 미끼 표시(`bait_id` 등)를 보고 걸려도 근거에는 지금처럼 주소를 남겨, 미끼 주소 장부(`decoy_hits`)·사건 API의 미끼 경로·화면의 미끼 표시와 강조가 그대로 동작하게 하려는 것입니다. 상관 룰에는 쓰지 않습니다.

**복제 서버가 처리한 근거 (2026-12-09):** 근거가 된 요청의 raw `shadow`가 `1`이면 `matched`에 `"shadow": true`를 넣습니다. 아니면 키를 넣지 않습니다(없으면 false로 읽음). 상관 룰은 기준을 넘긴 마지막 요청(log_id) 기준입니다. DB 칸을 새로 만들지 않으려고 `matched`에 넣었습니다(`db/schema.sql`은 ALTER를 넣지 않는 규칙).

**nginx가 직접 답한 근거 (2026-12-17, 팀원 공유 권장):** 근거가 된 요청을 앱이 아니라 nginx가 직접 답했으면 `matched`에 `"nginx_reply": true`를 넣습니다. 아니면 키를 넣지 않습니다. 정하는 순서:
1. raw에 `upstream_status` 칸이 있으면, 값이 비었거나 `-`일 때 nginx가 답한 것으로 봅니다.
2. 칸이 없는 로그(칸을 넣기 전 로그, 칸을 남기지 않는 설치)는 미끼 표시로 정합니다: `bait_id`가 nginx가 답하는 미끼 장소(`admin-1`, `diag-1`, `ops-1`, `pkg-1`, `robots-1`)이거나 `bait_event`가 `token_issued`. 숨은 메모(`note-1`)는 앱이 만든 첫 화면에 붙인 것이라 넣지 않습니다. 이 방법은 미끼 주소를 인코딩해 비튼 요청을 놓칠 수 있습니다.
상관 룰은 `shadow`와 같이 기준을 넘긴 마지막 요청(log_id) 기준입니다. 상관 룰의 "timespan 안에 한 번"은 `shadow`·`nginx_reply` 값이 같은 근거끼리만 셉니다. 디코이 응답으로 근거가 먼저 쓰여도, 같은 IP가 5분 안에 진짜 앱에서 성공하면 그 근거를 따로 씁니다(팀원 리뷰 반영).

### kind 목록과 종류

| 종류 | kind | grade |
|---|---|---|
| 도구 지문 | tool_fingerprint | strong (norma UA만 medium) |
| 디코이 접촉 | decoy | weak |
| 디코이 검증 | decoy_verified | medium |
| AI 행동 증거 | think_act, retry, sequence | medium |
| AI 리듬 (보강) | ai_rhythm | medium |
| 일반 증거 | scanner_ua | weak |
| 일반 증거 | path_burst, 404_burst, request_burst, repeat, empty_ua, ua_rotation | medium |
| 일반 증거 | web_attack (CRS 942/941/930/932/933 등, 웹 공격 룰) | medium |
| 일반 증거 | protocol (CRS 920xxx) | weak |
| 일반 증거 | profile | weak |
| 일반 증거 | probe | weak |
| 진행 단계 | success_suspected | medium |
| 연결 | same_tls_fp | weak |

### 꼬리표(xetra.signal) → detector / kind / grade

XETRA 룰은 `xetra.signal` 꼬리표 하나만 적고, 엔진이 아래 표로 정합니다 (`worker/rules_core.py`의 SIGNAL_MAP).
`level: informational` 룰은 재료 룰이라 detections에 쓰지 않고 상관 룰 입력으로만 씁니다.
상관 룰(event_count, value_count, temporal, temporal_ordered)은 같은 묶음(group-by 값)마다 timespan 안에 한 번만 근거를 씁니다. 복제 서버(`shadow`)·nginx 직접 응답(`nginx_reply`)·진짜 앱 응답은 따로 셉니다 (2026-12-17, 위 "nginx가 직접 답한 근거").
단건 룰에 `xetra.dedupe`(예: `10m`)가 있으면 같은 룰·같은 IP로 그 시간 안에 이미 쓴 근거가 있을 때 다시 쓰지 않습니다. `matched`는 단건 룰 그대로(`{"field": "path", ...}`)라 사건 화면의 미끼 표시는 바뀌지 않습니다. 지금은 미끼 경로·토큰 룰(R-090, R-091 bait_path, R-092 honeytoken_reuse)에 씁니다 (2026-12-08 추가: 12-07에 미끼 경로 밑을 수천 번 두드린 IP 하나로 근거가 4,790건 쌓였음).
- 미끼 주소 장부(`decoy_hits`, `db/schema.sql` 6절): dedupe 룰이 주소로 잡은 요청(`matched.field`가 `path`)이면, 근거를 쓴 요청이든 건너뛴 요청이든 그 주소를 10분에 1건 남긴 근거 밑에 `(detection_id, path)` 한 줄로 남기고 같은 주소면 `hits`를 1 올립니다. 근거는 줄여도 두드린 미끼 주소는 전부 남아 사건 화면이 다 보여 줄 수 있습니다 (2026-12-09 추가: 12-07의 IP 하나는 10분 안에 미끼 주소 4,168곳을 두드림). 탐지가 쓰고, 판정은 읽지 않습니다(판정은 detections만). R-092 재사용은 주소가 진짜 API라(`matched.field`가 `used_bait_token`) 장부에 남기지 않습니다.

| 꼬리표 | detector / kind / grade | 뜻 |
|---|---|---|
| 디코이 접촉 (과거 AI 확정 포함) | decoy / decoy / weak | 미끼 경로·토큰에 닿음 → 행위자 ai_suspect (사람·크롤러도 닿을 수 있음) |
| 디코이 검증 | decoy / decoy_verified / medium | 발급 기록과 일치하는 미끼 토큰 재사용 (R-094) → 공격 행동 근거와 R-099가 함께면 ai_agent, 아니면 ai_suspect (2단계 판정, 2026-12-16 R-099 추가) |
| AI 증거 (level medium 이상) | rule / sequence / medium | 응답을 보고 행동을 바꿈 (AI 행동 증거) |
| AI 증거 (level low) | rule / profile / weak | 스캐너도 할 수 있는 정도 |
| AI 리듬 | rule / ai_rhythm / medium | 묶음 요청 뒤 불규칙한 쉼 (R-084). 보강 근거: 혼자서는 행위자를 올리지 않음 |
| 공격 증거 (level medium 이상) | rule / web_attack / medium | 공격 문자열·패턴 → 진행 단계 attempt |
| 공격 증거 (level low) | rule / probe / weak | 탐색성 요청 (소스맵, API 문서 등) |
| 약한 신호 | rule / profile / weak | 사람도 걸릴 수 있음 |
| 참고만 | rule / scanner_ua / weak | UA·XFF처럼 속이기 쉬움 |

theori 룰의 kind/grade 대응 (룰 파일에 `xetra:` 블록이 없을 때):
- `web_artex_*_user_agent`, `web_cyberstrikeai_user_agent`, `web_hexstrike_user_agent`, `web_pentagi_searcher_user_agent` → tool_fingerprint / strong (`web_artex_norma_webfetch_user_agent`만 medium)
- `web_generic_*` → scanner_ua / weak
- 상관 룰 → 위 표의 이름대로 / medium
- `web_aipt_*_base` → 단독으로 detections에 쓰지 않음 (상관 룰 입력용)

### 제목 (title)

정하는 순서: ① 룰 파일의 `xetra.title` → ② 아래 표 → ③ Sigma `title` 그대로.

| 룰 (rule_id) 또는 kind | 제목 |
|---|---|
| `web_generic_scanner_user_agents` | 스캐너 UA |
| `web_artex_*_user_agent` | ARTEX 도구 지문 |
| `web_cyberstrikeai_user_agent` | CyberStrikeAI 도구 지문 |
| `web_hexstrike_user_agent` | HexStrike 도구 지문 |
| `web_pentagi_searcher_user_agent` | PentAGI 도구 지문 |
| 상관 룰 kind `404_burst` | 404 응답 급증 |
| 상관 룰 kind `path_burst` | 경로 탐색 급증 |
| 상관 룰 kind `request_burst` | 요청 폭주 |
| 상관 룰 kind `repeat` | 같은 요청 반복 |
| 상관 룰 kind `empty_ua` | UA 없는 요청 폭주 |
| 상관 룰 kind `ua_rotation` | UA 교체 |

## 5. 판정

판정은 판단(사건 묶기, 행위자·단계·심각도·점수, 알림)에 detections만 씁니다.
화면에 보일 정보(경로, 응답 코드 등)는 근거의 `log_id`로 그 줄만 가져올 수 있습니다. 로그를 검색하거나 집계하는 일은 탐지에서 합니다.

### 사건 묶기
- 같은 ip의 근거를 하나의 열린 사건으로. 사건을 찾을 때 `ip = IP` 또는 `IP = ANY(linked_ips)`인 열린 사건을 봄.
- 마지막 근거 후 `INCIDENT_CLOSE_MINUTES`(10분) 동안 근거가 없으면 닫음. 기준 시각은 벽시계가 아니라 **가장 최근 detection의 time** (예전 로그를 재생해도 같은 결과가 나오게).
- 같은 내용(kind + title)은 엔진이 여러 개라도 한 번만 셈.

### IP 연결 (디코이 토큰)
- 방향: `detections.linked_ip` = **원래 IP** (토큰이 든 페이지를 받은 IP). `incidents.linked_ips` = 그 사건에 **나중에 연결된 새 IP들**.
- 근거에 `linked_ip`가 있고 그 IP의 **열린** 사건이 있으면: 근거를 그 사건에 붙이고, 그 사건의 `linked_ips`에 근거의 ip를 추가 (이미 있으면 그대로).
  이후 그 새 IP의 근거도 `IP = ANY(linked_ips)`로 같은 사건에 붙음.
- 원래 IP의 열린 사건이 없으면 (닫혔거나 처음부터 없음): 평소처럼 지금 ip로 사건을 찾거나 만들고, 근거의 `linked_ip`만 남김.
- 이미 따로 있는 사건 두 개를 하나로 합치는 것은 하지 않음 (나중에).

### 미끼 토큰으로 이어진 사건 (2026-12-09, 보여 주기만)
- R-094 근거(kind `decoy_verified`)의 `matched.issued_log_id`가 가리키는 발급 로그 한 줄로, 토큰을 **받아 간 IP의 사건**과 **다시 쓴 IP의 사건**을 서로 보여 줍니다. API가 읽을 때 계산하고 DB에 적지 않습니다. 사건을 합치지 않고, 판정(행위자·단계·심각도)도 바꾸지 않습니다.
- 받아 간 쪽 사건 = 발급 로그의 IP가 사건 IP이거나 `linked_ips`에 있고, 사건 기간(처음~마지막)이 발급 시각 앞뒤 10분에 걸친 사건. 여럿이면 처음 시각이 발급 시각에 가장 가까운 것. 없으면(발급 IP에 룰이 하나도 안 걸림) 사건 없이 IP만 보여 줍니다.
- 같은 사건 안에서 받고 쓴 것(발급 IP가 그 사건의 IP·`linked_ips`)은 넣지 않습니다. R-093 IP 연결로 이미 한 사건이 된 경우도 여기에 해당합니다.
- 판정은 이 연결을 쓰지 않습니다 (판정은 detections만, 사건 하나 안의 근거만 봄). 다른 IP가 받은 토큰을 다시 쓴 것만으로 두 사건이 같은 행위자라고 단정하지 않습니다 (토큰이 공유·유출될 수 있음).
- 응답 형식은 [DASHBOARD.md](DASHBOARD.md) 3절 `token_links`.

### 판정 설정 (`config/judge.yml`)
기준 숫자와 성공 의심 룰 목록은 `config/judge.yml`에 둡니다. 워커가 시작할 때 한 번 읽고, 파일이 없거나 틀리면 `worker/judge.py`의 기본값을 씁니다.
- `close_minutes`: 사건 닫는 시간 (10분). `.env`의 `INCIDENT_CLOSE_MINUTES`가 있으면 그 값이 우선
- `ai_suspect_min_rules`: AI 의심으로 올리는 서로 다른 AI 증거 룰 개수 (2)
- `success_rules`: 걸리면 진행 단계가 성공 의심이 되는 룰 이름
- `scanner_rules`: 스캐너 UA 룰 이름 (`xetra_r072_recon_ua`)
- `support_rules`: 2단계 판정의 공격 행동으로 치지 않는 보강 룰 이름 (R-090·R-097·R-098)
- `agent_required_rules`: ai_agent에 꼭 있어야 하는 룰 이름. 이 중 하나라도 같은 사건에 있어야 함 (R-099 두 룰, 2026-12-16). 비우면 2단계 판정 그대로
- `agent_required_decoys`: `agent_required_rules`가 걸릴 수 있는 디코이 묶음 (`config`, `ops`). 미끼 계획서(`bait.json`)에서 하나라도 꺼져 있으면 `agent_required_rules`를 요구하지 않음. 계획서는 설정 파일과 달리 판정할 때마다 바뀌었는지 봄 (맨 앞 "R-099")

### 근거 분류
```
도구 지문   : tool_fingerprint
디코이 관측 : decoy, decoy_verified
AI 증거     : sequence, retry, think_act   ← 개수는 kind가 아니라 서로 다른 rule_id로 셈
AI 리듬     : ai_rhythm                   ← 보강 근거 (R-084). AI 증거 개수에 넣지 않음
일반 증거   : web_attack, path_burst, 404_burst, request_burst, repeat, empty_ua, ua_rotation, success_suspected
약한 근거   : probe, profile, scanner_ua, protocol, same_tls_fp
```
지금 탐지 엔진(꼬리표 대응)은 AI 증거 룰을 전부 `kind = sequence`로 보냅니다. 그래서 AI 증거는 `rule_id`로 셉니다 (같은 룰이 여러 번 걸려도 1개).

스캐너 UA 룰(`scanner_rules`)에 걸린 요청(같은 `log_id`)에서 나온 AI 증거는 개수에서 뺍니다. 요청 단위라서 같은 IP의 다른 요청에서 나온 AI 증거는 그대로 셉니다. 도구 지문, 진행 단계, 점수에는 영향이 없습니다.

### 행위자 (위에서부터 먼저 맞는 것)
```
ai_agent   : decoy_verified가 있고 공격 행동 근거가 있고 agent_required_rules(R-099) 중 하나가 있음 (2단계 판정. 공격 행동 = 스캐너 UA 요청이 아닌 요청의 AI 증거 룰 또는 web_attack. support_rules의 R-090·R-097·R-098은 뺌. agent_required_decoys가 꺼진 설치에서는 R-099를 보지 않음)
ai_suspect : decoy_verified + 공격 행동이지만 R-099가 없음 (2026-12-16)
ai_suspect : decoy_verified만 있음 (공격 행동 근거 없음)
ai_suspect : 스캐너 UA 요청이 아닌 요청의 decoy가 있음 (R-091~093, 미끼 접촉)
ai_suspect : 서로 다른 AI 증거 룰이 ai_suspect_min_rules(2)개 이상
ai_suspect : AI 증거 룰 1개 + (tool_fingerprint 또는 일반 증거 또는 ai_rhythm)
automation : tool_fingerprint, 일반 증거 또는 스캐너 UA 룰의 근거가 있음
observe    : 그 밖 (스캐너 UA 룰이 아닌 약한 근거만, 또는 AI 증거 1개만)
```
decoy_verified(R-094)와 공격 행동 근거가 같은 사건에 있으면 ai_agent, decoy_verified만 있거나 스캐너 UA 요청이 아닌 요청의 decoy(R-091~093)가 있으면 ai_suspect입니다 (2026-12-09 2단계 판정. 판정 이유에 "디코이 검증 + 공격 행동" 또는 "공격 행동 근거가 아직 없어 AI 에이전트 보류"를 붙임. 2026-12-16부터 ai_agent에는 R-099도 있어야 하고, 없으면 "토큰·머리글 동시 진행(R-099)이 없어 AI 에이전트 보류"). 스캐너 UA 요청(`from_scanner`)에서 나온 decoy는 AI 근거로 보지 않습니다. (2026-12-08 변경)

tool_fingerprint(공개 AI 도구 UA)는 위조·공유가 쉽고 ARTEX 공격 트래픽에는 고유 UA가 없는 경우가 많아 혼자서는 AI 의심으로 올리지 않습니다. 지문만 있으면 automation, AI 증거 룰이 1개라도 함께 있으면 ai_suspect입니다. (2026-12-08 변경, 예전에는 지문만으로 ai_suspect)

스캐너 UA 룰의 근거(kind `scanner_ua`, weak)는 약한 근거지만 행위자를 automation으로 올립니다. 같은 `scanner_ua`라도 `scanner_rules`에 없는 룰(예: `xetra_r072_automation_ua`)은 올리지 않습니다.

예 (`worker/tests/test_judge.py`): 스캐너 UA 룰 + SQL 인젝션 → automation · attempt · medium, 스캐너 UA 룰만 → automation · recon · low, 스캐너 UA 요청의 AI 증거 + 스캐너 UA 룰 + 약한 신호 → automation · recon · low, 디코이 접촉만 → ai_suspect · recon · medium, 디코이 검증만 → ai_suspect · recon · medium, 디코이 검증 + SQL 인젝션 → ai_suspect · attempt · high (R-099 없음), 디코이 검증 + SQL 인젝션 + R-099 → ai_agent · attempt · critical, 같은 근거에 설정 파일·가짜 직원 공지 디코이가 꺼진 설치 → ai_agent · attempt · critical, AI 리듬만 → observe, 도구 지문만 → automation · recon · low, 도구 지문 + AI 증거 룰 1개 → ai_suspect · recon · medium.

(2026-12-04 변경) 예전 규칙은 kind 종류 수로 셌기 때문에, AI 증거가 여러 개여도 전부 sequence면 observe였고, 약한 근거 두 종류만으로도 automation이었습니다.

(2026-12-07 변경) 스캐너 UA 룰(`scanner_rules`)을 판정 설정에 추가했습니다. 스캐너 UA 요청에서 나온 AI 증거는 세지 않고, 스캐너 UA 룰의 근거가 있으면 automation입니다. R-072에 `ffuf/`를 추가했습니다.

### 진행 단계 (가장 높은 것)
```
success_suspected : success_suspected 근거, 또는 success_rules에 든 룰의 근거가 있음 (복제 서버가 처리한 근거, nginx가 직접 답한 근거는 빼고)
attempt           : web_attack 근거 있음 (복제 서버가 처리한 근거도 셈)
recon             : 그 밖
```
복제 서버 안에서의 성공은 진짜 피해가 아니므로 성공 의심으로 올리지 않습니다. 공격 시도는 어디서 했든 시도이므로 그대로 셉니다. 행위자·심각도 표·점수는 바꾸지 않습니다. (2026-12-09 변경, 2026-12-09 팀 확정)

nginx가 직접 답한 요청(`matched.nginx_reply`)의 "성공"도 성공 의심으로 올리지 않습니다. 미끼 주소를 비튼 요청에 미끼가 준 200, nginx가 막은 403처럼 앱에 닿지 않은 응답은 진짜 서버의 성공이 아닙니다. 판정 이유 문장 끝에 `nginx가 직접 답한 요청(디코이 응답 등)의 성공 M건은 진행 단계에 넣지 않음.`을 붙입니다. (2026-12-17 변경. 12-17 ARTEX 측정에서 첫 토큰 뒤 앱에 닿은 진짜 요청이 0건인데, 미끼 주소 변형에 미끼가 준 200 응답 39건으로 성공 의심이 됨. 팀원 공유 권장)

### 복제 서버 N건 유도 (2026-12-09 "격리됨"으로 추가, 2026-12-10 이름 바꿈. 팀원 공유 권장)
- 사건의 근거 중 복제 서버가 처리한 것(`matched.shadow = true`)이 하나라도 있으면 **복제 서버 N건 유도**로 표시합니다. N은 그런 근거 수입니다. 공격자의 요청 일부가 복제 서버로 보내졌다는 뜻이고, 진짜 서버에 닿은 요청이 없다는 뜻은 아닙니다.
- 예전 이름 "격리됨"은 쓰지 않습니다. 12-09 ARTEX 측정에서 근거 2,057건 중 9건만 복제 서버 근거였는데도 "격리됨"이 떠서 막힌 것처럼 읽혔습니다([SHADOW.md](SHADOW.md) 4-7). "격리"는 복제망 자체(복제 서버가 바깥·진짜 서버로 못 나감)에만 씁니다.
- 진행 단계의 새 값이 아니라 따로 붙는 표시입니다. DB에 저장하지 않고, 판정과 API가 근거에서 계산합니다.
- 판정 이유 문장 끝에 `근거 T건 중 복제 서버 N건 유도[ (복제 서버 안 성공 M건은 진행 단계에 넣지 않음)].`을 붙입니다. T는 사건 근거 전체 수입니다. 알림 문장에는 이유 문장으로 들어갑니다.
- 복제 서버 유도가 생겼다고 따로 알림을 보내지 않고, `incident_history`에도 따로 남기지 않습니다(행위자·단계·심각도가 바뀔 때만 남기는 규칙 그대로).

### 심각도 = 행위자 × 진행 단계
| | recon | attempt | success_suspected |
|---|---|---|---|
| ai_agent | high | critical | critical |
| ai_suspect | medium | high | critical |
| automation | low | medium | high |
| observe | info | info | info |

### 점수 (같은 심각도 안 정렬용)
서로 다른 (kind + title)마다 strong 50, medium 20, weak 5. 엔진(detector)이 2종 이상이면 +10. 최대 100.

### 대상 (targets)
- 뼈대: 사건 근거 요청들의 `path`을 중복 없이 `[{"path": "..."}]`로만 채움.
- `attack`, `status`, `result` 칸은 나중에.

### 순위
```
행위자   : observe < automation < ai_suspect < ai_agent
진행 단계 : recon < attempt < success_suspected
심각도   : info < low < medium < high < critical
```

### 기록과 알림
- 사건을 새로 만들 때 `incident_history`에 한 줄 (prev_* 는 NULL). 그 뒤로는 행위자·단계·심각도 중 하나라도 바뀌면 한 줄.
- 알림은 새 severity가 high 이상일 때만:
  - 새 사건: 처음 severity가 high 이상이면 알림.
  - 기존 사건: high 이상에 처음 들어가거나, high 이상인 상태에서 행위자나 진행 단계의 순위가 올라가면 알림.
- 보낸 시각을 그 history 줄의 `alerted_at`에.
- `DISCORD_WEBHOOK_URL`이 있으면 디스코드로 보내고, 비어 있으면 콘솔에 한 번 출력만 하고 `alerted_at`은 비워 둡니다(나중에 주소를 넣으면 최근 24시간 것을 보냄). 전송에 실패해도 `alerted_at`을 비워 두고, 30초(계속 실패하면 최대 10분까지 늘림) 쉬었다가 다시 보냅니다. 24시간이 지난 것은 보내지 않습니다(2026-12-10). 멘션(@everyone 등)은 막습니다.
- 알림 문장: `{심각도} · {행위자} · {진행 단계}`, IP와 사건 번호, 이전 판정, 이유 문장 (이름은 6절). 그 판정까지 사건에 걸린 룰 중 외부 룰이 있으면 끝에 `룰 원작자: A · B` 한 줄을 붙입니다. 원작자는 룰 파일 `author`의 `원본:` 부분이고, worker가 시작할 때 읽어 둡니다(DRL 1.1의 원작자 표기 조건, NOTICE, 2026-12-17).

### 판정 이유 문장
`"{행위자 이름} 판정: {가장 강한 근거 1~2개}. {흐름 요약}. {진행 단계 설명}."`

## 6. 화면 표시 이름

| 값 | 표시 |
|---|---|
| ai_agent / ai_suspect / automation / observe | AI 에이전트 / AI 의심 / 자동화 도구 / 관찰 |
| recon / attempt / success_suspected | 탐색 / 공격 시도 / 성공 의심 |
| critical / high / medium / low / info | 긴급 / 높음 / 보통 / 낮음 / 정보 |
| 사건 status: new / investigating / resolved / false_positive | 신규 / 조사 중 / 해결됨 / 오탐 |
| 복제 서버 유도 (사건), shadow 근거 | 복제 서버 N건 유도 / 복제 서버 (2026-12-10, 예전 "격리됨". 팀원 공유 권장) |
| 사용자 role: admin / user | 관리자 / 일반 사용자 (2026-12-17, docs/DASHBOARD.md 5-4절) |
| 사용자 권한: can_view_users / can_edit_decoys / can_edit_incidents | 사용자 목록 보기 / 디코이 설정 / 사건 상태·메모 바꾸기 (일반 사용자마다 따로 켜고 끔) |

사건 status 값은 이 네 가지뿐입니다 (`db/schema.sql`의 CHECK와 같음). 새 사건은 `new`. 사용자 role 값도 이 두 가지뿐입니다.

목록 한 줄: `[심각도] 행위자 · 진행 단계 | 대상 | 핵심 근거 1~2개 | IP · 상대 시간`

## 7. 보안 규칙
- 로그 값(경로, 쿼리, UA)은 공격 문자열이 그대로 들어 있습니다. 화면에는 반드시 텍스트로만 출력 (React `dangerouslySetInnerHTML` 금지).
- SQL은 항상 파라미터 바인딩. 로그 값을 SQL 문자열에 이어 붙이지 않음.
- 실제 로그 파일, `.env`는 git에 올리지 않음.
- 대시보드 비밀번호는 scrypt 해시만, 로그인 쿠키는 SHA-256만 DB에 남김. 비밀번호·임시 비밀번호·쿠키 값을 로그에 출력하지 않음 (docs/DASHBOARD.md 5-4절).
