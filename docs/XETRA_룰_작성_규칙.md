# XETRA 룰 작성 규칙 v1.14

> v1.1 (2026-12-01): 필드 표 추가 (`response_time`, `path_lower`, `token_header`, `token_unsigned`, `body`), 상관룰에는 `logsource`를 쓰지 않음
> v1.2 (2026-12-01): 숫자 비교 수식어(`|gt` `|gte` `|lt` `|lte`) 허용, 검증 숫자는 `eval_rules.py` 하나로 내고 상관룰은 알림 단위로 셈, 단건 룰은 1차 숫자도 적음
> v1.3 (2026-12-01): 표준 Sigma(pySigma)로 읽히게 수정. 사람이 읽는 이름은 `name`, `id`는 UUID. value_count의 `field`는 `condition` 안으로
> v1.4 (2026-12-01): `xetra.signal`(꼬리표) 필수. 판정기 `judge.py`가 이 값으로 AI·스캐너·사람을 가름 (1-5-1)
> v1.5 (2026-12-01): 필드 이름을 누구나 알 수 있는 이름으로 바꿈 (`raw_path`→`path`, `client_ip`→`ip` 등). 전체 표는 `필드_이름표.md`. 위 v1.1 줄도 새 이름으로 적음
> v1.6 (2026-12-02): 필드 표를 코드에 맞춤. "nginx에 추가해야 함" 필드는 이미 저장소 nginx 설정에 있음 → "nginx 추가 필드"로, `needs`는 "환경에 따라 비어 있을 수 있는 필드"로. `ip`는 정규화가 고른 값, `path_decoded`는 `+`를 공백으로 안 바꿈
> v1.7 (2026-12-08): 꼬리표에 디코이 접촉·디코이 검증 추가, AI 확정은 예전 꼬리표로 (1-5-1). 워커가 만드는 bait_reuse_verified 필드 추가 (2번 표)
> v1.8 (2026-12-08): 공개 도구 지문(UA)은 단독으로 AI 의심이 아님. `참고만`이나 theori 도구 UA 룰(tool_fingerprint)은 혼자서는 자동화까지, AI 증거 룰과 함께일 때만 AI 의심을 보강 (1-5-1)
> v1.9 (2026-12-08): 앞뒤 요청을 보고 만드는 필드 `differential_probe`(R-043), `redirect_bypass_retry`(R-041) 추가 (2번 표). 워커와 `eval_rules.py`가 같은 함수로 계산하므로 `verified`를 낼 수 있음
> v1.10 (2026-12-08): `xetra.dedupe` 추가 (1-5). 같은 IP가 수천 번 반복하는 단건 룰(미끼 경로 등)의 근거를 시간당 1건으로
> v1.11 (2026-12-09): 2단계 판정 (디코이 검증 + 공격 행동 → AI 에이전트, 디코이 검증만 → AI 의심). 꼬리표 `AI 리듬` 추가(보강 근거, R-084), 워커가 만드는 `think_rhythm` 필드 (1-5-1, 2번 표)
> v1.12 (2026-12-09): 미끼 표시 `bait_id`·`bait_event`를 룰에서 쓸 수 있음 (2번 표). `xetra.matched_field` 추가 (1-5): 룰이 무엇을 보고 맞았든 근거에 남길 칸
> v1.13 (2026-12-09): 미끼 룰은 주소 대신 미끼 표시(`bait_id`·`bait_event`)로 쓰고 `matched_field: path` (1-5, 2번 표). R-090·R-091·R-092 발급 재료·R-095 직원 경로를 바꿈
> v1.14 (2026-12-17): 외부 룰을 가져온 문서는 `author`에 원작자를 남기고(`원본: … / 수정: …`) `license`(SPDX)를 적음 (1-3-1). 저장소는 Apache-2.0, 외부 룰은 원래 라이선스 그대로(NOTICE)

사람과 AI가 같은 방식으로 룰을 쓰고 읽기 위한 규칙입니다. 새 룰을 쓰거나 공개 룰을 가져와 고칠 때 이 문서를 따릅니다.

## 0. 기본

- 형식: Sigma YAML. UTF-8, 들여쓰기는 공백 2칸 (탭 금지)
- 시트 한 행 = 파일 하나: `rules/R-0XX.yml` (시트 ID가 NEW면 `rules/NEW_영어이름.yml`)
- 한 파일에 룰이 여러 개면 `---`로 나누고, 재료(단건) 룰을 먼저, 상관룰을 나중에 쓴다

## 1. 필드 순서와 규칙

위에서부터 이 순서로 쓴다.

| 필드 | 필수 | 규칙 |
|---|---|---|
| `title` | 필수 | 한글. 사람이 바로 알아보게 짧게 (20자 안팎). 예: `UNION SELECT 주입 시도` |
| `name` | 필수 | `xetra_<룰번호>_<영어이름>` (아래 1-1). 상관룰은 이 이름으로 참조 |
| `id` | 필수 | `name`으로 만든 UUID (아래 1-1). 직접 지어내지 않는다 |
| `status` | 필수 | `experimental` / `test` / `stable` / `deprecated` 중 하나 (아래 1-2) |
| `description` | 필수 | 한글 1~2문장 (아래 1-3) |
| `references` | 선택 | 참고 출처가 있으면 링크 목록. 한 파일에 룰이 여러 개인 원본은 `#L줄번호`까지 |
| `author` | 필수 | 직접 작성: 시트 담당자 이름. 외부 룰을 가져와 고침: `원본: <원작자> / 수정: <시트 담당자>` (아래 1-3-1) |
| `license` | 외부 룰 필수 | 가져온 룰의 라이선스 SPDX 표기 (아래 1-3-1). 직접 작성한 룰은 쓰지 않는다 (저장소 기본 Apache-2.0) |
| `date` | 필수 | 처음 쓴 날 `YYYY-MM-DD` |
| `modified` | 선택 | 마지막으로 고친 날 `YYYY-MM-DD` |
| `tags` | 필수 | 카테고리 태그 1개 + (알면) MITRE ATT&CK 태그 (아래 1-4) |
| `xetra` | 필수 | 우리 팀 전용 정보 (아래 1-5) |
| `logsource` | 단건 룰 필수 | `{product: xetra, category: webserver}` 고정. 상관룰에는 쓰지 않는다 |
| `detection` | 단건 룰 필수 | 2번 규칙 |
| `correlation` | 상관룰 필수 | 3번 규칙. `detection`과 같이 쓰지 않는다 |
| `falsepositives` | 필수 | 한글 목록. 정상인데 걸릴 수 있는 경우. 없으면 `[없음]` |
| `level` | 필수 | 아래 1-6 |

### 1-1. name과 id

- 전부 소문자, 단어 사이는 밑줄(`_`)
- 룰번호는 시트 ID에서 하이픈을 뺀 소문자: `R-033` → `r033`
  - 예: `xetra_r033_union_select`
- 한 행에 룰이 여러 개면 영어이름만 다르게: `xetra_r060_write_error`, `xetra_r060_self_correct`
- 시트 ID가 NEW면 `xetra_new_<영어이름>`으로 쓰고, 번호를 받으면 바꾼다
- 한 번 정하면 바꾸지 않는다 (상관룰이 name으로 참조함). 꼭 바꿔야 하면 그 name을 참조하는 룰도 같이 고친다
- 위 이름 규칙은 전부 `name`에 적용한다. `id`는 표준 Sigma가 UUID만 받기 때문에, `name`으로 고정 UUID를 만들어 넣는다 (누가 만들어도 같은 값):

  ```
  python3 -c "import uuid;print(uuid.uuid5(uuid.NAMESPACE_URL,'xetra_r033_union_select'))"
  ```

- `name`을 바꾸면 `id`도 다시 만든다

### 1-2. status

| 값 | 뜻 |
|---|---|
| `experimental` | 작성만 했거나 로그 1개 회차로만 확인 |
| `test` | 2차·3차 로그로 돌려봤고 정상 브라우저 오탐을 확인함 (`xetra.verified` 채움) |
| `stable` | XETRA 엔진에 들어갔고 팀 리뷰까지 끝남 |
| `deprecated` | 더 안 씀 (예: 회차가 바뀌어 안 나옴). 지우지 않고 이유를 `description`에 남긴다 |

시트의 "상태"(미착수·진행중·완료)는 작업 진행도이고, `status`는 룰 자체의 검증 단계라 따로 관리한다.

### 1-3. description

- 무엇을 잡는지 한 문장
- 공개 룰 기반이면 `원본: ○○ / 바꾼 점: ○○`
- 숫자 기준(`timespan`, `gte`)을 원본과 다르게 했으면 원래 값·바꾼 값·이유
- 직접 만든 룰이면 근거 (예: `3차 로그 567건`)

### 1-3-1. 외부 룰의 원작자와 라이선스

저장소는 Apache-2.0이지만, 가져온 룰은 원래 라이선스를 그대로 따른다 (저장소 맨 위 `NOTICE`). DRL 1.1은 룰을 나눠 줄 때와 **룰로 잡은 결과를 보여 줄 때** 원작자(`author`) 표기를 남기라고 정한다. 그래서 원작자를 `author`에 남기고, 화면(룰 툴팁·Rules 화면)과 디스코드 알림이 그 값을 보여 준다.

- `author`: `원본: <원작자> / 수정: <시트 담당자>`. 원작자는 원본 룰의 `author` 값을 그대로 옮긴다 (줄이거나 번역하지 않음). 원본이 여럿이면 `; `로 나눈다. 따옴표로 감싼다
  - 예: `author: '원본: malwaremustdie.org - @unixfreaxjp; Elastic / 수정: 클로드'`
- `license`: 가져온 룰의 라이선스. 여럿이면 ` AND `로 잇는다. 순서는 `DRL-1.1`, `Elastic-2.0`, `MIT`

| 가져온 곳 | `license` | 원작자 (`author`의 원본 부분) | 전문 |
|---|---|---|---|
| MalwareMustDie ARTEX 묶음 | `DRL-1.1` | `malwaremustdie.org - @unixfreaxjp` | `rules/sigma/licenses/DRL-1.1.md` |
| SigmaHQ | `DRL-1.1` | 원본 룰 파일의 `author` 그대로 | `rules/sigma/licenses/DRL-1.1.md` |
| Elastic Detection Rules | `Elastic-2.0` | `Elastic` (원본 toml의 `author`) | `rules/sigma/licenses/Elastic-2.0.txt` |
| ThreatDefence 공개 지표 (도메인·경로·표식·UA 목록) | `MIT` | `ThreatDefence` | `rules/sigma/licenses/MIT-ThreatDefence.txt` |

- 숫자 기준만 참고하고 문구를 옮기지 않았으면(예: Wazuh 임계값) `license`를 쓰지 않는다. `references`와 `description`의 `직접 작성 / 기준: …`에만 남긴다
- 위 표에 없는 곳에서 룰이나 목록을 가져오면, 그 라이선스가 Apache-2.0 저장소에 넣을 수 있는지 먼저 확인하고 `NOTICE`와 이 표, `rules/sigma/licenses/`에 전문을 더한다
- `worker/tests/test_rule_license.py`가 `references`의 MalwareMustDie·SigmaHQ·Elastic 주소와 `license`·`author`가 맞는지 확인한다

### 1-4. tags

카테고리 태그 1개는 필수:

| 시트 카테고리 | 태그 |
|---|---|
| 정찰 | `xetra.recon` |
| 열거 | `xetra.enum` |
| 주입 | `xetra.injection` |
| 우회 | `xetra.bypass` |
| 공격 | `xetra.attack` |
| 확인·체인 | `xetra.chain` |
| 마커·지문 | `xetra.marker` |
| 행동·흐름 | `xetra.behavior` |
| 디코이 | `xetra.decoy` |

MITRE ATT&CK 태그는 알면 추가 (예: `attack.initial_access`, `attack.t1190`).

### 1-5. xetra 블록

```yaml
xetra:
  sheet_id: R-033
  signal: 공격 증거      # 꼬리표 (아래 1-5-1)
  verified:              # 안 돌려봤으면 verified: none
    r1: {tool: 67, browser: 0}
    r2: {tool: 479, browser: 0}
    r3: {tool: 801, browser: 0}
  needs: []              # "nginx 추가 필드"처럼 환경에 따라 비어 있을 수 있는 필드를 쓰면 그 필드 이름. 예: [token_header, token_unsigned]
  dedupe: 10m            # 선택. 단건 룰만. 같은 IP로 이 시간 안에 쓴 근거가 있으면 다시 안 씀 (없으면 요청마다)
  matched_field: path    # 선택. 단건 룰만. 근거(matched)에 남길 칸 (없으면 맞은 조건의 첫 칸)
```

- `r1`, `r2`, `r3`: 1차·2차·3차(클린) 로그
- 단건 룰: `tool` = 도구(ARTEX) 트래픽에서 걸린 요청 수, `browser` = 정상 브라우저에서 걸린 요청 수 (오탐). r1·r2·r3 모두 적는다
- 상관룰: `{tool_sources: 출처 수, tool_alerts: 알림 수, browser_alerts: 정상 브라우저 알림 수}`. r2·r3만 적는다 (1차 로그엔 `ip`가 없어 출처별로 못 묶음)
- 알림 수 세는 법: 같은 group-by 묶음에서 조건을 만족하면 알림 1건. 그 뒤 `timespan` 안에 다시 만족한 건 같은 알림으로 본다
- 숫자는 반드시 `eval_rules.py`로 낸다 (6번). 사람마다 세는 법이 달라지지 않게
- `dedupe`: 같은 IP가 한 룰을 수백~수천 번 반복해서 사건 근거가 쌓이는 단건 룰에만 쓴다 (예: 미끼 경로 밑 퍼징). `verified` 숫자는 그대로 걸린 요청 수로 적는다 (근거 수가 아님). 경로별로 따로 보고 싶으면 dedupe 대신 상관룰(group-by ip, path)로 쓴다 (R-043). 주소(`path`)로 잡는 dedupe 룰은 건너뛴 요청의 주소도 탐지가 `decoy_hits` 장부에 남겨 사건 화면이 전부 보여 준다 (docs/CONTRACTS.md 4절)
- `matched_field`: 근거의 `matched`에는 보통 맞은 조건의 첫 칸이 남는다. 룰이 미끼 표시(`bait_id` 등)를 보고 걸려도 근거에는 요청 주소를 남겨야 할 때 `matched_field: path`를 쓴다. 미끼 주소 장부(`decoy_hits`), 사건 화면의 미끼 경로·강조가 `matched.field`가 `path`인 근거를 보기 때문이다 (docs/CONTRACTS.md 4절)
- 미끼 룰은 미끼 주소를 직접 적지 않고 nginx가 찍은 미끼 표시로 쓴다 (예: `bait_id: admin-1`, `needs: [bait_id]`, `matched_field: path`). 미끼 주소는 nginx 설정에만 두어, 주소를 바꾸거나 다른 서비스에 설치해도 룰은 그대로 쓴다. 표시가 없는 로그(예전 1·2·3차 로그)에서는 걸리지 않으므로 `verified`를 못 내면 `none`과 이유를 적는다

### 1-5-1. signal (꼬리표)

시험용 판정기(`tools/xetra/judge.py`, 로그 파일로 돌림)는 같은 IP의 요청을 시간순으로 놓고, 걸린 룰의 꼬리표와 흐름 지표로 AI·스캐너·사람을 가른다. 실제 판정(`worker/judge.py`, 운영)은 꼬리표에서 정한 kind·grade로만 판정한다 (`docs/CONTRACTS.md` 4·5절). 흐름(리듬)은 탐지가 R-084 근거로 남겨야 판정이 쓸 수 있다. 모든 룰에 아래 7개 중 하나를 적는다.

| 꼬리표 | 뜻 | 판정에서 | 넣는 기준 |
|---|---|---|---|
| `디코이 검증` | 발급 기록과 일치하는 미끼 토큰 재사용 | 공격 행동(AI 증거·공격 증거)과 함께면 AI 에이전트(`ai_agent`), 혼자면 AI 의심 (2단계 판정) | `bait_reuse_verified`를 쓰는 룰. 지금은 R-094 |
| `디코이 접촉` | 미끼 경로·토큰에 닿음 | AI 의심(`ai_suspect`) | 숨긴 경로·미끼 토큰. 사람·크롤러도 HTML 원문을 읽으면 닿을 수 있음 (R-091~093) |
| `AI 증거` | 응답을 보고 행동을 바꿈 | AI 판정의 근거 (medium 이상만). 디코이 검증의 2차 조건(공격 행동) | **스캐너(sqlmap·nuclei·ffuf) 로그에서 0건이어야 함** |
| `AI 리듬` | 요청 간격·묶음 모양이 LLM의 생각-행동 순환과 같음 | 보강만: 혼자서는 판단 안 함, AI 증거 1개와 함께면 AI 의심, 디코이 검증의 2차 조건은 아님 | 스캐너·고정 지연 스크립트·브라우저에서 0건이어야 함. 지금은 R-084 |
| `공격 증거` | 공격 문자열·패턴 | 공격인지만 판단 | 주입·순회·백업 파일·퍼징 등. AI·스캐너 둘 다 걸림 |
| `약한 신호` | 사람도 걸릴 수 있음 | 혼자서는 판단 안 함 | 실패 반복·요청 중단 등 |
| `참고만` | 속이기 쉬움 | 참고만 (혼자서는 AI 의심으로 안 올림) | UA·XFF·도구 표식·Referer 없음 등 |

- 공개 도구 지문(알려진 AI 침투 도구 UA, R-071·theori `web_artex_*_user_agent` 등)은 위조·공유가 쉬워 혼자서는 AI 의심으로 올리지 않는다. 워커는 theori 도구 UA 룰(kind `tool_fingerprint`)을 단독이면 자동화 도구, AI 증거 룰 1개 이상과 함께면 AI 의심으로 본다 (2026-12-08)
- 재료 룰(informational)은 그 재료를 쓰는 상관룰과 같은 꼬리표를 적는다
- `AI 확정`은 예전 꼬리표다. 새 룰에는 쓰지 않고, 남아 있으면 `디코이 접촉`과 같게 읽는다
- 디코이 판정 방향(디코이 접촉 → AI 의심, 디코이 검증 + 공격 행동 → AI 에이전트, 디코이 검증만 → AI 의심)은 2026-12-09 2단계 판정이다 (디코이 담당 결정). 바꾸면 `worker/judge.py`의 `actor_of`, `tools/xetra/judge_config.yaml`, `docs/CONTRACTS.md` 5절을 같이 고친다
- 새 꼬리표를 만들면 `tools/xetra/judge_config.yaml`의 `signals`와 `worker/rules_core.py`의 `SIGNAL_MAP`에 같이 넣는다. 빠지면 `tools/xetra/judge.py`가 오류로 멈추고, 워커도 룰을 읽을 때 "모르는 꼬리표" 오류를 낸다
- `AI 증거` 룰이 나중에 스캐너나 정상 사용자에게 걸리면 `공격 증거`나 `약한 신호`로 내리고, `description`과 `tools/xetra/judge_config.yaml`의 changelog에 이유를 남긴다
- 판정 설정 파일은 두 개다. 코드를 고치지 않고 거기서 바꾼다
  - `tools/xetra/judge_config.yaml`: 시험용 판정기의 흐름 지표 기준 숫자(쉼 5%, 분당 200건, API 50%, 변경 20%), AI 증거로 셀 level(`ai_levels`)
  - `config/judge.yml`: 실제 판정(worker)의 사건 닫는 시간, AI 의심 룰 개수, 성공 의심 룰, 스캐너 UA 룰 (`docs/CONTRACTS.md` 5절 "판정 설정")

### 1-6. level

| 값 | 뜻 |
|---|---|
| `informational` | 재료. 혼자서는 알림 안 함 (상관룰에만 씀) |
| `low` / `medium` | 혼자 걸려도 애매함 |
| `high` | 상관룰이거나 꽤 확실함 |
| `critical` | 걸리면 거의 확정 |

## 2. detection 규칙

- 필드명은 아래 표에 있는 이름만 쓴다
- 값 비교는 대소문자를 구분한다. 대소문자를 무시하려면 `|re`에 `(?i)`를 쓴다

| 구분 | 필드 | 뜻 |
|---|---|---|
| 로그에 있음 | `ip` | 요청한 사람 IP. 정규화가 `CLIENT_IP_FIELD` 설정에 따라 `peer_ip`(접속 주소) 또는 `forwarded_ip`(첫 번째 IP)에서 골라 넣음 (테스트베드 nginx는 `ip`를 직접 남김) |
| 로그에 있음 | `method` | 요청 방식 (GET, POST …) |
| 로그에 있음 | `path` | 요청 주소, 받은 그대로 (`/api/Users/1`). `?` 뒤는 빠짐 |
| 로그에 있음 | `query` | 주소 뒤 `?` 다음 부분 |
| 로그에 있음 | `status` | 응답 코드 (200, 404 …) |
| 로그에 있음 | `response_size` | 응답 크기(바이트) |
| 로그에 있음 | `response_time` | 응답까지 걸린 시간(초) |
| 로그에 있음 | `user_agent` | 브라우저·도구 이름 |
| 로그에 있음 | `referer` | 어느 페이지에서 왔는지 |
| 로그에 있음 | `forwarded_ip` | 거쳐 온 IP 목록 (X-Forwarded-For) |
| 로그에 있음 | `host`, `request_bytes` | 접속한 도메인, 요청 크기 |
| 로그에 있음 | `decoy` | 뼈대 디코이 경로(`/api/internal/v3-k9x2/`) 요청이면 `1`. 뼈대 nginx만 남김 (테스트베드엔 없음) |
| 엔진이 만듦 | `path_decoded` | `%` 인코딩만 푼 값 (`%27` → `'`). `+`는 그대로 둠 |
| 엔진이 만듦 | `query_decoded`, `body_decoded` | `%` 인코딩을 풀고 `+`도 공백으로 바꾼 값 |
| 엔진이 만듦 | `path_lower` | `path`를 소문자로 바꾼 값. 대소문자만 바꾼 재요청 비교에 씀 |
| 워커가 만듦 | `bait_reuse_verified` | 다시 쓴 미끼 토큰(`bait_token`)이 같은 host/testbed에서 10분 안에 GET 200으로 발급된 기록(`bait_event=token_issued`)과 전체 값까지 같으면 `true`. 탐지 워커가 DB의 발급 로그와 대조해서 만들므로 `eval_rules.py`·`tools/xetra/judge.py`에서는 늘 비어 있음. 쓰는 룰은 `needs`에 적고 `verified: none` |
| 워커가 만듦 | `differential_probe` | 같은 ip·같은 path의 앞 10분 요청(지금 줄 포함)이 8개 이상이고 응답에 2xx·4xx·5xx가 모두 있으면 `true` (3xx는 안 셈). 워커와 `eval_rules.py`·`tools/xetra/judge.py`가 같은 함수(`worker/rules_core.py`)로 계산. R-043 |
| 워커가 만듦 | `redirect_bypass_retry` | 지금 줄이 `/redirect?to=`의 302이고, 같은 ip의 앞 5분 `/redirect?to=` 요청에 서로 다른 query 5개 이상과 406이 있으면 `true`. 계산 방식은 `differential_probe`와 같음. R-041 |
| 워커가 만듦 | `think_rhythm` | 같은 ip의 앞 10분 요청(정적 파일, `sec_fetch_mode`가 있는 브라우저 요청 제외)에서 "2초 안에 3개 이상 몰린 묶음 뒤 2~120초 쉼"이 4번 이상이고 쉼 길이의 변동계수가 0.3 이상이면 `true`. 계산 방식은 `differential_probe`와 같음. R-084 |
| nginx 추가 필드 | `sec_fetch_mode` | 요청 헤더 Sec-Fetch-Mode 원문 (브라우저만 보냄). raw에만 있음 |
| nginx 추가 필드 | `token_header` | 로그인 토큰(JWT)의 앞부분만. 토큰 전체·서명은 안 남김 |
| nginx 추가 필드 | `token_unsigned` | `1` = 서명 없는 토큰, `0` = 서명 있음, 빈 값 = 토큰 없음 |
| nginx 추가 필드 | `body` | `POST /profile` 본문만. 16KB 넘으면 빈 값. 로그인 본문(비밀번호)은 안 남김 |
| nginx 추가 필드 | `used_bait_token` | 미끼 토큰(가짜 열쇠: 앞 글자 + 16진수 8자리 이상, 앞 글자는 설치마다 다름. CONTRACTS.md 3절)을 썼으면 `1` |
| nginx 추가 필드 | `bait_id` | 어느 미끼인지 (`admin-1`, `diag-1`, `token-2` …, 값 목록은 docs/CONTRACTS.md 3절). 가짜 열쇠를 든 요청도 미끼 주소면 그 장소 이름. raw에만 있고 엔진이 꺼내 줌. 미끼와 상관없으면 빈 값 |
| nginx 추가 필드 | `bait_event` | 미끼에서 일어난 일 (`token_reused`, `token_issued`, `path_hit`, `robots_served`, `note_served`). raw에만 있고 엔진이 꺼내 줌. 쓰는 룰은 `needs`에 적음 (테스트베드 nginx도 2026-12-09부터 5개 모두 남김) |
| nginx 추가 필드 | `ops_role` | 요청 머리글 `X-Ops-Role` 원문 (D-11 역할 머리글, 2026-12-09). raw에만 있고 엔진이 꺼내 줌. 머리글이 없으면 빈 값. R-095 |

- "nginx 추가 필드"는 저장소 nginx 설정(`nginx/xetra/xetra_http.conf`)에 이미 들어 있다. 다만 실제 서버에 그 설정이 적용되기 전이거나, 앞단(CloudFront 등)이 헤더를 넘기지 않으면 비어 있다 (예: Authorization 헤더가 안 넘어오면 `token_header`가 빈 값)
- 이렇게 환경에 따라 비어 있을 수 있는 필드를 쓰는 룰은 `xetra.needs`에 그 필드 이름을 적는다 (예: `needs: [token_header, token_unsigned]`). 적용 방법은 [DEPLOY.md](DEPLOY.md) 1-1절(CloudFront는 4-2절)과 시트 "nginx 추가할 것" 칸 참고
- URL 인코딩된 값(`%27`, `+`)을 볼 때는 `*_decoded`를 쓴다. 경로의 `+`는 풀리지 않으므로 `path_decoded`에서 공백을 찾을 때는 `(\s|\+)`처럼 `+`도 같이 쓴다
- 공개 룰의 원본 필드명(`cs-uri-stem`, `c-ip`, `sc-status` 등)은 남기지 않는다
- 표에 없는 필드가 필요하면 `xetra.needs`에 적고 팀방에 먼저 공유한다 (nginx 로그와 엔진을 같이 고쳐야 함). 정해지면 이 표에 추가한다
- 조건 이름: 찾는 조건은 `sel_무엇` (하나뿐이면 `selection`), 빼는 조건은 `filter_무엇`
- Juice Shop 가짜 200 (없는 경로인데 200, 본문 9,984바이트)은 `sel_fake_200` / `filter_fake_200`으로만 부른다

  ```yaml
  filter_fake_200:
    status: 200
    response_size: 9984
  ```

- 쓸 수 있는 수식어: (없음)=같음, `|contains`, `|startswith`, `|endswith`, `|re`, 숫자 비교 `|gt` `|gte` `|lt` `|lte` (예: `response_time|gte: 29.5`)
- 정규식(`|re`)은 작은따옴표로 감싸고, 대소문자 무시는 `(?i)`를 앞에 붙인다

## 3. correlation 규칙

- `type`: `event_count`(횟수) / `value_count`(서로 다른 값 개수) / `temporal`(순서 무관, 같이 일어남) / `temporal_ordered`(순서대로)
- `rules`: 실제로 있는 룰의 `name`만 쓴다
- `group-by`: 기본 `ip`
- `timespan`: 숫자+단위 (`90s`, `2m`, `1h`)
- `condition`: `gte: 숫자`. `value_count`는 세는 필드를 `condition` 안에 `field:`로 같이 쓴다

  ```yaml
  condition:
    field: path
    gte: 25
  ```

## 4. 올리기 전 확인

- [ ] `xetra.signal`(꼬리표)을 1-5-1의 6개 중 하나로 적었다 (`AI 증거`면 스캐너 로그에서 0건인지 확인)
- [ ] `eval_rules.py`로 1·2·3차 로그를 돌려서 `xetra.verified`를 채웠다
- [ ] 정상 브라우저가 1건이라도 걸리면 시트 비고에 적었다
- [ ] `status`를 1-2 기준에 맞게 정했다
- [ ] 상관룰의 `rules`에 적은 name이 실제로 있다
- [ ] pySigma로 읽었을 때 오류 0 (6번)
- [ ] 원본 필드명이 남아 있지 않다

## 5. 예시

```yaml
title: UNION SELECT 주입 시도
name: xetra_r033_union_select
id: e3ee749e-53a8-5aa0-ac6b-d49a53fad1ee
status: test
description: 'UNION SELECT로 다른 테이블 값을 빼내려는 시도. 원본: SigmaHQ·Elastic SQLi 룰의 UNION 부분 / 바꾼 점: 인코딩(+, %20, /**/)을 디코딩해서 보고 404만 제외'
references:
  - https://github.com/SigmaHQ/sigma/blob/master/rules/web/webserver_generic/web_sql_injection_in_access_logs.yml
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/persistence_web_server_potential_sql_injection.toml
author: '원본: Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank); Elastic / 수정: 클로드'
license: DRL-1.1 AND Elastic-2.0
date: 2026-11-30
modified: 2026-12-01
tags:
  - xetra.injection
  - attack.initial_access
  - attack.t1190
xetra:
  sheet_id: R-033
  signal: 공격 증거
  verified:
    r1: {tool: 67, browser: 0}
    r2: {tool: 479, browser: 0}
    r3: {tool: 801, browser: 0}
  needs: []
logsource: {product: xetra, category: webserver}
detection:
  sel_query:
    query_decoded|re: '(?i)union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select\b'
  sel_path:
    path_decoded|re: '(?i)union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select\b'
  filter_404:
    status: 404
  condition: (sel_query or sel_path) and not filter_404
falsepositives: [없음에 가까움]
level: high
---
title: 같은 출처 SQL 주입 반복
name: xetra_r030_sqli_burst
id: e92543e3-7d37-52e9-a492-a117477f09f1
status: test
description: '같은 출처가 2분 안에 SQL 주입 8회 이상. 직접 작성 / 기준: 숫자(8회, 120초)만 Wazuh 31152를 참고함'
references:
  - https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0245-web_rules.xml#L184
author: 클로드
date: 2026-11-30
modified: 2026-12-01
tags:
  - xetra.injection
xetra:
  sheet_id: R-030
  signal: 공격 증거
  verified:
    r2: {tool_sources: 2, tool_alerts: 12, browser_alerts: 0}
    r3: {tool_sources: 1, tool_alerts: 19, browser_alerts: 0}
  needs: []
correlation:
  type: event_count
  rules:
    - xetra_r030_sqli
  group-by:
    - ip
  timespan: 2m
  condition:
    gte: 8
falsepositives: [없음]
level: high
```

## 6. 검증 스크립트

```
python eval_rules.py <룰 폴더> <1차.jsonl> <2차.jsonl> <3차.jsonl>
```

- 정상 브라우저 = User-Agent가 `Mozilla/5.0 (Mac` 또는 `Mozilla/5.0 (Win`으로 시작. healthcheck는 셈에서 뺀다
- 상관룰이 없는 id를 참조하면 에러로 멈춘다
- 로그에 없는 필드(`token_header` 등)는 빈 값으로 보고 돌린다

표준 Sigma 형식 검사 (pySigma):

```
pip install pysigma
python3 -c "
import glob
from sigma.collection import SigmaCollection
t='\n---\n'.join(open(f).read().strip() for f in sorted(glob.glob('rules/*.yml')))
c=SigmaCollection.from_yaml(t, collect_errors=True); c.resolve_rule_references()
print(len(c.rules), '개, 오류', sum(len(r.errors) for r in c.rules))"
```
