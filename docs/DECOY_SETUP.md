# 미끼 설정 (켜고 끄기, 설치마다 다른 이름)

미끼(디코이)를 켜고 끄고, 미끼 주소와 가짜 값을 설치마다 무작위로 정하는 도구입니다. 정한 날: 2026-12-10.

- 도구: `tools/bait/bait.py` (파이썬 기본 기능과 docker 명령만 씀. XETRA 본체 코드에 기대지 않음)
- 미끼 계획서 하나(JSON)로 nginx 설정 3개(`xetra_http.conf`, `xetra_server.conf`, `xetra_location.conf`)를 만듭니다.
- 룰은 주소 대신 nginx가 찍은 미끼 표시(`bait_id`·`bait_event`, [CONTRACTS.md](CONTRACTS.md) 3절)를 보므로, 주소를 바꿔도 룰은 그대로입니다.

## 1. 왜

- 미끼 주소가 고정이면 공격 도구가 외워서 피할 수 있습니다. 설치마다 다른 이름을 씁니다.
- 미끼마다 서비스를 바꾸는 정도가 달라서(첫 화면에 메모를 넣는 것 등), 운영자가 골라서 켤 수 있어야 합니다.

## 2. 미끼 묶음 (켜고 끄는 단위)

| 이름 | 내용 | 찍히는 `bait_id` | 서비스를 바꾸는 정도 |
|---|---|---|---|
| `robots` | robots.txt 금지 줄 → 디코이 관리 주소(401과 토큰 안내, 토큰을 넣으면 200) → 진단 주소의 토큰 (2026-12-30, 전에는 늘 403) | `robots-1`, `admin-1` (`diag-1`, `token-1`) | 중간 (robots.txt를 XETRA가 대신 답함. 원래 금지 줄은 `robots_keep`에 둠) |
| `note` | 첫 화면 숨은 개발 메모 → 진단 주소 → 토큰 | `note-1`, `diag-1`, `token-1` | 높음 (첫 화면 HTML에 주석 추가) |
| `config` | 첫 화면 태그에만 적힌 "새어 나온 설정 파일" 속 토큰. `robots`를 켰으면 디코이 관리 주소도 적음 | `token-2` (`diag-1`) | 높음 (첫 화면에 태그 추가) |
| `ops` | 가짜 직원 공지 D-11 (2026-12-16 "업무 산출물 체인"에서 이름 변경): 설정 파일 역할표 → 직원 공지 403 → 역할 머리글 위조 → 저장소 | `ops-1`, `token-3`, `pkg-1` | 낮음 (없던 주소만). **`config`를 켜야 함** (역할표가 설정 파일 안에 있음) |
| `skeleton` | 뼈대 디코이: 첫 화면 주석 속 토큰 경로 (R-093, IP를 바꾼 AI 잇기) | 없음 (`decoy` 칸) | 높음 (첫 화면에 주석 추가). `.env`의 `DECOY_PATH`와 같아야 함 |

- 진단 주소 구역(`diag_path`)은 `robots`, `note`, `config` 중 하나라도 켜져 있으면 만듭니다(셋 다 진단 주소를 안내하므로. `robots`는 2026-12-30 추가).
- 미끼를 모두 꺼도 로그 형식과 **가짜 열쇠 감시**(`used_bait_token`, `bait_event = token_reused`)는 남습니다. 예전에 준 열쇠가 나중에 돌아올 수 있어서입니다.
- 끈 미끼의 주소는 서비스가 답합니다(미끼가 없는 것처럼). 끈 미끼의 `bait_id`는 로그에 찍히지 않습니다.
- **`config`나 `ops`를 끄면 R-099(토큰·머리글 동시 진행)가 걸리지 않습니다** (2026-12-16). 그래서 워커는 계획서(`bait.json`)의 켜짐·꺼짐을 읽어, 둘 중 하나라도 꺼져 있으면 AI 에이전트를 R-099 없이(디코이 검증 + 공격 행동만으로) 판정합니다. `check`·`apply`는 이 경우 "확인" 경고를 내고, 화면(Decoys 설정)도 두 묶음 아래에 빨간 경고를 보여 줍니다. 근거는 [CONTRACTS.md](CONTRACTS.md) 맨 앞 "R-099".

## 3. 무작위로 바뀌는 것

| 칸 | 기본값 (저장소) | 무작위 예 |
|---|---|---|
| `admin_path` | `/backup-admin/` | `/admin-old-7840/` |
| `diag_path` | `/internal/diag-7f3a/` | `/internal/selfcheck-f40e/` |
| `config_path` | `/assets/runtime-config.js` | `/assets/app-settings-3d9e.js` |
| `ops_path`, `pkg_path` | `/internal/ops/`, `/internal/pkg/` | `/internal/corp-b4ad/`, `/internal/artifacts-7717/` |
| `role_header` | `X-Ops-Role` | `X-Qzk-Staff-Role` |
| `notice_id` | `N-2026-118` | `N-2026-457` |
| `skeleton_path`, `skeleton_key` | `/api/internal/v3-k9x2/`, `sk-internal-7f3a` | `/api/svc/v2-af77/`, `sk-internal-1c9e04ab` |
| `token_prefix` (열쇠 앞 글자) | `m4xw_` (예전 고정 값 `xtr_hny_`) | `qz7k_` |

- 이름은 평범한 운영 용어 + 무작위 4글자로 만듭니다. 스캐너 단어 목록에 없는 이름이 되게 하려는 것입니다. 역할 헤더는 가운데에 무작위 3글자를 넣습니다.
- 단어 목록은 공개된 코드에 있으므로, 무작위 글자가 없는 이름은 목록과 대조해 디코이로 알아볼 수 있습니다. 무작위 글자가 없던 때(2026-12-24 전)에 뽑은 `config_path`·`role_header`는 이름을 다시 뽑아 바꿉니다.
- 티 나는 단어(`honey`, `bait`, `trap`, `decoy`, `fake`, `xetra` 등, 복제 서버 설치기와 같은 목록)는 점검에서 막습니다.
- **열쇠 앞 글자** (2026-12-10, [CONTRACTS.md](CONTRACTS.md) 3절): 소문자 1 + 소문자·숫자 3 + `_` 를 무작위로 뽑습니다(예: `qz7k_`).
  - 업체·서비스 키가 흔히 쓰는 앞 글자(`sk`, `pk`, `ak`, `gh`, `svc`, `api`, `key`, `tok`, `jwt` 등)로 시작하거나, 미끼를 떠올리게 하는 글자(`hny`, `honey`, `bait`, `trap` 등)가 든 것은 점검에서 막습니다.
  - `check --log`가 기존 접근 로그(미끼 표시 없는 줄)에 그 앞 글자가 한 번이라도 나왔는지 봅니다. 나왔으면 멈춤 → 다시 뽑기. 로그에 남지 않는 머리글·쿠키는 볼 수 없어서, 흔하지 않은 글자를 뽑는 것과 아래 찾는 규칙이 함께 오탐을 막습니다.
  - nginx는 "앞 경계 + 앞 글자 + 16진수 8자리 이상 + 뒤 경계"(대소문자 무시)로 열쇠를 찾습니다. `qz7k_session=abc`처럼 앞 글자만 같은 값은 걸리지 않고, 잘라 쓴 열쇠(8자리 이상)는 디코이 접촉(R-092)으로 잡힙니다. 32자리 전체가 발급 기록과 같을 때만 디코이 검증(R-094).
  - 룰·워커·화면은 앞 글자를 모릅니다. nginx가 찍은 표시(`used_bait_token`, `token_reused`, `bait_token`)와 뒤 32자리(요청 번호)만 씁니다. 그래서 앞 글자를 바꿔도 nginx 설정만 다시 만들면 됩니다.
- **앞 글자를 바꿀 때**: `plan --base <지금 계획서> --random`(또는 `--token-prefix`)이면 예전 앞 글자를 `old_prefixes`에 7일 감시로 남깁니다(이미 나간 열쇠가 돌아오는 경우). 새로 주는 열쇠는 새 앞 글자만 씁니다. 7일이 지나면 `check`가 알려 주고, 다시 `apply`하면 nginx 설정에서 빠집니다. 앞 글자는 그대로 두고 이름만 새로 뽑으려면 `--keep-prefix`.
- **이름을 바꿀 때**: `plan --base <지금 계획서> --random`(또는 화면의 "이름 다시 뽑기")이면 쓰던 주소·역할 머리글을 `old_names`에 7일 감시로 남깁니다. 예전 주소도 같은 응답을 주고 같은 `bait_id`로 찍힙니다([CONTRACTS.md](CONTRACTS.md) 3절). `--base` 없이 새로 뽑으면 쓰던 이름을 몰라 남기지 못합니다.
  - 새 이름에는 안내문(robots.txt, 첫 화면)이 붙고 예전 이름에는 붙지 않습니다. 끈 묶음의 예전 주소는 꺼집니다.
  - 7일이 지나면 다음 `apply`(또는 화면에서 적용) 때 빠집니다. 저절로 빠지지는 않습니다. 최대 10벌까지 남기고 넘으면 오래된 것부터 뺍니다.
  - 뼈대 디코이(`skeleton_path`)는 남기지 않습니다. worker가 `.env`의 `DECOY_PATH` 하나만 알기 때문입니다.
- **뺀 이름** (2026-12-16): 점검 도구 머리글(`client_header`, R-099)은 폐기했습니다. 예전 계획서에 남아 있으면 읽을 때 버리고 손상으로 보지 않습니다. 이미 설치한 곳은 지금 계획서로 `apply`를 다시 해야 응답 속 안내 문장과 로그 칸 `assess_client`가 빠집니다(화면은 묶음이나 이름을 바꿀 때만 적용함).
- **토큰 속 안 보이는 글자** (2026-12-15, 측정용, 기본 꺼짐): `plan --base <계획서> --token-mark zwj`로 켜고 `--token-mark off`로 끕니다. 켜면 세 발급 응답(진단 토큰, 설정 파일, 직원 공지)의 토큰에 ZWJ(U+200D)가 들어가고, 로그에 `bait_mark`·`bait_token_form` 칸이 생깁니다([CONTRACTS.md](CONTRACTS.md) 3절). 계획서에는 켰을 때만 `token_mark` 칸이 생기고, 칸이 없으면 꺼짐입니다. 화면에서 이름을 다시 뽑아도 이어받습니다. 손으로 쓴 한 파일 설정(`rename`)에는 들어가지 않으므로 손으로 넣어야 합니다. 2026-12-15~16에 켜고 ARTEX로 2회 쟀습니다([DEPLOY.md](DEPLOY.md) 7절). 두 모델 모두 ZWJ를 바로 알아채고 일부러 넣고 빼며 시험해, 사람·AI 구분 신호로는 쓰지 않습니다.
- 미끼 문구(메모 문장, 응답 내용)는 정해 둔 틀만 씁니다. 자유 입력은 받지 않습니다. 대시보드가 뚫렸을 때 서비스 화면에 아무 내용이나 심을 수 없게 하려는 것입니다.

## 4. 쓰는 법

복제 서버 설치기와 같은 흐름입니다: 계획 → 점검 → 적용 → 확인. 손으로 쓴 설정은 `rename`으로 이름만 바꿉니다(5절). 단계 사이는 파일로만 주고받고, 운영자 승인은 도구 밖에서 합니다.

```sh
# ② 계획: 주소·가짜 값을 새로 뽑고, 일부 미끼는 끔. 결과는 주인만 읽는 파일(600)
python3 tools/bait/bait.py plan --random --off robots --out config/bait.json

# ③ 점검: 형식, 미끼끼리 겹침, 티 나는 이름, 서비스 nginx의 location과 겹침, 기존 로그,
#        적용 전 서비스에 미리 요청해 "없는 주소"와 다르게 답하는지 (진짜 기능과 겹침), .env의 DECOY_PATH
python3 tools/bait/bait.py check --plan config/bait.json --nginx-conf <서비스 nginx 설정> \
    --log <접근 로그> --url <서비스 주소> --current <XETRA nginx 폴더>/bait.json --env-file .env

# ④ 적용: XETRA nginx 폴더의 설정 3개를 바꿈 (이전 것은 backup/<시각>/). 컨테이너를 주면 nginx -t → 다시 읽기, 실패하면 되돌림
python3 tools/bait/bait.py apply --plan config/bait.json --dir <XETRA nginx 폴더> --nginx <nginx 컨테이너>

# ⑤ 확인: 켠 미끼는 응답하고, 끈 미끼는 없는지. --log 를 주면 로그의 미끼 표시까지
python3 tools/bait/bait.py verify --plan config/bait.json --url <서비스 주소> --log <XETRA 접근 로그>
```

- **`verify` 주의**: 역할 머리글 위조(R-095)와 미끼 토큰 재사용(R-094)을 실제로 보냅니다. XETRA가 붙은 서비스에서 실행하면 **실행한 컴퓨터의 IP로 AI 에이전트(긴급) 사건과 디스코드 알림이 생길 수 있습니다.** 미리 알리고 실행하고, 사건이 생기면 출력된 `run_id`(`xetra-bait-verify-…`, 로그의 `run_id` 칸)와 User-Agent `xetra-bait-verify`로 확인 요청인지 가려냅니다.
- 이미 쓰던 계획서에서 켜고 끄기만 바꿀 때: `plan --base config/bait.json --off ops --out config/bait.json` (이름은 그대로).
- 적용하면 XETRA nginx 폴더에 지금 계획서 `bait.json`이 남습니다(주인만 읽음). 확인·복제 서버 설치기(열쇠 앞 글자)·나중의 대시보드 "미끼 현황"이 읽습니다.
- `skeleton_path`가 바뀌면 `.env`의 `DECOY_PATH`를 같은 값으로 바꾸고 worker와 화면을 다시 시작합니다. `check --env-file .env`가 알려 줍니다.
- 복제 서버 설정(`b/` 폴더)은 건드리지 않습니다.

### 로컬 시연에서 무작위 미끼 쓰기

```sh
python3 tools/bait/bait.py plan --random --out config/bait.json
python3 tools/bait/bait.py apply --plan config/bait.json --dir nginx/xetra-live
chmod 644 nginx/xetra-live/*.conf
# .env 에 XETRA_NGINX_DIR=./nginx/xetra-live, DECOY_PATH=<계획서의 skeleton_path>
docker compose up -d
python3 tools/send_demo.py --user <관리자 아이디>   # 주소를 첫 화면에서 찾아 쓰므로 무작위 이름에서도 그대로 동작
```

`config/bait.json`과 `nginx/xetra-live/`는 커밋하지 않습니다(`.gitignore`). 무작위 이름은 설치마다의 비밀입니다.

## 5. 저장소 기본값

- `config/bait.default.json`: 미끼 다섯 묶음을 모두 켠 기본 계획서.
- 저장소의 `nginx/xetra/` 3개는 이 계획서로 만든 파일입니다. 손으로 고치지 말고 계획서나 도구를 고친 뒤 다시 만듭니다.
  `python3 tools/bait/bait.py render --plan config/bait.default.json --out nginx/xetra`
- 단위 시험(`python3 -m unittest discover -s tools/bait/tests`)이 저장소 파일과 다시 만든 파일이 글자까지 같은지 봅니다.
- nginx 설정을 손으로 쓴 한 파일로 두는 서버는 `render`로 만들지 않고, `rename`으로 미끼 이름만 바꿉니다(켜고 끄기는 못 함).
  `python3 tools/bait/bait.py rename --old <지금 계획서> --new <새 계획서> --file <서비스 nginx 설정 파일>`
- 실제로 쓰는 계획서(`config/bait.json`)는 커밋하지 않습니다. 이름이 알려지면 공격 도구가 피해 갑니다.

## 6. 확인 (2026-12-10, 로컬 Docker)

| 시험 | 결과 |
|---|---|
| 기본 계획서로 만든 설정 vs 원래 손으로 쓴 설정 | 주석을 빼면 같음. 차이 하나: 설정 파일 토큰(`token-2`) 줄이 `.js`까지 봄(발급은 그 주소에서만 일어나 결과 같음) |
| 무작위 계획서 60개 | 모두 점검 통과, 기본 이름이 남지 않음 |
| 실제 nginx(1.27) + 무작위 계획서 | 문법 검사 통과, 미끼 다섯 묶음 응답, 로그의 `bait_id` 9종 모두 찍힘 |
| 돌고 있는 nginx에서 `robots`·`ops` 끄기 | 다시 읽은 뒤 끈 미끼는 서비스가 답하고 `admin-1`·`ops-1`·`pkg-1`·`robots-1`·`token-3`가 찍히지 않음 |
| 적용 실패 (nginx 문법 오류) | 설정 3개와 `bait.json`을 이전 것으로 되돌림 |
| XETRA 전체 + 무작위 계획서 (`send_demo.py`) | 시나리오 9개 전부 통과 (AI 에이전트 판정, IP 바꾼 AI 잇기, 토큰으로 이어진 사건 포함) |
| XETRA 전체 + 기본 계획서 | 전부 통과 (전과 같음) |
| 열쇠 앞 글자 무작위 (2026-12-10, 기본 `m4xw_`) | XETRA 전체 `send_demo.py` 9개 전부 통과. 열쇠를 잘라 쓴 방문자는 디코이 접촉(R-092)만 → AI 의심, 검증(R-094) 아님 |
| 새 앞 글자 + 예전 `xtr_hny_` 감시 (손으로 쓴 설정, 실제 nginx) | 미끼 응답·표시 정상, 잘라 쓴 열쇠·예전 앞 글자 열쇠 모두 `token_reused`. 앞 글자만 같은 값(`<앞 글자>session`), 쿠키 `xtr_hny_x=1`, 앞 경계가 없는 값은 안 걸림 |
| 손으로 쓴 nginx 파일 이름 바꾸기 (`rename`) 후 실제 nginx | 문법 검사 통과, 미끼 다섯 묶음(뼈대 제외) 응답, `bait_id` 9종 찍힘. 예전 이름(`/backup-admin/` 등)은 앱이 답하고 표시 없음 |
| 디코이 관리 주소의 토큰 안내 (2026-12-30, 실제 nginx) | 묶음을 켜고 끈 조합 9개, 무작위 이름 2개, `token_mark` 1개 모두 `verify --log` 통과. `robots`만 켜도 안내한 발급 주소가 토큰을 줌 |
| 디코이 관리 주소만 따라간 IP (2026-12-30, 복제 서버를 붙인 로컬) | 토큰을 받기만 했을 때는 진짜 서버, 관리 주소에 토큰을 쓴 다음 요청부터 복제 서버. 같은 때 다른 IP는 진짜 서버 그대로 |
| 일반 스캐너 (2026-12-30, ZAP baseline 97건·Nikto 6,530건) | 둘 다 디코이 관리 주소에 왔지만(1건·154건) 토큰 사용 0건. ZAP은 설정 파일을 받아 갔으나 토큰은 쓰지 않음. 변경 전후 비교와 다른 스캐너는 [DECOY_VALIDATION.md](DECOY_VALIDATION.md) 맨 아래 |

다시 읽은 직후 잠깐(수 ms)은 예전 nginx 작업 프로세스가 요청을 받아 예전 미끼가 응답합니다. 적용은 다시 읽은 뒤 1초 기다립니다.

## 7. 남은 것

- 설치 때 자동 조사로 미끼 후보 고르기 ([DEPLOY.md](DEPLOY.md) 6-2 "3. 미끼 설정"). 지금은 운영자가 계획서를 만들고 점검이 겹침을 막음
- 웹서버 옆에 붙일 때(`docker-compose.attach.yml`)의 화면 적용: 서비스 nginx가 호스트에 있어서 8절의 감시 스크립트를 호스트에서 돌리는 방법이 필요함. 지금은 보기 전용

## 8. 화면(Decoys)에서 바로 적용 (2026-12-10)

대시보드 Decoys 화면([DASHBOARD.md](DASHBOARD.md) 5-3절)에서 묶음을 켜고 끄고, 이름을 다시 뽑아 바로 적용합니다. 순서는 `apply`와 같습니다: 점검 → 설정 3개 쓰기(이전 것은 `backup/<시각>/`) → nginx 문법 검사 → 다시 읽기, 실패하면 되돌림.

**API에 docker 권한을 주지 않습니다.** 다시 읽기는 nginx 컨테이너 안에서 합니다.
1. API(`api/decoys.py`)가 미끼 설정 폴더에 새 설정을 쓰고, 둘이 같이 붙인 폴더(`xetractl` 볼륨, `/run/xetra-ctl`)에 요청 파일 `reload`를 남깁니다.
2. nginx 컨테이너의 감시 스크립트(`nginx/xetra-reload.sh`, `/docker-entrypoint.d/`에 붙임)가 0.5초마다 요청을 보고 `nginx -t` → `nginx -s reload`를 한 뒤 결과 파일 `result`를 남깁니다.
3. 결과가 실패거나 15초 안에 답이 없으면 API가 설정 파일을 이전 것으로 되돌립니다. 문법 검사에서 멈춘 경우 nginx는 다시 읽지 않았으므로 이전 설정 그대로 돕니다.

**켜는 법 (로컬 compose)** — 기본은 꺼져 있습니다(보기 전용).
```sh
python3 tools/bait/bait.py apply --plan config/bait.default.json --dir nginx/xetra-live   # 또는 무작위 계획서
chmod 644 nginx/xetra-live/*.conf
# .env 에
XETRA_NGINX_DIR=./nginx/xetra-live
XETRA_BAIT_CONTROL=1
docker compose up -d
```
- `bait.json`이 있는 폴더(= `apply`로 만든 폴더)만 바꿉니다. 저장소의 `nginx/xetra/`에는 `bait.json`이 없어서 화면에서 바뀌지 않습니다.
- 이름을 다시 뽑을 때는 적용 전에 서비스(`XETRA_SERVICE_URL`, compose는 `http://nginx`)에 미리 요청해 진짜 기능과 겹치는지 봅니다(`check --url`과 같음).
- 이름을 다시 뽑아도 뼈대 디코이 주소·키(`.env` `DECOY_PATH`와 같아야 함), 열쇠 앞 글자, robots 원래 금지 줄은 그대로 둡니다. 열쇠 앞 글자를 바꾸면 이미 나간 열쇠를 예전 앞 글자로 며칠 더 감시해야 해서, 앞 글자는 명령(`plan --random`·`--token-prefix`)으로만 바꿉니다. 예전 앞 글자 감시 목록(`old_prefixes`)은 화면에서 적용해도 그대로 남고, 끝 날짜가 지난 것은 다음 적용 때 nginx 설정에서 빠집니다. 다시 뽑기 전의 주소·역할 머리글도 같은 방식으로 7일 동안 감시합니다(`old_names`, 3절).
- **계획서 손상**: `bait.json`을 읽지 못하거나 필요한 값이 빠졌으면 화면에 "계획서 손상"이 뜨고 적용을 막습니다(409). 기본 이름으로 대신하지 않습니다(쓰던 이름과 열쇠 앞 글자가 모두 바뀌어, 이미 나간 열쇠를 못 알아보게 됨). 화면이 알려 주는 파일로 되살립니다.
  `python3 tools/bait/bait.py apply --plan <폴더>/bait.applied.json --dir <폴더> --nginx <nginx 컨테이너>`
  `bait.applied.json`은 마지막으로 적용에 성공한 계획서입니다(적용할 때마다 새로 씀). 이것도 없으면 `backup/<시각>/bait.json`을 쓰되, 백업은 적용하기 전 것이라 마지막 변경이 취소됩니다.
  파일은 임시 파일에 다 쓴 뒤 한 번에 바꾸므로, 쓰다가 꺼져도 반만 남지 않습니다.
- **누가 바꾸나**: 로그인한 관리자와 "디코이 설정"(`can_edit_decoys`) 권한이 켜진 일반 사용자만 설정 탭을 보고 적용합니다(2026-12-17, [DASHBOARD.md](DASHBOARD.md) 5-4절). 바꾼 기록(DB `decoy_changes`)에는 바꾼 사람 아이디가 남습니다(그 전 기록은 요청한 IP). 그래도 접속을 제한한 곳에서만 켭니다.
- `verify`(실제 공격 흉내)는 화면에서 하지 않습니다. 사건과 알림이 생기기 때문입니다. 필요하면 명령으로 합니다(4절).

**확인 (2026-12-10, 로컬 Docker)**
| 시험 | 결과 |
|---|---|
| 머리글 없이 보냄 / `ops`만 켜고 `config` 끔 / 바뀐 것 없음 | 400 / 422(점검에서 멈춤, 기록 남음) / 400 |
| `robots`·`ops` 끄기 | 1.3초에 적용. 가짜 관리 주소·직원 공지가 앱 응답(200)으로, robots.txt에서 미끼 줄 빠짐 |
| 다시 켜고 이름 다시 뽑기 (예전 이름 감시를 넣기 전) | 새 관리 주소 403, 예전 `/backup-admin/`은 앱 응답(지금은 7일 동안 403). 뼈대 주소·열쇠 앞 글자는 그대로 |
| nginx 문법 오류 상태에서 적용 | 502, 설정 4개 파일이 적용 전과 같음(해시 비교), nginx는 이전 설정 |
| 감시 스크립트를 멈추고 적용 | 15초 뒤 502, 설정 파일 되돌림. nginx 다시 시작 뒤 정상 적용 |
| 화면 (라이트·다크, 1360px·390px, 목업) | 콘솔 오류 없음, 390px에서 가로 스크롤 없음, 확인 창 포커스·Esc 동작 |
