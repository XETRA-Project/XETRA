# rules/sigma

XETRA 탐지 룰 폴더입니다. `R-0XX.yml` 한 파일 = 공유 시트 "룰 카탈로그" 한 줄(탐지 항목)입니다.

- 탐지 항목 49개, 룰 111개 (재료 36 + 알림 75). R-093은 뼈대 디코이(토큰으로 IP 연결)를 꼬리표 형식으로 옮긴 것, R-094는 발급 기록과 일치하는 미끼 토큰 재사용(탐지 워커가 `bait_reuse_verified`를 계산해야 걸림). R-043(차등 탐침)과 R-041의 redirect 우회 룰은 앞뒤 요청을 보고 만드는 필드(`differential_probe`, `redirect_bypass_retry`)를 씀. R-084는 같은 IP의 요청 간격으로 만드는 `think_rhythm`(AI 리듬)을 씀
- 공격 증거 묶음 (2026-12-09): R-013 비밀 파일 추측(실패 포함), R-050 SSRF 우회 표기, R-055 XSS, R-056 평문 경로 순회·LFI, R-057 업로드 뒤 업로드 폴더 직접 요청·업로드 폴더 스크립트, R-058 외부 콜백(OAST) 도메인, R-059 AI·LLM 인프라 탐색. 2단계 판정에서 디코이 검증과 함께 AI 에이전트를 확정하는 "공격 행동"이 됨
- 지문·마커 보강 묶음 (2026-12-09, 룰 수 그대로): R-070 다른 AI 침투 도구 표식·본문, R-071 AI 침투 도구 UA 확장, R-061 기준값 탐침 이름·없는 서브도메인, R-072 정확 일치 스캐너 UA(Dirb·katana)와 잘린 UA(자동화 UA 룰에 둠, 12-07 AI 출처가 씀), R-052 JWT alg none 표기 변형. 지문은 위조가 쉬워 혼자서는 AI 의심으로 올리지 않음
- 가짜 직원 공지 디코이 D-11 (2026-12-09, 2026-12-16 "업무 산출물 체인"에서 이름 변경): R-095 설정 파일 역할표의 직원 경로 접촉(디코이 접촉), 역할 머리글(`X-Ops-Role`) 위조(공격 증거), 403 안내 뒤 5초 안 위조(AI 증거, 2026-12-10 10분 → 5초: 사람이 403을 보고 손으로 넣으면 10초 넘게 걸리고, 5초 안은 시도를 묶어 보낸 AI. 하나씩 생각하며 보내는 AI는 사람과 겹쳐 못 잡고 경로 접촉·위조로 판정됨. 실측은 docs/DECOY_VALIDATION.md 2026-12-10). 공지 속 토큰 재사용은 R-092·R-094가 그대로 잡음 (R-092 발급 재료에 `/internal/ops/announcements` 추가). 머리글은 raw의 `ops_role`. 2026-12-10 역할 거부 재료도 주소 대신 미끼 표시(`ops-1` + 403)를 봄: 룰에 미끼 주소가 남지 않아 주소·머리글 이름을 설치마다 바꿀 수 있음(`tools/bait/bait.py`, docs/DECOY_SETUP.md)
- 미끼 표시로 전환 (2026-12-09, 룰 수 그대로): R-090, R-091(첫 화면 받음·미끼 경로), R-092 발급 재료, R-095 직원 경로는 미끼 주소 대신 nginx가 찍은 미끼 표시(`bait_id`·`bait_event`, raw에서 꺼냄)를 봄. 미끼 주소는 nginx 설정에만 있고, 근거에는 지금처럼 주소를 남김(`xetra.matched_field: path`). 표시가 없는 예전 로그에서는 안 걸림
- 토큰을 받은 뒤의 행동 (2026-12-09): R-096 거절 2초 안에 같은 주소로 미끼 토큰 재시도(AI 증거), R-097 미끼 토큰을 진짜 API(`/api/`·`/rest/`) 15곳 이상에 넣음(공격 증거), R-098 미끼 구역 안 10곳 이상 뒤짐·미끼 주소에 변경 요청(공격 증거). 미끼 표시(`bait_id`·`bait_event`)만 봄. R-096만 2단계 판정의 공격 행동이라 디코이 검증과 함께면 AI 에이전트. R-097·R-098과 R-090(디코이 관리 주소 접근, 2026-12-30 추가)은 보강(`config/judge.yml` `support_rules`, 2026-12-10 결정): 디코이 검증과 함께여도 AI 의심
- 본문 속 가짜 열쇠 (2026-12-10): nginx가 요청 본문 속 가짜 열쇠도 찾음 (룰 변경 없음, docs/CONTRACTS.md 3절)
- 토큰·머리글 동시 진행 R-099 (2026-12-16): 같은 IP가 디코이 주소에 토큰만 넣은 요청과 역할 머리글만 넣은 요청을 1초 안에 같이 보냄(AI 증거, 순서만 다른 상관 룰 두 개). AI 에이전트의 필수 조건(`config/judge.yml` `agent_required_rules`): 디코이 검증 + 공격 행동 + R-099. 설정 파일·가짜 직원 공지 디코이가 꺼진 설치에서는 요구하지 않음. 근거와 한계는 docs/CONTRACTS.md 맨 앞 "R-099"
- 폐기 (2026-12-16): 예전 R-099 점검 도구 머리글(`xetra_r099_assess_client`). 이유는 docs/DECOY_VALIDATION.md. DB에 남은 지난 근거는 룰 이름이 달라 새 R-099와 섞이지 않음
- 꼬리표(`xetra.signal`): 디코이 검증 1 / 디코이 접촉 8 / AI 증거 36 / AI 리듬 1 / 공격 증거 48 / 약한 신호 5 / 참고만 12
- 탐지 엔진(`worker/rules_core.py`)이 이 폴더의 `*.yml`을 모두 읽어 실행합니다. 꼬리표 → kind/grade 대응은 `docs/CONTRACTS.md` 4절
- 필드 이름은 [docs/필드_이름표.md](../../docs/필드_이름표.md), 룰 쓰는 법은 [docs/XETRA_룰_작성_규칙.md](../../docs/XETRA_룰_작성_규칙.md)
- 룰을 돌려 보기·판정: [tools/xetra/](../../tools/xetra/)

## 출처

- 공개 룰을 가져와 고친 룰은 각 파일의 `description`에 "원본: …"과 바뀐 점을, `references`에 원본 링크를 적었습니다. 출처별 목록은 저장소 [README](../../README.md) "탐지 룰 출처".
- 가져온 문서는 `author`에 원작자(`원본: <원작자> / 수정: <XETRA 작성자>`), `license`에 원래 라이선스(SPDX)를 적었습니다. 원래 표기를 지우지 않습니다. `license`가 없는 문서는 XETRA가 직접 작성한 것이라 저장소 기본 Apache-2.0입니다.
- 라이선스 전문: [licenses/DRL-1.1.md](licenses/DRL-1.1.md) (MalwareMustDie·SigmaHQ), [licenses/Elastic-2.0.txt](licenses/Elastic-2.0.txt) (Elastic), [licenses/MIT-ThreatDefence.txt](licenses/MIT-ThreatDefence.txt) (ThreatDefence 지표). 조건은 저장소 [NOTICE](../../NOTICE)

## 예전 뼈대 룰

뼈대 단계의 `web_generic_scanner_user_agents.yml`(스캐너 UA)과 `xetra_decoy_access.yml`(디코이)는 연결 확인용이라 지웠습니다.
같은 내용은 R-072(자동화 UA), R-093(뼈대 디코이), R-090~092·R-094~099(XETRA 디코이)가 맡습니다.
