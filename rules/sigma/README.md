# rules/sigma

XETRA 탐지 룰 폴더입니다. `R-0XX.yml` 한 파일 = 공유 시트 "룰 카탈로그" 한 줄(탐지 항목)입니다.

- 탐지 항목 37개, 룰 83개 (재료 27 + 알림 56). R-093은 뼈대 디코이(토큰으로 IP 연결)를 꼬리표 형식으로 옮긴 것, R-094는 발급 기록과 일치하는 미끼 토큰 재사용(탐지 워커가 `bait_reuse_verified`를 계산해야 걸림). R-043(차등 탐침)과 R-041의 redirect 우회 룰은 앞뒤 요청을 보고 만드는 필드(`differential_probe`, `redirect_bypass_retry`)를 씀
- 꼬리표(`xetra.signal`): 디코이 검증 1 / 디코이 접촉 7 / AI 증거 27 / 공격 증거 31 / 약한 신호 5 / 참고만 12
- 탐지 엔진(`worker/rules_core.py`)이 이 폴더의 `*.yml`을 모두 읽어 실행합니다. 꼬리표 → kind/grade 대응은 `docs/CONTRACTS.md` 4절
- 필드 이름은 [docs/필드_이름표.md](../../docs/필드_이름표.md), 룰 쓰는 법은 [docs/XETRA_룰_작성_규칙.md](../../docs/XETRA_룰_작성_규칙.md)
- 룰을 돌려 보기·판정: [tools/xetra/](../../tools/xetra/)

## 출처

- 공개 룰을 가져와 고친 룰은 각 파일의 `description`에 "원본: …"과 바뀐 점을 적었습니다 (MalwareMustDie ARTEX 묶음, theori-io/aipt-detections 등).
- theori 룰(theori-io/aipt-detections)은 Detection Rule License (DRL) 1.1. 라이선스 전문은 `THEORI_LICENSE`. 원래 표기를 지우지 않습니다.

## 예전 뼈대 룰

뼈대 단계의 `web_generic_scanner_user_agents.yml`(스캐너 UA)과 `xetra_decoy_access.yml`(디코이)는 연결 확인용이라 지웠습니다.
같은 내용은 R-072(자동화 UA), R-093(뼈대 디코이), R-090~092·R-094(XETRA 디코이)가 맡습니다.
