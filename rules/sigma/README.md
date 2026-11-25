# rules/sigma

탐지 엔진이 이 폴더의 `*.yml`을 모두 읽어 실행합니다. 룰을 추가하려면 파일을 넣기만 하면 됩니다.

## 출처

- `web_*.yml` (theori 룰): theori-io/aipt-detections (https://github.com/theori-io/aipt-detections)
  Detection Rule License (DRL) 1.1. 라이선스 전문은 `THEORI_LICENSE`. 룰 파일의 author, references 등 원래 표기를 지우지 않습니다.
- `xetra_*.yml`: XETRA 팀 자체 룰

## grade / kind 정하는 법

theori 룰에는 `xetra:` 블록이 없으므로 탐지 엔진이 `docs/CONTRACTS.md`의 대응표로 정합니다.
XETRA 자체 룰은 파일 안의 `xetra:` 블록 값을 그대로 씁니다.

## 뼈대에 들어 있는 룰

| 파일 | 내용 | kind / grade |
|---|---|---|
| web_generic_scanner_user_agents.yml | nuclei, ffuf, sqlmap, gobuster, Nikto 등 스캐너 UA (theori) | scanner_ua / weak |
| xetra_decoy_access.yml | 디코이 경로 접근 (XETRA) | decoy / strong |
