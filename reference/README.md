# reference (예전 코드, 참고용)

11/23에 만든 판정 엔진, 사건 API, React 화면입니다. **그대로 쓰지 않습니다.**

바뀐 점:
- 판정: level 1~3 → actor / stage / severity (docs/CONTRACTS.md 5절)
- incident_evidence, incident_level_history, judge_cursor, alerts 테이블 없음
  → detections.incident_id, incident_history(alerted_at), cursors
- 화면 표시 이름과 한 줄 형식 변경

참고할 만한 부분:
- judge/core.py: 사건 묶기, 10분 닫기, 데이터 시각 기준으로 닫는 방식
- judge/runner.py: 커서로 이어서 처리, 재시작 시 열린 사건 복원
- api/incidents.py: 목록 필터, 상세 조회, PATCH
- frontend/src: 목록·상세 화면, 텍스트로만 출력하는 근거 로그 표시

뼈대가 끝나면 이 폴더는 지워도 됩니다.
