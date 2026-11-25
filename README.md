# XETRA

AI 공격 우선 대응 시스템. 읽기 유도형 디코이와 흐름 판정으로 AI 침투 도구와 일반 스캐너를 구분한다.

> 지금은 뼈대 단계입니다. 진행 순서는 `docs/PROMPTS.md`, 범위와 완료 기준은 `docs/SKELETON.md`.

## 실행

```
cp .env.example .env
docker compose up -d --build
python tools/send_demo.py
```

- 대상 앱(Juice Shop, nginx 경유): http://localhost:8080
- API: http://localhost:8000/api/incidents
- 화면: http://localhost:5173
- 초기화: `docker compose down -v`

## 문서

- `docs/CONTRACTS.md` 필드, 탐지 결과, 판정 규칙 (기준 문서)
- `docs/SKELETON.md` 뼈대 범위와 완료 기준
- `docs/PROMPTS.md` Claude Code 단계별 요청문
- `db/schema.sql` DB 구조

## 규칙

- main은 언제나 `docker compose up`으로 돌아간다. PR과 리뷰 1명.
- `.env`, `logs/`, 실제 로그 파일은 올리지 않는다.
- theori 룰(`rules/sigma/web_*.yml`)은 DRL 1.1. 출처 표기 유지.
