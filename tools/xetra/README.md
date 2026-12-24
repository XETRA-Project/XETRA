# tools/xetra

DB 없이 로그 파일(.jsonl)에 룰(`rules/sigma/`)을 돌려 보고, 같은 IP를 시간순으로 묶어 판정하는 도구입니다.

필요: Python 3, `pip install pyyaml` (pySigma 검사는 `pip install pysigma`)

```bash
# 룰별로 몇 번 걸렸는지
python tools/xetra/eval_rules.py rules/sigma <log.jsonl> [log2.jsonl ...]

# AI / 스캐너 / 정상 판정 (기본은 IP별, 한 IP에서 여러 도구를 돌렸으면 --key run_id)
python tools/xetra/judge.py rules/sigma <log.jsonl> [--key ip|run_id] [--idle 1800]

# 룰 목록 표(rules_list.csv) 다시 만들기
python tools/xetra/make_list.py rules/sigma --artex2 <2차.jsonl> --artex3 <3차.jsonl> --baseline <기준도구.jsonl> --browser <브라우저.jsonl> > tools/xetra/rules_list.csv
```

- 판정 기준(쉼 비율, 분당 요청 수 등)과 꼬리표 → 역할 대응은 `judge_config.yaml`에서 고칩니다.
- 예전 이름으로 찍힌 로그(`raw_path`, `client_ip` …)도 새 이름으로 바꿔 읽습니다. 이름표: `docs/필드_이름표.md`
- `rules_list.csv`에서 숫자 칸이 빈 룰은 아직 로그로 세지 않은 룰입니다. `작성자`의 "원본: …"은 외부 룰의 원작자이고, 라이선스는 [NOTICE](../../NOTICE)에 있습니다.
- 접근 로그(.jsonl)에는 실제 IP가 들어 있어 저장소에 올리지 않습니다.
