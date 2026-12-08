#!/usr/bin/env python3
"""룰 파일 → '룰 목록' 표(CSV) 자동 생성. 시트 '룰 목록' 탭에 그대로 붙여 넣는다.

사용법:
  python make_list.py rules --artex2 <2차.jsonl> --artex3 <3차.jsonl> \
      --baseline <기준도구.jsonl> --browser <브라우저만.jsonl> [...] > rules_list.csv
  (로그를 안 주면 그 열은 비워 둠)

한 줄 = 룰 하나. 숫자: 단일 룰 = 걸린 요청 수, 상관룰 = 알림 수
  ARTEX 2차·3차 = 도구 트래픽만 / 스캐너 = 기준 도구 로그 전체(run_id별로 따로 세서 합) / 정상 브라우저 = 브라우저 로그
"""
import sys, csv, glob, os, json, re, tempfile, collections as C
import yaml
import eval_rules as ev

SIG_KO = {}   # 꼬리표가 이미 한국어라 그대로 씀


def count(res, kind):
    """eval_rules.run 결과 하나 → 숫자 (kind: tool / browser / all)"""
    if 'tool' in res:
        return res['tool'] + res['browser'] if kind == 'all' else res[kind]
    if kind == 'all':
        return res['tool_alerts'] + res['browser_alerts']
    return res[f'{kind}_alerts']


def main():
    a = sys.argv[1:]
    folder = a.pop(0)
    opt = C.defaultdict(list)
    while a:
        k = a.pop(0).lstrip('-'); opt[k].append(a.pop(0))
    rules = ev.load_rules(folder)
    files = {}
    for f in sorted(glob.glob(os.path.join(folder, '*.yml'))):
        for d in yaml.safe_load_all(open(f, encoding='utf-8')):
            if d:
                files[d['name']] = os.path.basename(f)

    out = {}
    if opt['artex2']: out['ARTEX 2차'] = ('tool', ev.run(rules, opt['artex2'][0]))
    if opt['artex3']: out['ARTEX 3차'] = ('tool', ev.run(rules, opt['artex3'][0]))
    if opt['baseline']:   # run_id별로 나눠서 세고 합침 (위장 UA가 브라우저로 분류되지 않게 전부 'tool')
        segs = C.defaultdict(list)
        for p in opt['baseline']:
            for l in open(p, encoding='utf-8', errors='replace'):
                r = json.loads(l)
                if r.get('run_id'):
                    segs[r['run_id']].append(l)
        ev.grp = lambda r: 'health' if r.get('user_agent') == 'healthcheck' else 'tool'
        tot = C.Counter()
        with tempfile.TemporaryDirectory() as td:
            for k, lines in segs.items():
                p = os.path.join(td, 'seg.jsonl'); open(p, 'w', encoding='utf-8').writelines(lines)
                for n, res in ev.run(rules, p).items():
                    tot[n] += count(res, 'tool')
        out['스캐너'] = ('sum', tot)
    if opt['browser']:
        ev.grp = lambda r: 'health' if r.get('user_agent') == 'healthcheck' else 'browser'
        tot = C.Counter()
        for p in opt['browser']:
            for n, res in ev.run(rules, p).items():
                tot[n] += count(res, 'browser')
        out['정상 브라우저'] = ('sum', tot)

    w = csv.writer(sys.stdout)
    w.writerow(['룰 이름', '시트 ID', '제목', '꼬리표', '종류', '등급', '상태', '작성자', '필요 필드'] + list(out) + ['파일'])
    for n, d in sorted(rules.items(), key=lambda x: (x[1]['xetra']['sheet_id'], 'correlation' in x[1], x[0])):
        x = d['xetra']
        row = [n, x['sheet_id'], d['title'], x.get('signal') or '(없음)',
               '상관' if 'correlation' in d else '단일', d.get('level'), d.get('status'), d.get('author'),
               ', '.join(x.get('needs') or [])]
        for k, (kind, res) in out.items():
            row.append(res[n] if kind == 'sum' else count(res[n], 'tool'))
        row.append(files[n])
        w.writerow(row)


if __name__ == '__main__':
    main()
