"""XETRA 룰 검증 스크립트.
사용법: python eval_rules.py <룰 폴더> <로그.jsonl> [로그2.jsonl ...]
룰 폴더의 *.yml을 모두 읽어 로그마다 도구/정상 브라우저 건수를 출력한다.
단건 룰: tool, browser 건수 / 상관룰: 걸린 출처 수와 알림 수 (알림 단위)
"""
import sys, os, json, re, glob, yaml, collections as C
from urllib.parse import unquote_plus, unquote

# 앞뒤 요청을 보고 만드는 필드(differential_probe 등)는 워커와 같은 함수로 계산 (worker/rules_core.py)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'worker'))
from rules_core import add_window_fields  # noqa: E402


def load_rules(folder):
    rules = {}
    for f in sorted(glob.glob(f'{folder}/*.yml')):
        for d in yaml.safe_load_all(open(f, encoding='utf-8')):
            key = d.get('name') or d['id']   # 상관룰은 name으로 참조 (규칙 v1.3)
            if key in rules:
                raise KeyError(f'name 중복: {key} ({f})')
            rules[key] = d
    return rules


# 예전 로그(v1.4 이전 nginx)의 필드 이름 -> 새 이름. 새 nginx 로그는 이미 새 이름이라 그대로 씀
OLD_NAMES = {'client_ip': 'ip', 'req_body': 'body', 'response_body_bytes': 'response_size',
             'duration_s': 'response_time', 'xff': 'forwarded_ip', 'jwt_header': 'token_header',
             'jwt_unsigned': 'token_unsigned', 'honeytoken': 'used_bait_token'}


def norm(r):
    r = dict(r)
    if 'raw_path' in r:                       # 예전 로그: path=$uri(정리된 주소), raw_path=받은 주소 그대로
        r['path_normalized'] = r.pop('path', '')
        r['path'] = r.pop('raw_path') or r['path_normalized']
    for a, b in OLD_NAMES.items():
        if a in r and b not in r:
            r[b] = r.pop(a)
    r['ip'] = r.get('ip') or r.get('peer_ip', '')
    r['path'] = r.get('path', '')
    r['query_decoded'] = unquote_plus(r.get('query', ''))
    r['body_decoded'] = unquote_plus(r.get('body', ''))
    r['path_decoded'] = unquote(r['path'])
    r['path_lower'] = r['path'].lower()
    return r


def grp(r):
    ua = r['user_agent']
    if ua == 'healthcheck':
        return 'health'
    if ua.startswith(('Mozilla/5.0 (Mac', 'Mozilla/5.0 (Win')):
        return 'browser'
    return 'tool'


def match(r, sel):
    for k, v in sel.items():
        f, *mods = k.split('|')
        x = r.get(f, '')
        vs = v if isinstance(v, list) else [v]
        if not mods:
            ok = any(x == w or str(x) == str(w) for w in vs)
        elif mods[0] == 're':
            ok = any(re.search(w, str(x)) for w in vs)
        elif mods[0] == 'contains':
            ok = any(w in str(x) for w in vs)
        elif mods[0] == 'startswith':
            ok = any(str(x).startswith(w) for w in vs)
        elif mods[0] == 'endswith':
            ok = any(str(x).endswith(w) for w in vs)
        elif mods[0] in ('gt', 'gte', 'lt', 'lte'):
            try:
                n = float(x)
            except (TypeError, ValueError):
                return False
            op = {'gt': n.__gt__, 'gte': n.__ge__, 'lt': n.__lt__, 'lte': n.__le__}[mods[0]]
            ok = any(op(float(w)) for w in vs)
        else:
            raise ValueError(f'지원 안 하는 수식어: {k}')
        if not ok:
            return False
    return True


def hit(rule, r):
    d = rule['detection']
    env = {k: match(r, s) for k, s in d.items() if k != 'condition'}
    return eval(d['condition'], {}, env)


def secs(s):
    return int(s[:-1]) * {'s': 1, 'm': 60, 'h': 3600}[s[-1]]


def run(rules, path):
    # 깨진 바이트(예: %c0%af를 풀어 쓴 0xc0)가 든 로그도 읽게 함. 워커 수집(worker/collect.py)도 "replace"로 읽음
    rows = sorted((norm(json.loads(l)) for l in open(path, encoding='utf-8', errors='replace')), key=lambda r: r['time_unix_s'])
    add_window_fields(rows)
    hits = {i: [r for r in rows if hit(ru, r)] for i, ru in rules.items() if 'detection' in ru}
    res = {}
    for i, ru in rules.items():
        if 'detection' in ru:
            c = C.Counter(grp(r) for r in hits[i])
            res[i] = {'tool': c['tool'], 'browser': c['browser']}
            continue
        co = ru['correlation']
        for x in co['rules']:
            if x not in hits:
                raise KeyError(f'{i}: 참조한 룰 {x}이 없음')
        T = secs(co['timespan'])
        gb = co['group-by']
        key = lambda r: tuple(r[g] for g in gb)
        trig = C.defaultdict(list)   # group -> [(time, grp)] 조건을 만족한 시점
        if co['type'] in ('event_count', 'value_count'):
            ev = C.defaultdict(list)
            for r in hits[co['rules'][0]]:
                ev[key(r)].append(r)
            for k, lst in ev.items():
                j = 0
                for n, r in enumerate(lst):
                    while lst[j]['time_unix_s'] < r['time_unix_s'] - T:
                        j += 1
                    win = lst[j:n + 1]
                    v = len(win) if co['type'] == 'event_count' else len({str(x[co['condition'].get('field') or co.get('field')]) for x in win})
                    if v >= co['condition']['gte']:
                        trig[k].append((r['time_unix_s'], grp(r)))
        else:
            A, B = co['rules']
            ev = C.defaultdict(lambda: {A: [], B: []})
            for x in (A, B):
                for r in hits[x]:
                    ev[key(r)][x].append(r)
            for k, e in ev.items():
                for b in e[B]:
                    if any(a is not b and abs(b['time_unix_s'] - a['time_unix_s']) <= T and
                           (co['type'] != 'temporal_ordered' or a['time_unix_s'] <= b['time_unix_s']) for a in e[A]):
                        trig[k].append((b['time_unix_s'], grp(b)))
        # 알림 단위: 같은 묶음에서 조건을 만족하면 알림 1건, 그 뒤 timespan 동안은 같은 알림으로 봄
        src = C.defaultdict(set)
        cnt = C.Counter()
        for k, lst in trig.items():
            last = None
            for t, g in sorted(lst):
                if last is None or t - last > T:
                    cnt[g] += 1
                    src[g].add(k[0])   # 출처 = group-by 첫 칸(ip)
                    last = t
        res[i] = {'tool_sources': len(src['tool']), 'tool_alerts': cnt['tool'],
                  'browser_sources': len(src['browser']), 'browser_alerts': cnt['browser']}
    return res


if __name__ == '__main__':
    rules = load_rules(sys.argv[1])
    out = {p: run(rules, p) for p in sys.argv[2:]}
    for i in rules:
        print(i.ljust(32), ' | '.join(str(out[p][i]) for p in sys.argv[2:]))
