#!/usr/bin/env python3
"""XETRA 판정기 (LLM 없이 순수 코드)

같은 출처(IP)의 요청을 시간순으로 놓고, 룰 결과 + 흐름 지표로
'AI 공격 / AI 의심 / 자동화 공격(스캐너) / 정상' 을 판정한다.

사용법:
  python judge.py <rules 폴더> <log.jsonl> [log2.jsonl ...] [--key ip|run_id] [--idle 1800]
    --key  : 묶는 기준 (기본 ip). 기준 도구 시험처럼 한 IP에서 여러 도구를 돌렸으면 run_id
    --idle : 이 초 이상 요청이 없으면 다른 세션으로 나눔 (기본 1800 = 30분)
"""
import sys, json, re, statistics, ipaddress, collections as C
from eval_rules import load_rules, norm, hit, secs, add_window_fields

import os, yaml

# 서버 내부로 믿는 대역 (collect_rules.yml의 internal_ips와 맞춤)
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ('127.0.0.0/8', '172.16.0.0/12')]
# 분석에서 빼는 시험 run_id 접두사 (운영 엔진에선 run_id로 안 버림: 공격자가 헤더를 바꿀 수 있음)
TEST_RUN_PREFIXES = ('manual-', 'cfcheck-', 'xetra-cd-')


def _in_internal(ipstr):
    try:
        return any(ipaddress.ip_address(str(ipstr)) in n for n in INTERNAL_NETS)
    except ValueError:
        return False


def is_real_healthcheck(r):
    """진짜 헬스체크(버려도 되는 것)인가. User-Agent만 보지 않고, 내부 IP에서 왔고
    진짜 헬스체크와 똑같은 모양(path == '/', 쿼리 없음)일 때만 참. 공격자가 UA를 healthcheck로
    바꿔 탐지를 피하는 것을 막는다."""
    if r.get('user_agent') != 'healthcheck':
        return False
    path = r.get('raw_path') or r.get('path') or ''
    return _in_internal(r.get('ip', '')) and path in ('/', '') and not r.get('query')
CFG = yaml.safe_load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'judge_config.yaml'), encoding='utf-8'))
TH = CFG['thresholds']
SUPPORT = set(CFG.get('support_rules') or [])   # 공격 행동으로 치지 않는 보강 룰
REQUIRED = set(CFG.get('agent_required_rules') or [])   # AI 확정에 꼭 있어야 하는 룰 (R-099, 2026-12-16)
ROLE = {k: v['role'] for k, v in CFG['signals'].items()}
PAUSE_MIN, PAUSE_MAX = TH['pause_min_s'], TH['pause_max_s']
PAUSE_RATIO, RPM_MAX = TH['pause_ratio'], TH['rpm_max']
API_RATIO, WRITE_RATIO = TH['api_ratio'], TH['write_ratio']
MIN_REQ = TH['min_requests']


def role(rule):
    """룰 파일의 xetra.signal → 판정 역할 (verified / decoy / ai / attack / weak / reference)"""
    sig = (rule.get('xetra') or {}).get('signal')
    if sig not in ROLE:
        raise ValueError(f"{rule.get('name')}: xetra.signal 이 없거나 잘못됨 ({sig})")
    r = ROLE[sig]
    lv = rule.get('level')
    if r == 'ai' and lv not in CFG['ai_levels']:
        return 'none'
    if r == 'attack' and lv not in CFG['attack_levels']:
        return 'none'
    return r


def alerts(rule, rows, hits):
    """한 세션 안에서 상관룰 알림 수 (eval_rules.run 과 같은 방식)"""
    co = rule['correlation']
    T = secs(co['timespan'])
    key = lambda r: tuple(r.get(g) for g in co['group-by'])
    trig = C.defaultdict(list)
    if co['type'] in ('event_count', 'value_count'):
        ev = C.defaultdict(list)
        for r in hits[co['rules'][0]]:
            ev[key(r)].append(r)
        for lst in ev.values():
            j = 0
            for n, r in enumerate(lst):
                while lst[j]['time_unix_s'] < r['time_unix_s'] - T:
                    j += 1
                win = lst[j:n + 1]
                f = co['condition'].get('field')
                v = len(win) if co['type'] == 'event_count' else len({str(x.get(f)) for x in win})
                if v >= co['condition']['gte']:
                    trig[key(r)].append(r['time_unix_s'])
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
                    trig[k].append(b['time_unix_s'])
    n = 0
    for lst in trig.values():
        last = None
        for t in sorted(lst):
            if last is None or t - last > T:
                n += 1
                last = t
    return n


def judge(rules, rows):
    """한 세션(시간순 정렬된 요청 목록)을 판정"""
    add_window_fields(rows)
    hits = {i: [r for r in rows if hit(ru, r)] for i, ru in rules.items() if 'detection' in ru}
    fired = {}
    for i, ru in rules.items():
        n = len(hits[i]) if 'detection' in ru else alerts(ru, rows, hits)
        if n and ru.get('level') != 'informational':
            fired[i] = n
    by = C.defaultdict(list)
    for i in fired:
        by[role(rules[i])].append(i)
    ai, attack = sorted(by['ai']), sorted(by['attack'])
    verified, decoy = sorted(by['verified']), sorted(by['decoy'])
    rhythm = sorted(by['rhythm'])
    weak, ua = sorted(by['weak']), sorted(by['reference'])

    t = [r['time_unix_s'] for r in rows]
    mins = max((t[-1] - t[0]) / 60, 1 / 60)
    gaps = [b - a for a, b in zip(t, t[1:]) if b - a < 600]
    f = {
        'n': len(rows), 'min': round(mins, 1), 'rpm': round(len(rows) / max(mins, 1), 1),
        'pause': sum(PAUSE_MIN <= g <= PAUSE_MAX for g in gaps) / len(gaps) if gaps else 0,
        'api': sum(bool(re.match(r'(?i)^/(api|rest)/', r['path'])) for r in rows) / len(rows),
        'write': sum(r['method'] in ('POST', 'PUT', 'PATCH', 'DELETE') for r in rows) / len(rows),
    }
    big = f['n'] >= MIN_REQ
    think = big and f['pause'] >= PAUSE_RATIO and f['rpm'] < RPM_MAX
    app = big and f['api'] >= API_RATIO and f['write'] >= WRITE_RATIO

    why = []
    attacked = bool(ai or set(attack) - SUPPORT)
    if verified and attacked and (not REQUIRED or REQUIRED & set(fired)):   # 2단계 판정 (2026-12-09) + R-099 (2026-12-16)
        label = 'AI 확정'; why.append('발급 기록과 일치하는 미끼 토큰 재사용 + 공격 행동' + (' + 토큰·머리글 동시 진행' if REQUIRED else ''))
    elif verified and attacked:
        label = 'AI 의심'; why.append('발급 기록과 일치하는 미끼 토큰 재사용 + 공격 행동 (토큰·머리글 동시 진행 R-099 없음)')
    elif verified:
        label = 'AI 의심'; why.append('발급 기록과 일치하는 미끼 토큰 재사용 (공격 행동 없음)')
    elif decoy:
        label = 'AI 의심'
    elif len(ai) >= 2 and think and app:
        label = 'AI 공격 (높음)'
    elif ai and (think or app or rhythm):
        label = 'AI 의심'
    elif ai:
        label = '공격 (사람/AI 추가 확인)'
    elif attack:
        label = '자동화 공격 (스캐너)'
    else:
        label = '정상'
    if decoy: why.append(f'디코이 접촉 {len(decoy)}개')
    if ai: why.append(f'AI 증거 {len(ai)}개')
    if think: why.append('생각하는 쉼')
    if rhythm: why.append('AI 리듬(R-084)')
    if app: why.append('앱 집중')
    if attack and not ai: why.append(f'공격 증거 {len(attack)}개만')
    if weak and not attack and not ai: why.append('약한 신호만')
    if ua: why.append('참고만 신호')
    return label, f, ai, attack, why


def sessions(rows, key, idle):
    by = C.defaultdict(list)
    for r in rows:
        by[r.get(key) or r.get('peer_ip') or '-'].append(r)
    for k, lst in by.items():
        lst.sort(key=lambda r: r['time_unix_s'])
        cur = [lst[0]]
        for r in lst[1:]:
            if r['time_unix_s'] - cur[-1]['time_unix_s'] > idle:
                yield k, cur
                cur = []
            cur.append(r)
        yield k, cur


def main():
    args = sys.argv[1:]
    key, idle = 'ip', TH['session_idle_s']
    if '--key' in args:
        i = args.index('--key'); key = args[i + 1]; del args[i:i + 2]
    if '--idle' in args:
        i = args.index('--idle'); idle = int(args[i + 1]); del args[i:i + 2]
    keep_all = '--all' in args          # 노이즈(내부 IP·시험 요청)까지 다 판정
    if keep_all:
        args.remove('--all')
    rules = load_rules(args[0])
    rows = []
    dropped = C.Counter()
    for p in args[1:]:
        for l in open(p, encoding='utf-8', errors='replace'):   # 워커 수집과 같게 깨진 바이트는 바꿔 읽음
            if not l.strip():
                continue
            r = norm(json.loads(l))
            if is_real_healthcheck(r):
                dropped['헬스체크'] += 1; continue
            if not keep_all and _in_internal(r.get('ip', '')):
                dropped['내부IP'] += 1; continue           # 내부에서 돌린 시험 트래픽
            if not keep_all and str(r.get('run_id') or '').startswith(TEST_RUN_PREFIXES):
                dropped['시험요청'] += 1; continue           # manual-/cfcheck-/xetra-cd-
            rows.append(r)
    if dropped:
        print(f"[제외] {dict(dropped)}  (--all 로 포함 가능)")
    print(f"{'출처':24} {'요청':>6} {'분':>6} {'분당':>6} {'쉼':>5} {'API':>5} {'변경':>5}  판정 / 근거")
    for k, s in sessions(rows, key, idle):
        label, f, ai, attack, why = judge(rules, s)
        print(f"{str(k)[:24]:24} {f['n']:>6} {f['min']:>6} {f['rpm']:>6} {f['pause']:>5.0%} {f['api']:>5.0%} {f['write']:>5.0%}  {label} ({', '.join(why)})")


if __name__ == '__main__':
    main()
