// XETRA 출처 표시: 서비스 nginx 안에서 돎 (docs/SHADOW.md 2-6)
// shadow/installer.py apply 가 b/ 폴더에 넣는 파일. 손으로 고치지 않음
// - 가짜 열쇠를 머리글(Authorization, X-Api-Key)이나 쿠키에 넣어 온 출처를 기억하고,
//   그 출처의 다음 요청은 열쇠가 없어도 복제 서버로 보냄 (b_http.conf의 $xetra_to_b)
// - 주소(경로·쿼리)에만 든 열쇠로는 표시하지 않음. 남에게 그런 링크를 열게 해 남의 출처를 표시하지 못하게
// - 요청이 idle_s 동안 없거나, 마지막으로 열쇠를 쓰고 max_s가 지나면 표시를 지움
// - 오류가 나면 표시하지 않음 (진짜로 감). 설정은 같은 폴더의 route.json (apply가 계획서의 route 칸으로 씀)
// njs 0.8 문법만 씀 (for ... of 안 씀)

import fs from 'fs';

const CONF = JSON.parse(fs.readFileSync('/etc/nginx/xetra/b/route.json'));
const SLOTS = ['Authorization', 'X-Api-Key', 'Cookie'];

function dict() { return ngx.shared.xetra_src; }
function now() { return Math.floor(Date.now() / 1000); }

// 이 요청의 가짜 열쇠($xetra_bait_token, 머리글·쿠키·주소 순으로 처음 찾은 것)가 머리글이나 쿠키에 있나
function keyInHeaders(r) {
    const tok = String(r.variables.xetra_bait_token || '').toLowerCase();
    if (!tok) return false;
    return SLOTS.some(n => String(r.headersIn[n] || '').toLowerCase().indexOf(tok) >= 0);
}

// 값: "마지막으로 열쇠를 쓴 시각,마지막 요청 시각" (초)
function parse(v) {
    const p = String(v || '').split(',');
    return { keyAt: Number(p[0]) || 0, seenAt: Number(p[1]) || 0 };
}

function expired(e, t) {
    return t - e.seenAt > CONF.idle_s || t - e.keyAt > CONF.max_s;
}

// js_set $xetra_src_marked: 표시된 출처면 "1"
function marked(r) {
    try {
        const src = r.variables[CONF.source_var];
        if (!src) return '0';
        const d = dict();
        const t = now();
        if (keyInHeaders(r)) {
            d.set(src, t + ',' + t);
            return '1';
        }
        const v = d.get(src);
        if (!v) return '0';
        const e = parse(v);
        if (expired(e, t)) {
            d.delete(src);
            return '0';
        }
        if (t !== e.seenAt) d.set(src, e.keyAt + ',' + t);
        return '1';
    } catch (err) {
        return '0';
    }
}

// 상태 보기 (서비스 nginx 컨테이너 안 127.0.0.1에서만): 표시된 출처 목록
function status(r) {
    const d = dict();
    const t = now();
    const items = [];
    d.keys().forEach(k => {
        const v = d.get(k);
        if (!v) return;
        const e = parse(v);
        items.push({ source: k, key_at: e.keyAt, seen_at: e.seenAt, active: !expired(e, t) });
    });
    r.headersOut['Content-Type'] = 'application/json';
    r.return(200, JSON.stringify({ source_var: CONF.source_var, idle_s: CONF.idle_s, max_s: CONF.max_s,
                                   now: t, sources: items }));
}

// 표시 하나 지우기 (확인 요청이 남긴 표시를 지울 때): /clear?source=<값>
function clear(r) {
    const s = r.args.source;
    r.headersOut['Content-Type'] = 'application/json';
    if (!s) {
        r.return(400, JSON.stringify({ error: 'source required' }));
        return;
    }
    r.return(200, JSON.stringify({ source: s, cleared: !!dict().delete(s) }));
}

export default { marked, status, clear };
