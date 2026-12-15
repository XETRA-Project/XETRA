// XETRA 문지기 (복제 서버 앞 중계): 가짜 열쇠를 든 요청의 토큰을 복제 서버용 관리자 토큰으로 바꿔 끼움
// - 서비스 nginx가 X-B-Key 머리글로 "이 요청에 가짜 열쇠가 있었나"(1/0)를 알려 줌. 1일 때만 바꿔 끼움
//   (출처 표시로 온 열쇠 없는 요청은 받은 그대로 복제 서버로. docs/SHADOW.md 2-6). 머리글이 없으면 예전처럼 바꿔 끼움
// - 서비스마다 다른 값(복제 서버 주소, 로그인 방법, 토큰 자리)은 복제 계획서(/etc/nginx/b_plan.json)에서 읽음
// - 관리자 계정은 환경 변수(XETRA_B_LOGIN_USER, XETRA_B_LOGIN_PASSWORD)에서 읽음. 토큰·비밀번호는 로그에 남기지 않음
// - 토큰이 없으면(계정 없음, 로그인 실패) 받은 요청을 그대로 복제 서버로 넘김 (3a와 같음). 진짜 서버로는 넘기지 않음
// 설명: docs/SHADOW.md 4절

import fs from 'fs';

const PLAN_PATH = '/etc/nginx/b_plan.json';
const plan = JSON.parse(fs.readFileSync(PLAN_PATH));   // nginx가 시작할 때 한 번 읽음. 틀리면 시작하지 않음
const BASE = 'http://' + plan.replica.name + ':' + plan.replica.port;
const TICK_S = 5;

function dict() { return ngx.shared.xetra_b; }

function fill(text, values) {
    let out = String(text);
    for (const k in values) out = out.split('{' + k + '}').join(values[k]);
    return out;
}

function fillDeep(v, values) {
    if (typeof v === 'string') return fill(v, values);
    if (Array.isArray(v)) return v.map(x => fillDeep(x, values));
    if (v && typeof v === 'object') {
        const o = {};
        for (const k in v) o[k] = fillDeep(v[k], values);
        return o;
    }
    return v;
}

function pick(obj, path) {
    return path.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
}

function slot(type) {
    return (plan.token_slots || []).filter(s => s.type === type);
}

// Cookie 머리글에서 이름이 같은 값을 빼고 새 값을 붙임
function setCookie(orig, name, value) {
    const parts = String(orig || '').split(';').map(s => s.trim())
        .filter(s => s && s.split('=')[0] !== name);
    parts.push(name + '=' + value);
    return parts.join('; ');
}

// 토큰을 계획서의 자리에 실은 머리글 (확인 요청에 씀)
function tokenHeaders(token) {
    const h = {};
    slot('header').forEach(s => { h[s.name] = fill(s.format || '{token}', { token: token }); });
    slot('cookie').forEach(s => { h['Cookie'] = setCookie(h['Cookie'], s.name, token); });
    return h;
}

function setState(state) {
    dict().set('state', state);
    dict().set('state_at', String(Math.floor(Date.now() / 1000)));
}

async function login() {
    const d = dict();
    if (!plan.login || !plan.check) { setState('no_login'); return; }   // 로그인 없는 서비스: 그대로 넘김
    const user = process.env.XETRA_B_LOGIN_USER || '';
    const password = process.env.XETRA_B_LOGIN_PASSWORD || '';
    if (!user || !password) { setState('no_credentials'); return; }

    const l = plan.login;
    const body = fillDeep(l.body, { user: user, password: password });
    let text;
    if (l.content_type === 'application/x-www-form-urlencoded') {
        text = Object.keys(body).map(k => encodeURIComponent(k) + '=' + encodeURIComponent(body[k])).join('&');
    } else {
        text = JSON.stringify(body);
    }
    d.set('logins', String(Number(d.get('logins') || 0) + 1));
    try {
        const res = await ngx.fetch(BASE + l.path, {
            method: l.method || 'POST',
            headers: { 'Content-Type': l.content_type || 'application/json' },
            body: text,
        });
        if (res.status < 200 || res.status >= 300) {
            setState('login_failed_' + res.status);
            ngx.log(ngx.WARN, 'xetra-b: 로그인 실패 (응답 ' + res.status + ')');
            return;
        }
        const data = await res.json();
        const token = pick(data, l.token_path);
        if (typeof token !== 'string' || !token) {
            setState('login_no_token');
            ngx.log(ngx.WARN, 'xetra-b: 로그인 응답에서 토큰을 찾지 못함 (' + l.token_path + ')');
            return;
        }
        d.set('token', token);
        d.set('check_at', String(Date.now() / 1000));
        setState('ok');
        ngx.log(ngx.WARN, 'xetra-b: 로그인 성공, 토큰 받음 (경고 아님)');
    } catch (e) {
        setState('login_error');
        ngx.log(ngx.WARN, 'xetra-b: 복제 서버에 로그인 요청을 보내지 못함: ' + e.message);
    }
}

// true: 토큰이 통함, false: 안 통함(다시 로그인), null: 복제 서버에 닿지 못함(토큰은 그대로 둠)
async function check(token) {
    const c = plan.check;
    try {
        const res = await ngx.fetch(BASE + c.path, { method: c.method || 'GET', headers: tokenHeaders(token) });
        return res.status === c.expect_status;
    } catch (e) {
        return null;
    }
}

// js_periodic: TICK_S초마다. 토큰이 없으면 로그인, 있으면 check.interval_s마다 통하는지 확인
async function tick(s) {
    const d = dict();
    const now = Date.now() / 1000;
    const token = d.get('token');
    if (token) {
        if (now - Number(d.get('check_at') || 0) < (plan.check.interval_s || 60)) return;
        d.set('check_at', String(now));
        const ok = await check(token);
        if (ok === true) { setState('ok'); return; }
        if (ok === null) { setState('check_unreachable'); return; }
        d.delete('token');
        setState('token_rejected');
        ngx.log(ngx.WARN, 'xetra-b: 토큰이 더 이상 통하지 않음, 다시 로그인');
    }
    await login();
}

// 아래 셋은 js_set: 요청마다 nginx가 부름
function upstream(r) {
    return plan.replica.name + ':' + plan.replica.port;
}

// 이 요청에 가짜 열쇠가 있었나. 머리글이 없으면(출처 표시 전 분기 설정) 예전처럼 열쇠 든 요청만 온 것으로 봄
function keyed(r) {
    const v = r.headersIn['X-B-Key'];
    return v === undefined || v === '1';
}

// 머리글 토큰 자리 i번 (설정은 installer.py apply가 계획서의 header 자리마다 만듦, 최대 MAX_HEADER_SLOTS개)
const MAX_HEADER_SLOTS = 4;
function headerSlot(r, i) {
    const h = slot('header')[i];
    if (!h) return '';
    const token = dict().get('token');
    if (token && keyed(r)) return fill(h.format || '{token}', { token: token });
    return r.headersIn[h.name] || '';
}
function header0(r) { return headerSlot(r, 0); }
function header1(r) { return headerSlot(r, 1); }
function header2(r) { return headerSlot(r, 2); }
function header3(r) { return headerSlot(r, 3); }

function cookie(r) {
    const token = dict().get('token');
    let c = r.headersIn['Cookie'] || '';
    if (token && keyed(r)) slot('cookie').forEach(s => { c = setCookie(c, s.name, token); });
    return c;
}

// 상태 확인용 (컨테이너 안 127.0.0.1에서만). 토큰 값은 내보내지 않음
function status(r) {
    const d = dict();
    r.headersOut['Content-Type'] = 'application/json';
    r.return(200, JSON.stringify({
        target: plan.target,
        replica: upstream(r),
        state: d.get('state') || 'starting',
        state_at: Number(d.get('state_at') || 0),
        has_token: !!d.get('token'),
        logins: Number(d.get('logins') || 0),
        unsupported_slots: slot('header').slice(MAX_HEADER_SLOTS),
    }));
}

export default { tick, upstream, cookie, header0, header1, header2, header3, status };
