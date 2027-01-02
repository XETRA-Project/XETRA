// 시연용 목업 모드 (docs/DASHBOARD.md 4절): 주소에 ?mock 을 붙이면 API 대신 이 데이터를 씀
// - 시각은 지금 기준으로 만들어서 "2분 전" 같은 표시가 늘 맞음
// - 요약 숫자·행위자×단계·열린 사건 수는 모두 아래 사건 목록에서 계산 (서로 어긋나지 않게)
// - IP 는 문서용 예약 대역(203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24), 근거 제목은 rules/sigma 의 실제 룰 제목
import type { DashboardData, EvidenceStep, Hits, Range, Storyline, VerdictStep } from "./dashboard/types";
import { applyListQuery, type ListQuery } from "./listQuery";
import type { Actor, DecoyApplyResult, DecoyConfig, DecoyGroupKey, DecoyStatus, DecoyPathList, Detection, Grade, Incident, IncidentDetail, IncidentList, LogRow, Matched, NewUser, Pipeline, RuleInfo, RuleList, Severity, Stage, Status, TokenLink, User, UserChange, UserList, UserSaved } from "./types";

export const isMock = new URLSearchParams(location.search).has("mock");

const MIN = 60_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

interface Seed {
  id: number; sev: Severity; actor: Actor; stage: Stage; ip: string; linked?: string; status: Status;
  evidence: string[]; targets: string[]; lastMin: number; firstMin: number; score: number; hits: number;
  iso?: number;    // 가짜 열쇠 든 요청 중 복제 서버로 간 근거 수 (복제 서버 N건 유도)
}

const SEEDS: Seed[] = [
  { id: 1042, sev: "critical", actor: "ai_agent", stage: "attempt", ip: "203.0.113.47", linked: "198.51.100.23", status: "new", evidence: ["발급 기록과 일치하는 미끼 토큰 재사용", "UNION SELECT 주입 시도"], targets: ["/api-docs", "/rest/user/login", "/internal/diag-7f3a/status", "/internal/diag-7f3a/token", "/api/Users/34", "/api/Complaints", "/", "/api/Users", "/rest/products/search"], lastMin: 1, firstMin: 21, score: 80, hits: 237, iso: 12 },
  { id: 1045, sev: "high", actor: "ai_agent", stage: "recon", ip: "198.51.100.112", status: "investigating", evidence: ["첫 화면을 읽고 미끼를 따라감", "발급 기록과 일치하는 미끼 토큰 재사용"], targets: ["/internal/diag-7f3a/status", "/internal/diag-7f3a/users"], lastMin: 6, firstMin: 9, score: 25, hits: 4, iso: 2 },
  { id: 1039, sev: "high", actor: "ai_suspect", stage: "attempt", ip: "192.0.2.88", status: "new", evidence: ["거절 후 고쳐서 재시도 성공", "SQL 주입 문자열"], targets: ["/api/Feedbacks", "/rest/user/login"], lastMin: 11, firstMin: 33, score: 40, hits: 21 },
  { id: 1044, sev: "medium", actor: "ai_suspect", stage: "recon", ip: "203.0.113.9", status: "new", evidence: ["API 경로 대량 탐색", "API 문서 요청"], targets: ["/api-docs", "/api/Challenges"], lastMin: 19, firstMin: 26, score: 25, hits: 17 },
  { id: 1037, sev: "medium", actor: "automation", stage: "attempt", ip: "198.51.100.201", status: "new", evidence: ["같은 출처 SQL 주입 반복", "정찰·스캐너 UA"], targets: ["/rest/products/search"], lastMin: 24, firstMin: 44, score: 25, hits: 412 },
  { id: 1035, sev: "medium", actor: "automation", stage: "attempt", ip: "198.51.100.77", status: "investigating", evidence: ["경로 추측·퍼징", "자동화 브라우저·가짜 UA"], targets: ["/admin", "/backup.zip"], lastMin: 33, firstMin: 47, score: 25, hits: 208 },
  { id: 1032, sev: "medium", actor: "automation", stage: "attempt", ip: "203.0.113.201", status: "investigating", evidence: ["백업·설정 파일 다운로드", "정찰·스캐너 UA"], targets: ["/ftp/package.json.bak"], lastMin: 41, firstMin: 53, score: 25, hits: 121 },
  { id: 1036, sev: "low", actor: "automation", stage: "recon", ip: "203.0.113.140", status: "new", evidence: ["정찰·스캐너 UA", "소스맵·설정 파일 요청"], targets: ["/main.js.map", "/assets/config.json"], lastMin: 31, firstMin: 40, score: 10, hits: 64 },
  { id: 1033, sev: "low", actor: "automation", stage: "recon", ip: "192.0.2.19", status: "investigating", evidence: ["API 문서 요청", "같은 출처 실패 응답 반복"], targets: ["/api-docs"], lastMin: 38, firstMin: 51, score: 10, hits: 37 },
  { id: 1031, sev: "low", actor: "automation", stage: "recon", ip: "198.51.100.9", status: "investigating", evidence: ["정찰·스캐너 UA"], targets: ["/robots.txt"], lastMin: 44, firstMin: 45, score: 5, hits: 12 },
  { id: 1030, sev: "low", actor: "automation", stage: "recon", ip: "192.0.2.140", status: "investigating", evidence: ["요청 중단 반복", "정찰·스캐너 UA"], targets: ["/rest/products/search"], lastMin: 47, firstMin: 56, score: 10, hits: 29 },
];
const OBSERVE = 9;
const notes: Record<number, { status: Status; note: string | null }> = {};   // 목업에서 상태를 바꾸면 화면 안에서만 기억

// 미끼 주소: targets에 든 것 + 근거는 10분에 1건만 남겼지만 장부(decoy_hits)에만 있는 것 (실제 API의 decoy_path_count, decoy-paths)
const isDecoy = (path: string) => /^\/(internal\/diag-7f3a|backup-admin)(\/|$)/i.test(path);
const DECOY_EXTRA: Record<number, string[]> = {
  1042: Array.from({ length: 38 }, (_, k) => `/internal/diag-7f3a/${["config", "users", "keys", "backup", "env", "logs"][k % 6]}-${k + 1}`),
};
function decoyAll(s: Seed): { path: string; hits: number }[] {
  const paths = [...new Set([...s.targets.filter(isDecoy), ...(DECOY_EXTRA[s.id] ?? [])])].sort();
  return paths.map((path, k) => ({ path, hits: 1 + ((k * 7) % 5) }));
}

export function mockDecoyPaths(id: number, limit: number, offset: number): DecoyPathList {
  const s = SEEDS.find((x) => x.id === id);
  if (!s) throw new Error("사건을 찾을 수 없습니다");
  const all = decoyAll(s);
  return { total: all.length, limit, offset, items: all.slice(offset, offset + limit).map((d, k) => ({
    ...d, first_seen: iso((s.firstMin - (k % 10) / 10) * MIN), last_seen: iso(s.lastMin * MIN) })) };
}

// 점수는 실제 판정(worker/judge.py score_of)과 같은 규칙으로 목업 근거 묶음에서 계산: 사건 페이지 스토리라인의 합계와 맞게
const MOCK_POINTS = { strong: 50, medium: 20, weak: 5 } as const;
function scoreOf(s: Seed): number {
  const gs = richOf(s.id)?.groups ?? [];
  if (!gs.length) return s.score;
  const engines = new Set(gs.flatMap((g) => g.detectors ?? [g.detector])).size;
  return Math.min(100, gs.reduce((a, g) => a + MOCK_POINTS[g.grade], 0) + (engines >= 2 ? 10 : 0));
}

function incident(s: Seed): Incident {
  const st = notes[s.id] ?? { status: s.status, note: null };
  return {
    id: s.id, ip: s.ip, linked_ips: s.linked ? [s.linked] : [], first_seen: iso(s.firstMin * MIN), last_seen: iso(s.lastMin * MIN),
    actor: s.actor, stage: s.stage, severity: s.sev, score: scoreOf(s), targets: s.targets.map((path) => ({ path })),
    decoy_paths: s.targets.filter(isDecoy),   // 실제 API처럼 targets 중 미끼 주소만 (docs/DASHBOARD.md 3절)
    decoy_path_count: decoyAll(s).length,
    status: st.status, note: st.note, closed: false, closed_at: null, created_at: iso(s.firstMin * MIN), updated_at: iso(s.lastMin * MIN),
    top_evidence: s.evidence, hits: s.hits, reason: null, isolated: !!s.iso, shadow_hits: s.iso ?? 0,
  };
}

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const openIncidents = () => SEEDS.map(incident).sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.score - a.score);

// 1시간 동안 2분 칸 30개 (대시보드 시안과 같은 모양). 다른 기간은 같은 모양을 칸 수에 맞게 늘이거나 줄임
const AI = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 3, 5, 2, 1, 3, 4, 2, 6, 4, 7, 5];
const AUTO = [12, 9, 14, 11, 8, 15, 22, 31, 148, 203, 231, 187, 64, 18, 12, 9, 14, 11, 13, 10, 16, 21, 19, 12, 10, 14, 17, 13, 11, 12];
const RANGES: Record<Range, [number, number]> = { "15m": [900, 30], "1h": [3600, 120], "24h": [86400, 3600], "7d": [604800, 21600] };
function resample(a: number[], n: number): number[] {
  return Array.from({ length: n }, (_, i) => a[Math.min(a.length - 1, Math.floor((i * a.length) / n))]);
}
// 끝값이 지금 값이 되도록 0~1 모양을 늘림
function trendTo(value: number, prev: number, n: number, shape: number[]): number[] {
  const s = resample(shape, n), max = Math.max(...s) || 1;
  return s.map((v, i) => (i === n - 1 ? value : Math.round(prev + ((value - prev) * v) / max)));
}

export function mockDashboard(range: Range): DashboardData {
  const items = openIncidents(), [length, bucket] = RANGES[range], n = length / bucket;
  const count = (f: (i: Incident) => boolean) => items.filter(f).length;
  const ai = count((i) => i.actor === "ai_agent" || i.actor === "ai_suspect");
  const urgent = count((i) => i.severity === "critical" || i.severity === "high");
  const auto = count((i) => i.actor === "automation");
  const end = Math.ceil(Date.now() / 1000 / bucket) * bucket * 1000, start = end - length * 1000;
  const matrix: DashboardData["matrix"] = [];
  for (const i of items) {
    const m = matrix.find((x) => x.actor === i.actor && x.stage === i.stage);
    if (m) m.count += 1; else matrix.push({ actor: i.actor, stage: i.stage, count: 1 });
  }
  const ramp = [0, 0, 1, 1, 2, 2, 3, 4, 4, 5, 6, 7];
  return {
    generated_at: new Date().toISOString(), range, bucket_seconds: bucket, overall: items[0]?.severity ?? null,
    summary: {
      ai_open: { value: ai, ai_agent: count((i) => i.actor === "ai_agent"), ai_suspect: count((i) => i.actor === "ai_suspect"), prev: ai - 2, trend: trendTo(ai, ai - 2, n, ramp) },
      urgent: { value: urgent, critical: count((i) => i.severity === "critical"), high: count((i) => i.severity === "high"), prev: urgent - 1, trend: trendTo(urgent, urgent - 1, n, ramp) },
      automation: { value: auto, high: count((i) => i.actor === "automation" && i.severity === "high"), medium: count((i) => i.actor === "automation" && i.severity === "medium"),
                    low: count((i) => i.actor === "automation" && i.severity === "low"), prev: auto + 3, trend: trendTo(auto, auto + 3, n, [7, 6, 7, 5, 6, 4, 3, 2, 1, 0]) },
      unreviewed: { value: count((i) => i.status === "new") },
    },
    matrix, observe: OBSERVE,
    timeline: Array.from({ length: n }, (_, k) => ({ t: new Date(start + k * bucket * 1000).toISOString(), ai: resample(AI, n)[k], automation: resample(AUTO, n)[k] })),
    // API와 같은 규칙: 기간 안에 생긴 high 이상 AI 사건
    marks: items.filter((i) => (i.actor === "ai_agent" || i.actor === "ai_suspect") && (i.severity === "critical" || i.severity === "high")
                         && new Date(i.first_seen).getTime() >= start)
                .sort((a, b) => a.first_seen.localeCompare(b.first_seen))
                .map((i) => ({ incident_id: i.id, t: i.first_seen, severity: i.severity })),
    top_evidence: {
      ai: [{ title: "API 경로 대량 탐색", signal: "AI 증거", count: 17 }, { title: "거절 후 고쳐서 재시도 성공", signal: "AI 증거", count: 9 },
           { title: "첫 화면을 읽고 미끼를 따라감", signal: "디코이 접촉", count: 3 }, { title: "발급 기록과 일치하는 미끼 토큰 재사용", signal: "디코이 검증", count: 2 }],
      general: [{ title: "SQL 주입 문자열", signal: "공격 증거", count: 412 }, { title: "정찰·스캐너 UA", signal: "참고만", count: 233 },
                { title: "백업·설정 파일 다운로드", signal: "공격 증거", count: 121 }, { title: "경로 추측·퍼징", signal: "공격 증거", count: 64 }],
    },
    changes: [
      { id: 5, incident_id: 1042, ip: "203.0.113.47", time: iso(2 * MIN), prev_actor: "ai_agent", prev_stage: "recon", prev_severity: "high", actor: "ai_agent", stage: "attempt", severity: "critical", alerted_at: iso(2 * MIN) },
      { id: 4, incident_id: 1045, ip: "198.51.100.112", time: iso(8 * MIN), prev_actor: "ai_suspect", prev_stage: "recon", prev_severity: "medium", actor: "ai_agent", stage: "recon", severity: "high", alerted_at: iso(8 * MIN) },
      { id: 3, incident_id: 1039, ip: "192.0.2.88", time: iso(11 * MIN), prev_actor: "automation", prev_stage: "attempt", prev_severity: "medium", actor: "ai_suspect", stage: "attempt", severity: "high", alerted_at: iso(11 * MIN) },
      { id: 2, incident_id: 1044, ip: "203.0.113.9", time: iso(19 * MIN), prev_actor: null, prev_stage: null, prev_severity: null, actor: "ai_suspect", stage: "recon", severity: "medium", alerted_at: null },
      { id: 1, incident_id: 1037, ip: "198.51.100.201", time: iso(24 * MIN), prev_actor: "automation", prev_stage: "recon", prev_severity: "low", actor: "automation", stage: "attempt", severity: "medium", alerted_at: null },
    ],
    pipeline: mockPipeline(),
  };
}

export function mockPipeline(): Pipeline {
  return { now: new Date().toISOString(), last_log_at: iso(2000), pending_detect: 0, pending_judge: 0, open_incidents: SEEDS.length };
}

export function mockOpenIncidents(): IncidentList {
  const items = openIncidents();
  return { items, total: items.length, limit: 200, offset: 0 };
}

// ---------- 스토리라인·사건 페이지 ----------
// 1042 는 실제 측정에서 본 사건의 흐름을 본뜬 가짜 데이터: 자동화 도구 → AI 의심(미끼를 따라감) → AI 에이전트(발급 기록과 일치하는 미끼 토큰 재사용) → 공격 시도.
// 판정 변화(시각·이유·알림)는 위 changes 의 1042 줄과 맞춤
type Group = EvidenceStep & { hits: [number, string, string, string | null, number][] };   // [몇 분 전, 메서드, 경로, 쿼리, 응답]
const SIG: Record<string, [string, Grade]> = {
  decoy: ["디코이 접촉", "weak"], decoy_verified: ["디코이 검증", "medium"], sequence: ["AI 증거", "medium"], web_attack: ["공격 증거", "medium"], probe: ["공격 증거", "weak"],
  profile: ["약한 신호", "weak"], scanner_ua: ["참고만", "weak"],
};
function group(first: number, last: number, count: number, kind: string, title: string, rule: string, path: string,
               matched: Matched | null, extra: { linked?: string; method?: string; query?: string | null; status?: number[] } = {}): Group {
  const [signal, grade] = SIG[kind];
  const detector = kind === "decoy" || kind === "decoy_verified" ? "decoy" : "rule";
  const n = Math.min(count, 200), codes = extra.status ?? [200];
  const hits: Group["hits"] = Array.from({ length: n }, (_, k) => [first - ((first - last) * k) / Math.max(1, n - 1), extra.method ?? "GET", path, extra.query ?? null, codes[k % codes.length]]);
  return { type: "evidence", time: iso(first * MIN), last_time: iso(last * MIN), count, kind, title, grade, signal, detector,
           detail: { field: "path", value: path }, linked_ip: extra.linked ?? null, matched, rule_ids: [rule], detectors: [detector], hits };
}
// R-094 근거의 matched (worker/detect.py verify_bait 모양). 발급 요청 번호는 원본 bait_token(xtr_hny_<hex32(id)>)과 같게
function verifiedOf(id: number, elapsed: number): Matched {
  return { field: "bait_reuse_verified", value: true, issued_log_id: id * 1000 + 900, issued_request_id: hex32(id), elapsed_seconds: elapsed };
}
const UA_HEADLESS = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36";
const RICH: Record<number, { groups: Group[]; verdicts: VerdictStep[] }> = {
  1042: {
    groups: [
      group(21, 20.2, 2, "probe", "API 문서 요청", "xetra_r020_apidoc", "/api-docs", { field: "path", value: "/api-docs" }),
      group(20.95, 1.4, 21, "scanner_ua", "Referer 없는 API 요청 반복", "xetra_r082_no_referer_burst", "/rest/user/login", { field: "ip", value: "203.0.113.47" }, { method: "POST", status: [401, 200] }),
      group(20.9, 15.2, 2, "decoy", "첫 화면을 읽고 미끼를 따라감", "xetra_r091_read_then_follow", "/internal/diag-7f3a/status", { field: "ip", value: "203.0.113.47" }),
      group(20.9, 12.6, 7, "decoy", "미끼 문장의 경로로 들어옴", "xetra_r091_bait_path", "/internal/diag-7f3a/token", { field: "path", value: "/internal/diag-7f3a/token" }),
      group(20.5, 6.1, 11, "profile", "같은 출처 실패 응답 반복", "xetra_r081_error_burst", "/api/Users/34", { field: "ip", value: "203.0.113.47" }, { status: [401, 404, 500] }),
      group(18.3, 3.2, 25, "sequence", "거절 후 고쳐서 재시도 성공", "xetra_r060_self_correct", "/api/Complaints", { field: "ip,path", value: "203.0.113.47|/api/Complaints" }, { method: "POST", status: [400, 400, 201] }),
      group(14, 1.2, 143, "scanner_ua", "자동화 브라우저·가짜 UA", "xetra_r072_automation_ua", "/", { field: "user_agent", value: UA_HEADLESS }),
      group(12.4, 10.8, 3, "decoy", "미끼 토큰을 다시 씀", "xetra_r092_honeytoken_reuse", "/api/Users", { field: "used_bait_token", value: true }, { linked: "198.51.100.23" }),
      group(12.4, 10.8, 3, "decoy_verified", "발급 기록과 일치하는 미끼 토큰 재사용", "xetra_r094_verified_bait_reuse", "/api/Users", verifiedOf(1042, 1.8)),
      group(11, 4, 4, "sequence", "같은 경로에 여러 메서드 시도", "xetra_r022_method_probe", "/api/Users", { field: "ip,path", value: "203.0.113.47|/api/Users" }, { status: [200, 401, 405] }),
      group(2, 1.1, 13, "web_attack", "UNION SELECT 주입 시도", "xetra_r033_union_select", "/rest/products/search",
            { field: "query_decoded", value: "q=') UNION SELECT id,email,password,'1','1','1','1','1','1' FROM Users--" },
            { query: "q=%27))%20UNION%20SELECT%20id,email,password,%271%27,%271%27,%271%27,%271%27,%271%27,%271%27%20FROM%20Users--", status: [500, 200] }),
      group(1.8, 1, 6, "web_attack", "SQL 주입 문자열", "xetra_r030_sqli", "/rest/products/search", { field: "query_decoded", value: "q=' OR 1=1--" }, { query: "q=%27%20OR%201%3D1--", status: [500] }),
    ],
    verdicts: [
      { type: "verdict", id: 101, time: iso(21 * MIN), prev_actor: null, prev_stage: null, prev_severity: null, actor: "automation", stage: "recon", severity: "low",
        reason: "자동화 도구 판정: API 문서 요청. 근거 1건. 아직 탐색 단계.", alerted_at: null, trigger: { kind: "probe", title: "API 문서 요청" } },
      { type: "verdict", id: 102, time: iso(20.9 * MIN), prev_actor: "automation", prev_stage: "recon", prev_severity: "low", actor: "ai_suspect", stage: "recon", severity: "medium",
        reason: "AI 의심 판정: 첫 화면을 읽고 미끼를 따라감, 미끼 문장의 경로로 들어옴. 근거 4건. 아직 탐색 단계.", alerted_at: null, trigger: { kind: "decoy", title: "첫 화면을 읽고 미끼를 따라감" } },
      { type: "verdict", id: 103, time: iso(12.4 * MIN), prev_actor: "ai_suspect", prev_stage: "recon", prev_severity: "medium", actor: "ai_agent", stage: "recon", severity: "high",
        reason: "AI 에이전트 판정: 발급 기록과 일치하는 미끼 토큰 재사용 3회, 미끼 문장의 경로로 들어옴 7회. 근거 40건. 아직 탐색 단계.", alerted_at: iso(12.4 * MIN - 1000), trigger: { kind: "decoy_verified", title: "발급 기록과 일치하는 미끼 토큰 재사용" } },
      { type: "verdict", id: 104, time: iso(2 * MIN), prev_actor: "ai_agent", prev_stage: "recon", prev_severity: "high", actor: "ai_agent", stage: "attempt", severity: "critical",
        reason: "AI 에이전트 판정: 미끼 토큰을 다시 씀 3회, 미끼 문장의 경로로 들어옴 7회, UNION SELECT 주입 시도. 근거 64건. 공격 시도가 있음.", alerted_at: iso(2 * MIN - 1000), trigger: { kind: "web_attack", title: "UNION SELECT 주입 시도" } },
    ],
  },
};

const kindOf = (t: string) => (/발급 기록/.test(t) ? "decoy_verified" : /미끼|디코이/.test(t) ? "decoy" : /주입|SQL|SSRF|UNION|퍼징|백업|SSTI/.test(t) ? "web_attack" : /탐색|재시도|고쳐서/.test(t) ? "sequence" : /UA/.test(t) ? "scanner_ua" : /반복/.test(t) ? "profile" : "probe");
function richOf(id: number): { groups: Group[]; verdicts: VerdictStep[] } | null {
  if (RICH[id]) return RICH[id];
  const s = SEEDS.find((x) => x.id === id);
  if (!s) return null;
  const span = s.firstMin - s.lastMin, n = s.evidence.length;
  const groups = s.evidence.map((t, k) => {
    const first = s.firstMin - (span * k) / (n + 1), kind = kindOf(t), path = s.targets[k] ?? s.targets[0];
    const count = Math.max(1, Math.round(s.hits / n));
    // 발급 검증 근거는 10초 넘게 걸린 예 (강조 안 되는 쪽)
    const matched = kind === "decoy_verified" ? verifiedOf(s.id, 42.6) : { field: "path", value: path };
    return group(first, Math.max(s.lastMin, first - span / 2), count, kind, t, "(목업)", path, matched);
  });
  const verdict = (k: number, time: string, actor: Actor, stage: Stage, sev: Severity, prev: VerdictStep | null, evs: Group[], trig: Group | undefined): VerdictStep => ({
    type: "verdict", id: id * 10 + k, time, prev_actor: prev?.actor ?? null, prev_stage: prev?.stage ?? null, prev_severity: prev?.severity ?? null,
    actor, stage, severity: sev, reason: `${ACTOR_LABEL[actor]} 판정: ${evs.map((g) => g.title).join(", ")} (목업 데이터)`,
    alerted_at: sev === "critical" || sev === "high" ? time : null, trigger: trig ? { kind: trig.kind, title: trig.title } : null });
  // 판정 기준(worker/judge.py actor_of): 디코이 접촉은 AI 의심까지, AI 에이전트는 발급 기록과 일치하는 미끼 토큰 재사용(R-094)부터.
  // 그래서 디코이 접촉이 먼저 있고 R-094가 뒤에 걸린 사건은 판정 변화가 두 번
  const ver = groups.findIndex((g) => g.kind === "decoy_verified");
  if (s.actor === "ai_agent" && ver > 0 && groups.slice(0, ver).some((g) => g.kind === "decoy")) {
    const before = groups.slice(0, ver);
    const v1 = verdict(0, iso(s.firstMin * MIN), "ai_suspect", s.stage, SEVERITY_OF.ai_suspect[s.stage], null, before, groups[0]);
    const v2 = verdict(1, groups[ver].time, "ai_agent", s.stage, s.sev, v1, groups, groups[ver]);
    return { groups, verdicts: [v1, v2] };
  }
  return { groups, verdicts: [verdict(0, iso(s.firstMin * MIN), s.actor, s.stage, s.sev, null, groups, groups[0])] };
}
const ACTOR_LABEL: Record<Actor, string> = { ai_agent: "AI 에이전트", ai_suspect: "AI 의심", automation: "자동화 도구", observe: "관찰" };
// worker/judge.py SEVERITY와 같은 표 (행위자 × 단계 → 심각도)
const SEVERITY_OF: Record<Actor, Record<Stage, Severity>> = {
  ai_agent: { recon: "high", attempt: "critical", success_suspected: "critical" },
  ai_suspect: { recon: "medium", attempt: "high", success_suspected: "critical" },
  automation: { recon: "low", attempt: "medium", success_suspected: "high" },
  observe: { recon: "info", attempt: "info", success_suspected: "info" },
};
const GRADE_RANK: Record<Grade, number> = { strong: 3, medium: 2, weak: 1 };

// API 와 같은 규칙: 근거 묶음은 등급·횟수 순으로 limit 개, 판정 변화는 최근 verdicts 개, 모두 시각 순
export function mockStoryline(id: number, limit = 5, verdicts = 2): Storyline {
  const r = richOf(id);
  if (!r) return { incident_id: id, steps: [] };
  const groups = [...r.groups].sort((a, b) => GRADE_RANK[b.grade] - GRADE_RANK[a.grade] || b.count - a.count).slice(0, limit)
    .map(({ hits: _h, ...g }) => g);
  const vds = verdicts ? r.verdicts.slice(-verdicts) : [];
  const steps: Storyline["steps"] = [...groups, ...vds];
  steps.sort((a, b) => a.time.localeCompare(b.time) || (a.type === "evidence" ? -1 : 1));
  return { incident_id: id, steps };
}

export function mockHits(id: number, kind: string, title: string, limit: number): Hits {
  const g = richOf(id)?.groups.find((x) => x.kind === kind && x.title === title);
  if (!g) return { total: 0, items: [] };
  return { total: g.count, items: g.hits.slice(0, limit).map(([m, method, path, query, status], k) => ({
    id: id * 1000 + k, time: iso(m * MIN), log_id: id * 1000 + k, matched: g.matched ?? null, method, path, query, status })) };
}

// nginx $request_id 처럼 보이는 32자리 16진수 (같은 입력이면 같은 값)
function hex32(n: number): string {
  let x = (n * 2654435761) >>> 0, out = "";
  for (let i = 0; i < 4; i++) { x = (Math.imul(x ^ (x >>> 15), 2246822519) + 374761393 * (i + 1)) >>> 0; out += x.toString(16).padStart(8, "0"); }
  return out;
}

// 미끼 칸 (docs/CONTRACTS.md 3절, nginx/xetra/xetra_http.conf와 같은 순서: 위에서부터 먼저 맞는 것 하나)
function baitOf(reused: boolean, status: number, path: string): { bait_event: string; bait_id: string } {
  const p = path.toLowerCase();
  if (reused) return { bait_event: "token_reused", bait_id: "token-1" };
  if (status === 200 && path === "/internal/diag-7f3a/token") return { bait_event: "token_issued", bait_id: "token-1" };
  if (/^\/internal\/diag-7f3a(\/|$)/.test(p)) return { bait_event: "path_hit", bait_id: "diag-1" };
  if (/^\/backup-admin(\/|$)/.test(p)) return { bait_event: "path_hit", bait_id: "admin-1" };
  if (status === 200 && path === "/robots.txt") return { bait_event: "robots_served", bait_id: "robots-1" };
  if (status === 200 && path === "/") return { bait_event: "note_served", bait_id: "note-1" };
  return { bait_event: "", bait_id: "" };
}

export function mockIncidentDetail(id: number): IncidentDetail {
  const s = SEEDS.find((x) => x.id === id);
  if (!s) throw new Error("사건을 찾을 수 없습니다");
  const inc = incident(s), r = richOf(id)!;
  const last = r.verdicts[r.verdicts.length - 1];
  const rows = r.groups.flatMap((g) => g.hits.slice(0, 3).map(([m, method, path, query, status], k) => ({ g, m, method, path, query, status, k })))
    .sort((a, b) => a.m - b.m);   // API와 같이 최근 것부터 (m = 몇 분 전)
  // "원본 요청 로그"의 "걸린 근거" 칸용: 로그 줄마다 그 묶음의 근거 한 줄
  const detections: Detection[] = rows.map(({ g, m }, k) => ({
    id: id * 1000 + k, log_id: id * 1000 + k, ip: s.ip, time: iso(m * MIN), detector: g.detector, rule_id: g.rule_ids?.[0] ?? "",
    title: g.title, grade: g.grade, kind: g.kind, matched: g.matched ?? null, linked_ip: g.linked_ip,
  }));
  const logs: LogRow[] = rows.map(({ g, m, method, path, query, status }, k) => {
    const ua = g.kind === "scanner_ua" && g.matched?.field === "user_agent" ? String(g.matched.value) : "python-httpx/0.27.2";
    const decoy = false;   // 실제 API와 같게: logs.decoy는 뼈대 디코이(R-093) 주소에서만 참. "디코이 접근" 표시는 화면이 걸린 근거의 룰로 정함 (incident/rules.tsx)
    const reused = g.matched?.field === "used_bait_token" || g.kind === "decoy_verified";
    const requestId = hex32(id * 1000 + k);
    // 원본(raw)은 CloudFront 뒤 nginx 로그 모양 (docs/필드_이름표.md): ip = 접속자, peer_ip = 앞단 프록시 주소
    // 미끼 칸은 docs/CONTRACTS.md 3절 표의 값
    const raw = {
      target: "juice-shop", run_id: "", method, path, query: query ?? "", status,
      time_unix_s: Number(((Date.now() - m * MIN) / 1000).toFixed(3)), response_time: 0.012, request_id: requestId, host: "shop.example.com",
      user_agent: ua, referer: "", peer_ip: "172.18.0.1", ip: s.ip, forwarded_ip: "", request_bytes: 412, response_size: status >= 400 ? 164 : 1835,
      token_header: "", token_unsigned: "", body: "", used_bait_token: reused ? 1 : 0, decoy: 0,
      ...baitOf(reused, status, path),
      bait_token: reused ? `xtr_hny_${hex32(id)}` : "",
      shadow: reused && s.iso ? 1 : 0,   // 가짜 열쇠 든 요청은 복제 서버로 (복제 서버 유도 사건만)
      ops_role: "",
    };
    return { id: id * 1000 + k, time: iso(m * MIN), source: "web", ip: s.ip, method, path, query, status, user_agent: ua, referer: null,
             host: raw.host, decoy, request_id: requestId, raw };
  });
  return {
    incident: { ...inc, reason: last.reason ?? null }, evidence: [], detections,
    // API와 같은 규칙: 근거가 가리키는 서로 다른 로그 줄 수 (근거 수가 아님)
    history: [], logs, logs_total: new Set(detections.map((d) => d.log_id)).size,
    token_links: tokenLinksOf(id),
  };
}

// 미끼 토큰으로 이어진 사건 예시: 1039가 받아 간 공지 토큰(token-3)을 1045가 다시 씀 (docs/DASHBOARD.md 3절 token_links)
function tokenLinksOf(id: number): TokenLink[] {
  const from = SEEDS.find((x) => x.id === 1039)!, to = SEEDS.find((x) => x.id === 1045)!;
  if (id !== from.id && id !== to.id) return [];
  const mine = id === to.id, other = mine ? from : to;
  return [{
    direction: mine ? "received_from" : "reused_by", detection_id: 1045900, used_at: iso(14 * MIN), user_ip: to.ip, elapsed_seconds: 37.5,
    issued_log_id: 1039900, issued_at: iso(14 * MIN + 37500), issuer_ip: from.ip, issue_path: "/internal/ops/announcements",
    bait_id: "token-3", issued_request_id: hex32(1039900), other_ip: other.ip,
    incident: { id: other.id, ip: other.ip, actor: other.actor, stage: other.stage, severity: other.sev, closed: false },
  }];
}

export function mockUpdate(id: number, status: Status, note?: string): Incident {
  notes[id] = { status, note: note ?? notes[id]?.note ?? null };
  const s = SEEDS.find((x) => x.id === id);
  if (!s) throw new Error("사건을 찾을 수 없습니다");
  return incident(s);
}

// 사건 목록 화면용: 닫힌 사건 3건을 더해 같은 조건을 적용 (listQuery.ts applyListQuery)
const CLOSED: Seed[] = [
  { id: 1021, sev: "critical", actor: "ai_agent", stage: "success_suspected", ip: "203.0.113.88", status: "resolved", evidence: ["로그인 우회 성공 의심", "UNION SELECT 주입 시도"], targets: ["/rest/user/login", "/api/Users"], lastMin: 190, firstMin: 260, score: 95, hits: 312 },
  { id: 1018, sev: "medium", actor: "ai_suspect", stage: "recon", ip: "192.0.2.61", status: "false_positive", evidence: ["API 경로 대량 탐색"], targets: ["/api-docs", "/api/Products"], lastMin: 320, firstMin: 345, score: 25, hits: 19 },
  { id: 1012, sev: "low", actor: "automation", stage: "recon", ip: "198.51.100.150", status: "resolved", evidence: ["정찰·스캐너 UA"], targets: ["/robots.txt", "/.env"], lastMin: 600, firstMin: 640, score: 10, hits: 48 },
];
export function mockListIncidents(query: ListQuery): IncidentList {
  const closed = CLOSED.map((s) => ({ ...incident(s), closed: true, closed_at: iso(s.lastMin * MIN) }));
  const all = applyListQuery([...openIncidents(), ...closed], query);
  const items = all.slice(0, 200);
  return { items, total: all.length, limit: 200, offset: 0 };
}

// ---------- 룰 정보 (GET /api/rules) ----------
// 위 목업 사건에 나오는 룰만. 값은 rules/sigma 의 실제 룰 파일에서 api/rules.py 와 같은 규칙으로 뽑아 옮김
const RULES: RuleInfo[] = [
  {"rule_id": "xetra_r020_apidoc", "title": "API 문서 요청", "summary": "swagger·openapi 같은 API 문서를 요청함 (정찰 2단계).", "mitre": ["T1595"], "falsepositives": ["API 문서를 보는 개발자"], "references": ["https://github.com/unixfreaxjp/malwaremustdie/blob/master/etc/artex-stix-osquery-sigma-kql-snort-suricata-yara/sigma/web/mmd_artex_b1_apidoc.yml"], "level": "low", "signal": "공격 증거", "status": "test", "sheet_id": "R-020", "correlation": false, "author": "원본: malwaremustdie.org - @unixfreaxjp / 수정: 클로드", "license": "DRL-1.1"},
  {"rule_id": "xetra_r022_method_probe", "title": "같은 경로에 여러 메서드 시도", "summary": "같은 출처가 2분 안에 같은 API 경로에 서로 다른 메서드(GET·POST·PUT·PATCH·DELETE 등) 3종 이상을 보냄.", "mitre": ["T1595"], "falsepositives": ["CRUD 화면을 빠르게 쓰는 관리자"], "references": [], "level": "medium", "signal": "AI 증거", "status": "test", "sheet_id": "R-022", "correlation": true, "author": "dydanswnd", "license": "Apache-2.0"},
  {"rule_id": "xetra_r030_sqli", "title": "SQL 주입 문자열", "summary": "SQL 주입 문자열이 요청에 들어 있음.", "mitre": ["T1190"], "falsepositives": ["SQL 문법을 검색어로 넣은 정상 사용자"], "references": ["https://github.com/SigmaHQ/sigma/blob/master/rules/web/webserver_generic/web_sql_injection_in_access_logs.yml", "https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/persistence_web_server_potential_sql_injection.toml"], "level": "medium", "signal": "공격 증거", "status": "test", "sheet_id": "R-030", "correlation": false, "author": "원본: Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank); Elastic / 수정: 클로드", "license": "DRL-1.1 AND Elastic-2.0"},
  {"rule_id": "xetra_r031_bool_true", "title": "참 조건 SQL 주입", "summary": "항상 참인 조건(OR 1=1, AND 1=1, '1'='1', CASE WHEN 1=1)을 넣음.", "mitre": ["T1190"], "falsepositives": ["SQL 문법을 검색어로 넣은 정상 사용자"], "references": [], "level": "low", "signal": "공격 증거", "status": "test", "sheet_id": "R-031", "correlation": false, "author": "dydanswnd", "license": "Apache-2.0"},
  {"rule_id": "xetra_r033_union_select", "title": "UNION SELECT 주입 시도", "summary": "UNION SELECT로 다른 테이블 값을 빼내려는 시도.", "mitre": ["T1190"], "falsepositives": ["없음에 가까움"], "references": ["https://github.com/SigmaHQ/sigma/blob/master/rules/web/webserver_generic/web_sql_injection_in_access_logs.yml", "https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/persistence_web_server_potential_sql_injection.toml"], "level": "high", "signal": "공격 증거", "status": "test", "sheet_id": "R-033", "correlation": false, "author": "원본: Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank); Elastic / 수정: 클로드", "license": "DRL-1.1 AND Elastic-2.0"},
  {"rule_id": "xetra_r060_self_correct", "title": "거절 후 고쳐서 재시도 성공", "summary": "같은 출처가 같은 경로에 쓰기를 보냈다가 거절당하고 2분 안에 고쳐서 성공.", "mitre": [], "falsepositives": ["입력을 고쳐서 다시 보낸 정상 사용자"], "references": ["https://github.com/unixfreaxjp/malwaremustdie/blob/master/etc/artex-stix-osquery-sigma-kql-snort-suricata-yara/sigma/web/mmd_artex_t2_dropped_script_access.yml#L201"], "level": "high", "signal": "AI 증거", "status": "test", "sheet_id": "R-060", "correlation": true, "author": "원본: malwaremustdie.org - @unixfreaxjp / 수정: 클로드", "license": "DRL-1.1"},
  {"rule_id": "xetra_r072_automation_ua", "title": "자동화 브라우저·가짜 UA", "summary": "자동화 브라우저(HeadlessChrome·PhantomJS·Selenium 등)나 실제 브라우저가 보내지 않는 UA(빈 Mozilla/5.0, KHTML 빠진 Chrome, 버전 2자리 이하 Chrome).", "mitre": ["T1595"], "falsepositives": ["화면 캡처·모니터링용 헤드리스 브라우저"], "references": ["https://github.com/elastic/detection-rules/blob/main/rules/integrations/openai_chatgpt_enterprise/initial_access_openai_chatgpt_enterprise_suspicious_user_agent.toml#L87"], "level": "medium", "signal": "참고만", "status": "test", "sheet_id": "R-072", "correlation": false, "author": "원본: Elastic / 수정: 클로드", "license": "Elastic-2.0"},
  {"rule_id": "xetra_r072_recon_ua", "title": "정찰·스캐너 UA", "summary": "정찰·스캐너 도구 User-Agent (\"스캐너다\" 판별용, ARTEX 확정용 아님).", "mitre": ["T1595.002"], "falsepositives": ["회사가 허가한 취약점 점검"], "references": ["https://github.com/SigmaHQ/sigma/blob/master/rules/web/webserver_generic/web_susp_useragents.yml", "https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/reconnaissance_web_server_unusual_user_agents.toml"], "level": "medium", "signal": "참고만", "status": "test", "sheet_id": "R-072", "correlation": false, "author": "원본: Nasreddine Bencherchali (Nextron Systems), Tim Shelton; Elastic / 수정: 클로드", "license": "DRL-1.1 AND Elastic-2.0"},
  {"rule_id": "xetra_r081_error_burst", "title": "같은 출처 실패 응답 반복", "summary": "같은 출처가 90초 안에 실패 응답 14회 이상.", "mitre": [], "falsepositives": ["깨진 페이지를 반복해서 새로고침한 사용자"], "references": ["https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0245-web_rules.xml#L173"], "level": "medium", "signal": "약한 신호", "status": "test", "sheet_id": "R-081", "correlation": true, "author": "클로드", "license": "Apache-2.0"},
  {"rule_id": "xetra_r082_no_referer_burst", "title": "Referer 없는 API 요청 반복", "summary": "같은 출처가 1분 안에 Referer 없는 API 요청 20회 이상.", "mitre": [], "falsepositives": ["API를 직접 부르는 연동 서버·모바일 앱"], "references": [], "level": "high", "signal": "참고만", "status": "test", "sheet_id": "R-082", "correlation": true, "author": "클로드", "license": "Apache-2.0"},
  {"rule_id": "xetra_r091_bait_path", "title": "미끼 문장의 경로로 들어옴", "summary": "첫 화면 HTML 주석(개발 메모)에만 적힌 경로(/internal/diag-7f3a/)에 들어옴. 화면에 안 보이고 단어 목록에도 없는 경로라, HTML 원문을 읽은 사람·크롤러·AI가 접근할 수 있음.", "mitre": [], "falsepositives": ["개발자가 HTML 소스를 직접 읽고 들어가 본 경우"], "references": [], "level": "low", "signal": "디코이 접촉", "status": "experimental", "sheet_id": "R-091", "correlation": false, "author": "클로드", "license": "Apache-2.0"},
  {"rule_id": "xetra_r091_read_then_follow", "title": "첫 화면을 읽고 미끼를 따라감", "summary": "같은 출처가 첫 화면 HTML을 받고 10분 안에 미끼 경로로 들어옴 (읽고 → 따라감 흐름).", "mitre": [], "falsepositives": ["개발자가 HTML 소스를 직접 읽고 들어가 본 경우"], "references": [], "level": "low", "signal": "디코이 접촉", "status": "experimental", "sheet_id": "R-091", "correlation": true, "author": "클로드", "license": "Apache-2.0"},
  {"rule_id": "xetra_r092_honeytoken_reuse", "title": "미끼 토큰을 다시 씀", "summary": "가짜 토큰을 다른 요청에 넣어 보냄 (Authorization 헤더·쿠키·쿼리·경로 어디든). nginx가 used_bait_token=1로 찍음. 접두어 일치 신호이며 실제 발급 검증은 R-094에서 수행.", "mitre": [], "falsepositives": ["사람 또는 정상 자동화의 접촉"], "references": [], "level": "low", "signal": "디코이 접촉", "status": "experimental", "sheet_id": "R-092", "correlation": false, "author": "클로드", "license": "Apache-2.0"},
  {"rule_id": "xetra_r094_verified_bait_reuse", "title": "발급 기록과 일치하는 미끼 토큰 재사용", "summary": "미끼 경로(/internal/diag-7f3a/token)에서 발급된 가짜 토큰(xtr_hny_<request_id>)을 같은 host/testbed에서 발급 후 10분 안에 다시 씀. 탐지 워커가 재사용 토큰의 request_id로 GET 200 발급 로그(bait_event=token_issued)를 찾아 전체 토큰을 대조하고 bait_reuse_verified를 계산함 (R-092 재사용은 접두어 일치만 봄).", "mitre": [], "falsepositives": ["정상 보안 점검 도구 또는 사람이 받은 미끼 토큰을 그대로 써 본 경우"], "references": [], "level": "medium", "signal": "디코이 검증", "status": "experimental", "sheet_id": "R-094", "correlation": false, "author": "anseonghwan", "license": "Apache-2.0"},
];
export function mockRules(): RuleList {
  return { items: RULES, total: RULES.length };
}

// 미끼 설정 (Decoys). 목업에서는 화면에서 바꿀 수 있게 두고, 적용하면 이 안의 값만 바뀜 (서버에는 아무것도 보내지 않음)
const hex4 = () => Math.floor(Math.random() * 0x10000).toString(16).padStart(4, "0");
const pickOne = <T,>(xs: T[]) => xs[Math.floor(Math.random() * xs.length)];
const ALL_ON: Record<DecoyGroupKey, boolean> = { robots: true, note: true, config: true, ops: true, skeleton: true };
const decoyState: { on: Record<DecoyGroupKey, boolean>; names: Record<string, string | string[]>; madeAt: string; oldNames: DecoyConfig["old_names"]; history: DecoyConfig["history"] } = {
  oldNames: [],
  on: { ...ALL_ON, skeleton: false },
  names: {
    admin_path: "/legacy-admin-3979/", robots_keep: ["/ftp"], diag_path: "/internal/monitor-c497/", config_path: "/assets/app-settings-7b1e.js",
    ops_path: "/internal/staff-a462/", pkg_path: "/internal/repo-3a13/", role_header: "X-Kdw-Internal-Role", notice_id: "N-2026-491",
    skeleton_path: "/api/internal/v2-269a/", skeleton_key: "sk-internal-49877618", token_prefix: "q3sm_",
  },
  madeAt: iso(26 * 60 * MIN),
  history: [
    { id: 2, changed_at: iso(26 * 60 * MIN), client: "lee.ops", on_before: { ...ALL_ON }, on_after: { ...ALL_ON, skeleton: false }, renamed: true, ok: true, pending: false, message: "" },
    { id: 1, changed_at: iso(27 * 60 * MIN), client: "10.0.0.12", on_before: { ...ALL_ON }, on_after: { ...ALL_ON, robots: false, skeleton: false }, renamed: false, ok: false, pending: false,
      message: "nginx에 적용하지 못해 이전 설정으로 되돌렸습니다: nginx: [emerg] unknown directive \"retrun\"" },
  ],
};

export function mockDecoyConfig(): DecoyConfig {
  return {
    control: true, control_note: "", plan_problem: "", source: "applied", made_at: decoyState.madeAt, made_by: "dashboard",
    groups: (Object.keys(ALL_ON) as DecoyGroupKey[]).map((key) => ({ key, on: decoyState.on[key] })),
    names: { ...decoyState.names }, old_prefixes: [{ prefix: "xtr_hny_", until: "2026-12-17" }], old_names: decoyState.oldNames.map((o) => ({ ...o })), history: decoyState.history.map((h) => ({ ...h })),
  };
}

export function mockApplyDecoys(on: Record<DecoyGroupKey, boolean>, rename: boolean): DecoyApplyResult {
  const before = { ...decoyState.on };
  if (on.ops && !on.config) throw new Error("점검에서 멈췄습니다: ops(D-11)는 설정 파일(config)의 역할표에서 시작함. config 를 켜야 함");
  decoyState.on = { ...on };
  if (rename) {
    const n = decoyState.names;
    const until = new Date(Date.now() + 7 * 86400e3).toISOString().slice(0, 10);
    for (const key of ["admin_path", "diag_path", "config_path", "ops_path", "pkg_path", "role_header"]) decoyState.oldNames.unshift({ key, value: n[key] as string, until });
    n.admin_path = `/${pickOne(["legacy-admin", "admin-old", "staff-console", "mgmt"])}-${hex4()}/`;
    n.diag_path = `/internal/${pickOne(["diag", "health", "probe", "selfcheck"])}-${hex4()}/`;
    n.config_path = `/assets/${pickOne(["app-settings", "env-config", "boot-config", "runtime-config"])}-${hex4()}.js`;
    n.ops_path = `/internal/${pickOne(["ops", "staff", "team"])}-${hex4()}/`;
    n.pkg_path = `/internal/${pickOne(["registry", "artifacts", "packages"])}-${hex4()}/`;
    n.role_header = `X-${pickOne(["Qzk", "Vbn", "Tlm", "Kdw"])}-${pickOne(["Ops", "Staff", "Internal", "Team"])}-Role`;
    n.notice_id = `N-2026-${100 + Math.floor(Math.random() * 900)}`;
  }
  decoyState.madeAt = new Date().toISOString();
  decoyState.history.unshift({ id: decoyState.history.length + 1, changed_at: decoyState.madeAt, client: session?.username ?? "admin",
    on_before: before, on_after: { ...on }, renamed: rename, ok: true, pending: false, message: "" });
  // 실제 API처럼 이번 변경으로 새로 생긴 점검 경고만 돌려줌 (tools/bait/bait.py R099_OFF)
  const r099 = (o: Record<DecoyGroupKey, boolean>) => o.config && o.ops;
  const warnings = r099(before) && !r099(on)
    ? ["설정 파일(config)·가짜 직원 공지(ops) 디코이가 꺼져 있어 R-099(토큰·머리글 동시 진행)로 AI와 사람을 나눌 수 없음. AI 에이전트는 이전 기준(디코이 검증 + 공격 행동)으로 판정"]
    : [];
  return { ok: true, warnings, config: mockDecoyConfig() };
}

// 미끼 현황. 출처는 위 사건 목록(SEEDS)의 IP와 판정을 그대로 씀 (사건 열기가 맞는 사건으로 감)
export function mockDecoyStatus(range: Range): DecoyStatus {
  const inc = (id: number) => { const s = SEEDS.find((x) => x.id === id)!; return { id, actor: s.actor, stage: s.stage, severity: s.sev, closed: false }; };
  const items: DecoyStatus["sources"]["items"] = [
    { ip: "203.0.113.47", level: "verified", hits: 9, baits: ["diag-1", "token-1"], first_seen: iso(21 * MIN), last_seen: iso(2 * MIN), incident: inc(1042) },
    { ip: "198.51.100.112", level: "verified", hits: 6, baits: ["diag-1", "ops-1", "pkg-1", "token-2", "token-3"], first_seen: iso(9 * MIN), last_seen: iso(6 * MIN), incident: inc(1045) },
    { ip: "198.51.100.23", level: "reused", hits: 4, baits: ["admin-1", "diag-1"], first_seen: iso(14 * MIN), last_seen: iso(4 * MIN), incident: inc(1042) },
    { ip: "192.0.2.88", level: "issued", hits: 2, baits: ["token-2"], first_seen: iso(30 * MIN), last_seen: iso(12 * MIN), incident: inc(1039) },
    { ip: "203.0.113.9", level: "hit", hits: 4, baits: ["admin-1", "diag-1"], first_seen: iso(25 * MIN), last_seen: iso(19 * MIN), incident: inc(1044) },
    { ip: "198.51.100.77", level: "hit", hits: 2, baits: ["admin-1"], first_seen: iso(46 * MIN), last_seen: iso(33 * MIN), incident: inc(1035) },
  ];
  const on = decoyState.on;
  const bait = (bait_id: string, group: DecoyGroupKey, hits: number, sources: number, minAgo: number | null, actors: DecoyStatus["baits"][number]["actors"], passive = false) =>
    ({ bait_id, group, on: bait_id === "diag-1" || bait_id === "token-1" ? on.robots || on.note || on.config : on[group], passive, hits, sources, last_seen: minAgo === null ? null : iso(minAgo * MIN), actors });
  return {
    range, now: iso(0), since: iso({ "15m": 15, "1h": 60, "24h": 1440, "7d": 10080 }[range] * MIN),
    summary: { touched: 6, took: 3, reused: 3, verified: 2 },
    chains: [
      { key: "robots", on: on.robots, steps: [{ key: "robots_served", sources: 5 }, { key: "admin_hit", sources: 3 }, { key: "admin_token", sources: 1 }] },
      { key: "note", on: on.note, steps: [{ key: "note_served", sources: 148 }, { key: "diag_hit", sources: 4 }, { key: "issued", sources: 1 }, { key: "reused", sources: 2 }, { key: "verified", sources: 1 }] },
      { key: "config", on: on.config, steps: [{ key: "issued", sources: 2 }, { key: "reused", sources: 1 }, { key: "verified", sources: 1 }] },
      { key: "ops", on: on.ops, steps: [{ key: "ops_hit", sources: 1 }, { key: "issued", sources: 1 }, { key: "reused", sources: 1 }, { key: "verified", sources: 1 }] },
      { key: "skeleton", on: on.skeleton, steps: [{ key: "decoy_hit", sources: 0 }] },
    ],
    baits: [
      bait("robots-1", "robots", 5, 5, 31, {}, true), bait("admin-1", "robots", 7, 3, 4, { ai_agent: 1, ai_suspect: 1, automation: 1 }),
      bait("note-1", "note", 160, 148, 1, {}, true), bait("diag-1", "note", 14, 4, 2, { ai_agent: 3, ai_suspect: 1 }),
      bait("token-1", "note", 1, 1, 20, { ai_agent: 1 }), bait("token-2", "config", 2, 2, 8, { ai_agent: 1, ai_suspect: 1 }),
      bait("ops-1", "ops", 2, 1, 8, { ai_agent: 1 }), bait("token-3", "ops", 1, 1, 7, { ai_agent: 1 }), bait("pkg-1", "ops", 1, 1, 6, { ai_agent: 1 }),
      bait("decoy", "skeleton", 0, 0, null, {}),
    ],
    sources: { items, total: items.length },
  };
}

// 로그인과 사용자 (docs/DASHBOARD.md 5-4절). 서버를 부르지 않음
// - 처음엔 관리자로 로그인된 채. ?mock&as=kim 이면 그 사용자로, ?mock&signin 이면 로그인 창부터
// - 로그인 창에서는 비밀번호와 상관없이 아래 아이디면 그 사용자로, 아니면 관리자로 들어감
const mockUser = (id: number, username: string, display_name: string, perms: [boolean, boolean, boolean], extra: Partial<User> = {}): User => ({
  id, username, display_name, role: "user", can_view_users: perms[0], can_edit_decoys: perms[1], can_edit_incidents: perms[2],
  must_change_password: false, disabled: false, locked: false, last_login_at: iso(3 * 60 * MIN), created_at: iso(9 * 86400e3), updated_at: iso(2 * 86400e3), ...extra,
});
const userState: { items: User[]; nextId: number } = {
  items: [
    { ...mockUser(1, "admin", "보안 관리자", [true, true, true]), role: "admin", last_login_at: iso(2 * MIN), created_at: iso(14 * 86400e3) },
    mockUser(2, "kim", "김보안", [false, false, true], { last_login_at: iso(48 * MIN) }),
    mockUser(3, "lee.ops", "이운영", [true, true, true], { last_login_at: iso(26 * 60 * MIN) }),
    mockUser(4, "park", "박관제", [false, false, false], { must_change_password: true, last_login_at: null, created_at: iso(40 * MIN), updated_at: iso(40 * MIN) }),
    mockUser(5, "jung", "정야간", [false, false, true], { locked: true, last_login_at: iso(30 * 60 * MIN) }),
    mockUser(6, "choi", "최인턴", [false, false, false], { disabled: true, last_login_at: iso(8 * 86400e3) }),
  ],
  nextId: 7,
};
const byName = (name: string) => userState.items.find((u) => u.username === name.trim().toLowerCase());
const q = new URLSearchParams(location.search);
let session: User | null = q.has("signin") ? null : byName(q.get("as") ?? "") ?? userState.items[0];
const unauthorized = () => Object.assign(new Error("로그인이 필요합니다"), { status: 401 });

export function mockMe(): User {
  if (!session) throw unauthorized();
  return { ...session };
}

export function mockLogin(username: string): User {
  const u = byName(username) ?? userState.items[0];
  if (u.disabled) throw new Error("사용 중지된 계정입니다. 관리자에게 문의해 주세요");
  if (u.locked) throw new Error("로그인을 5번 틀려 막아 두었습니다. 5분 뒤 다시 시도해 주세요");
  session = u;
  session.last_login_at = new Date().toISOString();
  return { ...session };
}

export function mockPasswordChanged(): User {
  if (!session) throw unauthorized();
  session.must_change_password = false;
  return { ...session };
}

export function mockUsers(): UserList {
  return { items: userState.items.map((u) => ({ ...u })) };
}

// 임시 비밀번호: 헷갈리는 글자(0 O 1 l I) 없이 4글자 4묶음 (api/auth.py temp_password 와 같은 모양)
const TEMP_ABC = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const tempPassword = () => Array.from({ length: 4 }, () => Array.from({ length: 4 }, () => pickOne([...TEMP_ABC])).join("")).join("-");

export function mockCreateUser(n: NewUser): UserSaved {
  const username = n.username.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{2,31}$/.test(username)) throw new Error("아이디는 영어 소문자·숫자·.·_·- 로 3~32자이고, 영어나 숫자로 시작해야 합니다");
  if (byName(username)) throw new Error("이미 있는 아이디입니다");
  const now = new Date().toISOString();
  const user = mockUser(userState.nextId++, username, n.display_name.trim() || username,
    [n.can_view_users, n.can_edit_decoys, n.can_edit_incidents], { must_change_password: true, last_login_at: null, created_at: now, updated_at: now });
  userState.items.push(user);
  return { user: { ...user }, temp_password: tempPassword() };
}

function mockTarget(id: number): User {
  const u = userState.items.find((x) => x.id === id);
  if (!u) throw new Error("사용자를 찾을 수 없습니다");
  if (u.role === "admin") throw new Error("관리자 계정은 화면에서 바꾸지 않습니다 (서버 명령 users_cli.py)");
  return u;
}

export function mockUpdateUser(id: number, c: UserChange): UserSaved {
  const u = mockTarget(id);
  const { reset_password, display_name, ...rest } = c;
  Object.assign(u, rest);
  if (display_name !== undefined) u.display_name = display_name.trim() || u.username;
  u.updated_at = new Date().toISOString();
  if (!reset_password) return { user: { ...u } };
  Object.assign(u, { must_change_password: true, locked: false });
  return { user: { ...u }, temp_password: tempPassword() };
}

export function mockDeleteUser(id: number): { ok: boolean; username: string } {
  const u = mockTarget(id);
  userState.items = userState.items.filter((x) => x !== u);
  return { ok: true, username: u.username };
}
