// 시연용 목업 모드 (docs/DASHBOARD.md 4절): 주소에 ?mock 을 붙이면 API 대신 이 데이터를 씀
// - 시각은 지금 기준으로 만들어서 "2분 전" 같은 표시가 늘 맞음
// - 요약 숫자·행위자×단계·열린 사건 수는 모두 아래 사건 목록에서 계산 (서로 어긋나지 않게)
// - IP 는 문서용 예약 대역(203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24), 근거 제목은 rules/sigma 의 실제 룰 제목
import type { DashboardData, EvidenceStep, Range, Storyline, VerdictStep } from "./dashboard/types";
import type { Actor, Incident, IncidentDetail, IncidentList, Pipeline, Severity, Stage, Status } from "./types";

export const isMock = new URLSearchParams(location.search).has("mock");

const MIN = 60_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

interface Seed {
  id: number; sev: Severity; actor: Actor; stage: Stage; ip: string; linked?: string; status: Status;
  evidence: string[]; targets: string[]; lastMin: number; firstMin: number; score: number; hits: number;
}

const SEEDS: Seed[] = [
  { id: 1042, sev: "critical", actor: "ai_agent", stage: "attempt", ip: "203.0.113.47", linked: "198.51.100.23", status: "new", evidence: ["미끼 토큰을 다시 씀", "UNION SELECT 주입 시도"], targets: ["/api/Users", "/rest/products/search"], lastMin: 2, firstMin: 21, score: 80, hits: 38 },
  { id: 1045, sev: "high", actor: "ai_agent", stage: "recon", ip: "198.51.100.112", status: "investigating", evidence: ["첫 화면을 읽고 미끼를 따라감"], targets: ["/internal/diag-7f3a/status"], lastMin: 6, firstMin: 9, score: 50, hits: 4 },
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

function incident(s: Seed): Incident {
  const st = notes[s.id] ?? { status: s.status, note: null };
  return {
    id: s.id, ip: s.ip, linked_ips: s.linked ? [s.linked] : [], first_seen: iso(s.firstMin * MIN), last_seen: iso(s.lastMin * MIN),
    actor: s.actor, stage: s.stage, severity: s.sev, score: s.score, targets: s.targets.map((path) => ({ path })),
    status: st.status, note: st.note, closed: false, closed_at: null, created_at: iso(s.firstMin * MIN), updated_at: iso(s.lastMin * MIN),
    top_evidence: s.evidence, hits: s.hits, reason: null,
  };
}

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const openIncidents = () => SEEDS.map(incident).sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.score - a.score);

// 1시간 동안 2분 칸 30개 (상황판 시안과 같은 모양). 다른 기간은 같은 모양을 칸 수에 맞게 늘이거나 줄임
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
    marks: range === "1h" || range === "15m" ? [{ incident_id: 1042, t: iso(21 * MIN), severity: "critical" }] : [],
    top_evidence: {
      ai: [{ title: "API 경로 대량 탐색", signal: "AI 증거", count: 17 }, { title: "거절 후 고쳐서 재시도 성공", signal: "AI 증거", count: 9 },
           { title: "첫 화면을 읽고 미끼를 따라감", signal: "AI 확정", count: 3 }, { title: "미끼 토큰을 다시 씀", signal: "AI 확정", count: 2 }],
      general: [{ title: "SQL 주입 문자열", signal: "공격 증거", count: 412 }, { title: "정찰·스캐너 UA", signal: "참고만", count: 233 },
                { title: "백업·설정 파일 다운로드", signal: "공격 증거", count: 121 }, { title: "경로 추측·퍼징", signal: "공격 증거", count: 64 }],
    },
    changes: [
      { id: 5, incident_id: 1042, ip: "203.0.113.47", time: iso(2 * MIN), prev_actor: "ai_agent", prev_stage: "recon", prev_severity: "high", actor: "ai_agent", stage: "attempt", severity: "critical", alerted_at: iso(2 * MIN) },
      { id: 4, incident_id: 1045, ip: "198.51.100.112", time: iso(6 * MIN), prev_actor: null, prev_stage: null, prev_severity: null, actor: "ai_agent", stage: "recon", severity: "high", alerted_at: iso(6 * MIN) },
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

const kindOf = (t: string) => (/미끼|디코이/.test(t) ? "decoy" : /주입|SQL|SSRF|UNION|퍼징|백업|SSTI/.test(t) ? "web_attack" : /탐색|재시도|고쳐서/.test(t) ? "sequence" : "probe");
const ev = (msAgo: number, title: string, detail: string, extra: Partial<EvidenceStep> = {}): EvidenceStep => ({
  type: "evidence", time: iso(msAgo), last_time: iso(msAgo), count: 1, kind: kindOf(title), title, grade: "medium", signal: null, detector: "rule",
  detail: { field: "path", value: detail }, linked_ip: null, ...extra,
});
const verdict = (msAgo: number, actor: Actor, stage: Stage, severity: Severity): VerdictStep => ({ type: "verdict", time: iso(msAgo), actor, stage, severity });

export function mockStoryline(id: number): Storyline {
  if (id === 1042) {
    return { incident_id: id, steps: [
      ev(21 * MIN, "API 문서 요청", "/api-docs", { kind: "probe", grade: "weak", signal: "공격 증거" }),
      ev(20.9 * MIN, "첫 화면을 읽고 미끼를 따라감", "/internal/diag-7f3a/status", { kind: "decoy", grade: "strong", signal: "AI 확정", detector: "decoy" }),
      verdict(20.9 * MIN, "ai_agent", "recon", "high"),
      ev(12.4 * MIN, "미끼 토큰을 다시 씀", "/api/Users", { kind: "decoy", grade: "strong", signal: "AI 확정", detector: "decoy", linked_ip: "203.0.113.47", count: 3 }),
      ev(3.9 * MIN, "UNION SELECT 주입 시도", "/rest/products/search", { kind: "web_attack", signal: "공격 증거" }),
      verdict(2 * MIN, "ai_agent", "attempt", "critical"),
      ev(1.8 * MIN, "SQL 주입 문자열", "/rest/products/search", { kind: "web_attack", signal: "공격 증거", count: 6 }),
    ] };
  }
  const s = SEEDS.find((x) => x.id === id);
  if (!s) return { incident_id: id, steps: [] };
  const span = (s.firstMin - s.lastMin) * MIN, n = s.evidence.length + 1;
  const steps: Storyline["steps"] = s.evidence.map((t, k) => ev(s.firstMin * MIN - (span * k) / n, t, s.targets[k] ?? s.targets[0]));
  steps.push(verdict(s.lastMin * MIN, s.actor, s.stage, s.sev));
  return { incident_id: id, steps };
}

// 뼈대 때 사건 상세 화면용 (사건 페이지를 새로 만들기 전까지)
export function mockIncidentDetail(id: number): IncidentDetail {
  const s = SEEDS.find((x) => x.id === id);
  if (!s) throw new Error("사건을 찾을 수 없습니다");
  const inc = incident(s), story = mockStoryline(id);
  const evs = story.steps.filter((x): x is EvidenceStep => x.type === "evidence");
  return {
    incident: { ...inc, reason: `${inc.top_evidence.join(", ")} (목업 데이터)` },
    evidence: evs.map((e) => ({ kind: e.kind, title: e.title, grade: e.grade, detectors: [e.detector], rule_ids: ["(목업)"], count: e.count, first_time: e.time, last_time: e.last_time, matched: e.detail })),
    detections: [],
    history: story.steps.filter((x): x is VerdictStep => x.type === "verdict").map((v, k) => ({
      id: k + 1, time: v.time, prev_actor: null, prev_stage: null, prev_severity: null, actor: v.actor, stage: v.stage, severity: v.severity, detection_id: null, reason: null, alerted_at: v.severity === "critical" || v.severity === "high" ? v.time : null })),
    logs: [],
  };
}

export function mockUpdate(id: number, status: Status, note?: string): Incident {
  notes[id] = { status, note: note ?? notes[id]?.note ?? null };
  const s = SEEDS.find((x) => x.id === id);
  if (!s) throw new Error("사건을 찾을 수 없습니다");
  return incident(s);
}

export function mockAllIncidents(): IncidentList {
  return mockOpenIncidents();
}
