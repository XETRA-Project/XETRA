// 사건 목록의 필터·검색·정렬 조건 (docs/DASHBOARD.md 5-2절)
// 조건은 주소에 남김: #/incidents?actor=ai_agent,ai_suspect&status=new&open=open&q=203.0.113&sort=recent (기본값은 생략)
import type { Actor, Incident, Severity, Stage, Status } from "./types";

export type OpenFilter = "all" | "open" | "closed";
export type ListSort = "priority" | "recent" | "oldest" | "started" | "hits";

export interface ListQuery {
  actor: Actor[];
  severity: Severity[];
  stage: Stage[];
  status: Status[];
  open: OpenFilter;
  q: string;
  sort: ListSort;
}

export const ACTORS: Actor[] = ["ai_agent", "ai_suspect", "automation", "observe"];
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const STAGES: Stage[] = ["recon", "attempt", "success_suspected"];
export const STATUS_LIST: Status[] = ["new", "investigating", "resolved", "false_positive"];
export const OPENS: OpenFilter[] = ["all", "open", "closed"];
export const OPEN_NAME: Record<OpenFilter, string> = { all: "전체", open: "열린 사건", closed: "닫힌 사건" };
export const SORTS: ListSort[] = ["priority", "recent", "oldest", "started", "hits"];
export const SORT_NAME: Record<ListSort, string> = {
  priority: "우선순위", recent: "최근 활동순", oldest: "오래된 활동순", started: "최근 시작순", hits: "근거 많은 순",
};

export type FilterKey = "actor" | "severity" | "stage" | "status";
export const FILTER_KEYS: FilterKey[] = ["actor", "severity", "stage", "status"];
const ALLOWED: Record<FilterKey, string[]> = { actor: ACTORS, severity: SEVERITIES, stage: STAGES, status: STATUS_LIST };

export const EMPTY_QUERY: ListQuery = { actor: [], severity: [], stage: [], status: [], open: "all", q: "", sort: "priority" };

// 주소의 "#/incidents?" 뒤를 읽음. 모르는 값은 버림
export function readListHash(hash: string): { query: ListQuery; panel: boolean } {
  const qs = new URLSearchParams(hash.split("?")[1] ?? "");
  const many = (k: FilterKey) => [...new Set((qs.get(k) ?? "").split(",").filter((x) => ALLOWED[k].includes(x)))];
  const open = qs.get("open") as OpenFilter, sort = qs.get("sort") as ListSort;
  return {
    query: {
      actor: many("actor") as Actor[], severity: many("severity") as Severity[], stage: many("stage") as Stage[], status: many("status") as Status[],
      open: OPENS.includes(open) ? open : "all", q: qs.get("q") ?? "", sort: SORTS.includes(sort) ? sort : "priority",
    },
    panel: qs.get("panel") === "1",
  };
}

function params(q: ListQuery): URLSearchParams {
  const qs = new URLSearchParams();
  for (const k of FILTER_KEYS) if (q[k].length) qs.set(k, q[k].join(","));
  if (q.open !== "all") qs.set("open", q.open);
  if (q.q.trim()) qs.set("q", q.q.trim());
  if (q.sort !== "priority") qs.set("sort", q.sort);
  return qs;
}

export function listHash(q: ListQuery, panel: boolean): string {
  const qs = params(q);
  if (panel) qs.set("panel", "1");
  const s = qs.toString().replace(/%2C/g, ",");
  return `#/incidents${s ? `?${s}` : ""}`;
}

// API 인자 (docs/DASHBOARD.md 3절). open은 API에서 true/false
export function apiParams(q: ListQuery): URLSearchParams {
  const qs = params(q);
  if (q.open !== "all") qs.set("open", String(q.open === "open"));
  return qs;
}

// 걸러진 조건 수 (정렬은 세지 않음)
export function countConditions(q: ListQuery): number {
  return FILTER_KEYS.reduce((n, k) => n + q[k].length, 0) + (q.open !== "all" ? 1 : 0) + (q.q.trim() ? 1 : 0);
}

// 사건 페이지의 "사건 목록" 단추가 마지막으로 보던 조건으로 돌아가게 (브라우저 탭 안에서만 기억)
const LAST_KEY = "xetra-incident-list";
export function rememberListHash(hash: string) {
  try { sessionStorage.setItem(LAST_KEY, hash); } catch { /* 저장 못 해도 목록은 그대로 */ }
}
export function lastListHash(): string {
  try {
    const h = sessionStorage.getItem(LAST_KEY);
    return h && /^#\/incidents(\?|$)/.test(h) ? h : "#/incidents";
  } catch {
    return "#/incidents";
  }
}

// 목업 모드에서 API와 같은 조건을 적용 (api/main.py list_incidents 와 같은 규칙)
const SEV_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const ms = (iso: string) => new Date(iso).getTime();
export function applyListQuery(items: Incident[], q: ListQuery): Incident[] {
  const text = q.q.trim().toLowerCase();
  const id = /^#?\d{1,18}$/.test(text) ? Number(text.replace("#", "")) : null;
  const out = items.filter((i) =>
    (q.actor.length ? q.actor.includes(i.actor) : i.actor !== "observe")
    && (!q.severity.length || q.severity.includes(i.severity))
    && (!q.stage.length || q.stage.includes(i.stage))
    && (!q.status.length || q.status.includes(i.status))
    && (q.open === "all" || (q.open === "open") === !i.closed)
    && (!text || i.ip.startsWith(text) || i.linked_ips.some((x) => x.startsWith(text)) || i.id === id
      || i.targets.some((t) => t.path.toLowerCase().includes(text))));
  const by: Record<ListSort, (a: Incident, b: Incident) => number> = {
    priority: (a, b) => Number(a.closed) - Number(b.closed) || SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || b.score - a.score || ms(b.last_seen) - ms(a.last_seen),
    recent: (a, b) => ms(b.last_seen) - ms(a.last_seen),
    oldest: (a, b) => ms(a.last_seen) - ms(b.last_seen),
    started: (a, b) => ms(b.first_seen) - ms(a.first_seen),
    hits: (a, b) => (b.hits ?? 0) - (a.hits ?? 0),
  };
  return out.sort((a, b) => by[q.sort](a, b) || b.id - a.id);
}
