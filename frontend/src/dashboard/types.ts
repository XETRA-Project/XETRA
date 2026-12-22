// 대시보드 API 응답 형식 (docs/DASHBOARD.md 3절)
import type { Actor, Grade, Matched, Pipeline, Severity, Stage } from "../types";

export type Range = "15m" | "1h" | "24h" | "7d";

interface Trended { value: number; prev: number; trend: number[] }

export interface EvidenceCount { title: string; signal: string | null; count: number }

export interface Change {
  id: number;
  incident_id: number;
  ip: string;
  time: string;
  prev_actor: Actor | null;
  prev_stage: Stage | null;
  prev_severity: Severity | null;
  actor: Actor;
  stage: Stage;
  severity: Severity;
  alerted_at: string | null;
}

export interface DashboardData {
  generated_at: string;
  range: Range;
  bucket_seconds: number;
  overall: Severity | null;
  summary: {
    ai_open: Trended & { ai_agent: number; ai_suspect: number };
    urgent: Trended & { critical: number; high: number };
    automation: Trended & { high: number; medium: number; low: number };
    unreviewed: { value: number };
  };
  matrix: { actor: Actor; stage: Stage; count: number }[];
  observe: number;
  timeline: { t: string; ai: number; automation: number }[];
  marks: { incident_id: number; t: string; severity: Severity }[];
  top_evidence: { ai: EvidenceCount[]; general: EvidenceCount[] };
  changes: Change[];
  pipeline: Pipeline;
}

export interface EvidenceStep {
  type: "evidence";
  time: string;
  last_time: string;
  count: number;
  kind: string;
  title: string;
  grade: Grade;
  signal: string | null;
  detector: string;
  detail: Matched | null;
  linked_ip: string | null;
  // 사건 페이지용 (대시보드는 안 씀)
  matched?: Matched | null;
  rule_ids?: string[];
  detectors?: string[];
}

export interface VerdictStep {
  type: "verdict"; time: string; actor: Actor; stage: Stage; severity: Severity;
  // 사건 페이지용 (대시보드는 안 씀)
  id?: number;
  prev_actor?: Actor | null;
  prev_stage?: Stage | null;
  prev_severity?: Severity | null;
  reason?: string | null;
  alerted_at?: string | null;
  trigger?: { kind: string; title: string } | null;   // 판정을 바꾼 근거 묶음
}

export interface Storyline { incident_id: number; steps: (EvidenceStep | VerdictStep)[] }

// GET /api/incidents/{id}/hits: 근거 묶음 하나의 근거와 그 로그 줄
export interface Hit {
  id: number; time: string; log_id: number | null; matched: Matched | null;
  method: string | null; path: string | null; query: string | null; status: number | null;
}
export interface Hits { total: number; items: Hit[] }
