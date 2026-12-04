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
}

export interface VerdictStep { type: "verdict"; time: string; actor: Actor; stage: Stage; severity: Severity }

export interface Storyline { incident_id: number; steps: (EvidenceStep | VerdictStep)[] }
