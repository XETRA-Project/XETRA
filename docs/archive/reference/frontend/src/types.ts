// 사건 API 응답 형식 (docs/사건_API_명세.md)

export type Level = 1 | 2 | 3;
export type Status = "new" | "investigating" | "resolved" | "false_positive";
export type Grade = "strong" | "medium" | "weak";

export interface IncidentSummary {
  id: number;
  c_ip: string;
  testbeds: string[];
  first_seen: string;
  last_seen: string;
  level: Level;
  level_name: string;
  score: number;
  status: Status;
  status_name: string;
  closed: boolean;
  evidence_count: number;
  sources: string[];
  summary: string | null;
}

export interface Incident extends IncidentSummary {
  closed_at: string | null;
  reason: string | null;
  note: string | null;
}

export interface IncidentList {
  total: number;
  limit: number;
  offset: number;
  items: IncidentSummary[];
}

export interface Evidence {
  grade: Grade;
  kind: string;
  title: string;
  rule_ids: string[];
  matched_field: string | null;
  matched_value: string | null;
  hits: number;
  first_time: string;
  last_time: string;
  sources: string[];
  observed: number | null;
  threshold: number | null;
}

export interface Matched {
  rule_id: string;
  field: string | null;
  value: string | null;
}

export interface LogRow {
  log_id: number;
  time: string;
  source: string;
  cs_method: string | null;
  cs_uri_stem: string | null;
  cs_uri_query: string | null;
  sc_status: number | null;
  cs_user_agent: string | null;
  decoy: boolean;
  matched: Matched[];
}

export interface IncidentDetail {
  incident: Incident;
  evidence: Evidence[];
  logs: LogRow[];
  level_history: { level: Level; score: number; changed_at: string }[];
  timeline: unknown[];
  guide: string[];
}
