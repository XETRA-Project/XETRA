// api/main.py 응답 형식. 값 이름은 docs/CONTRACTS.md 기준
export type Actor = "ai_agent" | "ai_suspect" | "automation" | "observe";
export type Stage = "recon" | "attempt" | "success_suspected";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Status = "new" | "investigating" | "resolved" | "false_positive";
export type Grade = "strong" | "medium" | "weak";

export interface Target {
  path: string;
}

export interface Matched {
  field: string;
  value: unknown;
  // R-094(bait_reuse_verified)만: 대조한 발급 로그와 발급 후 걸린 시간 (worker/detect.py verify_bait)
  issued_log_id?: number;
  issued_request_id?: string;
  elapsed_seconds?: number;
  shadow?: boolean;   // 근거가 된 요청을 복제 서버가 처리함 (docs/CONTRACTS.md 4절). 없으면 false
}

export interface Incident {
  id: number;
  ip: string;
  linked_ips: string[];
  first_seen: string;
  last_seen: string;
  actor: Actor;
  stage: Stage;
  severity: Severity;
  score: number;
  targets: Target[];
  decoy_paths?: string[]; // 목록·상세 API 가 줌: 그 사건의 미끼 주소 (targets 를 공격받은 지점 / 미끼 경로로 나눌 때 씀)
  isolated?: boolean;     // 목록·상세 API 가 줌: 복제 서버가 처리한 근거가 있음 (docs/CONTRACTS.md 5절)
  shadow_hits?: number;   // 목록·상세 API 가 줌: 그중 복제 서버가 처리한 근거 수. 화면은 "복제 서버 N건 유도"
  decoy_path_count?: number; // 목록·상세 API 가 줌: 그 사건이 두드린 미끼 주소 수 (targets 밖 것까지 전부. 목록은 getDecoyPaths)
  status: Status;
  closed: boolean;
  closed_at: string | null;
  created_at: string;
  updated_at: string;
  top_evidence: string[];
  hits?: number;          // 목록·상세 API 가 줌: 그 사건의 근거 수
  reason?: string | null;
  note?: string | null;
}

// GET /api/incidents/{id}/decoy-paths: 그 사건이 두드린 미끼 주소 전부 (경로 순)
export interface DecoyPath {
  path: string;
  hits: number;          // 두드린 횟수
  first_seen: string;
  last_seen: string;
}
export interface DecoyPathList {
  items: DecoyPath[];
  total: number;
  limit: number;
  offset: number;
}

export interface IncidentList {
  items: Incident[];
  total: number;
  limit: number;
  offset: number;
}

export interface Evidence {
  kind: string;
  title: string;
  grade: Grade;
  detectors: string[];
  rule_ids: string[];
  count: number;
  first_time: string;
  last_time: string;
  matched: Matched | null;
}

export interface Detection {
  id: number;
  log_id: number | null;
  ip: string;
  time: string;
  detector: string;
  rule_id: string;
  title: string;
  grade: Grade;
  kind: string;
  matched: Matched | null;
  linked_ip: string | null;
}

export interface History {
  id: number;
  time: string;
  prev_actor: Actor | null;
  prev_stage: Stage | null;
  prev_severity: Severity | null;
  actor: Actor;
  stage: Stage;
  severity: Severity;
  detection_id: number | null;
  reason: string | null;
  alerted_at: string | null;
}

export interface LogRow {
  id: number;
  time: string;
  source: string;
  ip: string | null;
  method: string | null;
  path: string | null;
  query: string | null;
  status: number | null;
  user_agent: string | null;
  referer: string | null;
  host: string | null;
  decoy: boolean;
  request_id: string | null;
  raw: unknown;
}

export interface IncidentDetail {
  incident: Incident;
  evidence: Evidence[];
  detections: Detection[];
  history: History[];
  logs: LogRow[];
  logs_total?: number;   // 근거가 가리키는 로그 줄 수 (logs 는 200줄까지만)
  token_links?: TokenLink[];   // 미끼 토큰으로 이어진 다른 사건 (docs/DASHBOARD.md 3절, 보여 주기만)
}

// 미끼 토큰으로 이어진 사건 (docs/CONTRACTS.md 5절). received_from = 이 사건이 쓴 토큰을 다른 IP가 받아 감, reused_by = 이 사건이 받은 토큰을 다른 사건이 씀
export interface TokenLink {
  direction: "received_from" | "reused_by";
  detection_id: number;
  used_at: string;
  user_ip: string;
  elapsed_seconds: number | null;
  issued_log_id: number;
  issued_at: string;
  issuer_ip: string;
  issue_path: string | null;
  bait_id: string | null;
  issued_request_id: string | null;
  other_ip: string;
  incident: { id: number; ip: string; actor: Actor; stage: Stage; severity: Severity; closed: boolean } | null;
}

// GET /api/rules (docs/DASHBOARD.md 3절): 룰 파일에서 읽은 정보. rule_id = detections.rule_id
export interface RuleInfo {
  rule_id: string;
  title: string;
  summary: string;            // description에서 출처(원본·직접 작성) 앞 부분
  mitre: string[];            // "T1190" 등
  falsepositives: string[];
  references: string[];
  level: string | null;
  signal: string | null;
  status: string | null;
  sheet_id: string | null;
  correlation: boolean;
  author: string | null;      // 룰 파일 author. 외부 룰은 "원본: … / 수정: …"
  license: string;            // SPDX 표기. 룰 파일에 없으면 "Apache-2.0" (저장소 기본)
}
export interface RuleList { items: RuleInfo[]; total: number }

// GET /api/pipeline (docs/DASHBOARD.md 3절)
export interface Pipeline {
  now: string;
  last_log_at: string | null;
  pending_detect: number;
  pending_judge: number;
  open_incidents: number;
}

// GET·POST /api/decoys/config (docs/DASHBOARD.md 5-3절)
export type DecoyGroupKey = "robots" | "note" | "config" | "ops" | "skeleton";
export interface DecoyChange {
  id: number;
  changed_at: string;
  client: string;
  on_before: Record<DecoyGroupKey, boolean>;
  on_after: Record<DecoyGroupKey, boolean>;
  renamed: boolean;
  ok: boolean;
  pending: boolean;              // 진행 중 (아직 결과를 모름)
  message: string;
}
export interface DecoyConfig {
  control: boolean;              // 화면에서 바꿀 수 있나
  control_note: string;          // 못 하면 이유
  source: "applied" | "default" | "damaged"; // 적용된 계획서 / 찾지 못해 저장소 기본값 / 손상됨(groups·names 가 빔)
  plan_problem: string;          // 손상된 이유 (아니면 빈 글자)
  made_at: string | null;
  made_by: string | null;
  groups: { key: DecoyGroupKey; on: boolean }[];
  names: Record<string, string | string[]>;
  old_prefixes: { prefix: string; until: string }[];   // 아직 감시 중인 예전 열쇠 앞 글자
  old_names: { key: string; value: string; until: string }[];   // 아직 감시 중인 예전 주소·역할 머리글
  history: DecoyChange[];
}
export interface DecoyApplyResult { ok: boolean; warnings: string[]; config: DecoyConfig }

// GET /api/decoys/status?range= (docs/DASHBOARD.md 5-3절 "현황")
export type DecoyStepKey = "robots_served" | "admin_hit" | "admin_token" | "note_served" | "diag_hit" | "issued" | "reused" | "verified" | "ops_hit" | "decoy_hit";
export type DecoyLevel = "hit" | "issued" | "reused" | "verified";
export interface DecoyStatus {
  range: "15m" | "1h" | "24h" | "7d";
  now: string;
  since: string;
  // chains·baits 의 on: null 은 켜졌는지 알 수 없음 (계획서 손상)
  summary: { touched: number; took: number; reused: number; verified: number };
  chains: { key: DecoyGroupKey; on: boolean | null; steps: { key: DecoyStepKey; sources: number }[] }[];
  baits: { bait_id: string; group: DecoyGroupKey; on: boolean | null; passive: boolean; hits: number; sources: number;
           last_seen: string | null; actors: Partial<Record<Actor | "none", number>> }[];
  sources: {
    items: { ip: string; level: DecoyLevel; hits: number; baits: string[]; first_seen: string | null; last_seen: string | null;
             incident: { id: number; actor: Actor; stage: Stage; severity: Severity; closed: boolean } | null }[];
    total: number;
  };
}

// 로그인과 사용자 (docs/DASHBOARD.md 5-4절). 관리자는 세 권한이 늘 true 로 옴
export type Role = "admin" | "user";
export type Perm = "can_view_users" | "can_edit_decoys" | "can_edit_incidents";
export interface User extends Record<Perm, boolean> {
  id: number;
  username: string;
  display_name: string;
  role: Role;
  must_change_password: boolean;   // 임시 비밀번호로 로그인함: 새 비밀번호를 정해야 다른 기능을 씀
  disabled: boolean;
  locked: boolean;                 // 5번 틀려 지금 로그인이 막혀 있나
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
}
export interface UserList { items: User[] }
export interface UserSaved { user: User; temp_password?: string }   // temp_password: 만들었거나 초기화했을 때만 (한 번만 보여 줌)
export type NewUser = { username: string; display_name: string } & Record<Perm, boolean>;
export type UserChange = Partial<{ display_name: string; disabled: boolean; reset_password: boolean } & Record<Perm, boolean>>;
