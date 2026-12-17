// 화면 표시 이름 (docs/CONTRACTS.md 6절)과 표시용 도우미
import type { CSSProperties } from "react";
import type { Actor, Grade, Perm, Role, Severity, Stage, Status, Target } from "./types";

export const ACTOR_NAME: Record<Actor, string> = {
  ai_agent: "AI 에이전트", ai_suspect: "AI 의심", automation: "자동화 도구", observe: "관찰",
};
export const STAGE_NAME: Record<Stage, string> = {
  recon: "탐색", attempt: "공격 시도", success_suspected: "성공 의심",
};
export const SEVERITY_NAME: Record<Severity, string> = {
  critical: "긴급", high: "높음", medium: "보통", low: "낮음", info: "정보",
};
export const STATUS_NAME: Record<Status, string> = {
  new: "신규", investigating: "조사 중", resolved: "해결됨", false_positive: "오탐",
};
export const GRADE_NAME: Record<Grade, string> = { strong: "강", medium: "중", weak: "약" };
export const DETECTOR_NAME: Record<string, string> = {
  rule: "Sigma 룰", decoy: "디코이", modsec: "ModSecurity", suricata: "Suricata", flow: "흐름", profile: "행동 프로필",
};

// 로그인 (docs/CONTRACTS.md 6절, DASHBOARD.md 5-4절)
export const ROLE_NAME: Record<Role, string> = { admin: "관리자", user: "일반 사용자" };
export const PERM_NAME: Record<Perm, string> = {
  can_view_users: "사용자 목록 보기", can_edit_decoys: "디코이 설정", can_edit_incidents: "사건 상태·메모 바꾸기",
};
export const PERMS: Perm[] = ["can_edit_incidents", "can_edit_decoys", "can_view_users"];

export const STATUSES: Status[] = ["new", "investigating", "resolved", "false_positive"];
export const SEV_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

// 미끼 경로는 공격받은 지점이 아니므로 targets에서 따로 표시 (docs/DASHBOARD.md 3절 decoy_paths)
// - decoyPaths: API가 준 그 사건의 미끼 주소. 미끼 룰(시트 R-090~099)이 주소로 잡은 요청의 경로
// - DECOY_PATH: 뼈대 디코이 주소의 앞부분 (.env의 DECOY_PATH와 같은 값). API가 목록을 안 줘도 이것은 알아봄
export const DECOY_PATH = import.meta.env.VITE_DECOY_PATH || "/api/internal/v3-k9x2/";

export function splitTargets(targets: Target[], decoyPaths: string[] = []): { attacked: string[]; decoy: string[] } {
  const bait = new Set(decoyPaths);
  const attacked: string[] = [];
  const decoy: string[] = [];
  for (const t of targets ?? []) {
    if (typeof t?.path !== "string") continue;
    (bait.has(t.path) || t.path.startsWith(DECOY_PATH) ? decoy : attacked).push(t.path);
  }
  return { attacked, decoy };
}

const p2 = (n: number) => String(n).padStart(2, "0");

// "2026-11-25T14:26:16+09:00" → "11/25 14:26:16" (브라우저 시간대. 한국에서는 KST)
export function fmtTime(iso: string | null | undefined, withDate = true): string {
  if (!iso) return "-";
  const d = new Date(iso);
  const t = `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
  return withDate ? `${p2(d.getMonth() + 1)}/${p2(d.getDate())} ${t}` : t;
}

// 목록의 사건 번호 칸 너비: 가장 긴 번호("#" 포함) 글자 수. 고정폭 글꼴이라 ch로 맞추면 #7과 #11 뒤 글자가 같은 자리에서 시작함
export function idColumnWidth(ids: number[]): CSSProperties {
  return { ["--num-w" as string]: `${String(Math.max(1, ...ids)).length + 1}ch` };
}

export function relTime(iso: string, now: number): string {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}초 전`;
  if (s < 3600) return `${Math.floor(s / 60)}분 전`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 전`;
  return `${Math.floor(s / 86400)}일 전`;
}

// matched 값은 로그에서 온 문자열일 수 있음. 항상 문자열로 바꿔 텍스트로만 출력
export function valueText(v: unknown): string {
  if (v === null || v === undefined) return "(없음)";
  return typeof v === "string" ? v : JSON.stringify(v);
}
