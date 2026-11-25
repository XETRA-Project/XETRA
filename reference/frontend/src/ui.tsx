import type { Grade, Level, Status } from "./types";

export const SOURCE_NAME: Record<string, string> = {
  sigma: "Sigma", sigma_corr: "Sigma 상관", modsec: "ModSecurity", suricata: "Suricata", decoy: "디코이", custom: "자체 룰",
};
export const GRADE_NAME: Record<Grade, string> = { strong: "강", medium: "중", weak: "약" };

export function LevelBadge({ level, name }: { level: Level; name?: string }) {
  return <span className={`badge lv${level}`}>{level}단계{name ? ` · ${name}` : ""}</span>;
}

export function StatusBadge({ status, name }: { status: Status; name: string }) {
  return <span className={`badge st-${status}`}>{name}</span>;
}

export function SourceTags({ sources }: { sources: string[] }) {
  return <>{sources.map((s) => <span key={s} className="src">{SOURCE_NAME[s] ?? s}</span>)}</>;
}

// "2026-11-21T02:13:00+09:00" → "11/21 02:13:00"
export function fmtTime(iso: string | null, withDate = true): string {
  if (!iso) return "-";
  const d = new Date(iso);
  const p = (n: number) => String(n).padStart(2, "0");
  const t = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  return withDate ? `${p(d.getMonth() + 1)}/${p(d.getDate())} ${t}` : t;
}
