// 대시보드 공통 조각. 모든 값은 JSX 텍스트로만 출력 (dangerouslySetInnerHTML 금지)
import type { Actor, Severity, Stage } from "../types";
import { SEVERITY_NAME } from "../labels";
import type { Range } from "./types";

// 행위자 × 진행 단계 → 심각도 (CONTRACTS.md 5절 표)
export const SEVERITY_OF: Record<Actor, Record<Stage, Severity>> = {
  ai_agent: { recon: "high", attempt: "critical", success_suspected: "critical" },
  ai_suspect: { recon: "medium", attempt: "high", success_suspected: "critical" },
  automation: { recon: "low", attempt: "medium", success_suspected: "high" },
  observe: { recon: "info", attempt: "info", success_suspected: "info" },
};

export const RANGE_NAME: Record<Range, string> = { "15m": "15분", "1h": "1시간", "24h": "24시간", "7d": "7일" };
export const isAi = (a: Actor) => a === "ai_agent" || a === "ai_suspect";

const p2 = (n: number) => String(n).padStart(2, "0");
export function clock(iso: string, seconds = false): string {
  const d = new Date(iso);
  return `${p2(d.getHours())}:${p2(d.getMinutes())}${seconds ? `:${p2(d.getSeconds())}` : ""}`;
}
export const ko = (n: number) => n.toLocaleString("ko-KR");

// "탐색" → "탐색으로", "공격 시도" → "공격 시도로"
export function euro(word: string): string {
  const c = word.charCodeAt(word.length - 1) - 0xac00;
  if (c < 0 || c > 11171) return `${word}로`;
  const jong = c % 28;
  return `${word}${jong === 0 || jong === 8 ? "로" : "으로"}`;
}

// 서버 시각 기준 경과 시간 (브라우저 시계가 틀려도 맞게)
export function ago(iso: string | null, now: string): string {
  if (!iso) return "-";
  const s = Math.max(0, Math.round((new Date(now).getTime() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}초 전`;
  if (s < 3600) return `${Math.floor(s / 60)}분 전`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 전`;
  return `${Math.floor(s / 86400)}일 전`;
}

// 심각도는 색 + 모양 + 글자 (색만으로 구분하지 않음)
export function SevShape({ sev, size = 10 }: { sev: Severity; size?: number }) {
  const shape = {
    critical: <path d="M8 1.5 15 14H1z" />,
    high: <path d="M8 1.5 14.5 8 8 14.5 1.5 8z" />,
    medium: <circle cx="8" cy="8" r="5.5" />,
    low: <circle cx="8" cy="8" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.75" />,
    info: <rect x="3" y="7" width="10" height="2" rx="1" />,
  }[sev];
  return <svg width={size} height={size} viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" focusable="false">{shape}</svg>;
}

export function SevChip({ sev }: { sev: Severity }) {
  return <span className={`sev sev-${sev}`}><SevShape sev={sev} />{SEVERITY_NAME[sev]}</span>;
}

export function AiTag() {
  return <span className="ai">AI</span>;
}

// 작은 추세선. 숫자는 옆에 글자로도 있으므로 장식 취급
export function Spark({ values }: { values: number[] }) {
  const W = 240, H = 32, pad = 3;
  if (values.length < 2) return <svg className="spark" viewBox={`0 0 ${W} ${H}`} aria-hidden="true" />;
  const max = Math.max(...values), min = Math.min(...values), r = max - min || 1;
  const x = (i: number) => pad + (i * (W - pad * 2)) / (values.length - 1);
  const y = (v: number) => (max === min ? H / 2 : H - pad - ((v - min) / r) * (H - pad * 2));
  const pts = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  const last = values.length - 1;
  return (
    <svg className="spark" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <polyline points={pts} fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
      <circle cx={x(last)} cy={y(values[last])} r="2.75" fill="currentColor" />
    </svg>
  );
}

// 그래프 밑 "표로 보기" (화면 낭독기는 그래프를 읽을 수 없음)
export function AsTable({ caption, head, rows }: { caption: string; head: string[]; rows: (string | number)[][] }) {
  return (
    <details className="as-table">
      <summary>표로 보기</summary>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">{caption}</caption>
          <thead><tr>{head.map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
          <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => (j ? <td key={j}>{c}</td> : <th key={j} scope="row">{c}</th>))}</tr>)}</tbody>
        </table>
      </div>
    </details>
  );
}
