// 2. 근거 추이: 선 그래프 하나에 두 선. AI(근거수, 오른쪽 눈금)와 자동화도구(근거수, 왼쪽 눈금)는 크기가 크게 달라 축을 따로 둠
//    근거수 = 그 사건 판정(AI / 자동화도구)에 붙은 detections 수 (docs/DASHBOARD.md 1절)
// 색만으로 구분하지 않게 AI 선에만 점을 찍음
import { AsTable, clock, ko } from "./parts";
import type { DashboardData } from "./types";

// 4칸으로 나눌 때 보기 좋은 최댓값 (눈금이 1, 2, 5 × 10^k 단위)
function niceMax(max: number): number {
  if (max <= 4) return 4;
  const raw = max / 4, p = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * p).find((s) => s >= raw)!;
  return step * 4;
}

// 사건 표시 글자의 대략 너비(viewBox 단위, 12.5px 글꼴). 겹침 판단에만 씀
function textWidth(s: string): number {
  let w = 0;
  for (const ch of s) w += /[가-힣]/.test(ch) ? 12.5 : ch === " " ? 3.6 : 7.4;
  return w;
}

type Mark = DashboardData["marks"][number];
interface MarkGroup { marks: Mark[]; x: number; text: string; left: number; right: number; anchor: "start" | "end" }

// 그래프 위 사건 표시: 글자가 겹치면 하나로 합침 ("09:42~09:47 사건 2건 시작"). 점선은 사건마다 그대로 그림
function groupMarks(marks: Mark[], xAt: (iso: string) => number, lo: number, hi: number): MarkGroup[] {
  const make = (ms: Mark[]): MarkGroup => {
    const x = xAt(ms[ms.length - 1].t), a = clock(ms[0].t), b = clock(ms[ms.length - 1].t);
    const text = ms.length === 1 ? `${a} 사건 #${ms[0].incident_id} 시작` : `${a === b ? a : `${a}~${b}`} 사건 ${ms.length}건 시작`;
    const w = textWidth(text);
    // 기본은 점선 왼쪽에 글자 끝을 맞춤. 왼쪽 끝을 넘으면 점선 오른쪽으로
    return x - 8 - w >= 0 ? { marks: ms, x, text, left: x - 8 - w, right: x - 8, anchor: "end" }
                          : { marks: ms, x, text, left: x + 8, right: x + 8 + w, anchor: "start" };
  };
  const out: MarkGroup[] = [];
  const inRange = marks.filter((m) => xAt(m.t) >= lo && xAt(m.t) <= hi)
                       .sort((p, q) => new Date(p.t).getTime() - new Date(q.t).getTime());
  for (const m of inRange) {
    let g = make([m]);
    // 앞 표시와 겹치면 합치고, 합친 글자가 그 앞과 또 겹치면 계속 합침
    while (out.length && out[out.length - 1].right + 12 > g.left) g = make([...out.pop()!.marks, ...g.marks]);
    out.push(g);
  }
  return out;
}

function label(iso: string, bucket: number): string {
  if (bucket < 21600) return clock(iso);
  const d = new Date(iso);
  return `${d.getMonth() + 1}/${d.getDate()} ${d.getHours()}시`;
}

export default function TrendChart({ data }: { data: DashboardData }) {
  const tl = data.timeline, n = tl.length, bucket = data.bucket_seconds;
  const W = 1120, H = 316, L = 54, R = 46, T = 40, B = 38, pw = W - L - R, ph = H - T - B, base = T + ph;
  const maxB = niceMax(Math.max(0, ...tl.map((p) => p.automation)));
  const maxA = niceMax(Math.max(0, ...tl.map((p) => p.ai)));
  const x = (i: number) => L + (n > 1 ? (i * pw) / (n - 1) : pw / 2);
  const yB = (v: number) => base - (v / maxB) * ph, yA = (v: number) => base - (v / maxA) * ph;
  const start = n ? new Date(tl[0].t).getTime() : 0;
  // 칸의 점은 칸 시작 시각에 찍힘. 마지막 칸(지금을 포함) 안에서 시작한 사건은 오른쪽 끝에 붙임
  const xAt = (iso: string) => Math.min(W - R, L + ((new Date(iso).getTime() - start) / 1000 / bucket) * (n > 1 ? pw / (n - 1) : 0));
  const groups = groupMarks(data.marks, xAt, L, W - R);
  const every = Math.max(1, Math.ceil(n / 6));
  const totalAi = tl.reduce((a, p) => a + p.ai, 0), totalAuto = tl.reduce((a, p) => a + p.automation, 0);
  const peakAi = Math.max(0, ...tl.map((p) => p.ai)), peakAuto = Math.max(0, ...tl.map((p) => p.automation));
  const summary = `기간 안 AI 근거수 ${ko(totalAi)}건(칸당 최대 ${peakAi}, 오른쪽 눈금), 자동화도구 근거수 ${ko(totalAuto)}건(칸당 최대 ${ko(peakAuto)}, 왼쪽 눈금)`;
  const pa = tl.map((p, i) => `${x(i).toFixed(1)},${yA(p.ai).toFixed(1)}`).join(" ");
  const pb = tl.map((p, i) => `${x(i).toFixed(1)},${yB(p.automation).toFixed(1)}`).join(" ");
  const step = Math.max(1, Math.round(n / 6));
  const rows = [];
  for (let i = 0; i < n; i += step) {
    const part = tl.slice(i, i + step);
    rows.push([`${label(part[0].t, bucket)}~`, part.reduce((a, p) => a + p.ai, 0), ko(part.reduce((a, p) => a + p.automation, 0))]);
  }

  return (
    <section className="card" aria-labelledby="g-title">
      <header>
        <h2 id="g-title">근거 추이</h2>
        <span className="muted">{bucket < 60 ? `${bucket}초` : bucket < 3600 ? `${bucket / 60}분` : `${bucket / 3600}시간`} 단위</span>
        <div className="legend">
          <span><svg width="30" height="12" aria-hidden="true"><line x1="0" x2="30" y1="6" y2="6" stroke="var(--accent)" strokeWidth="2.5" /><circle cx="15" cy="6" r="3.75" fill="var(--accent)" /></svg>AI (근거수)</span>
          <span><svg width="30" height="12" aria-hidden="true"><line x1="0" x2="30" y1="6" y2="6" stroke="var(--line2)" strokeWidth="2.25" /></svg>자동화도구 (근거수)</span>
        </div>
      </header>
      <div className="plot">
        <div className="chart">
          <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`근거 추이. ${summary}`}>
            {[0, 1, 2, 3, 4].map((k) => {
              const y = base - (k / 4) * ph;
              return (
                <g key={k}>
                  <line x1={L} x2={W - R} y1={y} y2={y} stroke="var(--line)" strokeDasharray={k ? "2 5" : undefined} />
                  <text className="tk b" x={L - 10} y={y + 4} textAnchor="end">{ko((maxB * k) / 4)}</text>
                  <text className="tk a" x={W - R + 10} y={y + 4}>{(maxA * k) / 4}</text>
                </g>
              );
            })}
            <text className="ax b" x="0" y="16">건</text>
            <text className="ax a" x={W} y="16" textAnchor="end">건</text>
            {groups.map((g) => (
              <g key={g.marks[0].incident_id}>
                {g.marks.map((m) => (
                  <line key={m.incident_id} x1={xAt(m.t)} x2={xAt(m.t)} y1={T - 8} y2={base} stroke="var(--muted)" strokeDasharray="3 4" />
                ))}
                <text className="mark" x={g.anchor === "end" ? g.x - 8 : g.x + 8} y={T - 2} textAnchor={g.anchor}>
                  {g.text}
                  {g.marks.length > 1 && <title>{g.marks.map((m) => `${clock(m.t)} 사건 #${m.incident_id}`).join(", ")}</title>}
                </text>
              </g>
            ))}
            <polyline points={pb} fill="none" stroke="var(--line2)" strokeWidth="2.25" strokeLinejoin="round" strokeLinecap="round" />
            <polyline points={pa} fill="none" stroke="var(--accent)" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
            {tl.map((p, i) => p.ai > 0 && (
              <circle key={i} cx={x(i)} cy={yA(p.ai)} r="3.75" fill="var(--accent)" stroke="var(--card)" strokeWidth="1.5">
                <title>{`${label(p.t, bucket)} AI 근거수 ${p.ai}건`}</title>
              </circle>
            ))}
            {tl.map((p, i) => i % every === 0 && (
              <text key={`t${i}`} className="tk" x={x(i)} y={H - 10} textAnchor="middle">{label(p.t, bucket)}</text>
            ))}
          </svg>
        </div>
        <AsTable caption="구간별 근거 수" head={["시작", "AI (근거수)", "자동화도구 (근거수)"]} rows={rows} />
      </div>
    </section>
  );
}
