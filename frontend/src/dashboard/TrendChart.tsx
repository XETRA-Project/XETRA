// 2. 근거 추이: 선 그래프 하나에 두 선. AI 근거(오른쪽 눈금)와 자동화 근거(왼쪽 눈금)는 크기가 크게 달라 축을 따로 둠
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
  const xAt = (iso: string) => L + ((new Date(iso).getTime() - start) / 1000 / bucket) * (n > 1 ? pw / (n - 1) : 0);
  const every = Math.max(1, Math.ceil(n / 6));
  const totalAi = tl.reduce((a, p) => a + p.ai, 0), totalAuto = tl.reduce((a, p) => a + p.automation, 0);
  const peakAi = Math.max(0, ...tl.map((p) => p.ai)), peakAuto = Math.max(0, ...tl.map((p) => p.automation));
  const summary = `기간 안 AI 근거 ${ko(totalAi)}건(칸당 최대 ${peakAi}), 자동화 근거 ${ko(totalAuto)}건(칸당 최대 ${ko(peakAuto)})`;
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
          <span><svg width="30" height="12" aria-hidden="true"><line x1="0" x2="30" y1="6" y2="6" stroke="var(--accent)" strokeWidth="2.5" /><circle cx="15" cy="6" r="3.75" fill="var(--accent)" /></svg>AI 근거 · 오른쪽 눈금</span>
          <span><svg width="30" height="12" aria-hidden="true"><line x1="0" x2="30" y1="6" y2="6" stroke="var(--line2)" strokeWidth="2.25" /></svg>자동화 근거 · 왼쪽 눈금</span>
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
            <text className="ax b" x="0" y="16">자동화 근거 (건)</text>
            <text className="ax a" x={W} y="16" textAnchor="end">AI 근거 (건)</text>
            {data.marks.slice(-3).map((m) => {
              const mx = xAt(m.t);
              if (mx < L || mx > W - R) return null;
              return (
                <g key={m.incident_id}>
                  <line x1={mx} x2={mx} y1={T - 8} y2={base} stroke="var(--muted)" strokeDasharray="3 4" />
                  <text className="mark" x={mx - 8} y={T - 2} textAnchor="end">{clock(m.t)} 사건 #{m.incident_id} 시작</text>
                </g>
              );
            })}
            <polyline points={pb} fill="none" stroke="var(--line2)" strokeWidth="2.25" strokeLinejoin="round" strokeLinecap="round" />
            <polyline points={pa} fill="none" stroke="var(--accent)" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
            {tl.map((p, i) => p.ai > 0 && (
              <circle key={i} cx={x(i)} cy={yA(p.ai)} r="3.75" fill="var(--accent)" stroke="var(--card)" strokeWidth="1.5">
                <title>{`${label(p.t, bucket)} AI 근거 ${p.ai}건`}</title>
              </circle>
            ))}
            {tl.map((p, i) => i % every === 0 && (
              <text key={`t${i}`} className="tk" x={x(i)} y={H - 10} textAnchor="middle">{label(p.t, bucket)}</text>
            ))}
          </svg>
        </div>
        <AsTable caption="구간별 근거 수" head={["시작", "AI 근거", "자동화 근거"]} rows={rows} />
      </div>
    </section>
  );
}
