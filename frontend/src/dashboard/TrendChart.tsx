// 2. 근거 추이: 선 그래프 하나에 두 선. AI(근거수, 오른쪽 눈금)와 자동화도구(근거수, 왼쪽 눈금)는 크기가 크게 달라 축을 따로 둠
//    근거수 = 그 사건 판정(AI / 자동화도구)에 붙은 detections 수 (docs/DASHBOARD.md 1절)
// 색만으로 구분하지 않게 AI 선에만 점을 찍음
// 칸마다 숫자는 툴팁으로 (2026-12-15): 그래프에 마우스를 대거나 터치하면 가장 가까운 칸, 키보드는 그래프에 초점을 두고 ←/→
import { useEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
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

const ms = (iso: string) => new Date(iso).getTime();
const MARKS_SHOWN = 3;   // 툴팁에 적는 사건 수. 넘으면 "외 N건"

export default function TrendChart({ data }: { data: DashboardData }) {
  const tl = data.timeline, n = tl.length, bucket = data.bucket_seconds;
  const [active, setActive] = useState<number | null>(null);
  const boxRef = useRef<HTMLDivElement>(null), svgRef = useRef<SVGSVGElement>(null);
  const at = active != null && active < n ? active : null;   // 기간을 바꿔 칸 수가 줄면 없는 칸을 가리키지 않게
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
  // 터치로 띄운 툴팁은 그래프 밖을 누르면 닫음 (마우스는 그래프를 벗어나면 닫힘)
  useEffect(() => {
    if (at == null) return;
    const close = (ev: globalThis.PointerEvent) => { if (!boxRef.current?.contains(ev.target as Node)) setActive(null); };
    document.addEventListener("pointerdown", close);
    return () => document.removeEventListener("pointerdown", close);
  }, [at]);
  // 포인터 위치에서 가장 가까운 칸
  const pick = (ev: PointerEvent<SVGSVGElement>) => {
    const r = svgRef.current?.getBoundingClientRect();
    if (!r || !n) return;
    const vx = ((ev.clientX - r.left) / r.width) * W;
    if (vx < L - 16 || vx > W - R + 16) { if (ev.pointerType === "mouse") setActive(null); return; }
    setActive(n > 1 ? Math.min(n - 1, Math.max(0, Math.round(((vx - L) / pw) * (n - 1)))) : 0);
  };
  // 키보드: ←/→ 한 칸, Home/End 처음·끝, Esc 닫기. 좁은 화면에서 옆으로 밀린 그래프는 고른 칸이 보이게 스크롤
  const onKey = (ev: KeyboardEvent<HTMLDivElement>) => {
    if (!n) return;
    const cur = at ?? n - 1;
    const next = ev.key === "ArrowLeft" ? cur - 1 : ev.key === "ArrowRight" ? cur + 1 : ev.key === "Home" ? 0 : ev.key === "End" ? n - 1 : null;
    if (ev.key === "Escape") { setActive(null); return; }
    if (next == null) return;
    ev.preventDefault();
    const i = Math.min(n - 1, Math.max(0, next));
    setActive(i);
    const box = boxRef.current, w = svgRef.current?.clientWidth;
    if (box && w) {
      const px = (x(i) / W) * w;
      if (px < box.scrollLeft + 48 || px > box.scrollLeft + box.clientWidth - 48) box.scrollLeft = px - box.clientWidth / 2;
    }
  };
  const fmt = (iso: string) => (bucket < 21600 ? clock(iso) : label(iso, bucket));
  const tip = at == null ? null : (() => {
    const p = tl[at], from = ms(p.t), to = at < n - 1 ? ms(tl[at + 1].t) : Infinity;
    const started = data.marks.filter((m) => ms(m.t) >= from && ms(m.t) < to).sort((a, b) => ms(a.t) - ms(b.t));
    const range = `${fmt(p.t)}~${at < n - 1 ? fmt(tl[at + 1].t) : "지금"}`;
    const inc = started.length === 0 ? "" : `${started.slice(0, MARKS_SHOWN).map((m) => `사건 #${m.incident_id}`).join(", ")}${started.length > MARKS_SHOWN ? ` 외 ${started.length - MARKS_SHOWN}건` : ""} 시작`;
    return { p, range, inc, right: x(at) > L + pw / 2, text: `${range} AI 근거 ${ko(p.ai)}건, 자동화도구 근거 ${ko(p.automation)}건${inc ? `, ${inc}` : ""}` };
  })();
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
        <div className="chart" ref={boxRef} role="group" tabIndex={n ? 0 : undefined} onKeyDown={onKey} onFocus={() => n && setActive((a) => a ?? n - 1)}
             onBlur={(ev) => { if (!ev.currentTarget.contains(ev.relatedTarget as Node | null)) setActive(null); }}
             aria-label={n ? "근거 추이 칸별 숫자. ←/→로 칸을 옮기면 시각과 근거 수를 읽어 줌" : undefined}>
         <div className="chart-in">
          <svg ref={svgRef} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`근거 추이. ${summary}`}
               onPointerMove={pick} onPointerDown={pick} onPointerLeave={(ev) => { if (ev.pointerType === "mouse") setActive(null); }}>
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
            {tip && <line className="guide" x1={x(at!)} x2={x(at!)} y1={T} y2={base} />}
            <polyline points={pb} fill="none" stroke="var(--line2)" strokeWidth="2.25" strokeLinejoin="round" strokeLinecap="round" />
            <polyline points={pa} fill="none" stroke="var(--accent)" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
            {tl.map((p, i) => p.ai > 0 && (
              <circle key={i} cx={x(i)} cy={yA(p.ai)} r="3.75" fill="var(--accent)" stroke="var(--card)" strokeWidth="1.5" />
            ))}
            {tip && <>
              <circle cx={x(at!)} cy={yB(tip.p.automation)} r="5" fill="var(--card)" stroke="var(--line2)" strokeWidth="2.5" />
              <circle cx={x(at!)} cy={yA(tip.p.ai)} r="6" fill="var(--accent)" stroke="var(--card)" strokeWidth="2" />
            </>}
            {tl.map((p, i) => i % every === 0 && (
              <text key={`t${i}`} className="tk" x={x(i)} y={H - 10} textAnchor="middle">{label(p.t, bucket)}</text>
            ))}
          </svg>
          {tip && (
            <div className={`trend-tip${tip.right ? " left" : ""}`} aria-hidden="true"
                 style={{ ["--tx" as string]: `${(x(at!) / W) * 100}%`, ["--ty" as string]: `${(T / H) * 100}%` }}>
              <em>{tip.range}</em>
              <span><i className="sw a" />AI 근거 <b>{ko(tip.p.ai)}</b>건</span>
              <span><i className="sw b" />자동화도구 근거 <b>{ko(tip.p.automation)}</b>건</span>
              {tip.inc && <span className="inc">{tip.inc}</span>}
            </div>
          )}
         </div>
        </div>
        <p className="sr-only" aria-live="polite">{tip?.text ?? ""}</p>
        <AsTable caption="구간별 근거 수" head={["시작", "AI (근거수)", "자동화도구 (근거수)"]} rows={rows} />
      </div>
    </section>
  );
}
