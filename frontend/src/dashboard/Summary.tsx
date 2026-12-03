// 1. 보안 상황 요약: 큰 숫자 넷 + 추세선 + 기간 시작 대비
import { Icon } from "../icons";
import { RANGE_NAME, Spark } from "./parts";
import type { DashboardData, Range } from "./types";

function Delta({ value, prev, range }: { value: number; prev: number; range: Range }) {
  const d = value - prev, when = `${RANGE_NAME[range]} 전`;
  if (d === 0) return <p className="delta">{when}과 같음</p>;
  return (
    <p className="delta">
      <svg className="icon" width="14" height="14" viewBox="0 0 24 24" aria-hidden="true">
        {d > 0 ? <><polyline points="22 7 13.5 15.5 8.5 10.5 2 17" /><polyline points="16 7 22 7 22 13" /></>
               : <><polyline points="22 17 13.5 8.5 8.5 13.5 2 7" /><polyline points="16 17 22 17 22 11" /></>}
      </svg>
      {when}보다 {Math.abs(d)}건 {d > 0 ? "많음" : "적음"}
    </p>
  );
}

export default function Summary({ data }: { data: DashboardData }) {
  const s = data.summary;
  const cards = [
    { tone: "crit", name: "열린 AI 사건", value: s.ai_open.value, cap: `AI 에이전트 ${s.ai_open.ai_agent} · AI 의심 ${s.ai_open.ai_suspect}`, t: s.ai_open },
    { tone: "crit", name: "긴급 · 높음", value: s.urgent.value, cap: `긴급 ${s.urgent.critical} · 높음 ${s.urgent.high}`, t: s.urgent },
    { tone: "neutral", name: "자동화 도구", value: s.automation.value,
      cap: [s.automation.high ? `높음 ${s.automation.high}` : "", `보통 ${s.automation.medium}`, `낮음 ${s.automation.low}`].filter(Boolean).join(" · "), t: s.automation },
    { tone: "warn", name: "확인 안 한 사건", value: s.unreviewed.value, cap: "상태가 신규인 사건", t: null },
  ];
  return (
    <section className="kpis" aria-label="핵심 숫자">
      {cards.map((c) => (
        <article key={c.name} className="card kpi" data-tone={c.tone}>
          <h2>{c.name}</h2>
          <p className="num">{c.value}</p>
          <p className="cap">{c.cap}</p>
          {c.t ? <Delta value={c.t.value} prev={c.t.prev} range={data.range} /> : <p className="delta"><Icon name="clock" size={14} />지금 기준</p>}
          {c.t ? <Spark values={c.t.trend} /> : <Spark values={[]} />}
        </article>
      ))}
    </section>
  );
}
