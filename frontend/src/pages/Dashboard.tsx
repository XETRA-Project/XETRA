// 대시보드 (docs/DASHBOARD.md). 5초마다 대시보드 집계·열린 사건·고른 사건의 흐름을 다시 받음
import { useCallback, useEffect, useRef, useState } from "react";
import { getDashboard, getStoryline, listOpenIncidents } from "../api";
import { Changes, Matrix, TopEvidence } from "../dashboard/Bottom";
import { ago, RANGE_NAME } from "../dashboard/parts";
import { OpenList, StoryCard } from "../dashboard/Story";
import Summary from "../dashboard/Summary";
import TrendChart from "../dashboard/TrendChart";
import type { DashboardData, Range, Storyline } from "../dashboard/types";
import "../dashboard/dashboard.css";
import { Icon } from "../icons";
import type { Incident } from "../types";

const REFRESH_MS = 5000;
const RANGES: Range[] = ["15m", "1h", "24h", "7d"];
const RANGE_KEY = "xetra-range";

function readRange(): Range {
  try { const v = localStorage.getItem(RANGE_KEY); return RANGES.includes(v as Range) ? (v as Range) : "1h"; } catch { return "1h"; }
}

function Overall({ data }: { data: DashboardData }) {
  const u = data.summary.urgent;
  if (data.overall === "critical" || data.overall === "high")
    return <p className="overall" role="status"><Icon name="alert" size={16} />즉시 대응 필요<span>긴급 {u.critical} · 높음 {u.high}</span></p>;
  if (data.overall === "medium") return <p className="overall warn" role="status"><Icon name="alert" size={16} />주의<span>보통 이상 사건 있음</span></p>;
  return <p className="overall ok" role="status"><Icon name="check" size={16} />이상 없음</p>;
}

export default function Dashboard() {
  const [range, setRange] = useState<Range>(readRange);
  const [paused, setPaused] = useState(false);
  const [data, setData] = useState<DashboardData | null>(null);
  const [items, setItems] = useState<Incident[] | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [story, setStory] = useState<Storyline | null>(null);
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);
  const userPicked = useRef(false);

  const load = useCallback(() => {
    Promise.all([getDashboard(range), listOpenIncidents()])
      .then(([d, list]) => {
        setData(d); setItems(list.items); setError("");
        // 고른 사건이 닫혀 목록에서 빠졌거나 아직 안 골랐으면 1등 사건
        setSelected((cur) => (cur !== null && list.items.some((i) => i.id === cur) ? cur : list.items[0]?.id ?? null));
        setTick((t) => t + 1);
      })
      .catch((e) => setError(String(e.message ?? e)));
  }, [range]);

  useEffect(() => {
    load();
    if (paused) return;
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load, paused]);

  // 고른 사건의 흐름: 고를 때와 갱신할 때마다
  useEffect(() => {
    if (selected === null) { setStory(null); return; }
    let alive = true;
    getStoryline(selected).then((s) => { if (alive) setStory(s); }).catch(() => { /* 상단 오류 줄이 알려줌 */ });
    return () => { alive = false; };
  }, [selected, tick]);

  const pickRange = (r: Range) => { setRange(r); try { localStorage.setItem(RANGE_KEY, r); } catch { /* 저장 못 해도 됨 */ } };
  const onSelect = (id: number) => { userPicked.current = true; setSelected(id); };
  const now = data?.generated_at ?? new Date().toISOString();
  const inc = items?.find((i) => i.id === selected) ?? null;

  return (
    <div className="dash">
      <div className="page-head">
        <h1>보안 상황 요약</h1>
        {data && <Overall data={data} />}
        <span className="spacer" />
        <span className={`live${paused ? " paused" : error ? " stale" : ""}`}>
          <i aria-hidden="true" />
          {paused ? "갱신 멈춤" : error ? "연결 끊김" : "실시간"}
          {data && (data.pipeline.last_log_at ? ` · 마지막 로그 ${ago(data.pipeline.last_log_at, now)}` : " · 아직 받은 로그 없음")}
        </span>
        <div className="pills" role="group" aria-label="기간">
          {RANGES.map((r) => <button key={r} type="button" aria-pressed={range === r} onClick={() => pickRange(r)}>{RANGE_NAME[r]}</button>)}
        </div>
        <button className="ghost" type="button" aria-pressed={paused} onClick={() => setPaused((p) => !p)}>
          <Icon name={paused ? "play" : "pause"} size={14} />{paused ? "갱신 다시 시작" : "갱신 멈춤"}
        </button>
      </div>

      {error && (
        <p className="banner" role="alert"><Icon name="alert" size={18} />
          API에 연결할 수 없습니다({error}). {data ? "마지막으로 받은 내용을 보여주고 있습니다. 5초마다 다시 시도합니다." : "5초마다 다시 시도합니다."}
        </p>
      )}

      {!data || !items ? (
        <>
          <div className="kpis">{[0, 1, 2, 3].map((k) => <div key={k} className="skeleton" />)}</div>
          <div className="skeleton" style={{ minHeight: 316 }} aria-label="불러오는 중" />
        </>
      ) : (
        <>
          <Summary data={data} />
          <TrendChart data={data} />
          <div className="grid">
            <StoryCard inc={inc} story={story} now={now} />
            <OpenList items={items} selected={selected} onSelect={onSelect} now={now} />
            <Matrix data={data} />
            <TopEvidence data={data} />
            <Changes data={data} />
          </div>
        </>
      )}
    </div>
  );
}
