import { useEffect, useState } from "react";
import { listIncidents } from "../api";
import { ACTOR_NAME, SEV_RANK, STAGE_NAME, idColumnWidth, relTime, splitTargets } from "../labels";
import type { Incident } from "../types";
import { DecoyChip, SeverityBadge, StatusBadge } from "../ui";

const REFRESH_MS = 5000;

// ai_agent·ai_suspect와 high 이상은 위에, 나머지 자동화 도구는 접어서 건수만
function isPriority(i: Incident) {
  return i.actor === "ai_agent" || i.actor === "ai_suspect" || SEV_RANK[i.severity] >= SEV_RANK.high;
}

export default function IncidentList({ onOpen }: { onOpen: (id: number) => void }) {
  const [items, setItems] = useState<Incident[] | null>(null);
  const [error, setError] = useState("");
  const [showAuto, setShowAuto] = useState(false);
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    let alive = true;
    const load = () =>
      listIncidents()
        .then((d) => { if (alive) { setItems(d.items); setError(""); setNow(Date.now()); } })
        .catch((e) => { if (alive) setError(String(e.message ?? e)); });
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => { alive = false; clearInterval(t); };
  }, []);

  if (items === null) return <div className="card muted">{error ? `불러오기 실패: ${error}` : "불러오는 중…"}</div>;

  const priority = items.filter(isPriority);
  const rest = items.filter((i) => !isPriority(i));
  const numW = idColumnWidth(items.map((i) => i.id));   // 두 묶음이 같은 너비를 쓰게

  return (
    <>
      <div className="list-head">
        <h1>사건</h1>
        <span className="muted">총 {items.length}건 · 5초마다 새로고침{error ? ` · 마지막 새로고침 실패: ${error}` : ""}</span>
      </div>

      <section className="card list" style={numW}>
        <h2>우선 대응 <span className="muted">AI 에이전트 · AI 의심 · 높음 이상</span></h2>
        {priority.length === 0 && <p className="muted empty">우선 대응할 사건이 없습니다.</p>}
        {priority.map((i) => <Row key={i.id} inc={i} now={now} onOpen={onOpen} />)}
      </section>

      <section className="card list" style={numW}>
        <button className="fold" onClick={() => setShowAuto(!showAuto)} aria-expanded={showAuto}>
          {showAuto ? "▾" : "▸"} 자동화 도구 {rest.length}건
        </button>
        {showAuto && rest.map((i) => <Row key={i.id} inc={i} now={now} onOpen={onOpen} />)}
      </section>
    </>
  );
}

// 한 줄: [심각도] #번호 행위자 · 진행 단계 | 대상 | 핵심 근거 1~2개 | IP · 상대 시간
function Row({ inc, now, onOpen }: { inc: Incident; now: number; onOpen: (id: number) => void }) {
  const { attacked, decoy } = splitTargets(inc.targets, inc.decoy_paths);
  const shown = attacked.slice(0, 2).join(", ");
  return (
    <button className={`row${inc.closed ? " closed" : ""}`} onClick={() => onOpen(inc.id)}>
      <span className="c-sev"><SeverityBadge severity={inc.severity} /></span>
      <span className="c-who"><span className="num">#{inc.id}</span>{ACTOR_NAME[inc.actor]} · {STAGE_NAME[inc.stage]}</span>
      <span className="c-target">
        {shown || (decoy.length ? "" : "-")}
        {attacked.length > 2 && <span className="muted"> 외 {attacked.length - 2}</span>}
        {decoy.length > 0 && <DecoyChip count={decoy.length} />}
      </span>
      <span className="c-ev">{inc.top_evidence.join(", ") || "-"}</span>
      <span className="c-ip">
        {inc.ip}
        {inc.linked_ips.length > 0 && <span className="muted"> +{inc.linked_ips.join(", ")}</span>}
        <span className="muted"> · {relTime(inc.last_seen, now)}</span>
      </span>
      <span className="c-st">
        <StatusBadge status={inc.status} />
        {inc.closed && <span className="chip">닫힘</span>}
      </span>
    </button>
  );
}
