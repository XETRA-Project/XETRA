import { useEffect, useState } from "react";
import { getIncident, updateStatus } from "../api";
import type { IncidentDetail as DetailT, LogRow, Status } from "../types";
import { GRADE_NAME, LevelBadge, SourceTags, StatusBadge, fmtTime } from "../ui";

const REFRESH_MS = 5000;

// 걸린 값을 강조. 로그 값은 공격 문자열이라 항상 텍스트로만 렌더링 (HTML로 넣지 않음)
function Hl({ text, on }: { text: string | null; on: boolean }) {
  if (text == null) return <span className="muted">-</span>;
  return on ? <mark>{text}</mark> : <>{text}</>;
}

function LogLine({ l }: { l: LogRow }) {
  const fields = new Set(l.matched.map((m) => m.field));
  const uri = l.cs_uri_stem + (l.cs_uri_query ? "?" + l.cs_uri_query : "");
  const uriHit = fields.has("cs-uri-stem") || fields.has("cs-uri-query");
  const attackOk = l.cs_method === "POST" && l.sc_status != null && l.sc_status < 300 && fields.has("cs-uri-query");
  return (
    <tr>
      <td className="mono">{fmtTime(l.time, false)}</td>
      <td><span className="src">{l.source}</span></td>
      <td>{l.cs_method}</td>
      <td className="mono wrap"><Hl text={uri} on={uriHit} />{l.decoy && <span className="badge decoy">디코이</span>}</td>
      <td>{attackOk ? <span className="badge lv1">{l.sc_status}</span> : <Hl text={String(l.sc_status ?? "-")} on={fields.has("sc-status")} />}</td>
      <td className="mono wrap"><Hl text={l.cs_user_agent} on={fields.has("cs-user-agent")} /></td>
      <td className="mono small">{[...new Set(l.matched.map((m) => m.rule_id))].join(", ")}</td>
    </tr>
  );
}

export default function IncidentDetail({ id, onBack }: { id: number; onBack: () => void }) {
  const [d, setD] = useState<DetailT | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let alive = true;
    const load = () => getIncident(id).then((x) => { if (alive) { setD(x); setErr(null); } }).catch((e) => alive && setErr(e.message));
    load();
    const t = setInterval(load, REFRESH_MS); // 진행 중인 사건은 근거가 계속 늘어남
    return () => { alive = false; clearInterval(t); };
  }, [id]);

  async function change(s: Status) {
    if (!d) return;
    setBusy(true);
    try {
      const inc = await updateStatus(id, s);
      setD({ ...d, incident: { ...d.incident, status: inc.status, status_name: inc.status_name ?? d.incident.status_name } });
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  }

  if (err && !d) return <section><span className="back" onClick={onBack}>← 사건 목록</span><div className="error">{err}</div></section>;
  if (!d) return <div className="muted pad">불러오는 중...</div>;
  const i = d.incident;

  return (
    <section>
      <span className="back" onClick={onBack}>← 사건 목록</span>
      <div className="card">
        <div className="inc-head">
          <div>
            <div className="title">사건 #{i.id} <LevelBadge level={i.level} name={i.level_name} />{!i.closed && <span className="live big" title="진행 중" />}</div>
            <div className="facts">
              <div>출발지 IP<b className="mono">{i.c_ip}</b></div>
              <div>testbed<b>{i.testbeds.join(", ")}</b></div>
              <div>점수<b>{i.score}</b></div>
              <div>기간<b>{fmtTime(i.first_seen)} ~ {fmtTime(i.last_seen, false)}</b></div>
              <div>근거 수<b>{i.evidence_count}</b></div>
              <div>상태<b><StatusBadge status={i.status} name={i.status_name} /></b></div>
            </div>
          </div>
          <div className="actions">
            <button disabled={busy} onClick={() => change("investigating")}>확인 중</button>
            <button disabled={busy} className="primary" onClick={() => change("resolved")}>처리 완료</button>
            <button disabled={busy} className="warn" onClick={() => change("false_positive")}>오탐 처리</button>
          </div>
        </div>
      </div>

      <div className="grid2">
        <div className="card">
          <h2>판정 근거</h2>
          {d.evidence.map((e) => (
            <div className="ev" key={e.kind + e.title}>
              <div className={`g ${e.grade}`}>{GRADE_NAME[e.grade]}</div>
              <div>
                <div className="t">{e.title} <SourceTags sources={e.sources} /></div>
                <div className="d">
                  {e.observed != null ? `측정 ${e.observed} / 기준 ${e.threshold} · ` : ""}
                  {e.matched_value && e.observed == null ? <>{e.matched_field}: <span className="mono">{e.matched_value}</span> · </> : ""}
                  {e.hits}건 · {fmtTime(e.first_time, false)}{e.first_time !== e.last_time ? ` ~ ${fmtTime(e.last_time, false)}` : ""}
                </div>
              </div>
            </div>
          ))}
          {i.reason && <div className="note">{i.reason}</div>}
        </div>
        <div className="card">
          <h2>단계 변화</h2>
          <div className="tl">
            {d.level_history.map((h, k) => (
              <div className="step" key={k}>
                <div className="h"><LevelBadge level={h.level} /> <span>{h.score}점</span></div>
                <div className="b mono">{fmtTime(h.changed_at, false)}</div>
              </div>
            ))}
          </div>
          <div className="muted small">공격 흐름 그래프는 2주차에 추가</div>
        </div>
      </div>

      <div className="card">
        <h2>근거 로그 <span className="muted small">룰에 걸린 값을 노란색으로 표시 · 로그 내용은 텍스트로만 표시 · 최대 200줄</span></h2>
        <table>
          <thead><tr><th>시간</th><th>출처</th><th>메서드</th><th>경로</th><th>응답</th><th>User-Agent</th><th>걸린 룰</th></tr></thead>
          <tbody>{d.logs.map((l) => <LogLine key={l.log_id} l={l} />)}</tbody>
        </table>
      </div>
    </section>
  );
}
