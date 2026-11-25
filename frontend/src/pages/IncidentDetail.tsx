import { useCallback, useEffect, useState } from "react";
import { getIncident, updateIncident } from "../api";
import {
  ACTOR_NAME, DETECTOR_NAME, GRADE_NAME, STAGE_NAME, STATUS_NAME, STATUSES, fmtTime, splitTargets, valueText,
} from "../labels";
import type { History, IncidentDetail as Detail, Status } from "../types";
import { DecoyChip, SeverityBadge, StatusBadge } from "../ui";

export default function IncidentDetail({ id, onBack }: { id: number; onBack: () => void }) {
  const [data, setData] = useState<Detail | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    getIncident(id)
      .then((d) => { setData(d); setNote(d.incident.note ?? ""); setError(""); })
      .catch((e) => setError(String(e.message ?? e)));
  }, [id]);
  useEffect(load, [load]);

  const save = (status: Status) => {
    setSaving(true);
    updateIncident(id, status, note)
      .then(load)
      .catch((e) => setError(String(e.message ?? e)))
      .finally(() => setSaving(false));
  };

  if (!data) {
    return (
      <div className="card muted">
        <button className="link" onClick={onBack}>← 목록</button> {error ? `불러오기 실패: ${error}` : "불러오는 중…"}
      </div>
    );
  }

  const { incident: inc, evidence, history, logs } = data;
  const { attacked, decoy } = splitTargets(inc.targets);

  return (
    <>
      <button className="link" onClick={onBack}>← 목록</button>

      <section className="card head">
        <div className="title">
          <SeverityBadge severity={inc.severity} />
          <h1>{ACTOR_NAME[inc.actor]} · {STAGE_NAME[inc.stage]}</h1>
          <StatusBadge status={inc.status} />
          {inc.closed && <span className="chip">닫힘 {fmtTime(inc.closed_at)}</span>}
        </div>
        <dl className="facts">
          <dt>사건</dt><dd>#{inc.id} · 점수 {inc.score}</dd>
          <dt>IP</dt><dd>{inc.c_ip}</dd>
          {inc.linked_ips.length > 0 && <><dt>연결된 IP</dt><dd>{inc.linked_ips.join(", ")} <span className="muted">(디코이 토큰으로 연결)</span></dd></>}
          <dt>시간</dt><dd>{fmtTime(inc.first_seen)} ~ {fmtTime(inc.last_seen)}</dd>
        </dl>
        {error && <p className="error">{error}</p>}
      </section>

      <section className="card">
        <h2>판정 이유</h2>
        <p className="reason">{inc.reason ?? "-"}</p>
      </section>

      <section className="card">
        <h2>대상</h2>
        <div className="targets">
          <div>
            <h3>공격받은 지점</h3>
            {attacked.length === 0 ? <p className="muted">없음</p>
              : <ul>{attacked.map((p) => <li key={p}><code>{p}</code></li>)}</ul>}
          </div>
          {decoy.length > 0 && (
            <div>
              <h3><DecoyChip count={1} /></h3>
              <p className="muted small">페이지를 읽어야만 알 수 있는 미끼 경로. 공격받은 지점이 아닙니다.</p>
              <ul>{decoy.map((p) => <li key={p}><code>{p}</code></li>)}</ul>
            </div>
          )}
        </div>
      </section>

      <section className="card">
        <h2>근거 <span className="muted">{evidence.length}종</span></h2>
        <table>
          <thead><tr><th>강도</th><th>근거</th><th>탐지</th><th>횟수</th><th>시간</th><th>걸린 값</th></tr></thead>
          <tbody>
            {evidence.map((e) => (
              <tr key={`${e.kind}/${e.title}`}>
                <td><span className={`grade g-${e.grade}`}>{GRADE_NAME[e.grade]}</span></td>
                <td>{e.title}<div className="muted small">{e.kind} · {e.rule_ids.join(", ")}</div></td>
                <td>{e.detectors.map((d) => DETECTOR_NAME[d] ?? d).join(", ")}</td>
                <td>{e.count}</td>
                <td>{fmtTime(e.first_time, false)}{e.count > 1 ? ` ~ ${fmtTime(e.last_time, false)}` : ""}</td>
                <td>{e.matched ? <><span className="muted">{e.matched.field} = </span><code>{valueText(e.matched.value)}</code></> : "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="card">
        <h2>단계 변화</h2>
        <ol className="history">{history.map((h) => <HistoryItem key={h.id} h={h} />)}</ol>
      </section>

      <section className="card">
        <h2>근거 로그 <span className="muted">{logs.length}줄 (원본)</span></h2>
        <table className="logs">
          <thead><tr><th>시간</th><th>IP</th><th>요청</th><th>응답</th><th>User-Agent</th></tr></thead>
          <tbody>
            {logs.map((l) => (
              <tr key={l.id}>
                <td>{fmtTime(l.time, false)}</td>
                <td>{l.c_ip ?? "-"}</td>
                <td>
                  <code>{l.cs_method ?? ""} {l.cs_uri_stem ?? ""}{l.cs_uri_query ? `?${l.cs_uri_query}` : ""}</code>
                  {l.decoy && <DecoyChip count={1} />}
                  <details>
                    <summary>원본 보기</summary>
                    <pre>{JSON.stringify(l.raw, null, 2)}</pre>
                  </details>
                </td>
                <td>{l.sc_status ?? "-"}</td>
                <td className="ua">{l.cs_user_agent ?? "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="card">
        <h2>상태 변경</h2>
        <textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder="메모 (선택)" rows={2} />
        <div className="buttons">
          {STATUSES.map((s) => (
            <button key={s} disabled={saving} className={s === inc.status ? "on" : ""} onClick={() => save(s)}>
              {STATUS_NAME[s]}
            </button>
          ))}
        </div>
      </section>
    </>
  );
}

function HistoryItem({ h }: { h: History }) {
  return (
    <li>
      <span className="muted">{fmtTime(h.time)}</span>{" "}
      {h.prev_actor && h.prev_stage
        ? <>{ACTOR_NAME[h.prev_actor]} · {STAGE_NAME[h.prev_stage]} → </>
        : <span className="muted">사건 시작 </span>}
      <b>{ACTOR_NAME[h.actor]} · {STAGE_NAME[h.stage]}</b> <SeverityBadge severity={h.severity} />
      {h.alerted_at && <span className="chip">알림 {fmtTime(h.alerted_at, false)}</span>}
      {h.reason && <div className="muted small">{h.reason}</div>}
    </li>
  );
}
