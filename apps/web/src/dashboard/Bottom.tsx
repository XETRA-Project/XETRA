// 4. 아래 세 칸: 행위자 × 진행 단계, 많이 걸린 근거, 판정 변화
import { ACTOR_NAME, SEVERITY_NAME, STAGE_NAME } from "../labels";
import type { Actor, Stage } from "../types";
import { clock, ko, SevChip, SevShape, SEVERITY_OF } from "./parts";
import type { DashboardData, EvidenceCount } from "./types";

const ACTORS: Actor[] = ["ai_agent", "ai_suspect", "automation"];
const STAGES: Stage[] = ["recon", "attempt", "success_suspected"];

export function Matrix({ data }: { data: DashboardData }) {
  const count = (a: Actor, s: Stage) => data.matrix.find((m) => m.actor === a && m.stage === s)?.count ?? 0;
  const open = data.matrix.reduce((n, m) => n + m.count, 0);   // 관찰은 목록·메뉴 숫자처럼 따로 셈
  return (
    <section className="card s4" aria-labelledby="mx-title">
      <header><h2 id="mx-title">행위자 × 진행 단계</h2><span className="muted">열린 사건 {open}건 · 관찰 {data.observe}건</span></header>
      <div className="matrix">
        <table>
          <caption className="sr-only">행위자와 진행 단계별 열린 사건 수</caption>
          <thead><tr><td />{STAGES.map((s) => <th key={s} scope="col">{STAGE_NAME[s]}</th>)}</tr></thead>
          <tbody>
            {ACTORS.map((a) => (
              <tr key={a}>
                <th scope="row">{ACTOR_NAME[a]}</th>
                {STAGES.map((s) => {
                  const n = count(a, s), sev = SEVERITY_OF[a][s];
                  return (
                    <td key={s}>
                      <div className={`cell ${n ? `on c-${sev}` : "zero"}`}>
                        <b>{n}</b><span className="lab"><SevShape sev={sev} size={9} />{SEVERITY_NAME[sev]}</span>
                      </div>
                    </td>
                  );
                })}
              </tr>
            ))}
            <tr>
              <th scope="row">관찰</th>
              <td colSpan={3}><div className="cell wide"><b>{data.observe}</b><span>정보 · 약한 근거 한 종류뿐</span></div></td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Rows({ title, rows, ai }: { title: string; rows: EvidenceCount[]; ai: boolean }) {
  return (
    <>
      <h3>{title}</h3>
      {rows.length === 0 ? <p className="row muted">기간 안에 없음</p> : rows.map((r) => (
        <div key={r.title} className={`row${ai ? " aisig" : ""}`}>
          <span className="t">{r.title}</span>
          {r.signal && <span className="sig">{r.signal}</span>}
          <span className="n">{ko(r.count)}</span>
        </div>
      ))}
    </>
  );
}

export function TopEvidence({ data }: { data: DashboardData }) {
  return (
    <section className="card s4" aria-labelledby="ev-title">
      <header><h2 id="ev-title">많이 걸린 근거</h2><span className="muted">기간 안 횟수</span></header>
      <div className="list">
        <Rows title="AI 신호" rows={data.top_evidence.ai} ai />
        <Rows title="일반 신호" rows={data.top_evidence.general} ai={false} />
      </div>
    </section>
  );
}

const SEV_VAR = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--muted)", info: "var(--muted)" };

export function Changes({ data }: { data: DashboardData }) {
  return (
    <section className="card s4" aria-labelledby="chg-title">
      <header><h2 id="chg-title">판정 변화</h2><span className="muted">최근 {data.changes.length}건</span></header>
      {data.changes.length === 0 ? <p className="empty">아직 판정 기록이 없습니다.</p> : (
        <ol className="tl">
          {data.changes.map((c) => (
            <li key={c.id} style={{ ["--c" as string]: SEV_VAR[c.severity] }}>
              <i aria-hidden="true" />
              <span className="to"><a href={`#/incidents/${c.incident_id}`}>{ACTOR_NAME[c.actor]} · {STAGE_NAME[c.stage]}</a></span>
              <SevChip sev={c.severity} />
              <span className="meta">
                <span className="mono">{clock(c.time)}</span> · <span className="mono">{c.ip}</span>{c.alerted_at ? " · 알림 보냄" : ""}
                <br />{c.prev_actor && c.prev_stage ? `이전 판정 ${ACTOR_NAME[c.prev_actor]} · ${STAGE_NAME[c.prev_stage]}` : "사건 시작"}
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
