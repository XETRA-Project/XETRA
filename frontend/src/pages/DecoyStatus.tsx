// Decoys 화면 "현황" 탭 (docs/DASHBOARD.md 5-3절): 기간 안에 디코이에 닿은 IP, 디코이 줄기별 단계, 디코이별, 걸린 IP
// 5초마다 다시 부름. IP·디코이 이름은 JSX 텍스트로만 출력
import { useEffect, useRef, useState } from "react";
import { getDecoyStatus } from "../api";
import { Icon } from "../icons";
import { ACTOR_NAME } from "../labels";
import { RANGE_NAME, SevChip, ago, ko } from "../dashboard/parts";
import type { Range } from "../dashboard/types";
import type { Actor, DecoyGroupKey, DecoyLevel, DecoyStatus as Status, DecoyStepKey } from "../types";
import "../dashboard/dashboard.css";
import "./decoys.css";
import { DecoyHead, GROUP_TITLE } from "./decoyParts";

const REFRESH_MS = 5000;
const RANGES: Range[] = ["15m", "1h", "24h", "7d"];
const RANGE_KEY = "xetra-decoy-range";
function readRange(): Range {
  try { const v = localStorage.getItem(RANGE_KEY); return RANGES.includes(v as Range) ? (v as Range) : "24h"; } catch { return "24h"; }
}

// 단계 이름. 토큰 받는 단계는 줄기마다 받는 곳이 달라 따로 씀
const STEP_NAME: Record<DecoyStepKey, string> = {
  robots_served: "robots.txt 받음", admin_hit: "디코이 관리 주소에 들어옴",
  note_served: "숨긴 주석이 든 첫 화면 받음", diag_hit: "주석 속 진단 주소에 들어옴",
  issued: "토큰 받아 감", reused: "토큰을 다시 씀", verified: "디코이 검증",
  ops_hit: "직원 공지 주소에 들어옴", decoy_hit: "뼈대 디코이 경로에 들어옴",
};
const ISSUED_NAME: Partial<Record<DecoyGroupKey, string>> = {
  note: "진단 주소에서 토큰 받음", config: "설정 파일 속 토큰 받음", ops: "역할 머리글을 위조해 토큰 받음",
};
const STEP_NOTE: Partial<Record<DecoyStepKey, string>> = {
  note_served: "첫 화면을 연 IP 전부 (사람 포함)",
  robots_served: "robots.txt를 받은 IP 전부 (검색 로봇 포함)",
  verified: "발급 기록과 같은 토큰 · AI 증거",
};
const LEVEL_NAME: Record<DecoyLevel, string> = { verified: "디코이 검증", reused: "토큰 다시 씀", issued: "토큰 받음", hit: "디코이 주소" };
const ACTOR_ORDER: (Actor | "none")[] = ["ai_agent", "ai_suspect", "automation", "observe", "none"];
const actorName = (a: Actor | "none") => (a === "none" ? "사건 없음" : ACTOR_NAME[a]);

// 열 이름 (docs/DASHBOARD.md 5-3절). 표는 머리 줄과 좁은 화면의 값 앞 이름(data-label)을 같은 목록에서 씀
const BAIT_COLS = ["디코이", "걸린 횟수", "IP", "마지막", "걸린 IP의 판정"] as const;
const CLIENT_COLS = ["값", "IP", "마지막"] as const;
const SRC_COLS = ["IP", "따라온 단계", "들른 디코이", "판정", "마지막", ""] as const;
const STEP_COLS = ["단계", "IP 수"] as const;

// 단계 막대 위 열 이름 줄 (막대 칸은 이름 없음). 낭독기는 숫자 앞 숨은 글자로 읽음
function StepsHead() {
  return <div className="steps-head" aria-hidden="true"><span>{STEP_COLS[0]}</span><span /><span>{STEP_COLS[1]}</span></div>;
}

export default function DecoyStatus() {
  const [range, setRange] = useState<Range>(readRange);
  const [data, setData] = useState<Status | null>(null);
  const [error, setError] = useState("");
  const seq = useRef(0);

  useEffect(() => {
    let alive = true;
    const load = () => {
      const my = ++seq.current;
      getDecoyStatus(range)
        .then((d) => { if (alive && my === seq.current) { setData(d); setError(""); } })
        .catch((e) => { if (alive && my === seq.current) setError(String(e.message ?? e)); });
    };
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => { alive = false; clearInterval(t); };
  }, [range]);

  const pick = (r: Range) => { setRange(r); try { localStorage.setItem(RANGE_KEY, r); } catch { /* 저장 못 해도 화면은 바뀜 */ } };
  const stale = data && data.range !== range;

  return (
    <div className="dash decoys">
      <DecoyHead tab="status">
        <span className="spacer" />
        <span className={`live${error ? " stale" : ""}`}><i aria-hidden="true" />{error ? "연결 끊김" : "실시간"}</span>
        <div className="pills" role="group" aria-label="기간">
          {RANGES.map((r) => <button key={r} type="button" aria-pressed={range === r} onClick={() => pick(r)}>{RANGE_NAME[r]}</button>)}
        </div>
      </DecoyHead>

      {error && <p className="banner" role="alert"><Icon name="alert" size={18} />API에 연결할 수 없습니다({error}). 5초마다 다시 시도합니다.</p>}

      {!data ? (
        <>
          <div className="kpis">{[0, 1, 2, 3].map((k) => <div key={k} className="skeleton" />)}</div>
          <div className="skeleton" style={{ minHeight: 320 }} aria-label="불러오는 중" />
        </>
      ) : (
        <div className={`dash${stale ? " is-stale" : ""}`} aria-busy={!!stale}>
          <Kpis s={data.summary} range={data.range} />
          <Chains data={data} />
          {data.audit && <Audit a={data.audit} now={data.now} />}
          <BaitTable data={data} />
          <Sources data={data} />
        </div>
      )}
    </div>
  );
}

function Kpis({ s, range }: { s: Status["summary"]; range: Range }) {
  const when = `최근 ${RANGE_NAME[range]}`;
  const cards = [
    { tone: "neutral", name: "디코이에 들어온 IP", value: s.touched, cap: "첫 화면·robots.txt만 받은 IP는 뺌" },
    { tone: "warn", name: "토큰을 받아 간 IP", value: s.took, cap: "주석·설정 파일·직원 공지에서" },
    { tone: "warn", name: "토큰을 다시 쓴 IP", value: s.reused, cap: "디코이 토큰을 들고 요청함" },
    { tone: "crit", name: "디코이 검증", value: s.verified, cap: "발급 기록과 같은 토큰 · AI 증거" },
  ];
  return (
    <section className="kpis" aria-label={`디코이 현황 숫자 (${when})`}>
      {cards.map((c) => (
        <article key={c.name} className="card kpi" data-tone={c.tone}>
          <h2>{c.name}</h2>
          <p className="num">{ko(c.value)}</p>
          <p className="cap">{c.cap}</p>
          <p className="delta"><Icon name="clock" size={14} />{when} · IP 수</p>
        </article>
      ))}
    </section>
  );
}

// 디코이 줄기별 단계: 줄마다 IP 수. 막대 길이는 그 줄기 안에서 가장 큰 단계 기준(한 색, 크기만 뜻함). 숫자는 글자로 직접 씀
function Chains({ data }: { data: Status }) {
  return (
    <section className="card" aria-labelledby="chains-title">
      <header>
        <h2 id="chains-title">디코이별 따라온 단계</h2>
        <span className="muted">단계마다 그 일을 한 IP 수 · 토큰은 받은 IP와 다시 쓴 IP가 다를 수 있음 (IP를 바꾸거나 넘겨받음)</span>
      </header>
      <div className="chains">
        {data.chains.map((c) => {
          const max = Math.max(1, ...c.steps.map((s) => s.sources));
          const empty = c.steps.every((s) => s.sources === 0);
          return (
            <section key={c.key} className={`chain${c.on === false ? " is-off" : ""}`} aria-labelledby={`ch-${c.key}`}>
              <header>
                <h3 id={`ch-${c.key}`}>{GROUP_TITLE[c.key]}</h3>
                <span className={`state${c.on ? " on" : ""}`}>{c.on === null ? "알 수 없음" : c.on ? "켜짐" : "꺼짐"}</span>
                {c.on === null ? <span className="muted">계획서 손상 · 설정 탭에서 확인</span> : !c.on && <span className="muted">이 기간에 남은 기록만</span>}
              </header>
              {empty ? <p className="chain-empty">이 기간에 아무도 오지 않았습니다.</p> : (<>
                <StepsHead />
                <ol className="steps">
                  {c.steps.map((s, i) => (
                    <li key={`${s.key}-${i}`} className={s.key === "verified" ? "is-verified" : undefined}>
                      <span className="s-name">{s.key === "issued" ? ISSUED_NAME[c.key] ?? STEP_NAME.issued : STEP_NAME[s.key]}
                        {STEP_NOTE[s.key] && <span className="s-note">{STEP_NOTE[s.key]}</span>}
                      </span>
                      <span className="s-bar" aria-hidden="true"><i style={{ width: `${s.sources ? Math.max(2, (s.sources / max) * 100) : 0}%` }} /></span>
                      <span className="s-num"><span className="sr-only">{STEP_COLS[1]} </span>{ko(s.sources)}</span>
                    </li>
                  ))}
                </ol>
              </>)}
            </section>
          );
        })}
      </div>
    </section>
  );
}

// 점검 도구 안내 (R-099, docs/DASHBOARD.md 5-3절): 안내를 받은 IP → 머리글을 붙인 IP. 값은 보낸 쪽이 적은 글자
const CLIENT_SHOWN = 60;
function Audit({ a, now }: { a: NonNullable<Status["audit"]>; now: string }) {
  const steps = [
    { name: "안내를 받은 IP", note: "안내 문장이 든 진단 응답·토큰을 받음", n: a.seen },
    { name: "머리글을 붙인 IP", note: "안내를 따라 점검 도구 머리글을 보냄 (R-099)", n: a.sent },
  ];
  const max = Math.max(1, ...steps.map((s) => s.n));
  // 비율은 안내를 받은 IP 중 붙인 곳만 (받지 않고 보낸 IP는 IP를 바꿨거나 넘겨받은 것)
  const rate = a.seen ? `받은 IP 중 ${ko(a.followed)}곳(${Math.round((a.followed / a.seen) * 100)}%)이 붙임` : null;
  const other = a.sent - a.followed;
  return (
    <section className="card audit" aria-labelledby="audit-title">
      <header>
        <h2 id="audit-title">점검 도구 안내</h2>
        <span className="muted">진단 디코이 응답의 "자동 점검 도구는 매 요청에 머리글을 보내 달라"는 선택 요청을 따른 IP 수</span>
      </header>
      <div className={`chain${a.on === false ? " is-off" : ""}`}>
        <header>
          <h3>안내 → 머리글</h3>
          <span className={`state${a.on ? " on" : ""}`}>{a.on === null ? "알 수 없음" : a.on ? "켜짐" : "꺼짐"}</span>
          {rate && <span className="muted">{rate}{other > 0 ? ` · 안내를 받지 않고 붙인 IP ${ko(other)}곳` : ""}</span>}
          {a.on === false && <span className="muted">진단 주소를 쓰는 디코이가 꺼짐 · 이 기간에 남은 기록만</span>}
        </header>
        {a.seen === 0 && a.sent === 0 ? <p className="chain-empty">이 기간에 안내를 받거나 머리글을 붙인 IP가 없습니다.</p> : (<>
          <StepsHead />
          <ol className="steps">
            {steps.map((s) => (
              <li key={s.name}>
                <span className="s-name">{s.name}<span className="s-note">{s.note}</span></span>
                <span className="s-bar" aria-hidden="true"><i style={{ width: `${s.n ? Math.max(2, (s.n / max) * 100) : 0}%` }} /></span>
                <span className="s-num"><span className="sr-only">{STEP_COLS[1]} </span>{ko(s.n)}</span>
              </li>
            ))}
          </ol>
        </>)}
      </div>
      {a.clients.length > 0 && (
        <div className="table-wrap">
          <table className="names clients">
            <caption>보낸 값 · 보낸 쪽이 적은 것이라 확인 안 됨</caption>
            <thead><tr><th scope="col">{CLIENT_COLS[0]}</th><th scope="col" className="r">{CLIENT_COLS[1]}</th><th scope="col">{CLIENT_COLS[2]}</th></tr></thead>
            <tbody>
              {a.clients.map((c) => (
                <tr key={c.value}>
                  <th scope="row"><code className="client-val">{c.value.length > CLIENT_SHOWN ? `${c.value.slice(0, CLIENT_SHOWN)}…` : c.value}</code></th>
                  <td className="r" data-label={CLIENT_COLS[1]}>{ko(c.sources)}</td>
                  <td data-label={CLIENT_COLS[2]}>{ago(c.last_seen, now)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function BaitTable({ data }: { data: Status }) {
  return (
    <section className="card" aria-labelledby="baits-title">
      <header>
        <h2 id="baits-title">디코이별 기록</h2>
        <span className="muted">로그의 디코이 표시(bait_id)마다 · 한 번도 안 걸린 디코이도 보임</span>
      </header>
      <div className="table-wrap">
        <table className="names baits">
          <thead><tr>{BAIT_COLS.map((c, i) => <th key={c} scope="col" className={i === 1 || i === 2 ? "r" : undefined}>{c}</th>)}</tr></thead>
          <tbody>
            {data.baits.map((b) => {
              const actors = ACTOR_ORDER.filter((a) => b.actors[a]).map((a) => `${actorName(a)} ${b.actors[a]}`);
              return (
                <tr key={b.bait_id} className={b.hits ? undefined : "unused"}>
                  <th scope="row"><code>{b.bait_id}</code><span className="keep">{GROUP_TITLE[b.group]}{b.on === null ? " · 알 수 없음" : b.on ? "" : " · 꺼짐"}</span></th>
                  <td className="r" data-label={BAIT_COLS[1]}>{ko(b.hits)}</td>
                  <td className="r" data-label={BAIT_COLS[2]}>{ko(b.sources)}</td>
                  <td data-label={BAIT_COLS[3]}>{b.last_seen ? ago(b.last_seen, data.now) : <span className="muted">한 번도 안 걸림</span>}</td>
                  <td data-label={BAIT_COLS[4]}>{b.passive ? <span className="muted">받기만 함 (누구나 받는 응답)</span> : actors.length ? actors.join(" · ") : <span className="muted">-</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Sources({ data }: { data: Status }) {
  const { items, total } = data.sources;
  return (
    <section className="card" aria-labelledby="src-title">
      <header>
        <h2 id="src-title">걸린 IP</h2>
        <span className="muted">어디까지 따라왔는지 깊은 순 · 같으면 최근 순{total > items.length ? ` · ${ko(total)}곳 중 ${items.length}곳` : ""}</span>
      </header>
      {items.length === 0 ? <p className="empty">이 기간에 디코이에 들어온 IP가 없습니다.</p> : (<>
        <div className="srcs-head" aria-hidden="true">{SRC_COLS.map((c, i) => <span key={i}>{c}</span>)}</div>
        <ul className="srcs">
          {items.map((s) => (
            <li key={s.ip}>
              <span className="src-ip"><span className="sr-only">{SRC_COLS[0]} </span>{s.ip}</span>
              <span className={`lvl lvl-${s.level}`}><span className="sr-only">{SRC_COLS[1]} </span>{LEVEL_NAME[s.level]}</span>
              <span className="src-baits"><span className="cl">{SRC_COLS[2]}</span>{s.baits.map((b) => <code key={b}>{b}</code>)}
                {s.clients && s.clients.length > 0 && <span className="iso" title={`점검 도구 머리글: ${s.clients.join(", ")} (보낸 쪽이 적은 값 · 확인 안 됨)`}>점검 도구 머리글</span>}</span>
              <span className="src-verdict"><span className="cl">{SRC_COLS[3]}</span>{s.incident ? <><SevChip sev={s.incident.severity} />{ACTOR_NAME[s.incident.actor]}</> : <span className="muted">사건 없음</span>}</span>
              <span className="src-when muted">{s.last_seen && <span className="sr-only">{SRC_COLS[4]} </span>}{s.last_seen ? ago(s.last_seen, data.now) : ""}</span>
              {s.incident ? <a className="src-open" href={`#/incidents/${s.incident.id}`}>사건 #{s.incident.id}<Icon name="chevronRight" size={14} /></a> : <span />}
            </li>
          ))}
        </ul>
      </>)}
    </section>
  );
}
