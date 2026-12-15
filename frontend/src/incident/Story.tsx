// 사건 페이지의 스토리라인: 판정 단계별 묶음 + 근거 줄을 눌러서 펼침 (docs/DASHBOARD.md 5절)
// 로그에서 온 값(경로, 쿼리, matched 값)은 모두 JSX 텍스트로만 출력
import { useState } from "react";
import { getHits } from "../api";
import { Icon } from "../icons";
import { ACTOR_NAME, DETECTOR_NAME, GRADE_NAME, SEVERITY_NAME, STAGE_NAME, valueText } from "../labels";
import { clock, euro, ko, SevChip } from "../dashboard/parts";
import type { EvidenceStep, Hit, Hits, Storyline, VerdictStep } from "../dashboard/types";
import type { Matched } from "../types";
import { Mark, partsOf, Req } from "./highlight";

const REF_KINDS = new Set(["scanner_ua", "profile"]);   // 무게가 작은 근거: 단계 안에서 접어 둠
const HIT_STEPS = [20, 100, 200];                       // 펼쳤을 때 요청 줄 수, "더 보기"로 늘림
const FIELD_NAME: Record<string, string> = {
  path: "경로", path_decoded: "풀어 쓴 경로", query: "쿼리", query_decoded: "풀어 쓴 쿼리", user_agent: "UA", ip: "IP",
  method: "메서드", used_bait_token: "디코이 토큰 사용", decoy: "디코이", token_unsigned: "서명 없는 토큰",
  bait_reuse_verified: "발급 기록과 일치", assess_client: "점검 도구 머리글",
};
// 점수 (docs/CONTRACTS.md 5절 "점수", worker/judge.py GRADE_POINTS·score_of와 같은 값): 근거 묶음(kind + title)마다 강도 점수 하나,
// 탐지 엔진이 2종 이상이면 +10, 최대 100. 같은 심각도 안에서 사건 순서를 정하는 데만 쓰고 판정(행위자·단계)에는 쓰지 않음
const GRADE_POINTS = { strong: 50, medium: 20, weak: 5 } as const;
const ENGINE_BONUS = 10, SCORE_MAX = 100;
const ptsOf = (evs: EvidenceStep[]) => evs.reduce((a, e) => a + GRADE_POINTS[e.grade], 0);
// 근거 목록의 열 이름 (넓을 때만 보임. 좁으면 줄이 세로로 접혀 값만 보임)
function EvHead() {
  return (
    <div className="ev-head" aria-hidden="true">
      <span /><span>시각</span><span /><span>근거 · 신호</span><span>경로 · 걸린 값</span><span className="r">횟수 · 마지막</span><span className="r">점수</span>
    </div>
  );
}
const CLIENT_SHOWN = 40;   // 근거 줄에 붙이는 점검 도구 머리글 값 길이 (전체는 펼침의 "걸린 값")
const clientOf = (m: Matched | null | undefined) => (m?.field === "assess_client" ? valueText(m.value) : null);

const ms = (iso: string) => new Date(iso).getTime();
const reqOf = (h: Hit) => `${h.path ?? (h.matched ? `${h.matched.field} = ${valueText(h.matched.value)}` : "-")}${h.query ? `?${h.query}` : ""}`;
const keyOf = (e: { kind: string; title: string }) => `${e.kind}\u0000${e.title}`;

// 걸린 시간: "29초", "4분 23초", "40분", "1시간 5분", "2일 3시간"
export function dur(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}초`;
  const m = Math.floor(s / 60), r = s % 60;
  if (m < 60) return r && m < 10 ? `${m}분 ${r}초` : `${m}분`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 ? `${h}시간 ${m % 60}분` : `${h}시간`;
  return h % 24 ? `${Math.floor(h / 24)}일 ${h % 24}시간` : `${Math.floor(h / 24)}일`;
}

// R-094 근거(matched.field = bait_reuse_verified)의 발급 후 걸린 시간. 없거나 다른 근거면 null
const FAST_REUSE_S = 10;   // 이 시간 이하면 강조: 사람이 읽고 옮겨 적기 어려운 속도
function reuseOf(m: Matched | null | undefined): { sec: number; req: string | null } | null {
  if (m?.field !== "bait_reuse_verified" || typeof m.elapsed_seconds !== "number") return null;
  return { sec: m.elapsed_seconds, req: typeof m.issued_request_id === "string" ? m.issued_request_id : null };
}
// "1.8초", "42초", 1분 넘으면 dur()과 같게
const secText = (s: number) => (s < 60 ? `${Math.round(Math.max(0, s) * 10) / 10}초` : dur(s));
function Elapsed({ sec }: { sec: number }) {
  const t = `발급 후 ${secText(sec)}`;
  return sec <= FAST_REUSE_S ? <mark className="hit">{t}</mark> : <span>{t}</span>;
}

// 상황판 스토리라인과 같은 점 모양
function dotOf(e: EvidenceStep): string {
  if (e.linked_ip) return "link";
  if (e.kind === "decoy" || e.kind === "decoy_verified" || e.kind === "tool_fingerprint") return "decoy";
  if (e.kind === "web_attack" || e.kind === "success_suspected") return "attack";
  return "plain";
}

interface Chapter { v: VerdictStep | null; evs: EvidenceStep[] }

// 근거 묶음은 처음 걸린 시각이 속한 단계에 놓음. 첫 판정보다 먼저 걸린 것은 첫 단계에
function chaptersOf(steps: Storyline["steps"]): Chapter[] {
  const vds = steps.filter((s): s is VerdictStep => s.type === "verdict");
  const evs = steps.filter((s): s is EvidenceStep => s.type === "evidence");
  if (!vds.length) return [{ v: null, evs }];
  const out: Chapter[] = vds.map((v) => ({ v, evs: [] }));
  for (const e of evs) {
    let k = 0;
    vds.forEach((v, i) => { if (ms(e.time) >= ms(v.time)) k = i; });
    out[k].evs.push(e);
  }
  return out;
}

type HitState = { limit: number; data: Hits | null; error: string };

export function IncidentStory({ id, story, closed, lastSeen, score }: { id: number; story: Storyline; closed: boolean; lastSeen: string; score: number }) {
  const [open, setOpen] = useState<Record<string, HitState>>({});
  const chapters = chaptersOf(story.steps);
  const groups = story.steps.filter((s): s is EvidenceStep => s.type === "evidence");
  const verdictCount = chapters.filter((c) => c.v).length;
  const start = chapters[0].v?.time ?? groups[0]?.time ?? lastSeen;
  const base = ptsOf(groups), engines = new Set(groups.flatMap((e) => e.detectors ?? [e.detector])).size;
  const bonus = engines >= 2 ? ENGINE_BONUS : 0, total = Math.min(SCORE_MAX, base + bonus);

  const load = (e: EvidenceStep, limit: number) => {
    const k = keyOf(e);
    setOpen((o) => ({ ...o, [k]: { limit, data: o[k]?.data ?? null, error: "" } }));
    getHits(id, e.kind, e.title, limit)
      .then((data) => setOpen((o) => (o[k] ? { ...o, [k]: { limit, data, error: "" } } : o)))
      .catch((err) => setOpen((o) => (o[k] ? { ...o, [k]: { ...o[k], error: String(err.message ?? err) } } : o)));
  };
  const toggle = (e: EvidenceStep) => {
    const k = keyOf(e);
    if (open[k]) setOpen((o) => { const n = { ...o }; delete n[k]; return n; });
    else load(e, HIT_STEPS[0]);
  };
  const row = (e: EvidenceStep, trigger: boolean) => (
    <EvRow key={keyOf(e)} e={e} trigger={trigger} state={open[keyOf(e)]} onToggle={() => toggle(e)}
           onMore={(limit) => load(e, limit)} />
  );
  const goTo = (i: number) => {
    const h = document.getElementById(`chap-${i}`);
    h?.scrollIntoView({ behavior: "smooth", block: "start" });
    h?.focus({ preventScroll: true });
  };

  return (
    <section className="card story" aria-labelledby="story-title">
      <header>
        <h2 id="story-title">사건 스토리라인</h2>
        <span className="muted">근거 {groups.length}종 · 판정 변화 {verdictCount}번 · 판정 단계별</span>
      </header>
      {groups.length === 0 && verdictCount === 0 ? <p className="empty">아직 근거가 없습니다.</p> : (
        <>
          {groups.length > 0 && (
            <p className="score-line">
              <span>점수 <b>{total}</b> = 근거 {base}{bonus ? ` + 탐지 엔진 ${engines}종 ${bonus}` : ""}{base + bonus > SCORE_MAX ? ` (최대 ${SCORE_MAX})` : ""}</span>
              <span className="muted">근거마다 강 50 · 중 20 · 약 5점 · 같은 심각도 안에서 순서를 정하는 데만 쓰고 판정에는 쓰지 않음{total !== score ? ` · 위 요약의 점수(${score})는 마지막 판정 때 계산한 값` : ""}</span>
            </p>
          )}
          {verdictCount > 0 && (
            <ol className="stages" style={{ ["--n" as string]: Math.min(verdictCount, 4) }} aria-label="판정 변화 요약. 누르면 그 단계로 이동">
              {chapters.map(({ v }, i) => v && (
                <li key={i} className={`c-${v.severity}${i === chapters.length - 1 ? " now" : ""}`}>
                  <button type="button" onClick={() => goTo(i)}>
                    <span className="no" aria-hidden="true">{i + 1}</span>
                    <b>{ACTOR_NAME[v.actor]} · {STAGE_NAME[v.stage]}</b>
                    <span className="when">
                      {SEVERITY_NAME[v.severity]} · <span className="mono">{clock(v.time, true)}</span> · {i === 0 ? "사건 시작" : `${dur((ms(v.time) - ms(start)) / 1000)} 뒤`}
                      {i === chapters.length - 1 && !closed ? " · 지금 단계" : ""}
                    </span>
                  </button>
                </li>
              ))}
            </ol>
          )}
          {chapters.map((c, i) => {
            const last = i === chapters.length - 1;
            const endIso = last ? lastSeen : chapters[i + 1].v!.time;
            const main = c.evs.filter((e) => !REF_KINDS.has(e.kind)), refs = c.evs.filter((e) => REF_KINDS.has(e.kind));
            const tr = c.v?.trigger;
            const isTrigger = (e: EvidenceStep) => !!tr && tr.kind === e.kind && tr.title === e.title;
            const trElsewhere = tr && !c.evs.some(isTrigger);
            return (
              <section key={i} className={`chap${c.v ? ` c-${c.v.severity}` : ""}`} aria-labelledby={`chap-${i}`}>
                <header>
                  {c.v ? <>
                    <span className="no" aria-hidden="true">{i + 1}</span>
                    <h3 id={`chap-${i}`} tabIndex={-1}>{ACTOR_NAME[c.v.actor]} · {euro(STAGE_NAME[c.v.stage])} 판정</h3>
                    <SevChip sev={c.v.severity} />
                  </> : <h3 id={`chap-${i}`} tabIndex={-1}>판정 기록 없음</h3>}
                  <span className="when">
                    <span><span className="mono">{clock(c.v?.time ?? start, true)} ~ {clock(endIso, true)}</span>{last ? (closed ? " 닫힘" : " 마지막 활동") : ""}</span>
                    <span>{dur((ms(endIso) - ms(c.v?.time ?? start)) / 1000)}{last && !closed ? "째 · 진행 중" : " 동안"} · 새 근거 {c.evs.length}종{c.evs.length ? ` · +${ptsOf(c.evs)}점` : ""}</span>
                    {c.v?.alerted_at && <span><Icon name="bell" size={14} />알림 보냄 {clock(c.v.alerted_at, true)}</span>}
                  </span>
                </header>
                {c.v?.prev_actor && c.v.prev_stage && <p className="from">{ACTOR_NAME[c.v.prev_actor]} · {STAGE_NAME[c.v.prev_stage]}에서 바뀜</p>}
                {c.v?.reason && <p className="why">{c.v.reason}</p>}
                {trElsewhere && <p className="from">판정을 바꾼 근거: <b>{tr!.title}</b> (앞 단계에서 처음 걸림)</p>}
                {main.length > 0 && <><EvHead /><ol className="flow">{main.map((e) => row(e, isTrigger(e)))}</ol></>}
                {refs.length > 0 && (
                  <details className="refs" open={refs.some((e) => open[keyOf(e)] || isTrigger(e)) || undefined}>
                    <summary><Icon name="chevronRight" size={16} /><b>참고 신호 {refs.length}종</b>
                      <span>{refs.map((e) => `${e.title} ${ko(e.count)}회`).join(" · ")}</span></summary>
                    {main.length === 0 && <EvHead />}
                    <ol className="flow">{refs.map((e) => row(e, isTrigger(e)))}</ol>
                  </details>
                )}
              </section>
            );
          })}
          <EvidenceTable groups={groups} />
        </>
      )}
    </section>
  );
}

function EvRow({ e, trigger, state, onToggle, onMore }: {
  e: EvidenceStep; trigger: boolean; state: HitState | undefined; onToggle: () => void; onMore: (limit: number) => void;
}) {
  const panel = `ev-${e.kind}-${e.title}`.replace(/[^\w가-힣-]/g, "_");
  const path = e.detail?.field === "path" ? valueText(e.detail.value) : null;
  const m = e.matched, reuse = reuseOf(m), client = clientOf(m);
  const showMatched = m && !(m.field === "path" && valueText(m.value) === path);
  const next = state ? HIT_STEPS.find((n) => n > state.limit) : undefined;
  return (
    <li className={`ev ${dotOf(e)}${REF_KINDS.has(e.kind) ? " ref" : ""}${state ? " open" : ""}`}>
      <button type="button" className="ev__row" aria-expanded={!!state} aria-controls={panel} onClick={onToggle}>
        <Icon name="chevronRight" size={16} />
        <time dateTime={e.time}>{clock(e.time, true)}</time>
        <i className="dot" aria-hidden="true" />
        <span className="t"><b>{e.title}</b>
          {e.signal && <span className={`sig${e.signal.startsWith("AI") ? " is-ai" : ""}`}>{e.signal}</span>}
          {trigger && <span className="trig">판정을 바꿈</span>}
          {reuse && <span className="el"><Elapsed sec={reuse.sec} /></span>}
          {client && <span className="el client" title="보낸 쪽이 적은 값 · 확인 안 됨">{client.length > CLIENT_SHOWN ? `${client.slice(0, CLIENT_SHOWN)}…` : client}</span>}
        </span>
        <code className="p">{path ?? (e.detail ? `${e.detail.field} = ${valueText(e.detail.value)}` : "-")}</code>
        <span className="n"><b>{ko(e.count)}회</b>{e.count > 1 && <span className="muted"> · 마지막 {clock(e.last_time, true)}</span>}</span>
        <span className={`pts g-${e.grade}`} title={`강도 ${GRADE_NAME[e.grade]} · 점수 ${GRADE_POINTS[e.grade]}점`}>+{GRADE_POINTS[e.grade]}점</span>
      </button>
      {state && (
        <div className="ev__more" id={panel}>
          <dl className="kv">
            {path && <><dt>경로</dt><dd><code>{path}</code></dd></>}
            {showMatched && <><dt>걸린 값</dt><dd><span className="muted">{FIELD_NAME[m!.field] ?? m!.field} = </span><code>{valueText(m!.value)}</code>
              {reuse && <><span className="muted"> · 발급 요청 </span><code>{reuse.req ?? "-"}</code><span className="muted"> · </span><Elapsed sec={reuse.sec} />
                {e.count > 1 && <span className="muted"> (처음 걸린 요청 기준)</span>}</>}
              {client && <span className="muted"> · 보낸 쪽이 적은 값 · 확인 안 됨{e.count > 1 ? " (처음 걸린 요청 기준)" : ""}</span>}</dd></>}
            {e.linked_ip && <><dt>연결된 IP</dt><dd><code>{e.linked_ip}</code> <span className="muted">이 디코이 토큰을 처음 받아 간 IP</span></dd></>}
            <dt>걸린 시각</dt><dd>{e.count > 1 ? `${clock(e.time, true)} ~ ${clock(e.last_time, true)} · ${ko(e.count)}회` : `${clock(e.time, true)} · 1회`}</dd>
            <dt>탐지</dt><dd>{(e.detectors ?? [e.detector]).map((d) => DETECTOR_NAME[d] ?? d).join(", ")} · 강도 {GRADE_NAME[e.grade]}
              {e.rule_ids?.length ? <> · <code>{e.rule_ids.join(", ")}</code></> : null}</dd>
          </dl>
          <div className="hits">
            {state.error ? <p className="err">요청 줄을 불러오지 못했습니다: {state.error}</p>
              : !state.data ? <p className="muted">요청 줄을 불러오는 중…</p> : (
              <>
                <div className="table-wrap">
                  <table>
                    <caption>걸린 요청 {state.data.total > state.data.items.length ? `처음 ${state.data.items.length}줄 (전체 ${ko(state.data.total)}줄)` : `${state.data.items.length}줄`}</caption>
                    <thead><tr><th scope="col">시각</th><th scope="col">메서드</th><th scope="col">요청</th><th scope="col">응답</th></tr></thead>
                    <tbody>
                      {state.data.items.map((h) => {
                        const parts = partsOf([h.matched]);
                        return (
                          <tr key={h.id}>
                            <td>{clock(h.time, true)}</td>
                            <td><Mark on={parts.has("method")}>{h.method ?? "-"}</Mark></td>
                            <td className="req"><span title={reqOf(h)}>{h.path != null ? <Req path={h.path} query={h.query} parts={parts} /> : reqOf(h)}</span></td>
                            <td className={h.status && h.status >= 400 ? "bad" : undefined}><Mark on={parts.has("status")}>{h.status ?? "-"}</Mark></td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {next && state.data.total > state.data.items.length && (
                  <button type="button" className="ghost" onClick={() => onMore(next)}>{ko(Math.min(next, state.data.total))}줄까지 보기</button>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </li>
  );
}

function EvidenceTable({ groups }: { groups: EvidenceStep[] }) {
  const rank = { strong: 3, medium: 2, weak: 1 };
  const rows = [...groups].sort((a, b) => rank[b.grade] - rank[a.grade] || b.count - a.count);
  return (
    <details className="as-table">
      <summary>근거 표로 보기<span className="muted">룰 이름 · 탐지 방식 · 강도 · 점수</span></summary>
      <div className="table-wrap">
        <table>
          <thead><tr><th scope="col">강도</th><th scope="col">점수</th><th scope="col">근거</th><th scope="col">신호</th><th scope="col">탐지 · 룰</th><th scope="col">횟수</th><th scope="col">처음 ~ 마지막</th></tr></thead>
          <tbody>
            {rows.map((e) => (
              <tr key={keyOf(e)}>
                <td><span className={`grade g-${e.grade}`}>{GRADE_NAME[e.grade]}</span></td>
                <td>+{GRADE_POINTS[e.grade]}</td>
                <td>{e.title}</td>
                <td>{e.signal ?? "-"}</td>
                <td>{(e.detectors ?? [e.detector]).map((d) => DETECTOR_NAME[d] ?? d).join(", ")}{e.rule_ids?.length ? <> · <code>{e.rule_ids.join(", ")}</code></> : null}</td>
                <td>{ko(e.count)}</td>
                <td className="mono">{clock(e.time, true)}{e.count > 1 ? ` ~ ${clock(e.last_time, true)}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}
