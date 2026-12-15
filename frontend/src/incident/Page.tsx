// 사건 페이지 (docs/DASHBOARD.md 5절): 요약 · 대응 상태 · 판정 단계별 스토리라인 · 대상 · 원본 요청 로그
// 열린 사건은 5초마다 갱신. 펼친 줄과 쓰던 메모는 갱신해도 그대로. 모든 로그 값은 텍스트로만 출력
import { useCallback, useEffect, useRef, useState } from "react";
import { getDecoyPaths, getIncident, getPipeline, getStoryline, updateIncident } from "../api";
import { Icon } from "../icons";
import { ACTOR_NAME, fmtTime, STAGE_NAME, STATUS_NAME, STATUSES, splitTargets } from "../labels";
import { lastListHash } from "../listQuery";
import { AiTag, ago, clock, isAi, ko, SevChip } from "../dashboard/parts";
import type { EvidenceStep, Storyline } from "../dashboard/types";
import type { AssessClient, DecoyPath, Detection, IncidentDetail, Status, TokenLink } from "../types";
import { IsolatedBadge } from "../ui";
import { Mark, partsOf, Req } from "./highlight";
import { baitMarks, RuleName, useRules, useTipFollow } from "./rules";
import { dur, IncidentStory } from "./Story";
import "./incident.css";

const REFRESH_MS = 5000;
const TARGETS_SHOWN = 16;
const DECOY_PAGE = 500;   // 미끼 경로 "더 보기"를 한 번 누를 때 받는 수

export default function IncidentPage({ id }: { id: number }) {
  const [data, setData] = useState<IncidentDetail | null>(null);
  const [story, setStory] = useState<Storyline | null>(null);
  const [now, setNow] = useState(() => new Date().toISOString());
  const [error, setError] = useState("");
  const [missing, setMissing] = useState(false);
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState("");
  const noteReady = useRef(false);   // 메모는 처음 불러올 때와 저장한 뒤에만 서버 값으로 채움 (쓰는 중에 갱신이 덮지 않게)

  const load = useCallback(() => Promise.all([getIncident(id), getStoryline(id, true), getPipeline().catch(() => null)])
    .then(([d, s, p]) => {
      setData(d); setStory(s); setError(""); setNow(p?.now ?? new Date().toISOString());
      if (!noteReady.current) { setNote(d.incident.note ?? ""); noteReady.current = true; }
      return d;
    })
    .catch((e) => {
      const msg = String(e.message ?? e);
      if (msg.includes("찾을 수 없습니다")) setMissing(true);
      setError(msg);
      return null;
    }), [id]);

  const closed = data?.incident.closed ?? false, loaded = data !== null;
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!loaded || closed || missing) return;
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load, loaded, closed, missing]);

  const save = (status: Status) => {
    setSaving(true); setSaved("");
    updateIncident(id, status, note)
      .then(() => { noteReady.current = false; return load(); })
      .then(() => setSaved(`저장함: ${STATUS_NAME[status]} · ${clock(new Date().toISOString(), true)}`))
      .catch((e) => setError(String(e.message ?? e)))
      .finally(() => setSaving(false));
  };

  const head = (
    <div className="page-head">
      <a className="back" href={lastListHash()}><Icon name="chevronLeft" size={16} />사건 목록</a>
      <h1>사건 #{id}</h1>
      <span className="spacer" />
      {data && (
        <span className={`live${closed ? " paused" : error ? " stale" : ""}`}>
          <i aria-hidden="true" />{closed ? "닫힌 사건 · 갱신 안 함" : error ? "연결 끊김 · 다시 시도 중" : "실시간 · 5초마다 갱신"}
        </span>
      )}
    </div>
  );

  if (!data || !story) {
    return (
      <div className="dash inc">
        {head}
        {missing ? <p className="banner"><Icon name="alert" size={18} />사건 #{id}을(를) 찾을 수 없습니다.</p>
          : error ? <p className="banner"><Icon name="alert" size={18} />불러오지 못했습니다: {error}</p>
          : <div className="skeleton" aria-label="불러오는 중" />}
      </div>
    );
  }

  const inc = data.incident;
  const groups = story.steps.filter((s): s is EvidenceStep => s.type === "evidence");
  const hits = groups.reduce((a, g) => a + g.count, 0);
  const span = (new Date(inc.last_seen).getTime() - new Date(inc.first_seen).getTime()) / 1000;

  return (
    <div className="dash inc">
      {head}
      {error && <p className="banner" role="status"><Icon name="alert" size={18} />{error}</p>}
      <div className="cols">
        <section className="sum" aria-labelledby="sum-title">
          <div className="sum__head">
            <SevChip sev={inc.severity} />
            <h2 id="sum-title">{isAi(inc.actor) && <AiTag />}{ACTOR_NAME[inc.actor]} · {STAGE_NAME[inc.stage]}</h2>
            {inc.isolated && <IsolatedBadge n={inc.shadow_hits} total={inc.hits} />}
            <span className={`status st-${inc.status}`}>{STATUS_NAME[inc.status]}</span>
            {inc.closed && <span className="status">닫힘 {fmtTime(inc.closed_at)}</span>}
          </div>
          <div className="facts">
            <span>IP<span className="mono">{inc.ip}</span></span>
            {inc.linked_ips.length > 0 && <span>연결된 IP<span className="mono">{inc.linked_ips.join(", ")}</span></span>}
            <span>근거<b>{ko(hits)}건 · {groups.length}종</b></span>
            <span>시작<b>{fmtTime(inc.first_seen)}</b></span>
            <span>마지막 활동<b>{ago(inc.last_seen, now)}</b></span>
            <span>진행 시간<b>{dur(span)}</b></span>
            <span>점수<b>{inc.score}</b></span>
          </div>
          <p className="reason"><b>판정 이유</b>{inc.reason ?? "-"}</p>
          <TokenLinks links={data.token_links ?? []} />
          <AssessClients items={data.assess_clients ?? []} />
        </section>

        <section className="card state" aria-labelledby="state-title">
          <header><h2 id="state-title">대응 상태</h2><span className="muted">단추를 누르면 메모와 함께 저장</span></header>
          <div className="state__body">
            <div className="seg" role="group" aria-label="상태 고르기">
              {STATUSES.map((s) => (
                <button key={s} type="button" aria-pressed={s === inc.status} disabled={saving} onClick={() => save(s)}>{STATUS_NAME[s]}</button>
              ))}
            </div>
            <label htmlFor="inc-note">메모</label>
            <textarea id="inc-note" rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="조사하면서 알게 된 것 (선택)" />
            <p className="hint" aria-live="polite">{saving ? "저장하는 중…" : saved}</p>
          </div>
        </section>
      </div>

      <IncidentStory id={id} story={story} closed={inc.closed} lastSeen={inc.last_seen} score={inc.score} />
      <Targets id={id} targets={inc.targets} decoyPaths={inc.decoy_paths} decoyCount={inc.decoy_path_count} />
      <Logs data={data} />
    </div>
  );
}

// 미끼 토큰으로 이어진 다른 사건 (docs/DASHBOARD.md 5절 요약, CONTRACTS.md 5절). 보여 주기만: 같은 행위자라고 단정하지 않음
function TokenLinks({ links }: { links: TokenLink[] }) {
  if (links.length === 0) return null;
  return (
    <div className="token-links">
      <b>토큰으로 이어진 사건</b>
      <ul>
        {links.map((t) => (
          <li key={`${t.direction}-${t.detection_id}`}>
            <span className="dir">{t.direction === "received_from" ? "토큰을 받아 간 곳" : "토큰을 다시 쓴 곳"}</span>
            <span className="mono">{t.other_ip}</span>
            {t.incident
              ? <a href={`#/incidents/${t.incident.id}`}>사건 #{t.incident.id} · {ACTOR_NAME[t.incident.actor]} · {STAGE_NAME[t.incident.stage]}{t.incident.closed ? " (닫힘)" : ""}</a>
              : <span className="muted">사건 없음</span>}
            <span className="muted" title={`발급 ${fmtTime(t.issued_at)} · ${t.issue_path ?? "-"}${t.bait_id ? ` (${t.bait_id})` : ""} → 재사용 ${fmtTime(t.used_at)}`}>
              {t.issue_path ?? "-"}에서 발급{t.elapsed_seconds != null ? ` → ${dur(t.elapsed_seconds)} 뒤 재사용` : ""}
            </span>
          </li>
        ))}
      </ul>
      <p className="muted">다른 IP가 같은 디코이 토큰을 받고 썼다는 연결입니다. 사건을 합치지 않고 판정에도 쓰지 않습니다 (토큰은 공유·유출될 수 있음).</p>
    </div>
  );
}

// 미끼 경로: 처음에는 targets 안의 것만. 사건이 두드린 미끼 주소가 더 있으면(decoyCount) "더 보기"로 API에서 전부 받음.
// 근거는 10분에 1건만 남겨도 미끼 주소는 탐지가 장부(decoy_hits)에 전부 남김 (docs/DASHBOARD.md 3절)
function Targets({ id, targets, decoyPaths, decoyCount }: {
  id: number; targets: IncidentDetail["incident"]["targets"]; decoyPaths?: string[]; decoyCount?: number;
}) {
  const [all, setAll] = useState(false);
  const [more, setMore] = useState<DecoyPath[] | null>(null);   // "더 보기"로 받은 미끼 주소 (경로마다 두드린 횟수)
  const [moreTotal, setMoreTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [moreError, setMoreError] = useState("");
  const { attacked, decoy } = splitTargets(targets, decoyPaths);
  const shown = all ? attacked : attacked.slice(0, TARGETS_SHOWN);
  const capped = targets.length >= 50;   // 판정은 대상을 50곳까지만 기록 (worker/judge.py MAX_TARGETS)
  const decoyTotal = Math.max(decoyCount ?? 0, decoy.length, moreTotal);
  const loadMore = (offset: number) => {
    setLoading(true);
    getDecoyPaths(id, DECOY_PAGE, offset)
      .then((r) => { setMore((prev) => (offset ? [...(prev ?? []), ...r.items] : r.items)); setMoreTotal(r.total); setMoreError(""); })
      .catch((e) => setMoreError(String(e.message ?? e)))
      .finally(() => setLoading(false));
  };
  const rest = more ? moreTotal - more.length : decoyTotal - decoy.length;
  return (
    <section className="card" aria-labelledby="targets-title">
      <header><h2 id="targets-title">대상</h2>
        <span className="muted">공격받은 지점 {attacked.length}곳{capped ? " (50곳까지만 기록)" : ""}{decoyTotal ? ` · 디코이 경로 ${ko(decoyTotal)}곳` : ""}</span></header>
      <div className="targets">
        <div>
          <h3>공격받은 지점</h3>
          {attacked.length === 0 ? <p className="muted">없음</p> : (
            <ul className="chips">
              {shown.map((p) => <li key={p}><code>{p}</code></li>)}
              {attacked.length > TARGETS_SHOWN && (
                <li><button type="button" className="more-n" aria-expanded={all} onClick={() => setAll(!all)}>
                  {all ? "접기" : `+${attacked.length - TARGETS_SHOWN}곳 더 보기`}</button></li>
              )}
            </ul>
          )}
        </div>
        {decoyTotal > 0 && (
          <div>
            <h3>디코이 경로 <span>(일부러 놓아 둔 가짜 주소. 공격받은 지점이 아님{more ? " · 숫자는 두드린 횟수" : ""})</span></h3>
            <ul className="chips">
              {more
                ? more.map((d) => <li key={d.path} className="with-hits" title={`${fmtTime(d.first_seen)} ~ ${fmtTime(d.last_seen)}`}><code>{d.path}</code>{d.hits > 1 && <span className="hits">{ko(d.hits)}번</span>}</li>)
                : decoy.map((p) => <li key={p}><code>{p}</code></li>)}
              {rest > 0 && (
                <li><button type="button" className="more-n" disabled={loading} onClick={() => loadMore(more?.length ?? 0)}>
                  {loading ? "불러오는 중…" : `+${ko(rest)}곳 더 보기`}</button></li>
              )}
              {more && (
                <li><button type="button" className="more-n" onClick={() => { setMore(null); setMoreTotal(0); }}>접기</button></li>
              )}
            </ul>
            {moreError && <p className="muted" role="alert">디코이 경로를 불러오지 못했습니다: {moreError}</p>}
          </div>
        )}
      </div>
    </section>
  );
}

// 점검 도구 머리글 (R-099, docs/DASHBOARD.md 5절 요약): 미끼 응답의 안내를 따라 보낸 값. 보낸 쪽이 적은 글자라 확인 안 됨
function AssessClients({ items }: { items: AssessClient[] }) {
  if (items.length === 0) return null;
  return (
    <div className="token-links assess">
      <b>점검 도구 머리글</b>
      <ul>
        {items.map((c) => (
          <li key={c.value}>
            <code className="client-val">{c.value}</code>
            <span className="muted">{c.first_seen === c.last_seen ? fmtTime(c.first_seen) : `${fmtTime(c.first_seen)} ~ ${fmtTime(c.last_seen)}`}</span>
          </li>
        ))}
      </ul>
      <p className="muted">진단 디코이 응답의 "자동 점검 도구는 머리글을 보내 달라"는 안내를 따른 요청입니다. 값은 보낸 쪽이 적은 것이라 확인되지 않았습니다.</p>
    </div>
  );
}

// 로그 줄 id → 그 줄에 걸린 근거들 (이미 받은 detections에서 찾음. 못 찾으면 빈칸). 같은 제목은 한 번만
function evidenceByLog(data: IncidentDetail): Map<number, Detection[]> {
  const m = new Map<number, Detection[]>();
  for (const d of data.detections) {
    if (d.log_id == null) continue;
    const list = m.get(d.log_id) ?? [];
    if (!list.some((x) => x.title === d.title)) list.push(d);
    m.set(d.log_id, list);
  }
  return m;
}

// nginx 원본의 shadow 칸: 복제 서버가 처리한 요청이면 1
const isShadow = (raw: unknown) => {
  const v = (raw as { shadow?: unknown } | null)?.shadow;
  return v === 1 || v === "1" || v === true;
};

function Logs({ data }: { data: IncidentDetail }) {
  const { logs } = data, total = data.logs_total ?? logs.length;
  const byLog = evidenceByLog(data);
  const rules = useRules();
  const ref = useRef<HTMLElement>(null);
  useTipFollow(ref);
  return (
    <section className="card" aria-labelledby="logs-title" ref={ref}>
      <header><h2 id="logs-title">원본 요청 로그</h2>
        <span className="muted">룰에 걸린 요청만 · 원본 {ko(total)}줄{total > logs.length ? ` 중 최근 ${ko(logs.length)}줄` : ""} · 최근 순 · <mark className="hit">강조</mark>는 룰에 걸린 칸</span>
        <span className="muted logs-note">여러 요청을 모아 판단하는 룰은 기준을 넘긴 마지막 요청만 보여 줍니다.</span></header>
      {logs.length === 0 ? <p className="empty">근거가 가리키는 로그 줄이 없습니다.</p> : (
        <div className="logs table-wrap">
          <table>
            <thead><tr><th scope="col">시간</th><th scope="col">IP</th><th scope="col">요청</th><th scope="col">걸린 근거</th><th scope="col">응답</th><th scope="col">User-Agent</th></tr></thead>
            <tbody>
              {logs.map((l) => {
                const evs = byLog.get(l.id) ?? [], parts = partsOf(evs.map((d) => d.matched)), bait = baitMarks(l, evs, rules);
                return (
                <tr key={l.id}>
                  <td className="mono">{fmtTime(l.time, false)}</td>
                  <td className="mono">{l.ip ?? "-"}</td>
                  <td>
                    <code><Req method={l.method} path={l.path} query={l.query} parts={parts} /></code>
                    {bait.decoy && <span className="decoy-chip">디코이 접근</span>}
                    {bait.token && <span className="decoy-chip">디코이 토큰 사용</span>}
                    {bait.client && <span className="iso" title={`점검 도구 머리글: ${bait.client} (보낸 쪽이 적은 값 · 확인 안 됨)`}>점검 도구 머리글</span>}
                    {isShadow(l.raw) && <span className="iso" title="이 요청은 복제 서버가 처리함 (docs/CONTRACTS.md 3절 shadow)">복제 서버</span>}
                    <details><summary>원본 보기</summary><pre>{JSON.stringify(l.raw, null, 2)}</pre></details>
                  </td>
                  <td className="rules">
                    {evs.map((d, k) => (
                      <span key={d.title}>{k > 0 && ", "}<RuleName title={d.title} info={rules.get(d.rule_id)} tipId={`rule-tip-${l.id}-${k}`} /></span>
                    ))}
                  </td>
                  <td className={`mono${l.status && l.status >= 400 ? " bad" : ""}`}><Mark on={parts.has("status")}>{l.status ?? "-"}</Mark></td>
                  <td className="ua"><Mark on={parts.has("ua")}>{l.user_agent ?? "-"}</Mark></td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
