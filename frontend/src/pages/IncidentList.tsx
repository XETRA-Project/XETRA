// 사건 목록 (docs/DASHBOARD.md 5-2절): 검색 · 열린/닫힌 사건 · 필터(행위자·심각도·진행 단계·대응 상태) · 정렬
// 거르기와 정렬은 API가 하고(200건까지), 조건은 주소에 남김 (listQuery.ts)
import { useEffect, useMemo, useRef, useState } from "react";
import { listIncidents } from "../api";
import { Icon } from "../icons";
import { ACTOR_NAME, SEVERITY_NAME, STAGE_NAME, STATUS_NAME, idColumnWidth, relTime, splitTargets } from "../labels";
import {
  ACTORS, EMPTY_QUERY, FILTER_KEYS, OPEN_NAME, OPENS, SEVERITIES, SORT_NAME, SORTS, STAGES, STATUS_LIST,
  countConditions, listHash, readListHash, rememberListHash, type FilterKey, type ListQuery, type ListSort,
} from "../listQuery";
import type { Incident } from "../types";
import { DecoyChip, IsolatedBadge, SeverityBadge, StatusBadge } from "../ui";

const REFRESH_MS = 5000;
const TYPING_MS = 300;   // 검색 칸: 입력을 멈추고 이만큼 뒤에 부름

const GROUPS: Record<FilterKey, { label: string; options: readonly string[]; names: Record<string, string> }> = {
  actor: { label: "행위자", options: ACTORS, names: ACTOR_NAME },
  severity: { label: "심각도", options: SEVERITIES, names: SEVERITY_NAME },
  stage: { label: "진행 단계", options: STAGES, names: STAGE_NAME },
  status: { label: "대응 상태", options: STATUS_LIST, names: STATUS_NAME },
};

// 열 이름 (docs/DASHBOARD.md 5-2절). 넓은 화면은 목록 위 한 줄(스크롤해도 위에 붙음), 줄이 접히는 화면은 값 앞 작은 이름.
// 화면 낭독기는 줄마다 칸 이름을 숨은 글자로 읽음 (줄이 단추라 표 구조가 없음)
const COLS = {
  sev: "심각도", who: "사건 · 행위자 · 진행 단계", target: "대상 경로", ev: "핵심 근거", ip: "IP · 마지막 활동", st: "대응 상태",
} as const;
type Col = keyof typeof COLS;
const COL_KEYS = Object.keys(COLS) as Col[];
const Hidden = ({ c }: { c: Col }) => <span className="sr-only">{COLS[c]} </span>;
const Shown = ({ c }: { c: Col }) => <span className="cl">{COLS[c]} </span>;   // 접힌 화면에서만 보임

const isListHash = (h: string) => /^#\/incidents(\?|$)/.test(h);

export default function IncidentList({ onOpen }: { onOpen: (id: number) => void }) {
  const first = useMemo(() => readListHash(location.hash), []);
  const [query, setQuery] = useState<ListQuery>(first.query);
  const [panel, setPanel] = useState(first.panel);
  const [typedQ, setTypedQ] = useState(first.query.q);   // 부를 때 쓰는 검색어 (입력을 멈춘 뒤의 값)
  const [data, setData] = useState<{ items: Incident[]; total: number } | null>(null);
  const [error, setError] = useState("");
  const [now, setNow] = useState(Date.now());
  const seq = useRef(0);

  // 조건이 바뀌면 주소에 남김. 방문 기록은 쌓지 않음(뒤로 가기가 조건 하나하나를 거치지 않게)
  useEffect(() => {
    const h = listHash(query, panel);
    if (location.hash !== h) history.replaceState(null, "", `${location.pathname}${location.search}${h}`);
    rememberListHash(h);
  }, [query, panel]);

  // 왼쪽 메뉴의 Incidents 등으로 주소가 바뀌면 그 조건으로
  useEffect(() => {
    const f = () => {
      if (!isListHash(location.hash)) return;
      const r = readListHash(location.hash);
      setQuery(r.query); setTypedQ(r.query.q); setPanel(r.panel);
    };
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);

  useEffect(() => {
    const t = setTimeout(() => setTypedQ(query.q), TYPING_MS);
    return () => clearTimeout(t);
  }, [query.q]);

  const asked = useMemo(() => ({ ...query, q: typedQ }), [query, typedQ]);
  const askedKey = JSON.stringify(asked);
  useEffect(() => {
    let alive = true;
    const load = () => {
      const n = ++seq.current;
      listIncidents(asked)
        .then((d) => { if (alive && n === seq.current) { setData({ items: d.items, total: d.total }); setError(""); setNow(Date.now()); } })
        .catch((e) => { if (alive && n === seq.current) setError(String(e.message ?? e)); });   // 늦게 온 옛 응답은 버림
    };
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => { alive = false; clearInterval(t); };
  }, [askedKey]);   // asked 는 askedKey 와 같은 값

  const toggle = (k: FilterKey, v: string) => {
    const cur = query[k] as string[];
    setQuery({ ...query, [k]: cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v] });
  };
  const clearFilters = () => setQuery({ ...query, actor: [], severity: [], stage: [], status: [] });
  const clearAll = () => { setQuery({ ...EMPTY_QUERY, sort: query.sort }); setTypedQ(""); };

  const picked = FILTER_KEYS.flatMap((k) => (query[k] as string[]).map((v) => ({ k, v })));
  const conditions = countConditions(query);

  let head = "불러오는 중…";
  if (data) {
    head = conditions > 0 ? `조건에 맞는 사건 ${data.total}건 · 조건 ${conditions}개 적용` : `총 ${data.total}건`;
    if (data.total > data.items.length) head += ` · ${data.total}건 중 ${data.items.length}건만 보입니다`;
    head += " · 5초마다 새로고침";
  }
  if (error) head += data ? ` · 마지막 새로고침 실패: ${error}` : ` · 불러오기 실패: ${error}`;

  return (
    <>
      <div className="list-head">
        <h1>사건</h1>
        <span className="muted" role="status">{head}</span>
      </div>

      <section className="card list" aria-label="사건 목록" style={idColumnWidth(data?.items.map((i) => i.id) ?? [])}>
        <div className="fbar">
          <label className="fsearch">
            <Icon name="search" size={16} />
            <span className="sr-only">사건 찾기 (IP, 사건 번호, 경로)</span>
            <input type="search" value={query.q} maxLength={200} placeholder="IP · 사건 번호 · 경로로 찾기" onChange={(e) => setQuery({ ...query, q: e.target.value })} />
          </label>
          <div className="fseg" role="group" aria-label="열린 사건과 닫힌 사건">
            {OPENS.map((o) => <button key={o} type="button" aria-pressed={query.open === o} onClick={() => setQuery({ ...query, open: o })}>{OPEN_NAME[o]}</button>)}
          </div>
          <button type="button" className="fbtn" aria-expanded={panel} aria-controls="inc-filters" onClick={() => setPanel(!panel)}>
            <Icon name="filter" size={16} />필터
            {picked.length > 0 && <><span className="fcount" aria-hidden="true">{picked.length}</span><span className="sr-only">{picked.length}개 고름</span></>}
            <Icon name={panel ? "chevronUp" : "chevronDown"} size={14} />
          </button>
          <span className="fspacer" />
          <label className="fsort">
            <span>정렬</span>
            <select value={query.sort} onChange={(e) => setQuery({ ...query, sort: e.target.value as ListSort })}>
              {SORTS.map((s) => <option key={s} value={s}>{SORT_NAME[s]}</option>)}
            </select>
          </label>
        </div>

        {panel && (
          <div id="inc-filters" className="fpanel">
            {FILTER_KEYS.map((k) => (
              <div key={k} className="fgroup" role="group" aria-label={GROUPS[k].label}>
                <span className="flabel" aria-hidden="true">{GROUPS[k].label}</span>
                <div className="fchips">
                  {GROUPS[k].options.map((v) => {
                    const on = (query[k] as string[]).includes(v);
                    return (
                      <button key={v} type="button" className="fchip" aria-pressed={on} onClick={() => toggle(k, v)}>
                        {on && <Icon name="tick" size={14} />}{GROUPS[k].names[v]}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
            {picked.length > 0 && <button type="button" className="flink fclear" onClick={clearFilters}>필터 모두 지우기</button>}
          </div>
        )}

        {picked.length > 0 && !panel && (
          <div className="fapplied">
            <span className="muted">적용 중</span>
            {picked.map(({ k, v }) => (
              <button key={k + v} type="button" className="fchip on" onClick={() => toggle(k, v)} aria-label={`${GROUPS[k].label} ${GROUPS[k].names[v]} 조건 빼기`}>
                <span className="muted">{GROUPS[k].label}</span>{GROUPS[k].names[v]}<Icon name="x" size={13} />
              </button>
            ))}
            <button type="button" className="flink" onClick={clearFilters}>모두 지우기</button>
          </div>
        )}

        {data && data.items.length === 0 && (
          conditions > 0
            ? <p className="fempty">조건에 맞는 사건이 없습니다. <button type="button" className="flink" onClick={clearAll}>조건 모두 지우기</button></p>
            : <p className="fempty">아직 사건이 없습니다.</p>
        )}
        {data && data.items.length > 0 && (
          <div className="row-head" aria-hidden="true">{COL_KEYS.map((c) => <span key={c} className={`c-${c}`}>{COLS[c]}</span>)}</div>
        )}
        {data?.items.map((i) => <Row key={i.id} inc={i} now={now} onOpen={onOpen} />)}
      </section>
    </>
  );
}

// 한 줄: [심각도] #번호 행위자 · 진행 단계 | 대상 | 핵심 근거 1~2개 | IP · 상대 시간 (열 이름은 COLS)
function Row({ inc, now, onOpen }: { inc: Incident; now: number; onOpen: (id: number) => void }) {
  const { attacked, decoy } = splitTargets(inc.targets, inc.decoy_paths);
  const decoyCount = Math.max(inc.decoy_path_count ?? 0, decoy.length);   // targets 밖 미끼 주소까지 (docs/DASHBOARD.md 3절)
  const shown = attacked.slice(0, 2).join(", ");
  return (
    <button className={`row${inc.closed ? " closed" : ""}`} onClick={() => onOpen(inc.id)}>
      <span className="c-sev"><Hidden c="sev" /><SeverityBadge severity={inc.severity} /></span>
      <span className="c-who"><Hidden c="who" /><span className="num">#{inc.id}</span>{ACTOR_NAME[inc.actor]} · {STAGE_NAME[inc.stage]}{inc.isolated && <IsolatedBadge n={inc.shadow_hits} total={inc.hits} />}</span>
      <span className="c-target">
        <Shown c="target" />
        {shown || (decoyCount ? "" : "-")}
        {attacked.length > 2 && <span className="muted"> 외 {attacked.length - 2}</span>}
        {decoyCount > 0 && <DecoyChip count={decoyCount} />}
      </span>
      <span className="c-ev"><Shown c="ev" />{inc.top_evidence.join(", ") || "-"}</span>
      <span className="c-ip">
        <Hidden c="ip" />
        {inc.ip}
        {inc.linked_ips.length > 0 && <span className="muted"> +{inc.linked_ips.join(", ")}</span>}
        <span className="muted"> · {relTime(inc.last_seen, now)}</span>
      </span>
      <span className="c-st">
        <Hidden c="st" />
        <StatusBadge status={inc.status} />
        {inc.closed && <span className="chip">닫힘</span>}
      </span>
    </button>
  );
}
