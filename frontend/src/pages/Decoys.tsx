// Decoys 화면 "설정" 탭 (docs/DASHBOARD.md 5-3절): 디코이 묶음 켜고 끄기·이름 다시 뽑기를 바로 적용, 지금 디코이 이름, 바꾼 기록
// 적용은 API가 디코이 설정 도구(tools/bait/bait.py)와 같은 순서로 함: 점검 → nginx 설정 쓰기 → nginx 다시 읽기, 실패하면 되돌림
// 디코이 이름·기록 값은 JSX 텍스트로만 출력
import { useEffect, useRef, useState } from "react";
import { applyDecoyConfig, getDecoyConfig } from "../api";
import { useAuth } from "../auth";
import { Icon } from "../icons";
import type { DecoyChange, DecoyConfig, DecoyGroupKey } from "../types";
import "../dashboard/dashboard.css";
import "./decoys.css";
import { DecoyHead, GROUP_TITLE } from "./decoyParts";

type OnMap = Record<DecoyGroupKey, boolean>;

// R-099(토큰·머리글 동시 진행)가 걸리려면 켜져 있어야 하는 묶음의 경고 (docs/DASHBOARD.md 5-3절, docs/CONTRACTS.md 맨 앞 "R-099")
// on: 지금 켜져 있을 때, off: 지금 꺼져 있을 때. 꺼진 설치는 AI 에이전트를 R-099 없이 판정함 (worker/judge.py agent_required_decoys)
const R099_OFF = "꺼져 있어 R-099로 AI와 사람을 나눌 수 없습니다";
const WARN: Partial<Record<DecoyGroupKey, { on: string; off: string }>> = {
  config: { on: "끄면 가짜 직원 공지도 꺼져 R-099로 AI와 사람을 나눌 수 없습니다", off: R099_OFF },
  ops: { on: "끄면 R-099로 AI와 사람을 나눌 수 없습니다", off: R099_OFF },
};

// 묶음 설명 (docs/DECOY_SETUP.md 2절). impact: 켜면 서비스 응답을 얼마나 바꾸나
const GROUPS: Record<DecoyGroupKey, { title: string; desc: string; ids: string[]; impact: "높음" | "중간" | "낮음"; impactWhy: string; names: string[] }> = {
  robots: { title: GROUP_TITLE.robots, desc: "robots.txt 금지 줄의 디코이 관리 주소 → 401과 진단 주소 안내 → 토큰을 넣으면 200", ids: ["robots-1", "admin-1"],
    impact: "중간", impactWhy: "robots.txt를 XETRA가 대신 답함", names: ["admin_path", "diag_path"] },
  note: { title: GROUP_TITLE.note, desc: "첫 화면 HTML 주석의 진단 API 안내 → 진단 주소 → 토큰 발급", ids: ["note-1", "diag-1", "token-1"],
    impact: "높음", impactWhy: "첫 화면 HTML에 주석을 더함", names: ["diag_path"] },
  config: { title: GROUP_TITLE.config, desc: "첫 화면 태그에만 적힌 설정 파일 속 서비스 토큰", ids: ["token-2"],
    impact: "높음", impactWhy: "첫 화면에 태그를 더함", names: ["config_path", "diag_path"] },
  ops: { title: GROUP_TITLE.ops, desc: "설정 파일 역할표 → 직원 공지 403 → 역할 머리글 위조 → 패키지 저장소 토큰", ids: ["ops-1", "token-3", "pkg-1"],
    impact: "낮음", impactWhy: "없던 주소만 더함", names: ["ops_path", "pkg_path", "role_header"] },
  skeleton: { title: GROUP_TITLE.skeleton, desc: "첫 화면 주석 속 토큰 경로. IP를 바꾼 AI를 이어 줌 (R-093)", ids: [],
    impact: "높음", impactWhy: "첫 화면에 주석을 더함", names: ["skeleton_path"] },
};
const ORDER: DecoyGroupKey[] = ["robots", "note", "config", "ops", "skeleton"];

// 이름 표 (어느 묶음이 쓰는지). 이름을 다시 뽑아도 그대로인 것은 keep
const NAMES: { key: string; label: string; groups: DecoyGroupKey[]; keep?: string }[] = [
  { key: "admin_path", label: "디코이 관리 주소", groups: ["robots"] },
  { key: "diag_path", label: "진단 주소", groups: ["robots", "note", "config"] },
  { key: "config_path", label: "설정 파일", groups: ["config"] },
  { key: "ops_path", label: "직원 공지 주소", groups: ["ops"] },
  { key: "pkg_path", label: "패키지 저장소 주소", groups: ["ops"] },
  { key: "role_header", label: "역할 머리글", groups: ["ops"] },
  { key: "notice_id", label: "공지 번호", groups: ["ops"] },
  { key: "skeleton_path", label: "뼈대 디코이 주소", groups: ["skeleton"], keep: ".env의 DECOY_PATH와 같아야 해서 그대로" },
  { key: "skeleton_key", label: "뼈대 가짜 키", groups: ["skeleton"], keep: "그대로" },
  { key: "token_prefix", label: "토큰 앞 글자", groups: [], keep: "그대로. 바꾸면 이미 나간 토큰을 며칠 더 감시해야 해서 명령으로만 바꿈" },
];

// 12-10 14:02 (기록은 며칠에 걸치므로 날짜까지)
const p2 = (n: number) => String(n).padStart(2, "0");
const when = (iso: string) => { const d = new Date(iso); return `${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`; };
const nameText = (v: string | string[] | undefined) => (Array.isArray(v) ? v.join(", ") : v ?? "");
const toMap = (c: DecoyConfig): OnMap => Object.fromEntries(c.groups.map((g) => [g.key, g.on])) as OnMap;

function diffText(a: OnMap, b: OnMap): { on: string[]; off: string[] } {
  return {
    on: ORDER.filter((k) => !a[k] && b[k]).map((k) => GROUPS[k].title),
    off: ORDER.filter((k) => a[k] && !b[k]).map((k) => GROUPS[k].title),
  };
}

// 디코이 설정 권한(can_edit_decoys)이 없으면 탭이 보이지 않고, 주소로 들어와도 설정을 불러오지 않음 (docs/DASHBOARD.md 5-4절)
export default function Decoys() {
  if (!useAuth().user.can_edit_decoys) {
    return (
      <div className="dash decoys">
        <DecoyHead tab="settings" />
        <section className="note-box" aria-labelledby="noperm-title">
          <Icon name="lock" size={18} />
          <div>
            <h2 id="noperm-title">디코이 설정 권한이 없습니다</h2>
            <p>디코이를 켜고 끄거나 이름을 다시 뽑으려면 관리자에게 "디코이 설정" 권한을 요청하세요. 현황 탭은 볼 수 있습니다.</p>
          </div>
        </section>
      </div>
    );
  }
  return <DecoySettings />;
}

function DecoySettings() {
  const [cfg, setCfg] = useState<DecoyConfig | null>(null);
  const [error, setError] = useState("");
  const [draft, setDraft] = useState<OnMap | null>(null);
  const [rename, setRename] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);

  const load = (keepResult = false) => getDecoyConfig()
    .then((c) => { setCfg(c); setDraft(toMap(c)); setRename(false); if (!keepResult) setResult(null); setError(""); })
    .catch((e) => setError(String(e.message ?? e)));
  useEffect(() => { load(); }, []);

  const head = (
    <DecoyHead tab="settings">
      {cfg?.made_at && <span className="muted">마지막 적용 {when(cfg.made_at)}{cfg.made_by === "dashboard" ? " · 화면에서" : ""}</span>}
    </DecoyHead>
  );
  if (!cfg || !draft) {
    return (
      <div className="dash decoys">
        {head}
        {error ? <p className="banner"><Icon name="alert" size={18} />불러오지 못했습니다: {error}</p> : <div className="skeleton" aria-label="불러오는 중" />}
      </div>
    );
  }

  const current = toMap(cfg);
  const changed = ORDER.filter((k) => current[k] !== draft[k]);
  const dirty = changed.length > 0 || rename;
  const locked = !cfg.control || busy;

  const toggle = (k: DecoyGroupKey) => {
    const next = { ...draft, [k]: !draft[k] };
    if (k === "config" && !next.config) next.ops = false;   // D-11은 설정 파일 역할표에서 시작 (DECOY_SETUP.md 2절)
    setDraft(next);
    setResult(null);
  };

  const apply = async () => {
    dialog.current?.close();
    setBusy(true);
    setResult(null);
    try {
      const r = await applyDecoyConfig(draft, rename);
      setCfg(r.config); setDraft(toMap(r.config)); setRename(false);
      setResult({ ok: true, text: "적용했습니다. nginx가 새 설정을 읽었습니다." + (r.warnings.length ? ` 확인할 것: ${r.warnings.join(" / ")}` : "") });
    } catch (e) {
      setResult({ ok: false, text: String((e as Error).message ?? e) });
      load(true);   // 실패해도 기록이 남으므로 다시 읽음 (고르던 값은 지금 적용된 값으로 돌아감)
    } finally {
      setBusy(false);
    }
  };

  const history = (
    <section className="card" aria-labelledby="hist-title">
      <header>
        <h2 id="hist-title">바꾼 기록</h2>
        <span className="muted">화면에서 바꾼 것만 · 최근 20건 · 오른쪽 끝은 바꾼 사람</span>
      </header>
      {cfg.history.length === 0 ? <p className="empty">아직 화면에서 바꾼 적이 없습니다.</p> : (
        <ol className="hist">{cfg.history.map((h) => <HistoryRow key={h.id} h={h} />)}</ol>
      )}
    </section>
  );
  // 계획서(bait.json)가 손상되면 지금 무엇이 켜져 있고 이름이 무엇인지 알 수 없으므로 보여 주지 않음
  if (cfg.source === "damaged") {
    return (
      <div className="dash decoys">
        {head}
        <p className="banner" role="alert"><Icon name="alert" size={18} />{cfg.plan_problem}. 되살리기 전에는 화면에서 바꿀 수 없습니다.</p>
        {history}
      </div>
    );
  }

  const d = diffText(current, draft);
  const losesR099 = (current.config && !draft.config) || (current.ops && !draft.ops);   // 이번 적용으로 R-099를 못 보게 됨
  return (
    <div className="dash decoys">
      {head}

      {!cfg.control && (
        <section className="note-box" aria-labelledby="ro-title">
          <Icon name="alert" size={18} />
          <div>
            <h2 id="ro-title">보기 전용</h2>
            <p>이 설치에서는 화면에서 디코이를 바꿀 수 없습니다: {cfg.control_note}.</p>
            <p className="muted">켜는 법은 <code>docs/DECOY_SETUP.md</code> 8절에 있습니다. 켜면 관리자와 "디코이 설정" 권한이 있는 사용자가 바꿀 수 있습니다.</p>
          </div>
        </section>
      )}
      {cfg.source === "default" && (
        <p className="note-line"><Icon name="alert" size={16} />적용된 디코이 계획서를 찾지 못해 저장소 기본값을 보여 줍니다. 실제 서비스의 디코이 이름과 다를 수 있습니다.</p>
      )}

      <section className="card" aria-labelledby="groups-title" aria-busy={busy}>
        <header>
          <h2 id="groups-title">디코이 묶음</h2>
          <span className="muted">켜고 끄는 단위 · 끈 디코이의 주소는 서비스가 답함 · 디코이 토큰 감시는 늘 켜짐</span>
        </header>
        <ul className="groups">
          {ORDER.map((k) => {
            const g = GROUPS[k], on = draft[k], moved = current[k] !== on;
            const blocked = k === "ops" && !draft.config;
            const warn = WARN[k];
            return (
              <li key={k} className={`group${on ? " is-on" : ""}${moved ? " is-moved" : ""}`}>
                <button type="button" role="switch" aria-checked={on} className="switch" id={`sw-${k}`}
                  aria-labelledby={`sw-${k}-t`} aria-describedby={warn ? `sw-${k}-d sw-${k}-w` : `sw-${k}-d`}
                  disabled={locked || blocked} onClick={() => toggle(k)}>
                  <span className="knob" aria-hidden="true" />
                </button>
                <div className="g-body">
                  <div className="g-top">
                    <h3 id={`sw-${k}-t`}>{g.title}</h3>
                    <span className={`state${on ? " on" : ""}`}>{on ? "켜짐" : "꺼짐"}</span>
                    {moved && <span className="moved">{on ? "켬으로 바꿈" : "끔으로 바꿈"}</span>}
                  </div>
                  <p id={`sw-${k}-d`} className="g-desc">{g.desc}{blocked ? " · 설정 파일 디코이를 켜야 켤 수 있음" : ""}</p>
                  {warn && <p id={`sw-${k}-w`} className="g-warn"><Icon name="alert" size={14} />{current[k] ? warn.on : warn.off}</p>}
                  <p className="g-meta">
                    <span>서비스 변경 {g.impact} <span className="muted">({g.impactWhy})</span></span>
                    <span className="g-ids">{g.ids.length ? g.ids.map((id) => <code key={id}>{id}</code>) : <span className="muted">로그 decoy 칸</span>}</span>
                    {g.names.map((n) => <code key={n} className="g-path">{nameText(cfg.names[n])}</code>)}
                  </p>
                </div>
              </li>
            );
          })}
        </ul>
        <div className="apply-bar">
          <label className={`rename${locked ? " is-off" : ""}`}>
            <input type="checkbox" checked={rename} disabled={locked} onChange={(e) => { setRename(e.target.checked); setResult(null); }} />
            <span><b>이름 다시 뽑기</b><span className="muted">주소·역할 머리글·공지 번호를 새로 정함 · 예전 것도 7일 감시</span></span>
          </label>
          <span className="spacer" />
          <button type="button" className="btn" disabled={!dirty || locked} onClick={() => { setDraft(current); setRename(false); setResult(null); }}>
            <Icon name="undo" size={16} />되돌리기
          </button>
          <button type="button" className="btn btn--primary" disabled={!dirty || locked} onClick={() => dialog.current?.showModal()}>
            {busy ? "적용 중…" : "적용"}
          </button>
        </div>
        <div aria-live="polite" className="live">
          {result && (
            <p className={result.ok ? "done" : "banner"} role={result.ok ? "status" : "alert"}>
              <Icon name={result.ok ? "check" : "alert"} size={18} />{result.text}
            </p>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="names-title">
        <header>
          <h2 id="names-title">지금 디코이 이름</h2>
          <span className="muted">설치마다의 비밀 · 공격자에게 보이는 값</span>
        </header>
        <table className="names">
          <thead><tr><th scope="col">항목</th><th scope="col">값</th><th scope="col">쓰는 디코이</th></tr></thead>
          <tbody>
            {NAMES.map((n) => {
              const used = n.groups.length === 0 || n.groups.some((g) => current[g]);
              return (
                <tr key={n.key} className={used ? undefined : "unused"}>
                  <th scope="row">{n.label}</th>
                  <td>
                    <code>{nameText(cfg.names[n.key])}</code>
                    {n.key === "token_prefix" && cfg.old_prefixes.map((o) => (
                      <span key={o.prefix} className="keep">예전 앞 글자 <code>{o.prefix}</code>도 {o.until}까지 감시 (이미 나간 토큰)</span>
                    ))}
                    {cfg.old_names.filter((o) => o.key === n.key).map((o) => (
                      <span key={o.value} className="keep">예전 이름 <code>{o.value}</code>도 {o.until}까지 감시</span>
                    ))}
                    {n.keep && <span className="keep">이름 다시 뽑기: {n.keep}</span>}
                  </td>
                  <td>{n.groups.length === 0 ? "디코이 토큰 전부" : n.groups.map((g) => GROUPS[g].title).join(", ")}{!used && <span className="muted"> · 꺼짐</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      {history}

      <dialog ref={dialog} className="confirm" aria-labelledby="cf-title" aria-describedby="cf-desc">
        <h2 id="cf-title">디코이 설정을 바로 적용할까요?</h2>
        <div id="cf-desc">
          <ul className="cf-list">
            {d.on.length > 0 && <li><b>켬</b>{d.on.join(", ")}</li>}
            {d.off.length > 0 && <li><b>끔</b>{d.off.join(", ")}</li>}
            {rename && <li><b>이름 다시 뽑기</b>주소·역할 머리글·공지 번호가 바뀜. 예전 주소와 머리글도 7일 동안 똑같이 답하고 감시함. 뼈대 디코이와 토큰 앞 글자는 그대로</li>}
          </ul>
          {losesR099 && (
            <p className="cf-warn"><Icon name="alert" size={16} />R-099로 AI와 사람을 나눌 수 없게 됩니다. AI 에이전트를 디코이 검증과 공격 행동만으로 판정합니다.</p>
          )}
          <p>nginx 설정을 바꾸고 다시 읽습니다. 끈 디코이의 주소(예전 주소 포함)는 서비스가 답합니다. 이미 나간 토큰은 디코이를 꺼도 계속 감시합니다. 실패하면 이전 설정으로 되돌립니다.</p>
        </div>
        <div className="cf-actions">
          <button type="button" className="btn" onClick={() => dialog.current?.close()} autoFocus>취소</button>
          <button type="button" className="btn btn--primary" onClick={apply}>적용</button>
        </div>
      </dialog>
    </div>
  );
}

function HistoryRow({ h }: { h: DecoyChange }) {
  const d = diffText(h.on_before, h.on_after);
  const parts = [d.on.length ? `켬: ${d.on.join(", ")}` : "", d.off.length ? `끔: ${d.off.join(", ")}` : "", h.renamed ? "이름 다시 뽑음" : ""].filter(Boolean);
  return (
    <li className={h.ok || h.pending ? undefined : "fail"}>
      <span className="h-when">{when(h.changed_at)}</span>
      <span className={`h-ok${h.pending ? " wait" : h.ok ? "" : " bad"}`}><Icon name={h.ok ? "check" : "alert"} size={15} />{h.pending ? "진행 중" : h.ok ? "적용" : "실패"}</span>
      <span className="h-what">{parts.join(" · ") || "변경 없음"}{h.message && !h.pending && <span className="h-msg">{h.message}</span>}</span>
      <span className="h-who muted"><span className="sr-only">바꾼 사람: </span>{h.client}</span>
    </li>
  );
}
