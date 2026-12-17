// 화면 틀: 왼쪽 메뉴(로고, 메뉴, 처리 상태, 화면 전환)와 본문
// 왼쪽 메뉴는 접으면 아이콘 띠가 됨 (docs/DASHBOARD.md 2절). 큰 화면(1024px 이상)에서만
import { useEffect, useState, type ReactNode } from "react";
import { getPipeline } from "./api";
import { useAuth } from "./auth";
import { ROLE_NAME } from "./labels";
import { isMock } from "./mock";
import { Icon, type IconName } from "./icons";
import Logo from "./Logo";
import { useTheme, type ThemePref } from "./theme";
import type { Pipeline } from "./types";

export type Section = "dashboard" | "incidents" | "rules" | "decoys" | "users" | "settings";

const NAV: { key: Section; href: string; icon: IconName; label: string }[] = [
  { key: "dashboard", href: "#/", icon: "dashboard", label: "Dashboard" },
  { key: "incidents", href: "#/incidents", icon: "list", label: "Incidents" },
  { key: "rules", href: "#/rules", icon: "rules", label: "Rules" },
  { key: "decoys", href: "#/decoys", icon: "target", label: "Decoys" },
  { key: "users", href: "#/users", icon: "users", label: "Users" },   // 관리자와 사용자 목록 보기 권한이 있는 사용자에게만
  { key: "settings", href: "#/settings", icon: "settings", label: "Settings" },
];

const THEMES: { v: ThemePref; icon: IconName; text: string; label: string }[] = [
  { v: "system", icon: "monitor", text: "시스템", label: "시스템 설정 따르기" },
  { v: "light", icon: "sun", text: "라이트", label: "라이트 모드" },
  { v: "dark", icon: "moon", text: "다크", label: "다크 모드" },
];

const NAV_KEY = "xetra-nav";   // index.html 의 짧은 스크립트와 같은 키

// 메뉴 접힘. 기본은 펼침, 고른 값은 브라우저에 저장. 화면 틀은 <html data-nav="rail"> 로 바뀜 (shell.css)
function useNavRail(): [boolean, () => void] {
  const [rail, setRail] = useState(() => document.documentElement.dataset.nav === "rail");
  useEffect(() => {
    if (rail) document.documentElement.dataset.nav = "rail";
    else delete document.documentElement.dataset.nav;
    try { localStorage.setItem(NAV_KEY, rail ? "rail" : "open"); } catch { /* 저장 못 해도 화면은 바뀜 */ }
  }, [rail]);
  return [rail, () => setRail((r) => !r)];
}

const REFRESH_MS = 5000;
const BACKLOG_WARN = 1000;   // 처리 안 된 줄이 이보다 많으면 밀림으로 봄

function usePipeline() {
  const [data, setData] = useState<Pipeline | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let alive = true;
    const load = () => getPipeline()
      .then((d) => { if (alive) { setData(d); setFailed(false); } })
      .catch(() => { if (alive) setFailed(true); });
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => { alive = false; clearInterval(t); };
  }, []);
  return { data, failed };
}

// 서버 시각 기준 경과 시간 (브라우저 시계가 틀려도 맞게)
function ago(from: string | null, now: string): string {
  if (!from) return "로그 없음";
  const s = Math.max(0, Math.round((new Date(now).getTime() - new Date(from).getTime()) / 1000));
  if (s < 60) return `${s}초 전`;
  if (s < 3600) return `${Math.floor(s / 60)}분 전`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 전`;
  return `${Math.floor(s / 86400)}일 전`;
}

function backlog(n: number): { cls: string; text: string } {
  if (n === 0) return { cls: "", text: "밀림 없음" };
  if (n > BACKLOG_WARN) return { cls: "warn", text: `대기 ${n > 10000 ? "1만+" : n.toLocaleString("ko-KR")}줄` };
  return { cls: "", text: `대기 ${n.toLocaleString("ko-KR")}줄` };
}

function PipelineStatus({ data, failed, rail }: { data: Pipeline | null; failed: boolean; rail: boolean }) {
  let rows: { name: string; cls: string; icon: IconName; text: string }[];
  if (failed || !data) {
    const text = failed ? "API 연결 끊김" : "확인 중";
    rows = ["수집", "탐지", "판정"].map((name) => ({ name, cls: failed ? "bad" : "", icon: failed ? "alert" : "clock", text }));
  } else {
    const d = backlog(data.pending_detect), j = backlog(data.pending_judge);
    rows = [
      { name: "수집", cls: "", icon: "check", text: ago(data.last_log_at, data.now) },
      { name: "탐지", cls: d.cls, icon: d.cls ? "alert" : "check", text: d.text },
      { name: "판정", cls: j.cls, icon: j.cls ? "alert" : "check", text: j.text },
    ];
  }
  // 접힌 띠의 아이콘 하나: 하나라도 끊기면 끊김, 밀리면 밀림 (색만이 아니라 모양도 다름)
  const sum = !data && !failed ? { cls: "", icon: "clock" as IconName, word: "확인 중" }
    : rows.some((r) => r.cls === "bad") ? { cls: "bad", icon: "alert" as IconName, word: "연결 끊김" }
    : rows.some((r) => r.cls === "warn") ? { cls: "warn", icon: "alert" as IconName, word: "밀림" }
    : { cls: "", icon: "check" as IconName, word: "정상" };
  return (
    // 접혀 있으면 키보드로도 이 칸에 와서 세 줄을 볼 수 있게 함
    <section className="pipe" aria-labelledby="pipe-title" tabIndex={rail ? 0 : undefined}>
      <span className={`pipe-sum ${sum.cls}`} aria-hidden="true"><Icon name={sum.icon} size={18} /></span>
      <h2 id="pipe-title">처리 상태<span className="pipe-word"> · {sum.word}</span></h2>
      <ul>
        {rows.map((r) => (
          <li key={r.name} className={r.cls}><Icon name={r.icon} size={16} />{r.name}<span>{r.text}</span></li>
        ))}
      </ul>
    </section>
  );
}

function ThemeSwitch() {
  const [pref, setPref] = useTheme();
  return (
    <div className="theme" role="group" aria-labelledby="theme-title">
      <h2 id="theme-title">화면</h2>
      <div className="seg3">
        {THEMES.map((t) => (
          <button key={t.v} type="button" aria-pressed={pref === t.v} aria-label={t.label} title={t.label} onClick={() => setPref(t.v)}>
            <Icon name={t.icon} size={15} /><span className="txt">{t.text}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

// 로그인한 사용자와 로그아웃 (docs/DASHBOARD.md 5-4절). 이름을 누르면 설정의 "내 계정"
function Who() {
  const { user, signOut } = useAuth();
  const role = ROLE_NAME[user.role];
  return (
    <div className="who">
      <a className="who-me" href="#/settings">
        <span className="who-av" aria-hidden="true"><Icon name="user" size={18} /></span>
        <span className="lbl"><span className="sr-only">내 계정: </span><b>{user.display_name}</b><small>{role} · {user.username}</small></span>
      </a>
      <button type="button" className="who-out" aria-label="로그아웃" onClick={signOut}>
        <Icon name="logout" size={18} /><span className="tip" aria-hidden="true">로그아웃</span>
      </button>
    </div>
  );
}

export default function Shell({ section, children }: { section: Section; children: ReactNode }) {
  const { data, failed } = usePipeline();
  const [rail, toggleRail] = useNavRail();
  const { user } = useAuth();
  const nav = NAV.filter((n) => n.key !== "users" || user.role === "admin" || user.can_view_users);
  const openCount = data?.open_incidents;
  const navLabel = rail ? "메뉴 펼치기" : "메뉴 접기";
  return (
    <div className="shell">
      <a className="skip-link" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById("main")?.focus(); }}>본문으로 건너뛰기</a>
      <aside className="side on-dark" id="side">
        <div className="side-top">
          <a className="brand" href="#/"><Logo size={28} /><span className="word">XETRA</span></a>
          <button type="button" className="navtog" aria-expanded={!rail} aria-controls="side" aria-label={navLabel} onClick={toggleRail}>
            <Icon name={rail ? "panelOpen" : "panelClose"} size={18} /><span className="tip" aria-hidden="true">{navLabel}</span>
          </button>
        </div>
        <nav aria-label="주 메뉴">
          <ul>
            {nav.map((n) => (
              <li key={n.key}>
                <a href={n.href} aria-current={section === n.key ? "page" : undefined}>
                  <Icon name={n.icon} size={18} /><span className="lbl">{n.label}</span>
                  {n.key === "incidents" && openCount !== undefined && (
                    // 펼침: 숫자 그대로 / 접힘: 아이콘 모서리 숫자 (0이면 숨김, 100 이상은 99+)
                    <em className={openCount === 0 ? "zero" : undefined} aria-label={`열린 사건 ${openCount}건`}>
                      <span className="full" aria-hidden="true">{openCount}</span>
                      <span className="cap" aria-hidden="true">{openCount > 99 ? "99+" : openCount}</span>
                    </em>
                  )}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <PipelineStatus data={data} failed={failed} rail={rail} />
        <ThemeSwitch />
        <Who />
      </aside>
      <main id="main" className="page" tabIndex={-1}>
        {isMock && (
          <p className="mock-bar" role="note">
            <Icon name="alert" size={16} /><b>목업 데이터</b>시연용 가짜 데이터를 보고 있습니다. 실제 탐지 결과가 아닙니다.
            <a href={location.pathname + location.hash}>실제 데이터로 돌아가기</a>
          </p>
        )}
        {children}
      </main>
    </div>
  );
}
