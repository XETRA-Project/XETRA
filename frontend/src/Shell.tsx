// 화면 틀: 왼쪽 메뉴(로고, 메뉴, 처리 상태, 화면 전환)와 본문
import { useEffect, useState, type ReactNode } from "react";
import { getPipeline } from "./api";
import { isMock } from "./mock";
import { Icon, type IconName } from "./icons";
import { useTheme, type ThemePref } from "./theme";
import type { Pipeline } from "./types";

export type Section = "dashboard" | "incidents" | "rules" | "settings";

const NAV: { key: Section; href: string; icon: IconName; label: string }[] = [
  { key: "dashboard", href: "#/", icon: "dashboard", label: "상황판" },
  { key: "incidents", href: "#/incidents", icon: "list", label: "사건" },
  { key: "rules", href: "#/rules", icon: "rules", label: "탐지 룰" },
  { key: "settings", href: "#/settings", icon: "settings", label: "설정" },
];

const THEMES: { v: ThemePref; icon: IconName; text: string; label: string }[] = [
  { v: "system", icon: "monitor", text: "시스템", label: "시스템 설정 따르기" },
  { v: "light", icon: "sun", text: "라이트", label: "라이트 모드" },
  { v: "dark", icon: "moon", text: "다크", label: "다크 모드" },
];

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

function PipelineStatus({ data, failed }: { data: Pipeline | null; failed: boolean }) {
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
  return (
    <section className="pipe" aria-labelledby="pipe-title">
      <h2 id="pipe-title">처리 상태</h2>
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

export default function Shell({ section, children }: { section: Section; children: ReactNode }) {
  const { data, failed } = usePipeline();
  const openCount = data?.open_incidents;
  return (
    <div className="shell">
      <a className="skip-link" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById("main")?.focus(); }}>본문으로 건너뛰기</a>
      <aside className="side on-dark">
        {/* 로고는 팀에서 정하는 중: 정해질 때까지 임시 표식 */}
        <a className="brand" href="#/"><i aria-hidden="true" />XETRA</a>
        <nav aria-label="주 메뉴">
          <ul>
            {NAV.map((n) => (
              <li key={n.key}>
                <a href={n.href} aria-current={section === n.key ? "page" : undefined}>
                  <Icon name={n.icon} size={18} />{n.label}
                  {n.key === "incidents" && openCount !== undefined && <em aria-label={`열린 사건 ${openCount}건`}>{openCount}</em>}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <PipelineStatus data={data} failed={failed} />
        <ThemeSwitch />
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
