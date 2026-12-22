import { StrictMode, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import Shell, { type Section } from "./Shell";
import Dashboard from "./pages/Dashboard";
import IncidentPage from "./incident/Page";
import IncidentList from "./pages/IncidentList";
import Rules from "./pages/Rules";
import Decoys from "./pages/Decoys";
import DecoyStatus from "./pages/DecoyStatus";
import Settings from "./pages/Settings";
import Users from "./pages/Users";
import { AuthGate } from "./auth";
import "./theme.css";
import "./shell.css";
import "./styles.css";

// 주소: #/ (대시보드), #/incidents (사건 목록), #/incidents/12 (사건 상세), #/rules, #/decoys (미끼 현황), #/decoys/settings (미끼 설정), #/users (사용자), #/settings
function useHash() {
  const [h, setH] = useState(location.hash || "#/");
  useEffect(() => {
    const f = () => setH(location.hash || "#/");
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return h;
}

// title 은 브라우저 탭 제목 (영어, docs/DASHBOARD.md 2절). 페이지 안 제목은 한글 그대로
function route(h: string): { section: Section; title: string; page: JSX.Element } {
  const go = (p: string) => { location.hash = p; };
  const detail = h.match(/^#\/incidents\/(\d+)/);
  // 사건 페이지 (docs/DASHBOARD.md 5절). 사건이 바뀌면 상태(펼친 줄, 메모)를 새로 시작하도록 key 를 줌
  if (detail) return { section: "incidents", title: `Incident #${detail[1]}`, page: <IncidentPage key={detail[1]} id={Number(detail[1])} /> };
  // 사건 목록은 아직 뼈대 때 화면 (.legacy)
  if (h.startsWith("#/incidents")) return { section: "incidents", title: "Incidents", page: <div className="legacy"><IncidentList onOpen={(id) => go(`#/incidents/${id}`)} /></div> };
  if (h.startsWith("#/rules")) return { section: "rules", title: "Rules", page: <Rules /> };
  if (h.startsWith("#/decoys/settings")) return { section: "decoys", title: "Decoy settings", page: <Decoys /> };
  if (h.startsWith("#/decoys")) return { section: "decoys", title: "Decoys", page: <DecoyStatus /> };
  if (h.startsWith("#/users")) return { section: "users", title: "Users", page: <Users /> };
  if (h.startsWith("#/settings")) return { section: "settings", title: "Settings", page: <Settings /> };
  return { section: "dashboard", title: "Dashboard", page: <Dashboard /> };
}

function App() {
  const h = useHash();
  const { section, title, page } = route(h);
  const prev = useRef(h);
  useEffect(() => {
    document.title = `${title} · XETRA`;
    if (prev.current === h) return;   // 처음 열 때는 그대로 (첫 Tab 이 "본문으로 건너뛰기"). StrictMode 의 두 번 실행에도 안전
    prev.current = h;
    document.getElementById("main")?.focus({ preventScroll: true });   // 화면을 옮기면 화면 낭독기가 본문부터 읽게
    scrollTo(0, 0);
  }, [h, title]);
  return <Shell section={section}>{page}</Shell>;
}

// 로그인하지 않았으면 App 대신 로그인 창 (auth.tsx, docs/DASHBOARD.md 5-4절)
createRoot(document.getElementById("root")!).render(<StrictMode><AuthGate><App /></AuthGate></StrictMode>);
