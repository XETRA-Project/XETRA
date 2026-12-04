import { StrictMode, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import Shell, { type Section } from "./Shell";
import Dashboard from "./pages/Dashboard";
import IncidentDetail from "./pages/IncidentDetail";
import IncidentList from "./pages/IncidentList";
import Placeholder from "./pages/Placeholder";
import Settings from "./pages/Settings";
import "./theme.css";
import "./shell.css";
import "./styles.css";

// 주소: #/ (상황판), #/incidents (사건 목록), #/incidents/12 (사건 상세), #/rules, #/settings
function useHash() {
  const [h, setH] = useState(location.hash || "#/");
  useEffect(() => {
    const f = () => setH(location.hash || "#/");
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return h;
}

function route(h: string): { section: Section; title: string; page: JSX.Element } {
  const go = (p: string) => { location.hash = p; };
  const detail = h.match(/^#\/incidents\/(\d+)/);
  // 사건 목록·상세는 뼈대 때 화면. 사건 페이지를 새로 만들기 전까지 그대로 씀 (.legacy)
  if (detail) return { section: "incidents", title: `사건 #${detail[1]}`, page: <div className="legacy"><IncidentDetail id={Number(detail[1])} onBack={() => go("#/incidents")} /></div> };
  if (h.startsWith("#/incidents")) return { section: "incidents", title: "사건", page: <div className="legacy"><IncidentList onOpen={(id) => go(`#/incidents/${id}`)} /></div> };
  if (h.startsWith("#/rules")) return { section: "rules", title: "탐지 룰", page: <Placeholder title="탐지 룰" note="룰 목록과 걸린 횟수를 보는 화면입니다. 상황판 다음에 만듭니다." /> };
  if (h.startsWith("#/settings")) return { section: "settings", title: "설정", page: <Settings /> };
  return { section: "dashboard", title: "상황판", page: <Dashboard /> };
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

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
