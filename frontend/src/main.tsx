import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import Shell, { type Section } from "./Shell";
import Dashboard from "./pages/Dashboard";
import IncidentDetail from "./pages/IncidentDetail";
import IncidentList from "./pages/IncidentList";
import Placeholder from "./pages/Placeholder";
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
  if (h.startsWith("#/settings")) return { section: "settings", title: "설정", page: <Placeholder title="설정" note="화면 밝기와 알림 같은 설정을 모아 둘 화면입니다. 화면 밝기는 지금 왼쪽 메뉴 아래에서 바꿀 수 있습니다." /> };
  return { section: "dashboard", title: "상황판", page: <Dashboard /> };
}

function App() {
  const h = useHash();
  const { section, title, page } = route(h);
  useEffect(() => {
    document.title = `${title} · XETRA`;
    document.getElementById("main")?.focus({ preventScroll: true });   // 화면이 바뀌면 화면 낭독기가 본문부터 읽게
    scrollTo(0, 0);
  }, [h, title]);
  return <Shell section={section}>{page}</Shell>;
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
