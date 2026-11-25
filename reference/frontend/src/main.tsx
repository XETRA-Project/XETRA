import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { MOCK } from "./api";
import IncidentDetail from "./pages/IncidentDetail";
import IncidentList from "./pages/IncidentList";
import "./styles.css";

// 주소: #/incidents (목록), #/incidents/12 (상세)
function useHash() {
  const [h, setH] = useState(location.hash || "#/incidents");
  useEffect(() => {
    const f = () => setH(location.hash || "#/incidents");
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return h;
}

function App() {
  const h = useHash();
  const m = h.match(/^#\/incidents\/(\d+)/);
  const go = (p: string) => { location.hash = p; };
  return (
    <div className="app">
      <nav>
        <div className="brand"><b>XETRA</b><span>AI 공격 탐지</span></div>
        <a className={h.startsWith("#/incidents") ? "active" : ""} onClick={() => go("#/incidents")}>사건 목록</a>
        <a className="soon">대시보드 <i>2주차</i></a>
        <a className="soon">탐지 룰 <i>3주차</i></a>
        <a className="soon">디코이 <i>3주차</i></a>
        <a className="soon">검증 결과 <i>3주차</i></a>
        {MOCK && <div className="mock">예시 데이터 모드</div>}
      </nav>
      <main>
        {m ? <IncidentDetail id={Number(m[1])} onBack={() => go("#/incidents")} />
           : <IncidentList onOpen={(id) => go(`#/incidents/${id}`)} />}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
