import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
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
      <header className="top">
        <a className="brand" onClick={() => go("#/incidents")}><b>XETRA</b><span>AI 공격 우선 대응</span></a>
      </header>
      <main>
        {m ? <IncidentDetail id={Number(m[1])} onBack={() => go("#/incidents")} />
           : <IncidentList onOpen={(id) => go(`#/incidents/${id}`)} />}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
