// Rules 화면 (docs/DASHBOARD.md 5-1절): 룰마다 설명·MITRE·오탐 가능성·작성자·라이선스·출처 (GET /api/rules)
// 사건 페이지와 같은 모양(.dash .inc의 카드·단계·kv 표)만 씀. 룰 파일의 글도 JSX 텍스트로만 출력
import { useEffect, useState } from "react";
import { getRules } from "../api";
import { Icon } from "../icons";
import { ko } from "../dashboard/parts";
import { isThirdPartyRule } from "../incident/rules";
import type { RuleInfo } from "../types";
import "../dashboard/dashboard.css";
import "../incident/incident.css";

// 출처는 http(s) 주소만 링크로. 그 밖의 값은 글자로
const isWeb = (s: string) => /^https?:\/\//i.test(s);

export default function Rules() {
  const [items, setItems] = useState<RuleInfo[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let alive = true;
    getRules().then((r) => { if (alive) setItems(r.items); }).catch((e) => { if (alive) setError(String(e.message ?? e)); });
    return () => { alive = false; };
  }, []);

  const head = <div className="page-head"><h1>탐지 룰</h1>{items && <span className="muted">{ko(items.length)}개</span>}</div>;
  if (!items) {
    return (
      <div className="dash inc">
        {head}
        {error ? <p className="banner"><Icon name="alert" size={18} />불러오지 못했습니다: {error}</p> : <div className="skeleton" aria-label="불러오는 중" />}
      </div>
    );
  }
  // 재료 룰(informational)은 혼자서 근거를 남기지 않고 상관 룰의 입력으로만 쓰므로 접어 둠
  const main = items.filter((r) => r.level !== "informational"), parts = items.filter((r) => r.level === "informational");
  return (
    <div className="dash inc">
      {head}
      <section className="card story rules" aria-labelledby="rules-title">
        <header>
          <h2 id="rules-title">근거를 남기는 룰</h2>
          <span className="muted">{ko(main.length)}개 · 시트 번호 순 · 룰 파일(rules/sigma)에서 읽음</span>
        </header>
        {main.length === 0 ? <p className="empty">룰이 없습니다. API가 룰 폴더를 읽지 못했을 수 있습니다.</p> : main.map((r) => <Rule key={r.rule_id} r={r} />)}
        {parts.length > 0 && (
          <div className="chap">
            <details className="refs">
              <summary><Icon name="chevronRight" size={16} /><b>재료 룰 {parts.length}개</b><span>혼자서는 근거를 남기지 않고 상관 룰의 입력으로만 씀</span></summary>
              {parts.map((r) => <Rule key={r.rule_id} r={r} />)}
            </details>
          </div>
        )}
      </section>
    </div>
  );
}

function Rule({ r }: { r: RuleInfo }) {
  return (
    <section className="chap" aria-labelledby={`rule-${r.rule_id}`}>
      <header>
        <h3 id={`rule-${r.rule_id}`}>{r.title}</h3>
        {r.signal && <span className={`sig${r.signal.startsWith("AI") ? " is-ai" : ""}`}>{r.signal}</span>}
        <span className="when">
          <span>{[r.sheet_id, r.correlation ? "상관 룰" : null, r.level && `level ${r.level}`, r.status].filter(Boolean).join(" · ")}</span>
        </span>
      </header>
      {r.summary && <p className="why">{r.summary}</p>}
      <dl className="kv">
        <dt>룰 id</dt><dd><code>{r.rule_id}</code></dd>
        <dt>MITRE</dt><dd>{r.mitre.length ? r.mitre.join(", ") : <span className="muted">없음</span>}</dd>
        <dt>오탐 가능성</dt><dd>{r.falsepositives.length ? r.falsepositives.join(" · ") : <span className="muted">적혀 있지 않음</span>}</dd>
        <dt>작성자</dt><dd>{r.author ?? <span className="muted">적혀 있지 않음</span>}</dd>
        <dt>라이선스</dt><dd><code>{r.license}</code>{!isThirdPartyRule(r) && <span className="muted"> (저장소 기본)</span>}</dd>
        <dt>출처</dt>
        <dd>{r.references.length === 0 ? <span className="muted">직접 작성 (출처 없음)</span> : (
          <ul className="refs-list">
            {r.references.map((u) => <li key={u}>{isWeb(u) ? <a href={u} target="_blank" rel="noopener noreferrer"><code>{u}</code></a> : <code>{u}</code>}</li>)}
          </ul>
        )}</dd>
      </dl>
    </section>
  );
}
