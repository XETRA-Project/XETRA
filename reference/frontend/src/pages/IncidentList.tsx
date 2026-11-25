import { useEffect, useState } from "react";
import { listIncidents } from "../api";
import type { IncidentList as ListT } from "../types";
import { LevelBadge, SourceTags, StatusBadge, fmtTime } from "../ui";

const REFRESH_MS = 5000;

export default function IncidentList({ onOpen }: { onOpen: (id: number) => void }) {
  const [f, setF] = useState({ level: "", status: "", open: "", ip: "" });
  const [data, setData] = useState<ListT | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    const load = () =>
      listIncidents(f)
        .then((d) => { if (alive) { setData(d); setErr(null); } })
        .catch((e) => alive && setErr(e.message));
    load();
    const t = setInterval(load, REFRESH_MS); // 5초마다 새로 불러오기
    return () => { alive = false; clearInterval(t); };
  }, [f]);

  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLSelectElement | HTMLInputElement>) =>
    setF({ ...f, [k]: e.target.value });

  return (
    <section>
      <div className="head">
        <h1>사건 목록</h1>
        <span className="muted">같은 IP의 탐지를 하나의 사건으로 묶어 표시 · 5초마다 갱신</span>
      </div>
      <div className="card">
        <div className="filters">
          <select value={f.level} onChange={set("level")}>
            <option value="">전체 단계</option><option value="1">1단계 AI 공격 탐지</option>
            <option value="2">2단계 AI 공격 가능성 높음</option><option value="3">3단계 이상 행위</option>
          </select>
          <select value={f.status} onChange={set("status")}>
            <option value="">전체 상태</option><option value="new">신규</option><option value="investigating">확인 중</option>
            <option value="resolved">처리 완료</option><option value="false_positive">오탐</option>
          </select>
          <select value={f.open} onChange={set("open")}>
            <option value="">진행 · 종료 모두</option><option value="true">진행 중</option><option value="false">종료</option>
          </select>
          <input placeholder="IP 검색" value={f.ip} onChange={set("ip")} />
        </div>
        {err && <div className="error">불러오기 실패: {err}</div>}
        {!data ? <div className="muted pad">불러오는 중...</div> : (
          <table>
            <thead><tr>
              <th>사건</th><th>단계</th><th>점수</th><th>출발지 IP</th><th>testbed</th><th>대표 근거</th>
              <th>근거 출처</th><th>시작</th><th>마지막 탐지</th><th>상태</th>
            </tr></thead>
            <tbody>
              {data.items.length === 0 && <tr><td colSpan={10} className="muted">조건에 맞는 사건이 없습니다.</td></tr>}
              {data.items.map((i) => (
                <tr key={i.id} className="click" onClick={() => onOpen(i.id)}>
                  <td className="mono">#{i.id}{!i.closed && <span className="live" title="진행 중" />}</td>
                  <td><LevelBadge level={i.level} /></td>
                  <td className="num">{i.score}</td>
                  <td className="mono">{i.c_ip}</td>
                  <td>{i.testbeds.join(", ")}</td>
                  <td>{i.summary}</td>
                  <td><SourceTags sources={i.sources} /></td>
                  <td className="mono">{fmtTime(i.first_seen)}</td>
                  <td className="mono">{fmtTime(i.last_seen)}</td>
                  <td><StatusBadge status={i.status} name={i.status_name} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {data && <div className="muted foot">총 {data.total}건</div>}
      </div>
    </section>
  );
}
