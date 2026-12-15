// 3. 사건 스토리라인 + 열린 사건 목록 (docs/DASHBOARD.md 1절)
// 목록에서 고른 사건의 흐름을 스토리라인에 보여줌. 세부 값(경로, IP)은 툴팁으로
import { useEffect, useRef, type KeyboardEvent } from "react";
import { Icon } from "../icons";
import { ACTOR_NAME, STAGE_NAME, STATUS_NAME, idColumnWidth } from "../labels";
import type { Incident } from "../types";
import { AiTag, ago, clock, euro, isAi, ko, SevChip } from "./parts";
import { IsolatedBadge } from "../ui";
import type { EvidenceStep, Storyline, VerdictStep } from "./types";

type Step = EvidenceStep | VerdictStep;

function kindOf(s: Step): string {
  if (s.type === "verdict") return "verdict";
  if (s.linked_ip) return "link";
  if (s.kind === "decoy" || s.kind === "decoy_verified" || s.kind === "tool_fingerprint") return "decoy";
  if (s.kind === "web_attack" || s.kind === "success_suspected") return "attack";
  return "plain";
}

function tipOf(s: Step): { name: string; value: string } {
  if (s.type === "verdict") return { name: "심각도", value: `${ACTOR_NAME[s.actor]} · ${STAGE_NAME[s.stage]}` };
  if (s.linked_ip) return { name: "원래 IP", value: s.linked_ip };
  const d = s.detail;
  const value = d ? (typeof d.value === "string" ? d.value : JSON.stringify(d.value)) : "-";
  return { name: d?.field === "path" ? "경로" : d?.field ?? "값", value };
}

// 툴팁 위치: 꼬리는 점을 가리키고, 몸통은 카드 밖으로 나가지 않게
function placeTip(step: HTMLElement) {
  const tip = step.querySelector<HTMLElement>(".tip"), dot = step.querySelector("i"), card = step.closest(".focus");
  if (!tip || !dot || !card) return;
  const c = card.getBoundingClientRect(), sb = step.getBoundingClientRect(), db = dot.getBoundingClientRect();
  const dotX = db.left + db.width / 2;
  const left = Math.max(c.left + 16, Math.min(dotX - 20, c.right - 16 - tip.offsetWidth));
  tip.style.setProperty("--tx", `${left - sb.left}px`);
  tip.style.setProperty("--ax", `${dotX - left - 6}px`);
}

export function StoryCard({ inc, story, now }: { inc: Incident | null; story: Storyline | null; now: string }) {
  if (!inc) {
    return (
      <section className="focus s7" aria-labelledby="story-title">
        <div className="focus__label"><h2 id="story-title">사건 스토리라인</h2></div>
        <p className="empty">열린 사건이 없습니다. 새 사건이 생기면 여기에 흐름이 나옵니다.</p>
      </section>
    );
  }
  const steps = story?.incident_id === inc.id ? story.steps : null;
  const tip = (s: Step) => tipOf(s);
  return (
    <section className="focus s7" aria-labelledby="story-title">
      <div className="focus__label"><h2 id="story-title">사건 스토리라인</h2><span>선택한 사건</span></div>
      <div className="focus__head" aria-live="polite">
        <SevChip sev={inc.severity} />
        <h3>{isAi(inc.actor) && <AiTag />}{ACTOR_NAME[inc.actor]} · {STAGE_NAME[inc.stage]}{inc.isolated && <IsolatedBadge n={inc.shadow_hits} total={inc.hits} />}</h3>
        <span className="mono">사건 #{inc.id}</span>
      </div>
      <div className="facts">
        <span>IP<span className="mono">{inc.ip}</span></span>
        {inc.linked_ips.length > 0 && <span>연결된 IP<span className="mono">{inc.linked_ips.join(", ")}</span></span>}
        <span>근거<b>{ko(inc.hits ?? 0)}건</b></span>
        <span>마지막 활동<b>{ago(inc.last_seen, now)}</b></span>
      </div>
      {steps === null ? <p className="empty">흐름을 불러오는 중…</p> : steps.length === 0 ? <p className="empty">아직 근거가 없습니다.</p> : (
        <ol className="track" style={{ ["--n" as string]: steps.length }}
            onMouseOver={(e) => { const st = (e.target as HTMLElement).closest<HTMLElement>(".step"); if (st) placeTip(st); }}
            onFocus={(e) => { const st = (e.target as HTMLElement).closest<HTMLElement>(".step"); if (st) placeTip(st); }}>
          {steps.map((s, k) => {
            const t = tip(s);
            // 앞 단계와 시각이 초까지 같으면 글자를 한 번만 보이게 (자리와 화면 읽기 프로그램용 글자는 남김)
            const same = k > 0 && clock(steps[k - 1].time, true) === clock(s.time, true);
            return (
              <li key={k} className={`step ${kindOf(s)}`} tabIndex={0} aria-describedby={`tip-${k}`}>
                <time dateTime={s.time} className={same ? "same" : undefined}>{clock(s.time, true)}</time>
                <i aria-hidden="true" />
                <b>{s.type === "verdict" ? `${ACTOR_NAME[s.actor]} · ${euro(STAGE_NAME[s.stage])} 판정` : s.title}</b>
                <p className="tip" role="tooltip" id={`tip-${k}`}>
                  <em>{t.name}{s.type === "evidence" && s.count > 1 ? ` · ${s.count}회, 마지막 ${clock(s.last_time, true)}` : ""}</em>
                  <code>{t.value}</code>
                </p>
              </li>
            );
          })}
        </ol>
      )}
      <div className="actions"><a className="btn btn--primary" href={`#/incidents/${inc.id}`}>사건 열기<Icon name="arrowRight" size={16} /></a></div>
    </section>
  );
}

export function OpenList({ items, selected, onSelect, now }: { items: Incident[]; selected: number | null; onSelect: (id: number) => void; now: string }) {
  const listRef = useRef<HTMLOListElement>(null);
  const keyMoved = useRef(false);

  // 키보드로 옮겼을 때만 고른 줄로 스크롤 (5초 갱신 때마다 스크롤이 튀지 않게)
  useEffect(() => {
    if (!keyMoved.current) return;
    keyMoved.current = false;
    const btn = listRef.current?.querySelector<HTMLButtonElement>(`[data-id="${selected}"]`);
    btn?.focus({ preventScroll: true });
    btn?.closest("li")?.scrollIntoView({ block: "nearest" });
  }, [selected]);

  const onKey = (e: KeyboardEvent) => {
    const d = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    if (!d || !items.length) return;
    e.preventDefault();
    const k = Math.max(0, items.findIndex((i) => i.id === selected));
    keyMoved.current = true;
    onSelect(items[Math.min(items.length - 1, Math.max(0, k + d))].id);
  };

  return (
    <section className="s5 next" aria-labelledby="next-title">
      <div className="card next__card">
        <header><h2 id="next-title">열린 사건</h2><span className="muted">우선순위 순 · {items.length}건</span></header>
        <div className="next__scroll">
          {items.length === 0 ? <p className="empty">열린 사건이 없습니다.</p> : (
            <ol ref={listRef} aria-label="열린 사건, 우선순위 순. 위아래 화살표로 고르기" onKeyDown={onKey} style={idColumnWidth(items.map((i) => i.id))}>
              {items.map((i) => (
                <li key={i.id} className={i.id === selected ? "on" : undefined}>
                  <button className="pick" type="button" data-id={i.id} aria-current={i.id === selected} onClick={() => onSelect(i.id)}>
                    <SevChip sev={i.severity} />
                    <span className="who"><span className="num mono">#{i.id}</span>{isAi(i.actor) && <AiTag />}{ACTOR_NAME[i.actor]} · {STAGE_NAME[i.stage]}{i.isolated && <IsolatedBadge n={i.shadow_hits} total={i.hits} />}</span>
                    <span className="ip mono">{i.ip}</span>
                    <span className="ev">{i.top_evidence.join(" · ") || "-"}</span>
                    <span className="ago">{i.status === "new" ? <b>{STATUS_NAME.new}</b> : STATUS_NAME[i.status]} · {ago(i.last_seen, now)}</span>
                  </button>
                </li>
              ))}
            </ol>
          )}
        </div>
        <footer><a href="#/incidents">사건 모두 보기<Icon name="arrowRight" size={14} /></a></footer>
      </div>
    </section>
  );
}
