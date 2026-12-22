// 룰 정보(GET /api/rules)와 룰 이름 툴팁 (docs/DASHBOARD.md 5절 "원본 요청 로그")
// 툴팁 모양·동작은 대시보드 스토리라인 툴팁(.tip)과 같음: 마우스·Tab·터치로 열고, 카드 밖으로 나가지 않음
// 룰 설명은 저장소 룰 파일에서 온 글이지만, 로그 값처럼 JSX 텍스트로만 출력
import { useEffect, useState } from "react";
import { getRules } from "../api";
import type { Detection, LogRow, RuleInfo } from "../types";

// 외부 룰(원작자 표기를 남겨야 하는 룰, NOTICE): 저장소 기본 라이선스(Apache-2.0)가 아닌 룰
export const isThirdPartyRule = (r: RuleInfo) => r.license !== "Apache-2.0";

// 미끼 룰인가: 시트 번호가 디코이 블록(R-090~099). 룰 정보를 아직 못 불러왔으면 탐지기 이름(decoy)으로 대신 봄
// (R-090처럼 꼬리표가 "공격 증거"인 미끼 룰은 탐지기가 rule이라, 시트 번호가 있어야 알아봄)
export function isBaitRule(d: Detection, rules: Map<string, RuleInfo>): boolean {
  return d.detector === "decoy" || /^R-09\d$/.test(rules.get(d.rule_id)?.sheet_id ?? "");
}

// 2026-12-16 폐기한 R-099의 지난 근거 (DB에 남음): 미끼 주소가 아니라 머리글로 걸린 것이라 주소가 진짜 API일 수 있음
const isOldHeaderEv = (d: Detection) => d.matched?.field === "assess_client";

// 요청 한 줄의 미끼 표시 (docs/DASHBOARD.md 5절 "원본 요청 로그"). 그 줄에 걸린 근거(evs)의 룰로 정함
// - token: 가짜 열쇠를 넣어 보낸 요청 → "디코이 토큰 사용"
// - decoy: 미끼 주소로 온 요청 → "디코이 접근". logs.decoy(뼈대 디코이 R-093)가 참이면 근거가 없어도 표시
//   가짜 열쇠를 쓴 요청은 주소가 진짜 API일 수 있어서, 주소로 걸린 미끼 근거(matched.field가 path·decoy)가 있을 때만 함께 표시
//   지난 R-099 근거는 주소와 상관없으므로 여기서 뺌
export function baitMarks(log: LogRow, evs: Detection[], rules: Map<string, RuleInfo>): { decoy: boolean; token: boolean } {
  const bait = evs.filter((d) => isBaitRule(d, rules) && !isOldHeaderEv(d));
  const used = typeof log.raw === "object" && log.raw !== null ? (log.raw as Record<string, unknown>).used_bait_token : undefined;
  const token = bait.length > 0 && (bait.some((d) => d.matched?.field === "used_bait_token") || used === 1 || used === "1" || used === true);
  const byPath = bait.some((d) => d.matched?.field === "path" || d.matched?.field === "decoy");
  return { decoy: log.decoy || byPath || (bait.length > 0 && !token), token };
}

// rule_id → 룰 정보. 불러오기 전이나 실패하면 빈 Map (룰 이름만 보이고 툴팁이 없음)
export function useRules(): Map<string, RuleInfo> {
  const [rules, setRules] = useState<Map<string, RuleInfo>>(new Map());
  useEffect(() => {
    let alive = true;
    getRules().then((r) => { if (alive) setRules(new Map(r.items.map((x) => [x.rule_id, x]))); }).catch(() => { /* 툴팁 없이 이름만 */ });
    return () => { alive = false; };
  }, []);
  return rules;
}

// 툴팁 위치: 꼬리는 룰 이름 앞쪽을 가리키고, 몸통은 카드 안에. 가로로 밀리는 표 안에서도 잘리지 않게 화면 기준(fixed)으로 놓고,
// 위에 자리가 없으면 아래로
export function placeFixedTip(trigger: HTMLElement) {
  const tip = trigger.querySelector<HTMLElement>(".tip"), card = trigger.closest(".card");
  if (!tip || !card) return;
  const c = card.getBoundingClientRect(), t = trigger.getBoundingClientRect();
  const anchorX = t.left + Math.min(20, t.width / 2);
  const left = Math.max(c.left + 16, Math.min(anchorX - 20, c.right - 16 - tip.offsetWidth));
  const above = t.top - 8 - tip.offsetHeight;
  const below = above < Math.max(c.top, 0) + 8;
  tip.classList.toggle("below", below);
  tip.style.setProperty("--tx", `${left}px`);
  tip.style.setProperty("--ty", `${below ? t.bottom + 8 : above}px`);
  tip.style.setProperty("--ax", `${anchorX - left - 6}px`);
}

// 열려 있는 툴팁은 스크롤·창 크기가 바뀌면 다시 놓음
export function useTipFollow(root: React.RefObject<HTMLElement | null>) {
  useEffect(() => {
    const again = () => root.current?.querySelectorAll<HTMLElement>(".has-tip:hover, .has-tip:focus").forEach(placeFixedTip);
    window.addEventListener("scroll", again, true);
    window.addEventListener("resize", again);
    return () => { window.removeEventListener("scroll", again, true); window.removeEventListener("resize", again); };
  }, [root]);
}

// 룰 이름. 룰 정보가 있으면 설명 + MITRE 번호를 툴팁으로, 없으면(CRS 번호 등) 이름만
// 외부 룰은 툴팁 끝에 작성자(원작자)와 라이선스: DRL 1.1은 룰로 잡은 결과를 보여 줄 때 원작자 표기를 남기라고 정함 (NOTICE)
export function RuleName({ title, info, tipId }: { title: string; info: RuleInfo | undefined; tipId: string }) {
  const credit = info && isThirdPartyRule(info) && info.author ? `${info.author} · ${info.license}` : "";
  if (!info || (!info.summary && info.mitre.length === 0 && !credit)) return <span>{title}</span>;
  const place = (e: React.SyntheticEvent<HTMLElement>) => placeFixedTip(e.currentTarget);
  return (
    <span className="has-tip" tabIndex={0} aria-describedby={tipId} onMouseEnter={place} onFocus={place}>
      {title}
      <span className="tip fixed" role="tooltip" id={tipId}>
        <em>{info.mitre.length ? `MITRE ${info.mitre.join(", ")}` : "룰 설명"}</em>
        {info.summary && <span>{info.summary}</span>}
        {credit && <span className="credit">{credit}</span>}
      </span>
    </span>
  );
}
