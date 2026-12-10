// Decoys 화면 공통: 제목과 탭(현황 / 설정), 미끼 묶음 이름 (docs/DASHBOARD.md 5-3절)
import type { ReactNode } from "react";
import type { DecoyGroupKey } from "../types";

export const GROUP_TITLE: Record<DecoyGroupKey, string> = {
  robots: "robots.txt와 가짜 관리 주소",
  note: "첫 화면 숨은 개발 메모",
  config: "새어 나온 설정 파일",
  ops: "업무 산출물 체인 (D-11)",
  skeleton: "뼈대 디코이",
};

export function DecoyHead({ tab, children }: { tab: "status" | "settings"; children?: ReactNode }) {
  return (
    <div className="page-head">
      <h1>미끼</h1>
      <nav className="tabs" aria-label="미끼 화면">
        <a href="#/decoys" aria-current={tab === "status" ? "page" : undefined}>현황</a>
        <a href="#/decoys/settings" aria-current={tab === "settings" ? "page" : undefined}>설정</a>
      </nav>
      {children}
    </div>
  );
}
