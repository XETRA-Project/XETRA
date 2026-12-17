// Decoys 화면 공통: 제목과 탭(현황 / 설정), 디코이 묶음 이름 (docs/DASHBOARD.md 5-3절)
import type { ReactNode } from "react";
import { useAuth } from "../auth";
import type { DecoyGroupKey } from "../types";

export const GROUP_TITLE: Record<DecoyGroupKey, string> = {
  robots: "robots.txt와 디코이 관리 주소",
  note: "첫 화면 숨긴 주석",
  config: "새어 나온 설정 파일",
  ops: "가짜 직원 공지",   // D-11 (2026-12-16 "업무 산출물 체인"에서 이름 변경)
  skeleton: "뼈대 디코이",
};

// 설정 탭은 관리자와 "디코이 설정" 권한이 있는 사용자에게만 보임 (docs/DASHBOARD.md 5-4절)
export function DecoyHead({ tab, children }: { tab: "status" | "settings"; children?: ReactNode }) {
  const canEdit = useAuth().user.can_edit_decoys;
  return (
    <div className="page-head">
      <h1>디코이</h1>
      <nav className="tabs" aria-label="디코이 화면">
        <a href="#/decoys" aria-current={tab === "status" ? "page" : undefined}>현황</a>
        {canEdit && <a href="#/decoys/settings" aria-current={tab === "settings" ? "page" : undefined}>설정</a>}
      </nav>
      {children}
    </div>
  );
}
