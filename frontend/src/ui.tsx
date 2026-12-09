// 공통 표시 조각. 모든 값은 JSX 텍스트로만 출력 (dangerouslySetInnerHTML 금지)
import type { Severity, Status } from "./types";
import { SEVERITY_NAME, STATUS_NAME } from "./labels";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`sev sev-${severity}`}>{SEVERITY_NAME[severity] ?? severity}</span>;
}

export function StatusBadge({ status }: { status: Status }) {
  return <span className={`status st-${status}`}>{STATUS_NAME[status] ?? status}</span>;
}

// 격리됨: 공격자 요청 일부를 복제 서버가 처리함. 색만으로 뜻을 전하지 않게 글자로 씀 (docs/CONTRACTS.md 5·6절)
export const ISOLATED_TIP = "공격자 요청 일부를 복제 서버가 처리함. 복제 서버 안의 성공은 성공 의심에 넣지 않음 (진짜 서버에 닿은 요청이 없다는 뜻은 아님)";
export function IsolatedBadge() {
  return <span className="iso" title={ISOLATED_TIP}>격리됨</span>;
}

export function DecoyChip({ count }: { count: number }) {
  return <span className="chip decoy" title="디코이 경로는 공격받은 지점이 아님">디코이 접근{count > 1 ? ` ${count}` : ""}</span>;
}
