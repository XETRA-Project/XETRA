// 공통 표시 조각. 모든 값은 JSX 텍스트로만 출력 (dangerouslySetInnerHTML 금지)
import type { Severity, Status } from "./types";
import { SEVERITY_NAME, STATUS_NAME } from "./labels";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`sev sev-${severity}`}>{SEVERITY_NAME[severity] ?? severity}</span>;
}

export function StatusBadge({ status }: { status: Status }) {
  return <span className={`status st-${status}`}>{STATUS_NAME[status] ?? status}</span>;
}

export function DecoyChip({ count }: { count: number }) {
  return <span className="chip decoy" title="디코이 경로는 공격받은 지점이 아님">디코이 접근{count > 1 ? ` ${count}` : ""}</span>;
}
