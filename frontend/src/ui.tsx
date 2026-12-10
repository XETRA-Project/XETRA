// 공통 표시 조각. 모든 값은 JSX 텍스트로만 출력 (dangerouslySetInnerHTML 금지)
import type { Severity, Status } from "./types";
import { SEVERITY_NAME, STATUS_NAME } from "./labels";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`sev sev-${severity}`}>{SEVERITY_NAME[severity] ?? severity}</span>;
}

export function StatusBadge({ status }: { status: Status }) {
  return <span className={`status st-${status}`}>{STATUS_NAME[status] ?? status}</span>;
}

// 복제 서버 유도: 그 사건의 근거 중 n건이 복제 서버가 처리한 요청에서 나옴 (docs/CONTRACTS.md 5·6절)
// 일부만 복제 서버로 갔을 수 있어 "막혔다"로 읽히지 않게 수와 중립색으로 보여 줌. 색만이 아니라 글자로 뜻을 전함
export function IsolatedBadge({ n, total }: { n?: number; total?: number }) {
  const of = total != null && n != null ? `근거 ${total}건 중 ${n}건` : "근거 일부";
  const tip = `${of}은 복제 서버가 처리한 요청에서 나옴. 나머지 요청은 진짜 서버에 닿았을 수 있음. 복제 서버 안의 성공은 성공 의심에 넣지 않음`;
  return <span className="iso" title={tip}>복제 서버{n != null ? ` ${n}건` : ""} 유도</span>;
}

export function DecoyChip({ count }: { count: number }) {
  return <span className="chip decoy" title="디코이 경로는 공격받은 지점이 아님">디코이 접근{count > 1 ? ` ${count}` : ""}</span>;
}
