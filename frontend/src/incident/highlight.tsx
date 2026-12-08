// 걸린 값 강조 (docs/DASHBOARD.md 5절): 근거의 matched.field가 가리키는 요청 부분을 <mark>로
// matched.value는 룰이 본 칸의 값 전체(부분 문자열이 아님)라서, 칸 단위(메서드·경로·쿼리·UA·응답 코드)로 강조함
// - *_decoded·path_lower는 같은 칸을 풀어 쓴 값이라 원래 칸(경로·쿼리)을 강조
// - ip와 "ip,path"처럼 여러 칸을 묶은 값은 상관 룰의 묶음 기준이라 강조하지 않음
// 값은 JSX 텍스트로만 출력
import type { ReactNode } from "react";
import type { Matched } from "../types";

export type Part = "method" | "path" | "query" | "ua" | "status";

const FIELD_PART: Record<string, Part> = {
  method: "method", path: "path", path_decoded: "path", path_lower: "path",
  query: "query", query_decoded: "query", user_agent: "ua", status: "status",
};

export function partsOf(matched: (Matched | null | undefined)[]): Set<Part> {
  const out = new Set<Part>();
  for (const m of matched) {
    const p = m && FIELD_PART[m.field];
    if (p) out.add(p);
  }
  return out;
}

export function Mark({ on, children }: { on: boolean; children: ReactNode }) {
  return on ? <mark className="hit">{children}</mark> : <>{children}</>;
}

// 요청 한 줄: 메서드(있으면) + 경로 + ?쿼리. 걸린 칸만 강조
export function Req({ method, path, query, parts }: { method?: string | null; path: string | null; query: string | null; parts: Set<Part> }) {
  return (
    <>
      {method && <><Mark on={parts.has("method")}>{method}</Mark> </>}
      <Mark on={parts.has("path")}>{path ?? ""}</Mark>
      {query && <>?<Mark on={parts.has("query")}>{query}</Mark></>}
    </>
  );
}
