import type { DashboardData, Hits, Range, Storyline } from "./dashboard/types";
import type { DecoyApplyResult, DecoyConfig, DecoyGroupKey, DecoyStatus, DecoyPathList, Incident, IncidentDetail, IncidentList, Pipeline, RuleList, Status } from "./types";
import { apiParams, type ListQuery } from "./listQuery";
import * as mock from "./mock";

// 목업 모드(?mock)에서는 서버 대신 mock.ts 의 데이터를 씀
const fake = <T>(make: () => T): Promise<T> => new Promise((ok, fail) => { try { ok(make()); } catch (e) { fail(e); } });

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...init });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(typeof body.detail === "string" ? body.detail : `요청 실패 (${r.status})`);
  }
  return r.json() as Promise<T>;
}

// 사건 목록: 필터·검색·정렬은 API가 함 (docs/DASHBOARD.md 3절·5-2절). 200건까지
export function listIncidents(query: ListQuery): Promise<IncidentList> {
  if (mock.isMock) return fake(() => mock.mockListIncidents(query));
  const qs = apiParams(query);
  qs.set("limit", "200");
  return req(`/api/incidents?${qs}`);
}

export function getIncident(id: number): Promise<IncidentDetail> {
  if (mock.isMock) return fake(() => mock.mockIncidentDetail(id));
  return req(`/api/incidents/${id}`);
}

// 사건 페이지 "대상"에서 미끼 경로를 더 볼 때: 그 사건이 두드린 미끼 주소 전부를 limit개씩
export function getDecoyPaths(id: number, limit: number, offset = 0): Promise<DecoyPathList> {
  if (mock.isMock) return fake(() => mock.mockDecoyPaths(id, limit, offset));
  return req(`/api/incidents/${id}/decoy-paths?limit=${limit}&offset=${offset}`);
}

export function updateIncident(id: number, status: Status, note?: string): Promise<Incident> {
  if (mock.isMock) return fake(() => mock.mockUpdate(id, status, note));
  return req(`/api/incidents/${id}`, { method: "PATCH", body: JSON.stringify({ status, note }) });
}

export function getPipeline(): Promise<Pipeline> {
  if (mock.isMock) return fake(mock.mockPipeline);
  return req("/api/pipeline");
}

export function getDashboard(range: Range): Promise<DashboardData> {
  if (mock.isMock) return fake(() => mock.mockDashboard(range));
  return req(`/api/dashboard?range=${range}`);
}

// 상황판의 열린 사건 목록 (observe 는 API 가 뺌)
export function listOpenIncidents(): Promise<IncidentList> {
  if (mock.isMock) return fake(mock.mockOpenIncidents);
  return req("/api/incidents?open=true&limit=200");
}

// 상황판: 근거 묶음 5개 + 판정 변화 2개. 사건 페이지(full): 전부
export function getStoryline(id: number, full = false): Promise<Storyline> {
  if (mock.isMock) return fake(() => (full ? mock.mockStoryline(id, 100, 100) : mock.mockStoryline(id)));
  return req(`/api/incidents/${id}/storyline${full ? "?limit=100&verdicts=100" : ""}`);
}

// 룰 정보: API가 시작할 때 읽어 둔 것이라 바뀌지 않으므로 한 번만 부르고 재사용 (실패하면 다음에 다시)
let rulesOnce: Promise<RuleList> | null = null;
export function getRules(): Promise<RuleList> {
  if (mock.isMock) return fake(mock.mockRules);
  rulesOnce ??= req<RuleList>("/api/rules").catch((e) => { rulesOnce = null; throw e; });
  return rulesOnce;
}

// 사건 페이지에서 근거 묶음 한 줄을 펼칠 때
export function getHits(id: number, kind: string, title: string, limit: number): Promise<Hits> {
  if (mock.isMock) return fake(() => mock.mockHits(id, kind, title, limit));
  const q = new URLSearchParams({ kind, title, limit: String(limit) });
  return req(`/api/incidents/${id}/hits?${q}`);
}

// 미끼 설정 (Decoys 화면, docs/DASHBOARD.md 5-3절)
export function getDecoyConfig(): Promise<DecoyConfig> {
  if (mock.isMock) return fake(mock.mockDecoyConfig);
  return req("/api/decoys/config");
}

// 바로 적용: nginx 설정을 바꾸고 다시 읽음. 머리글 X-Xetra-Action 이 없으면 API가 거절함 (다른 사이트가 몰래 보내지 못하게)
export function applyDecoyConfig(on: Record<DecoyGroupKey, boolean>, rename: boolean): Promise<DecoyApplyResult> {
  if (mock.isMock) return new Promise((ok) => setTimeout(() => ok(mock.mockApplyDecoys(on, rename)), 900));
  return req("/api/decoys/config", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Xetra-Action": "apply-decoys" },
    body: JSON.stringify({ on, rename }),
  });
}

// 미끼 현황 (Decoys 화면 "현황" 탭): 기간 안에 미끼에 닿은 출처, 미끼 줄기별 단계, 미끼별, 걸린 출처
export function getDecoyStatus(range: Range): Promise<DecoyStatus> {
  if (mock.isMock) return fake(() => mock.mockDecoyStatus(range));
  return req(`/api/decoys/status?range=${range}`);
}
