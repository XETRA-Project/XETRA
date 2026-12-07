import type { DashboardData, Hits, Range, Storyline } from "./dashboard/types";
import type { Incident, IncidentDetail, IncidentList, Pipeline, Status } from "./types";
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

export function listIncidents(): Promise<IncidentList> {
  if (mock.isMock) return fake(mock.mockAllIncidents);
  return req("/api/incidents?limit=200");
}

export function getIncident(id: number): Promise<IncidentDetail> {
  if (mock.isMock) return fake(() => mock.mockIncidentDetail(id));
  return req(`/api/incidents/${id}`);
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

// 사건 페이지에서 근거 묶음 한 줄을 펼칠 때
export function getHits(id: number, kind: string, title: string, limit: number): Promise<Hits> {
  if (mock.isMock) return fake(() => mock.mockHits(id, kind, title, limit));
  const q = new URLSearchParams({ kind, title, limit: String(limit) });
  return req(`/api/incidents/${id}/hits?${q}`);
}
