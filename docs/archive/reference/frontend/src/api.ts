import type { IncidentDetail, IncidentList, Incident, Status } from "./types";
import mockList from "./mock/incidents_list.json";
import mockDetail from "./mock/incident_detail.json";

// 주소 끝에 ?mock 을 붙이면 API 없이 예시 데이터로 화면 확인 (예: http://localhost:5173/?mock#/incidents)
export const MOCK = new URLSearchParams(location.search).has("mock");

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...init });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.detail ? String(body.detail) : `요청 실패 (${r.status})`);
  }
  return r.json() as Promise<T>;
}

export function listIncidents(params: Record<string, string>): Promise<IncidentList> {
  if (MOCK) return Promise.resolve(mockList as IncidentList);
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== ""));
  return req(`/api/incidents?${q}`);
}

export function getIncident(id: number): Promise<IncidentDetail> {
  if (MOCK) return Promise.resolve(mockDetail as unknown as IncidentDetail);
  return req(`/api/incidents/${id}`);
}

export function updateStatus(id: number, status: Status, note?: string): Promise<Incident> {
  if (MOCK) return Promise.resolve({ ...(mockDetail.incident as unknown as Incident), status });
  return req(`/api/incidents/${id}`, { method: "PATCH", body: JSON.stringify({ status, note }) });
}
