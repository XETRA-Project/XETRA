import type { Incident, IncidentDetail, IncidentList, Pipeline, Status } from "./types";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...init });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(typeof body.detail === "string" ? body.detail : `요청 실패 (${r.status})`);
  }
  return r.json() as Promise<T>;
}

export function listIncidents(): Promise<IncidentList> {
  return req("/api/incidents?limit=200");
}

export function getIncident(id: number): Promise<IncidentDetail> {
  return req(`/api/incidents/${id}`);
}

export function updateIncident(id: number, status: Status, note?: string): Promise<Incident> {
  return req(`/api/incidents/${id}`, { method: "PATCH", body: JSON.stringify({ status, note }) });
}

export function getPipeline(): Promise<Pipeline> {
  return req("/api/pipeline");
}
