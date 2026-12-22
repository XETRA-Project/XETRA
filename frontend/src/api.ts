import type { DashboardData, Hits, Range, Storyline } from "./dashboard/types";
import type { DecoyApplyResult, DecoyConfig, DecoyGroupKey, DecoyStatus, DecoyPathList, Incident, IncidentDetail, IncidentList, NewUser, Pipeline, RuleList, Status, User, UserChange, UserList, UserSaved } from "./types";
import { apiParams, type ListQuery } from "./listQuery";
import * as mock from "./mock";

// 목업 모드(?mock)에서는 서버 대신 mock.ts 의 데이터를 씀
const fake = <T>(make: () => T): Promise<T> => new Promise((ok, fail) => { try { ok(make()); } catch (e) { fail(e); } });

// 서버가 거절한 요청. status 로 401(로그인 필요)·403(권한 없음) 등을 가림
export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message); }
}

// 로그인이 끝났거나(12시간) 관리자가 계정을 막으면 다음 요청이 401 이 됨. 그때 로그인 창으로 돌아가게 auth.tsx 가 듣는 곳
let onSignedOut: (() => void) | null = null;
export function whenSignedOut(f: (() => void) | null) { onSignedOut = f; }

// 모든 요청에 X-Xetra-Request: 1 (GET 이 아닌 요청은 이 머리글이 없으면 API 가 거절함. 다른 사이트가 몰래 보내지 못하게, docs/DASHBOARD.md 5-4절)
async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", "X-Xetra-Request": "1", ...(init?.headers as Record<string, string> | undefined) },
  });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    // 로그인 API 의 401 은 "아이디나 비밀번호가 틀림"이라 로그인 창이 직접 알림
    if (r.status === 401 && !path.startsWith("/api/auth/")) onSignedOut?.();
    throw new ApiError(typeof body.detail === "string" ? body.detail : `요청 실패 (${r.status})`, r.status);
  }
  return r.json() as Promise<T>;
}

const post = (body: unknown): RequestInit => ({ method: "POST", body: JSON.stringify(body) });

// 로그인 (docs/DASHBOARD.md 5-4절). 목업 모드는 서버 없이 관리자로 보임
export function getSetup(): Promise<{ needs_admin: boolean }> {
  if (mock.isMock) return fake(() => ({ needs_admin: false }));
  return req("/api/auth/setup");
}

export function getMe(): Promise<User> {
  if (mock.isMock) return fake(mock.mockMe);
  return req("/api/auth/me");
}

export function login(username: string, password: string): Promise<User> {
  if (mock.isMock) return new Promise((ok, fail) => setTimeout(() => { try { ok(mock.mockLogin(username)); } catch (e) { fail(e); } }, 400));
  return req("/api/auth/login", post({ username, password }));
}

export function logout(): Promise<unknown> {
  if (mock.isMock) return fake(() => ({ ok: true }));
  return req("/api/auth/logout", { method: "POST" });
}

// 지금 비밀번호가 틀리면 400, 새 비밀번호가 규칙에 맞지 않으면 422. 다른 곳의 로그인은 끊김
export function changePassword(current_password: string, new_password: string): Promise<User> {
  if (mock.isMock) return new Promise((ok) => setTimeout(() => ok(mock.mockPasswordChanged()), 400));
  return req("/api/auth/password", post({ current_password, new_password }));
}

// 사용자 관리 (Users 화면). 목록은 관리자와 can_view_users, 나머지는 관리자만
export function listUsers(): Promise<UserList> {
  if (mock.isMock) return fake(mock.mockUsers);
  return req("/api/users");
}

export function createUser(u: NewUser): Promise<UserSaved> {
  if (mock.isMock) return new Promise((ok, fail) => setTimeout(() => { try { ok(mock.mockCreateUser(u)); } catch (e) { fail(e); } }, 400));
  return req("/api/users", post(u));
}

export function updateUser(id: number, change: UserChange): Promise<UserSaved> {
  if (mock.isMock) return new Promise((ok, fail) => setTimeout(() => { try { ok(mock.mockUpdateUser(id, change)); } catch (e) { fail(e); } }, 400));
  return req(`/api/users/${id}`, { method: "PATCH", body: JSON.stringify(change) });
}

export function deleteUser(id: number): Promise<{ ok: boolean; username: string }> {
  if (mock.isMock) return new Promise((ok, fail) => setTimeout(() => { try { ok(mock.mockDeleteUser(id)); } catch (e) { fail(e); } }, 400));
  return req(`/api/users/${id}`, { method: "DELETE" });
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

// 대시보드의 열린 사건 목록 (observe 는 API 가 뺌)
export function listOpenIncidents(): Promise<IncidentList> {
  if (mock.isMock) return fake(mock.mockOpenIncidents);
  return req("/api/incidents?open=true&limit=200");
}

// 대시보드: 근거 묶음 5개 + 판정 변화 2개. 사건 페이지(full): 전부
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
    headers: { "X-Xetra-Action": "apply-decoys" },
    body: JSON.stringify({ on, rename }),
  });
}

// 미끼 현황 (Decoys 화면 "현황" 탭): 기간 안에 미끼에 닿은 출처, 미끼 줄기별 단계, 미끼별, 걸린 출처
export function getDecoyStatus(range: Range): Promise<DecoyStatus> {
  if (mock.isMock) return fake(() => mock.mockDecoyStatus(range));
  return req(`/api/decoys/status?range=${range}`);
}
