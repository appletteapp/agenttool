// Typed client for the Sealant API. Hand-written for M1; generated from the
// OpenAPI spec once utoipa lands (docs/PLAN.md section 6).

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Scan {
  id: string;
  workspace_id: string | null;
  downgraded_reason: string | null;
  target_url: string;
  preset_id: string;
  verified: boolean;
  status: "queued" | "running" | "done" | "failed" | "cancelled";
  error: string | null;
  score: number | null;
  grade: string | null;
  summary: string | null;
  requests_made: number;
  /** Detected stack and stack pack (docs/PRESETS.md), once the scan is done. */
  stack: Stack | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  expires_at: string;
}

export interface Stack {
  items: { kind: string; name: string }[];
  pack: string;
}

export interface Finding {
  id: string;
  check_id: string;
  family: string;
  title: string;
  severity: Severity;
  confidence: "confirmed" | "likely" | "needs_review";
  cwe: number | null;
  owasp: string | null;
  location: string;
  evidence: string;
  impact: string;
  fix: string;
  status: string;
}

export interface Report {
  scan: Scan;
  findings: Finding[];
  shareable: boolean;
}

export interface Preset {
  id: string;
  name: string;
  pages: number;
}

/** One live progress event (crates/scanner-core/src/pipeline.rs `Event`). */
export type ScanEvent =
  | { kind: "stage"; stage: string; state: string; detail?: string | null }
  | { kind: "finding"; check_id: string; title: string; severity: Severity; location: string }
  | { kind: "skipped"; check_id: string; reason: string }
  | { kind: "check_failed"; check_id: string; error: string }
  | { kind: "done"; score: number; grade: string; findings: number; requests: number }
  | { kind: "failed"; error: string }
  | { kind: "cancelled" };

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** The session's CSRF token, sent on every write (set by SessionStore). */
let csrfToken: string | null = null;
export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

async function request<T>(path: string, init: RequestInit = {}, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = {};
  if (init.body) headers["content-type"] = "application/json";
  if (csrfToken && init.method && init.method !== "GET") headers["x-csrf-token"] = csrfToken;
  const res = await fetch(path, {
    ...init,
    credentials: "same-origin",
    headers,
    signal: signal ?? null,
  });
  if (res.status === 204) return undefined as T;
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const msg =
      body && typeof body === "object" && "error" in body && typeof body.error === "string"
        ? body.error
        : "Something went wrong. Try again.";
    throw new ApiError(res.status, msg);
  }
  return body as T;
}

const post = <T>(path: string, body: unknown = {}) => request<T>(path, { method: "POST", body: JSON.stringify(body) });
const patch = <T>(path: string, body: unknown) => request<T>(path, { method: "PATCH", body: JSON.stringify(body) });
const del = (path: string) => request<undefined>(path, { method: "DELETE" });
const ws = (id: string) => `/api/workspaces/${encodeURIComponent(id)}`;

export type Role = "owner" | "admin" | "member" | "viewer";

export interface Workspace {
  workspace_id: string;
  name: string;
  kind: "personal" | "team";
  role: Role;
  require_owner_2fa: boolean;
}

export interface Me {
  mfa_required: boolean;
  csrf_token: string;
  user?: { id: string; email: string; has_password: boolean; two_factor: boolean };
  workspaces?: Workspace[];
}

export interface ScanRow {
  id: string;
  target_url: string;
  preset_id: string;
  verified: boolean;
  status: Scan["status"];
  grade: string | null;
  score: number | null;
  created_at: string;
}

export interface Domain {
  id: string;
  workspace_id: string;
  host: string;
  method: "dns" | "file" | "meta";
  token: string;
  verified_at: string | null;
  last_checked_at: string | null;
  last_error: string | null;
}

export interface Member {
  user_id: string;
  email: string;
  role: Role;
  two_factor: boolean;
  joined_at: string;
}

export interface Invitation {
  id: string;
  email: string;
  role: Role;
  expires_at: string;
}

export interface AuditRow {
  id: number;
  action: string;
  target: string;
  actor: string | null;
  ip_prefix: string;
  at: string;
}

export interface SessionInfo {
  id: string;
  ip_prefix: string;
  user_agent: string;
  created_at: string;
  last_seen_at: string;
}

export const api = {
  config: (signal?: AbortSignal) =>
    request<{ turnstile_site_key: string; oauth: ("github" | "google")[] }>("/api/config", {}, signal),
  presets: (signal?: AbortSignal) => request<Preset[]>("/api/presets", {}, signal),
  startGuestSession: (turnstileToken: string) =>
    post<{ expires_at: string }>("/api/guest/session", { turnstile_token: turnstileToken }),
  createScan: (url: string, preset: string, workspaceId?: string) =>
    post<{ id: string; verified?: boolean }>("/api/scans", { url, preset, workspace_id: workspaceId }),
  report: (id: string, signal?: AbortSignal) => request<Report>(`/api/scans/${encodeURIComponent(id)}`, {}, signal),
  cancel: (id: string) => post<undefined>(`/api/scans/${encodeURIComponent(id)}/cancel`),
  eventsUrl: (id: string) => `/api/scans/${encodeURIComponent(id)}/events`,

  me: (signal?: AbortSignal) => request<Me>("/api/me", {}, signal),
  signup: (email: string, password: string) => post<{ message: string }>("/api/auth/signup", { email, password }),
  login: (email: string, password: string) => post<{ mfa_required: boolean }>("/api/auth/login", { email, password }),
  magicLink: (email: string) => post<{ message: string }>("/api/auth/magic-link", { email }),
  /** A link opened in another browser answers 409 with the address, and needs `confirm`. */
  consume: async (purpose: string, token: string, confirm = false): Promise<{ mfa_required: boolean } | { confirm_email: string }> => {
    const res = await fetch("/api/auth/consume", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ purpose, token, confirm }),
    });
    const body = (await res.json().catch(() => null)) as { mfa_required?: boolean; confirm_email?: string; error?: string } | null;
    if (res.status === 409 && body?.confirm_email) return { confirm_email: body.confirm_email };
    if (!res.ok) throw new ApiError(res.status, body?.error ?? "Something went wrong. Try again.");
    return { mfa_required: Boolean(body?.mfa_required) };
  },
  logout: () => post<undefined>("/api/auth/logout"),
  verify2fa: (body: { code?: string; recovery_code?: string }) => post<{ mfa_required: boolean }>("/api/auth/totp/verify", body),
  setup2fa: () => post<{ setup_key: string; otpauth_uri: string }>("/api/auth/totp/setup"),
  enable2fa: (code: string) => post<{ recovery_codes: string[] }>("/api/auth/totp/enable", { code }),
  disable2fa: (code: string) => post<undefined>("/api/auth/totp/disable", { code }),
  changePassword: (current: string | null, next: string) => post<undefined>("/api/auth/password", { current, new: next }),
  sessions: (signal?: AbortSignal) => request<{ current: string; sessions: SessionInfo[] }>("/api/sessions", {}, signal),
  revokeSession: (id: string) => del(`/api/sessions/${encodeURIComponent(id)}`),
  myAudit: (signal?: AbortSignal) => request<AuditRow[]>("/api/me/audit", {}, signal),
  acceptInvite: (token: string) => post<{ workspace_id: string }>("/api/invites/accept", { token }),

  createWorkspace: (name: string) => post<{ id: string }>("/api/workspaces", { name }),
  patchWorkspace: (id: string, body: { name?: string; require_owner_2fa?: boolean }) => patch<undefined>(ws(id), body),
  scans: (id: string, signal?: AbortSignal) => request<ScanRow[]>(`${ws(id)}/scans`, {}, signal),
  members: (id: string, signal?: AbortSignal) =>
    request<{ members: Member[]; invites: Invitation[] }>(`${ws(id)}/members`, {}, signal),
  setRole: (id: string, user: string, role: Role) => patch<undefined>(`${ws(id)}/members/${encodeURIComponent(user)}`, { role }),
  removeMember: (id: string, user: string) => del(`${ws(id)}/members/${encodeURIComponent(user)}`),
  invite: (id: string, email: string, role: Role) => post<undefined>(`${ws(id)}/invites`, { email, role }),
  revokeInvite: (id: string, invite: string) => del(`${ws(id)}/invites/${encodeURIComponent(invite)}`),
  audit: (id: string, signal?: AbortSignal) => request<AuditRow[]>(`${ws(id)}/audit`, {}, signal),
  domains: (id: string, signal?: AbortSignal) => request<Domain[]>(`${ws(id)}/domains`, {}, signal),
  addDomain: (id: string, host: string, method: Domain["method"]) => post<Domain>(`${ws(id)}/domains`, { host, method }),
  deleteDomain: (id: string, domain: string) => del(`${ws(id)}/domains/${encodeURIComponent(domain)}`),
  checkDomain: (id: string, domain: string) => post<undefined>(`${ws(id)}/domains/${encodeURIComponent(domain)}/check`),
};
