// Typed client for the Sealant API. Hand-written for M1; generated from the
// OpenAPI spec once utoipa lands (docs/PLAN.md section 6).

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Scan {
  id: string;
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

async function request<T>(path: string, init: RequestInit = {}, signal?: AbortSignal): Promise<T> {
  const res = await fetch(path, {
    ...init,
    credentials: "same-origin",
    headers: init.body ? { "content-type": "application/json" } : {},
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

export const api = {
  config: (signal?: AbortSignal) => request<{ turnstile_site_key: string }>("/api/config", {}, signal),
  presets: (signal?: AbortSignal) => request<Preset[]>("/api/presets", {}, signal),
  startGuestSession: (turnstileToken: string) =>
    request<{ expires_at: string }>("/api/guest/session", {
      method: "POST",
      body: JSON.stringify({ turnstile_token: turnstileToken }),
    }),
  createScan: (url: string, preset: string) =>
    request<{ id: string }>("/api/scans", { method: "POST", body: JSON.stringify({ url, preset }) }),
  report: (id: string, signal?: AbortSignal) => request<Report>(`/api/scans/${encodeURIComponent(id)}`, {}, signal),
  cancel: (id: string) => request<undefined>(`/api/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
  eventsUrl: (id: string) => `/api/scans/${encodeURIComponent(id)}/events`,
};
