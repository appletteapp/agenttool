import { action, makeObservable, observable, runInAction } from "mobx";
import { api, ApiError, type Finding, type Report, type ScanEvent, type Severity } from "../lib/api";
import { AiStore } from "./AiStore";

export const STAGES = [
  { id: "intake", label: "Intake" },
  { id: "recon", label: "Recon" },
  { id: "analyse", label: "Scripts" },
  { id: "checks", label: "Checks" },
  { id: "summary", label: "Summary" },
] as const;

export interface StageState {
  state: "waiting" | "started" | "done";
  detail: string | null;
  at: number | null;
}

export interface LiveFinding {
  key: string;
  title: string;
  severity: Severity;
  location: string;
}

/** One scan: live events over SSE, then the stored report. */
export class ScanStore {
  report: Report | null = null;
  error: string | null = null;
  stages: Record<string, StageState> = Object.fromEntries(
    STAGES.map((s) => [s.id, { state: "waiting", detail: null, at: null }]),
  );
  live: LiveFinding[] = [];
  skipped = 0;
  log: string[] = [];
  ended: "done" | "failed" | "cancelled" | null = null;
  endMessage: string | null = null;
  /** The report's AI text, loaded once the scan is done. */
  readonly ai: AiStore;
  private aiStarted = false;

  private source: EventSource | null = null;
  private abort = new AbortController();
  private startedAt = Date.now();

  constructor(readonly id: string) {
    this.ai = new AiStore(id);
    makeObservable<ScanStore, "apply">(this, {
      report: observable.ref,
      error: observable,
      stages: observable,
      live: observable,
      skipped: observable,
      log: observable,
      ended: observable,
      endMessage: observable,
      apply: action,
    });
  }

  async start(): Promise<void> {
    await this.loadReport();
    const status = this.report?.scan.status;
    if (status === "queued" || status === "running") this.connect();
  }

  dispose(): void {
    this.ai.dispose();
    this.abort.abort();
    this.source?.close();
    this.source = null;
  }

  async cancel(): Promise<void> {
    try {
      await api.cancel(this.id);
    } catch (e) {
      runInAction(() => (this.error = e instanceof ApiError ? e.message : "Couldn't cancel the scan."));
    }
  }

  private async loadReport(): Promise<void> {
    try {
      const report = await api.report(this.id, this.abort.signal);
      runInAction(() => {
        this.report = report;
        const s = report.scan.status;
        if (s === "done" || s === "failed" || s === "cancelled") this.ended = s;
        if (s === "failed") this.endMessage = report.scan.error;
      });
      if (report.scan.status === "done" && !this.aiStarted) {
        this.aiStarted = true;
        void this.ai.start();
      }
    } catch (e) {
      if (this.abort.signal.aborted) return;
      runInAction(() => (this.error = e instanceof ApiError ? e.message : "Couldn't load this scan."));
    }
  }

  // EventSource reconnects by itself and sends Last-Event-ID, so the stream resumes.
  private connect(): void {
    const source = new EventSource(api.eventsUrl(this.id));
    this.source = source;
    source.onmessage = (msg: MessageEvent<string>) => {
      try {
        this.apply(JSON.parse(msg.data) as ScanEvent);
      } catch {
        // Ignore malformed events.
      }
    };
  }

  private apply(e: ScanEvent): void {
    const secs = ((Date.now() - this.startedAt) / 1000).toFixed(1);
    switch (e.kind) {
      case "stage": {
        const prev = this.stages[e.stage];
        if (prev) this.stages[e.stage] = { state: e.state === "done" ? "done" : "started", detail: e.detail ?? null, at: Date.now() };
        this.log.push(`${secs}s  ${e.stage} ${e.state}${e.detail ? ` (${e.detail})` : ""}`);
        break;
      }
      case "finding":
        this.live.push({ key: `${e.check_id}|${e.location}|${e.title}`, title: e.title, severity: e.severity, location: e.location });
        this.log.push(`${secs}s  ${e.severity}: ${e.title}`);
        break;
      case "skipped":
        this.skipped += 1;
        this.log.push(`${secs}s  skipped ${e.check_id}: ${e.reason}`);
        break;
      case "check_failed":
        this.log.push(`${secs}s  ${e.check_id} couldn't finish: ${e.error}`);
        break;
      case "done":
      case "failed":
      case "cancelled":
        this.ended = e.kind;
        this.endMessage = e.kind === "failed" ? e.error : null;
        this.log.push(`${secs}s  ${e.kind}`);
        this.source?.close();
        this.source = null;
        void this.loadReport();
        break;
    }
  }
}

export function groupBySeverity(findings: Finding[]): [Severity, Finding[]][] {
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  return order.map((s) => [s, findings.filter((f) => f.severity === s)] as [Severity, Finding[]]).filter(([, l]) => l.length > 0);
}
