import { action, makeObservable, observable, runInAction } from "mobx";
import { api, ApiError, type AiOutput, type AiReport, type AiTask } from "../lib/api";

/** The user's own Ollama, reached from this tab (docs/AI.md "Local Ollama"). */
export const LOCAL_OLLAMA = "http://localhost:11434/api/chat";
const POLL_MS = 3000;
const BUSY: AiReport["status"][] = ["queued", "running", "waiting_local"];

export interface AskTurn {
  question: string;
  answer: string;
  answerable: boolean;
  findingIds: string[];
  source: string;
}

/**
 * A report's AI text: loads it, polls while it's being written, and, when
 * the user chose their local Ollama, runs pending requests against it and
 * posts the replies back for the worker to validate.
 */
export class AiStore {
  report: AiReport | null = null;
  error: string | null = null;
  bridgeError: string | null = null;
  bridgeRunning = false;
  asking = false;
  turns: AskTurn[] = [];

  private timer: number | undefined;
  private abort = new AbortController();
  private inFlight = new Set<string>();

  constructor(readonly scanId: string) {
    makeObservable<AiStore, "setReport">(this, {
      report: observable.ref,
      error: observable,
      bridgeError: observable,
      bridgeRunning: observable,
      asking: observable,
      turns: observable,
      setReport: action,
    });
  }

  get busy(): boolean {
    return this.report !== null && BUSY.includes(this.report.status);
  }

  output(task: AiTask, subject: string): AiOutput | undefined {
    return this.report?.outputs.find((o) => o.task === task && o.subject === subject);
  }

  async start(): Promise<void> {
    await this.load();
  }

  dispose(): void {
    this.abort.abort();
    window.clearTimeout(this.timer);
  }

  private setReport(r: AiReport): void {
    this.report = r;
  }

  private async load(): Promise<void> {
    try {
      const r = await api.ai(this.scanId, this.abort.signal);
      this.setReport(r);
      if (this.bridgeRunning && r.bridge_model) await this.runBridge();
      if (BUSY.includes(r.status)) this.timer = window.setTimeout(() => void this.load(), POLL_MS);
      else runInAction(() => (this.bridgeRunning = false));
    } catch (e) {
      if (this.abort.signal.aborted) return;
      runInAction(() => (this.error = e instanceof ApiError ? e.message : "Couldn't load the AI text."));
    }
  }

  /** Queues the AI pass on the user's local Ollama and starts answering from this tab. */
  async runOnLocalModel(model: string): Promise<void> {
    runInAction(() => {
      this.bridgeError = null;
      this.bridgeRunning = true;
    });
    try {
      await api.rerunAi(this.scanId, model);
    } catch (e) {
      // Already queued is fine: keep answering.
      if (!(e instanceof ApiError && e.status === 429)) {
        runInAction(() => {
          this.bridgeRunning = false;
          this.bridgeError = e instanceof ApiError ? e.message : "Couldn't start.";
        });
        return;
      }
    }
    window.clearTimeout(this.timer);
    await this.load();
  }

  private async runBridge(): Promise<void> {
    let pending;
    try {
      pending = await api.bridgePending(this.scanId, this.abort.signal);
    } catch {
      return;
    }
    for (const req of pending) {
      if (this.inFlight.has(req.id)) continue;
      this.inFlight.add(req.id);
      void this.answer(req.id, req.body);
    }
  }

  private async answer(id: string, body: unknown): Promise<void> {
    try {
      const res = await fetch(LOCAL_OLLAMA, { method: "POST", body: JSON.stringify(body), signal: this.abort.signal });
      if (!res.ok) throw new Error(`Ollama answered ${res.status}`);
      const reply: unknown = await res.json();
      await api.bridgeAnswer(this.scanId, id, reply);
    } catch {
      if (this.abort.signal.aborted) return;
      runInAction(
        () =>
          (this.bridgeError =
            "Couldn't reach Ollama on this computer. Check that it's running and that OLLAMA_ORIGINS includes this site."),
      );
    } finally {
      this.inFlight.delete(id);
    }
  }

  async ask(question: string): Promise<void> {
    runInAction(() => {
      this.asking = true;
      this.error = null;
    });
    try {
      const r = await api.ask(this.scanId, question);
      runInAction(() =>
        this.turns.push({
          question,
          answer: r.answer.answer,
          answerable: r.answer.answerable,
          findingIds: r.answer.finding_ids,
          source: r.source,
        }),
      );
    } catch (e) {
      runInAction(() => (this.error = e instanceof ApiError ? e.message : "Couldn't answer that."));
    } finally {
      runInAction(() => (this.asking = false));
    }
  }
}

/** Text fields of an AI output, safely: anything that isn't a string becomes "". */
export function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

export function strs(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}
