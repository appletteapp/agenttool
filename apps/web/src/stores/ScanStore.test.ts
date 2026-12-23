import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ScanStore, groupBySeverity } from "./ScanStore";
import type { Finding, Report } from "../lib/api";

class FakeEventSource {
  static last: FakeEventSource | null = null;
  onmessage: ((m: MessageEvent<string>) => void) | null = null;
  closed = false;
  constructor(readonly url: string) {
    FakeEventSource.last = this;
  }
  close() {
    this.closed = true;
  }
  send(data: unknown) {
    this.onmessage?.({ data: JSON.stringify(data) } as MessageEvent<string>);
  }
}

function report(status: Report["scan"]["status"]): Report {
  return {
    scan: {
      id: "s1", workspace_id: null, downgraded_reason: null, target_url: "https://a.example/", target_host: "a.example", ai_status: "none", ai_tokens: 0, ai_cost_micros: null, ai_bridge_model: null, preset_id: "quick-check", verified: false, status, error: null,
      score: status === "done" ? 60 : null, grade: status === "done" ? "D" : null, summary: null, requests_made: 0, stack: null,
      created_at: "", started_at: null, finished_at: null, expires_at: "",
    },
    findings: [],
    shareable: false,
  };
}

describe("ScanStore", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("EventSource", FakeEventSource);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("follows live events, then reloads the report when done", async () => {
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify(report("running"))));
    const store = new ScanStore("s1");
    await store.start();
    const es = FakeEventSource.last;
    expect(es?.url).toBe("/api/scans/s1/events");

    es?.send({ kind: "stage", stage: "recon", state: "done", detail: "4 pages" });
    es?.send({ kind: "finding", check_id: "web.cors", title: "CORS open", severity: "high", location: "/" });
    es?.send({ kind: "skipped", check_id: "backend.rls", reason: "Verify ownership to run this test." });
    expect(store.stages.recon).toMatchObject({ state: "done", detail: "4 pages" });
    expect(store.live.map((f) => f.title)).toEqual(["CORS open"]);
    expect(store.skipped).toBe(1);

    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify(report("done"))));
    es?.send({ kind: "done", score: 60, grade: "D", findings: 1, requests: 20 });
    expect(es?.closed).toBe(true);
    await vi.waitFor(() => {
      expect(store.report?.scan.grade).toBe("D");
    });
    expect(store.ended).toBe("done");
  });

  it("shows the API's message when the scan isn't yours", async () => {
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ error: "Not found." }), { status: 404 }));
    const store = new ScanStore("nope");
    await store.start();
    expect(store.error).toBe("Not found.");
  });
});

describe("groupBySeverity", () => {
  it("orders worst first and drops empty groups", () => {
    const f = (severity: Finding["severity"]) => ({ severity }) as Finding;
    const groups = groupBySeverity([f("low"), f("critical"), f("low")]);
    expect(groups.map(([s, l]) => [s, l.length])).toEqual([
      ["critical", 1],
      ["low", 2],
    ]);
  });
});
