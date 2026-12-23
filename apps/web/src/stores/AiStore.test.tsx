import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { AiStore, LOCAL_OLLAMA } from "./AiStore";
import { FixPromptTabs } from "../routes/ReportAi";
import type { AiOutput, AiReport } from "../lib/api";

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }));

function aiReport(status: AiReport["status"]): AiReport {
  return { status, tokens: 0, cost_micros: null, bridge_model: "gemma3:12b", outputs: [] };
}

describe("AiStore", () => {
  type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
  let fetchMock: ReturnType<typeof vi.fn<Fetch>>;

  beforeEach(() => {
    fetchMock = vi.fn<Fetch>();
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("runs pending requests on the local Ollama and posts the raw reply back", async () => {
    const ollamaReply = { message: { role: "assistant", content: "{}" }, done: true };
    fetchMock.mockImplementation((url: string, init?: RequestInit): Promise<Response> => {
      if (url === "/api/scans/s1/ai" && init?.method === "POST") return json(null, 202);
      if (url === "/api/scans/s1/ai") return json(aiReport("waiting_local"));
      if (url === "/api/scans/s1/ai/requests") return json([{ id: "r1", task: "summary", body: { model: "gemma3:12b" } }]);
      if (url === LOCAL_OLLAMA) return json(ollamaReply);
      if (url === "/api/scans/s1/ai/requests/r1") return Promise.resolve(new Response(null, { status: 204 }));
      return json({ error: "unexpected" }, 500);
    });
    const store = new AiStore("s1");
    await store.runOnLocalModel("gemma3:12b");
    await vi.waitFor(() => {
      const posted = fetchMock.mock.calls.find(([u]) => u === "/api/scans/s1/ai/requests/r1");
      expect(posted).toBeTruthy();
      expect(JSON.parse((posted?.[1] as RequestInit).body as string)).toEqual(ollamaReply);
    });
    const local = fetchMock.mock.calls.find(([u]) => u === LOCAL_OLLAMA);
    expect(JSON.parse((local?.[1] as RequestInit).body as string)).toEqual({ model: "gemma3:12b" });
    store.dispose();
  });

  it("says how to fix it when the local model can't be reached", async () => {
    fetchMock.mockImplementation((url: string, init?: RequestInit): Promise<Response> => {
      if (url === "/api/scans/s1/ai" && init?.method === "POST") return json(null, 202);
      if (url === "/api/scans/s1/ai") return json(aiReport("waiting_local"));
      if (url === "/api/scans/s1/ai/requests") return json([{ id: "r1", task: "summary", body: {} }]);
      return Promise.reject(new TypeError("Failed to fetch"));
    });
    const store = new AiStore("s1");
    await store.runOnLocalModel("gemma3:12b");
    await vi.waitFor(() => {
      expect(store.bridgeError).toContain("OLLAMA_ORIGINS");
    });
    store.dispose();
  });
});

describe("FixPromptTabs", () => {
  it("renders model text as text, never as HTML", () => {
    const o: AiOutput = {
      task: "fix_prompts",
      subject: "web.headers.csp",
      output: { lovable: '<img src=x onerror="alert(1)">Add a CSP header', bolt: "b", v0: "v", cursor: "c", claude_code: "cc", replit: "r" },
      prompt_version: "fix_prompts.v1+rules.v1",
      provider: "anthropic",
      model: "claude-sonnet-5-5",
      source: "byok",
    };
    const { container } = render(<FixPromptTabs o={o} />);
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText(/onerror/)).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Claude Code" })).toBeTruthy();
  });
});
