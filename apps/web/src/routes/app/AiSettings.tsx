import { Component, type SyntheticEvent } from "react";
import { Button } from "../../components/Button";
import { Input } from "../../components/Input";
import { Panel } from "../../components/Panel";
import { api, ApiError, type AiKey, type AiSettings, type AiTask, type RouteSpec, type Workspace } from "../../lib/api";

const msg = (e: unknown, fallback: string) => (e instanceof ApiError ? e.message : fallback);

const PROVIDERS: { id: AiKey["provider"]; name: string }[] = [
  { id: "anthropic", name: "Anthropic (Claude)" },
  { id: "openai", name: "OpenAI" },
  { id: "gemini", name: "Google Gemini" },
  { id: "openai_compatible", name: "OpenAI-compatible (OpenRouter, Groq, Mistral...)" },
];

const TASKS: { id: AiTask; label: string }[] = [
  { id: "triage", label: "Triage" },
  { id: "explain", label: "Explanations" },
  { id: "fix", label: "Fixes" },
  { id: "fix_prompts", label: "Fix prompts" },
  { id: "summary", label: "Summary" },
  { id: "attack_paths", label: "Attack paths" },
  { id: "ask", label: "Ask about this report" },
];

const usd = (micros: number) => `$${(micros / 1_000_000).toFixed(2)}`;

interface NewKey {
  provider: AiKey["provider"];
  label: string;
  key: string;
  baseUrl: string;
  cap: string;
}

interface State {
  s: AiSettings | null;
  routes: Partial<Record<AiTask, RouteSpec[]>>;
  draft: NewKey;
  tested: Record<string, { ok: boolean; note: string; models: string[] }>;
  pick: Record<string, string>;
  error: string | null;
  note: string | null;
}

const EMPTY: NewKey = { provider: "anthropic", label: "", key: "", baseUrl: "", cap: "" };

export class AiSettingsPanel extends Component<{ ws: Workspace }, State> {
  override state: State = { s: null, routes: {}, draft: EMPTY, tested: {}, pick: {}, error: null, note: null };
  private abort = new AbortController();

  override componentDidMount() {
    void this.load();
  }

  override componentDidUpdate(prev: { ws: Workspace }) {
    if (prev.ws.workspace_id !== this.props.ws.workspace_id) void this.load();
  }

  override componentWillUnmount() {
    this.abort.abort();
  }

  private get canEdit() {
    return this.props.ws.role === "owner" || this.props.ws.role === "admin";
  }

  private load = async () => {
    try {
      const s = await api.aiSettings(this.props.ws.workspace_id, this.abort.signal);
      this.setState({ s, routes: s.routes, error: null });
    } catch (e) {
      if (!this.abort.signal.aborted) this.setState({ error: msg(e, "Couldn't load AI settings.") });
    }
  };

  private save = async (offCloud: boolean, routes: Partial<Record<AiTask, RouteSpec[]>>) => {
    try {
      await api.putAiSettings(this.props.ws.workspace_id, { off_cloud: offCloud, routes });
      this.setState({ note: "Saved.", error: null });
      await this.load();
    } catch (e) {
      this.setState({ error: msg(e, "Couldn't save."), note: null });
    }
  };

  private addKey = async (e: SyntheticEvent) => {
    e.preventDefault();
    const d = this.state.draft;
    const cap = d.cap.trim() ? Number(d.cap) : undefined;
    try {
      await api.addAiKey(this.props.ws.workspace_id, {
        provider: d.provider,
        label: d.label,
        key: d.key,
        ...(d.provider === "openai_compatible" ? { base_url: d.baseUrl } : {}),
        ...(cap !== undefined && Number.isFinite(cap) ? { monthly_cap_usd: cap } : {}),
      });
      // The key leaves the page's state as soon as it's saved.
      this.setState({ draft: EMPTY, error: null, note: "Key saved. Only its last four characters are kept visible." });
      await this.load();
    } catch (err) {
      this.setState({ error: msg(err, "Couldn't save the key.") });
    }
  };

  private test = async (k: AiKey) => {
    try {
      const r = await api.testAiKey(this.props.ws.workspace_id, k.id);
      const models = (r.models ?? []).map((m) => m.id);
      this.setState((st) => ({
        tested: {
          ...st.tested,
          [k.id]: { ok: r.ok, note: r.ok ? `Connected. ${models.length} models available.` : (r.error ?? "Couldn't connect."), models },
        },
        pick: { ...st.pick, [k.id]: st.pick[k.id] ?? models[0] ?? "" },
      }));
    } catch (e) {
      this.setState({ error: msg(e, "Couldn't test the key.") });
    }
  };

  private applyToEveryTask = (k: AiKey) => {
    const model = this.state.pick[k.id];
    if (!model || !this.state.s) return;
    const routes: Partial<Record<AiTask, RouteSpec[]>> = {};
    for (const t of TASKS) routes[t.id] = [{ key: k.id, model }];
    void this.save(this.state.s.off_cloud, routes);
  };

  private remove = async (k: AiKey) => {
    try {
      await api.deleteAiKey(this.props.ws.workspace_id, k.id);
      await this.load();
    } catch (e) {
      this.setState({ error: msg(e, "Couldn't remove the key.") });
    }
  };

  private setRoute(task: AiTask, slot: 0 | 1, part: keyof RouteSpec, value: string) {
    this.setState((st) => {
      const list = [...(st.routes[task] ?? [])];
      const cur = list[slot] ?? { key: "", model: "" };
      list[slot] = { ...cur, [part]: value };
      return { routes: { ...st.routes, [task]: list } };
    });
  }

  private cleanRoutes(): Partial<Record<AiTask, RouteSpec[]>> {
    const out: Partial<Record<AiTask, RouteSpec[]>> = {};
    for (const t of TASKS) {
      const list = (this.state.routes[t.id] ?? []).filter((r) => r.key && r.model.trim());
      if (list.length) out[t.id] = list.map((r) => ({ key: r.key, model: r.model.trim() }));
    }
    return out;
  }

  private keyOptions(s: AiSettings) {
    const opts = s.keys.map((k) => ({ id: k.id, name: `${k.label || k.provider} …${k.last4}` }));
    if (s.server.ollama_model) opts.push({ id: "ollama", name: "Self-hosted Ollama" });
    if (s.server.platform) opts.push({ id: "platform", name: "Sealant's AI" });
    return opts;
  }

  private defaultsText(s: AiSettings): string {
    if (s.keys.some((k) => k.provider === "anthropic")) return "Tasks without a model below use your first Anthropic key with the recommended Claude models.";
    if (s.server.ollama_model) return `Tasks without a model below use the self-hosted Ollama (${s.server.ollama_model}).`;
    if (s.server.platform) return "Tasks without a model below use Sealant's AI.";
    return "No AI is set up, so reports use rule-based text. Add a key, or run a report on your own Ollama from the report page.";
  }

  override render() {
    const { s, draft, tested, pick, error, note } = this.state;
    if (!s) return <Panel title="AI">{error ? <p className="text-danger">{error}</p> : <p className="text-muted">Loading...</p>}</Panel>;
    const edit = this.canEdit;
    const options = this.keyOptions(s);
    return (
      <Panel title="AI">
        <div className="flex flex-col gap-6" data-testid="ai-settings">
          <p className="max-w-[70ch] text-sm">{this.defaultsText(s)}</p>
          <label className="flex items-start gap-2">
            <input
              type="checkbox"
              checked={s.off_cloud}
              disabled={!edit}
              onChange={(e) => void this.save(e.target.checked, this.cleanRoutes())}
            />
            <span>
              Keep scan data off cloud AI
              <span className="block text-sm text-muted">Only Ollama (self-hosted or in your browser) or rule-based text is used.</span>
            </span>
          </label>

          <section>
            <h3 className="font-semibold">Your keys</h3>
            {s.keys.length === 0 ? <p className="text-sm text-muted">No keys yet.</p> : null}
            <ul className="mt-2 flex flex-col gap-3">
              {s.keys.map((k) => {
                const t = tested[k.id];
                return (
                  <li key={k.id} className="flex flex-col gap-2 border-t border-rule pt-3" data-testid={`ai-key-${k.last4}`}>
                    <div className="flex flex-wrap items-center gap-3">
                      <span className="font-medium">{k.label || PROVIDERS.find((p) => p.id === k.provider)?.name}</span>
                      <span className="font-mono text-sm">…{k.last4}</span>
                      {k.base_url ? <span className="font-mono text-sm text-muted break-all">{k.base_url}</span> : null}
                      <span className="text-sm text-muted">
                        {usd(k.month_spend_micros)} this month{k.monthly_cap_micros !== null ? ` of ${usd(k.monthly_cap_micros)} cap` : ""}
                      </span>
                    </div>
                    {edit ? (
                      <div className="flex flex-wrap items-center gap-3">
                        <Button variant="secondary" onClick={() => void this.test(k)}>
                          Test connection
                        </Button>
                        <Button variant="ghost" onClick={() => void this.remove(k)}>
                          Remove
                        </Button>
                      </div>
                    ) : null}
                    {t ? (
                      <div className="flex flex-wrap items-end gap-3">
                        <p className={`text-sm ${t.ok ? "" : "text-danger"}`} role="status">
                          {t.note}
                        </p>
                        {t.ok && t.models.length > 0 ? (
                          <>
                            <label className="flex flex-col gap-1 text-sm">
                              Model
                              <select
                                className="min-h-10 rounded-input border border-rule bg-surface px-3"
                                value={pick[k.id] ?? ""}
                                onChange={(e) => {
                                  this.setState({ pick: { ...pick, [k.id]: e.target.value } });
                                }}
                              >
                                {t.models.map((m) => (
                                  <option key={m} value={m}>
                                    {m}
                                  </option>
                                ))}
                              </select>
                            </label>
                            <Button variant="secondary" onClick={() => {
                              this.applyToEveryTask(k);
                            }}>
                              Use for every task
                            </Button>
                          </>
                        ) : null}
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </section>

          {edit ? (
            <form className="flex flex-col gap-3" onSubmit={(e) => void this.addKey(e)}>
              <h3 className="font-semibold">Add a key</h3>
              <label className="flex flex-col gap-1 text-sm font-medium">
                Provider
                <select
                  className="min-h-10 rounded-input border border-rule bg-surface px-3 font-normal"
                  value={draft.provider}
                  onChange={(e) => {
                    this.setState({ draft: { ...draft, provider: e.target.value as AiKey["provider"] } });
                  }}
                >
                  {PROVIDERS.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </label>
              <Input id="ai-key-label" label="Name (optional)" value={draft.label} maxLength={60} onChange={(e) => {
                this.setState({ draft: { ...draft, label: e.target.value } });
              }} />
              {draft.provider === "openai_compatible" ? (
                <Input id="ai-key-base" label="Base URL" mono placeholder="https://openrouter.ai/api/v1" hint="Public https only." value={draft.baseUrl} onChange={(e) => {
                  this.setState({ draft: { ...draft, baseUrl: e.target.value } });
                }} />
              ) : null}
              <Input id="ai-key-secret" label="API key" type="password" autoComplete="off" mono value={draft.key} onChange={(e) => {
                this.setState({ draft: { ...draft, key: e.target.value } });
              }} />
              <Input id="ai-key-cap" label="Monthly spending cap in US dollars (optional)" type="number" min="0" step="1" value={draft.cap} onChange={(e) => {
                this.setState({ draft: { ...draft, cap: e.target.value } });
              }} />
              <p className="text-sm text-muted">Keys are encrypted at rest. Your own keys never use Sealant credits.</p>
              <Button type="submit" disabled={!draft.key.trim()}>
                Save key
              </Button>
            </form>
          ) : null}

          <section>
            <h3 className="font-semibold">Model per task</h3>
            <p className="text-sm text-muted">A primary model and an optional fallback. If both fail, the report uses rule-based text.</p>
            <div className="mt-2 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="text-muted">
                  <tr>
                    <th className="pr-3 font-medium">Task</th>
                    <th className="pr-3 font-medium">Primary</th>
                    <th className="font-medium">Fallback</th>
                  </tr>
                </thead>
                <tbody>
                  {TASKS.map((t) => (
                    <tr key={t.id} className="border-t border-rule">
                      <td className="py-2 pr-3">{t.label}</td>
                      {([0, 1] as const).map((slot) => {
                        const r = this.state.routes[t.id]?.[slot] ?? { key: "", model: "" };
                        return (
                          <td key={slot} className="py-2 pr-3">
                            <div className="flex flex-wrap gap-1">
                              <select
                                aria-label={`${t.label} ${slot === 0 ? "primary" : "fallback"} key`}
                                className="min-h-8 rounded-input border border-rule bg-surface px-2"
                                disabled={!edit}
                                value={r.key}
                                onChange={(e) => {
                                  this.setRoute(t.id, slot, "key", e.target.value);
                                }}
                              >
                                <option value="">Default</option>
                                {options.map((o) => (
                                  <option key={o.id} value={o.id}>
                                    {o.name}
                                  </option>
                                ))}
                              </select>
                              <input
                                aria-label={`${t.label} ${slot === 0 ? "primary" : "fallback"} model`}
                                className="min-h-8 w-40 rounded-input border border-rule bg-surface px-2 font-mono"
                                disabled={!edit}
                                placeholder={slot === 0 ? s.anthropic_defaults[t.id][0] : ""}
                                value={r.model}
                                onChange={(e) => {
                                  this.setRoute(t.id, slot, "model", e.target.value);
                                }}
                              />
                            </div>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {edit ? (
              <Button className="mt-3" variant="secondary" onClick={() => void this.save(s.off_cloud, this.cleanRoutes())}>
                Save models
              </Button>
            ) : null}
          </section>

          <section>
            <h3 className="font-semibold">Usage this month</h3>
            {s.usage.length === 0 ? (
              <p className="text-sm text-muted">No AI calls yet this month.</p>
            ) : (
              <table className="mt-2 w-full text-left text-sm">
                <thead className="text-muted">
                  <tr>
                    <th className="pr-3 font-medium">Model</th>
                    <th className="pr-3 font-medium">Calls</th>
                    <th className="pr-3 font-medium">Tokens in / out</th>
                    <th className="font-medium">Estimated cost</th>
                  </tr>
                </thead>
                <tbody>
                  {s.usage.map((u) => (
                    <tr key={`${u.source}-${u.provider}-${u.model}`} className="border-t border-rule">
                      <td className="py-1 pr-3 font-mono">{u.model}</td>
                      <td className="py-1 pr-3">{u.calls}</td>
                      <td className="py-1 pr-3">
                        {u.input_tokens.toLocaleString()} / {u.output_tokens.toLocaleString()}
                      </td>
                      <td className="py-1">{u.cost_micros === null ? "Not known" : usd(u.cost_micros)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
          {note ? <p className="text-sm" role="status">{note}</p> : null}
          {error ? <p className="text-sm text-danger" role="alert">{error}</p> : null}
        </div>
      </Panel>
    );
  }
}
