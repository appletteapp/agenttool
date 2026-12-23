import { Component, PureComponent, type SyntheticEvent } from "react";
import { observer } from "mobx-react";
import { CopyIcon, SparkleIcon } from "@phosphor-icons/react";
import { Button } from "../components/Button";
import { Input } from "../components/Input";
import { Panel } from "../components/Panel";
import { Tag } from "../components/Tag";
import type { AiOutput, Finding, Severity } from "../lib/api";
import { AiStore, str, strs } from "../stores/AiStore";

// Every string here came from a model or a template. React renders it as
// text; nothing is ever set as HTML.

const BUILDERS = [
  ["lovable", "Lovable"],
  ["bolt", "Bolt"],
  ["v0", "v0"],
  ["cursor", "Cursor"],
  ["claude_code", "Claude Code"],
  ["replit", "Replit"],
] as const;

function byline(o: AiOutput | undefined): string {
  if (!o) return "";
  if (o.source === "rules") return "Rule-based text";
  const where = o.source === "bridge" ? "your local model" : o.source === "ollama" ? "the self-hosted model" : o.model ?? "AI";
  return `Written by ${where}${o.source === "bridge" || o.source === "ollama" ? ` (${o.model ?? ""})` : ""}`;
}

class Byline extends PureComponent<{ o: AiOutput | undefined }> {
  override render() {
    const { o } = this.props;
    if (!o) return null;
    return (
      <p className="flex items-center gap-1 text-xs text-muted">
        {o.source === "rules" ? null : <SparkleIcon size={14} aria-hidden="true" />}
        {byline(o)}
      </p>
    );
  }
}

const STATUS_TEXT: Record<string, string> = {
  queued: "Writing explanations and fix prompts...",
  running: "Writing explanations and fix prompts...",
  waiting_local: "Waiting for your local model. Keep this tab open.",
  failed: "AI text couldn't be written for this report. Rule-based text is shown instead.",
};

export const AiStatus = observer(
  class AiStatus extends Component<{ ai: AiStore }> {
    override render() {
      const r = this.props.ai.report;
      if (!r) return null;
      const text = STATUS_TEXT[r.status];
      if (!text) return null;
      return (
        <p className="rounded-panel border border-rule bg-surface p-3 text-sm" role="status" data-testid="ai-status">
          {text}
        </p>
      );
    }
  },
);

const SEV_KINDS: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SummaryPanel = observer(
  class SummaryPanel extends Component<{ ai: AiStore; findings: Finding[]; onPick: (id: string) => void }> {
    override render() {
      const { ai, findings, onPick } = this.props;
      const summary = ai.output("summary", "scan");
      const paths = ai.output("attack_paths", "scan");
      const list = Array.isArray(paths?.output.paths) ? (paths.output.paths as Record<string, unknown>[]) : [];
      if (!summary) return null;
      const byKey = new Map(findings.map((f) => [f.dedupe_key, f]));
      return (
        <Panel title="Summary">
          <p className="font-medium" data-testid="ai-headline">
            {str(summary.output.headline)}
          </p>
          <p className="mt-1 max-w-[70ch]">{str(summary.output.body)}</p>
          <Byline o={summary} />
          {list.length > 0 ? (
            <section className="mt-4">
              <h3 className="font-semibold">Attack paths</h3>
              <p className="text-sm text-muted">Findings that together let an attacker do more. Suggested by AI: check them.</p>
              <ul className="mt-2 flex flex-col gap-3">
                {list.map((p, i) => {
                  const sev = SEV_KINDS.find((s) => s === p.severity) ?? "medium";
                  return (
                    <li key={i} className="flex flex-col gap-1">
                      <span className="flex flex-wrap items-center gap-2">
                        <Tag kind={sev} /> <span className="font-medium">{str(p.title)}</span>
                      </span>
                      <span className="text-sm">{str(p.narrative)}</span>
                      <span className="flex flex-wrap gap-2 text-sm">
                        {strs(p.finding_ids).map((id) => {
                          const f = byKey.get(id);
                          return f ? (
                            <button key={id} type="button" className="underline" onClick={() => {
                              onPick(f.id);
                            }}>
                              {f.title}
                            </button>
                          ) : null;
                        })}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </section>
          ) : null}
        </Panel>
      );
    }
  },
);

interface ExplainState {
  level: "builder" | "engineer";
}

class Explanation extends Component<{ o: AiOutput }, ExplainState> {
  override state: ExplainState = { level: "builder" };

  override render() {
    const { o } = this.props;
    const part = (o.output[this.state.level] ?? {}) as Record<string, unknown>;
    return (
      <section>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold">Explained</h3>
          <div role="group" aria-label="Reading level" className="flex gap-1">
            {(["builder", "engineer"] as const).map((l) => (
              <Button
                key={l}
                variant={this.state.level === l ? "secondary" : "ghost"}
                aria-pressed={this.state.level === l}
                className="min-h-8 px-2 text-sm"
                onClick={() => {
                  this.setState({ level: l });
                }}
              >
                {l === "builder" ? "Builder" : "Engineer"}
              </Button>
            ))}
          </div>
        </div>
        <dl className="mt-2 flex flex-col gap-2">
          <div>
            <dt className="text-sm font-medium">What's wrong</dt>
            <dd>{str(part.what)}</dd>
          </div>
          <div>
            <dt className="text-sm font-medium">Why it matters</dt>
            <dd>{str(part.why)}</dd>
          </div>
          <div>
            <dt className="text-sm font-medium">Who could use it</dt>
            <dd>{str(part.who)}</dd>
          </div>
        </dl>
        <Byline o={o} />
      </section>
    );
  }
}

interface PromptState {
  tab: (typeof BUILDERS)[number][0];
  copied: boolean;
}

export class FixPromptTabs extends Component<{ o: AiOutput }, PromptState> {
  override state: PromptState = { tab: "lovable", copied: false };

  private copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      this.setState({ copied: true });
    } catch {
      this.setState({ copied: false });
    }
  };

  override render() {
    const { o } = this.props;
    const { tab, copied } = this.state;
    const text = str(o.output[tab]);
    return (
      <section data-testid="fix-prompts">
        <h3 className="font-semibold">Fix prompt for your AI builder</h3>
        <div role="tablist" aria-label="AI builder" className="mt-2 flex flex-wrap gap-1">
          {BUILDERS.map(([id, name]) => (
            <button
              key={id}
              type="button"
              role="tab"
              id={`tab-${id}`}
              aria-selected={tab === id}
              aria-controls="fix-prompt-panel"
              className={`rounded-input px-3 py-1 text-sm ${tab === id ? "bg-page font-semibold" : "hover:bg-page"}`}
              onClick={() => {
                this.setState({ tab: id, copied: false });
              }}
            >
              {name}
            </button>
          ))}
        </div>
        <div role="tabpanel" id="fix-prompt-panel" aria-labelledby={`tab-${tab}`} className="mt-2">
          <pre className="overflow-auto rounded-input border border-rule bg-page p-3 font-mono text-xs whitespace-pre-wrap">{text}</pre>
          <div className="mt-2 flex flex-wrap items-center gap-3">
            <Button variant="secondary" onClick={() => void this.copy(text)}>
              <CopyIcon size={16} aria-hidden="true" /> Copy prompt
            </Button>
            <span role="status" className="text-sm text-muted">
              {copied ? "Copied." : o.source === "rules" ? "" : "Written by AI from your scan. Read it before you paste it."}
            </span>
          </div>
        </div>
        <Byline o={o} />
      </section>
    );
  }
}

/** The AI parts of one finding's detail: triage note, explanation, steps, prompts. */
export const FindingAi = observer(
  class FindingAi extends Component<{ ai: AiStore; f: Finding }> {
    override render() {
      const { ai, f } = this.props;
      const explain = ai.output("explain", f.check_id);
      const fix = ai.output("fix", f.check_id);
      const prompts = ai.output("fix_prompts", f.check_id);
      const triage = ai.output("triage", "scan");
      const weak = (Array.isArray(triage?.output.weak) ? (triage.output.weak as Record<string, unknown>[]) : []).find(
        (w) => w.id === f.dedupe_key,
      );
      const steps = strs(fix?.output.steps);
      return (
        <>
          {weak ? (
            <p className="rounded-input border border-tag-amber p-2 text-sm" role="note">
              AI suggests a person double-checks this one: {str(weak.reason)} The finding stays until you mark it.
            </p>
          ) : null}
          {explain ? <Explanation o={explain} /> : null}
          {fix && steps.length > 0 ? (
            <section>
              <h3 className="font-semibold">Steps</h3>
              <ol className="mt-1 list-decimal pl-6">
                {steps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ol>
              <Byline o={fix} />
            </section>
          ) : null}
          {prompts ? <FixPromptTabs key={f.check_id} o={prompts} /> : null}
        </>
      );
    }
  },
);

interface LocalState {
  model: string;
}

/** Run the AI pass on the user's own Ollama through this tab. */
export const LocalModelPanel = observer(
  class LocalModelPanel extends Component<{ ai: AiStore }, LocalState> {
    override state: LocalState = { model: "" };

    private submit = (e: SyntheticEvent) => {
      e.preventDefault();
      void this.props.ai.runOnLocalModel(this.state.model.trim());
    };

    override render() {
      const { ai } = this.props;
      const origin = window.location.origin;
      return (
        <Panel title="Use your own Ollama">
          <p className="max-w-[70ch] text-sm">
            Write the explanations and fix prompts with a model on your computer. Nothing goes to a cloud AI. Start Ollama so
            this site can reach it, then keep this tab open while it works:
          </p>
          <pre className="mt-2 overflow-auto rounded-input border border-rule bg-page p-2 font-mono text-xs">{`OLLAMA_ORIGINS=${origin} ollama serve`}</pre>
          <p className="mt-1 text-sm text-muted">
            Your browser may ask to allow access to devices on your local network. Set OLLAMA_ORIGINS to this site only, never
            to *, which lets any website use your models.
          </p>
          <form className="mt-3 flex flex-wrap items-end gap-3" onSubmit={this.submit}>
            <Input
              id="local-model"
              label="Model"
              mono
              placeholder="gemma3:12b"
              value={this.state.model}
              onChange={(e) => {
                this.setState({ model: e.target.value });
              }}
            />
            <Button type="submit" variant="secondary" disabled={!this.state.model.trim() || ai.bridgeRunning}>
              {ai.bridgeRunning ? "Working..." : "Use my model"}
            </Button>
          </form>
          {ai.bridgeError ? (
            <p className="mt-2 text-sm text-danger" role="alert">
              {ai.bridgeError}
            </p>
          ) : null}
        </Panel>
      );
    }
  },
);

export const AskPanel = observer(
  class AskPanel extends Component<{ ai: AiStore; findings: Finding[]; onPick: (id: string) => void }, { q: string }> {
    override state = { q: "" };

    private submit = (e: SyntheticEvent) => {
      e.preventDefault();
      const q = this.state.q.trim();
      if (!q) return;
      this.setState({ q: "" });
      void this.props.ai.ask(q);
    };

    override render() {
      const { ai, findings, onPick } = this.props;
      const byKey = new Map(findings.map((f) => [f.dedupe_key, f]));
      return (
        <Panel title="Ask about this report">
          <ul className="flex flex-col gap-4" aria-live="polite">
            {ai.turns.map((t, i) => (
              <li key={i} className="flex flex-col gap-1">
                <p className="font-medium">{t.question}</p>
                <p className={t.answerable ? "" : "text-muted"}>{t.answer}</p>
                <span className="flex flex-wrap gap-2 text-sm">
                  {t.findingIds.map((id) => {
                    const f = byKey.get(id);
                    return f ? (
                      <button key={id} type="button" className="underline" onClick={() => {
                              onPick(f.id);
                            }}>
                        {f.title}
                      </button>
                    ) : null;
                  })}
                </span>
              </li>
            ))}
          </ul>
          <form className="mt-3 flex flex-wrap items-end gap-3" onSubmit={this.submit}>
            <Input
              id="ask"
              label="Question"
              className="min-w-64 flex-1"
              placeholder="Which issue should I fix first?"
              maxLength={1000}
              value={this.state.q}
              onChange={(e) => {
                this.setState({ q: e.target.value });
              }}
            />
            <Button type="submit" variant="secondary" disabled={ai.asking || !this.state.q.trim()}>
              {ai.asking ? "Thinking..." : "Ask"}
            </Button>
          </form>
          <p className="mt-2 text-xs text-muted">Answers come only from this report and can be wrong. Check them against the evidence.</p>
          {ai.error ? <p className="mt-2 text-sm text-danger">{ai.error}</p> : null}
        </Panel>
      );
    }
  },
);

export const AiFooter = observer(
  class AiFooter extends Component<{ ai: AiStore }> {
    override render() {
      const r = this.props.ai.report;
      if (!r || r.tokens === 0) return null;
      const cost =
        r.cost_micros === null ? "cost not known for this model" : `about $${(r.cost_micros / 1_000_000).toFixed(r.cost_micros < 10_000 ? 4 : 2)}`;
      return (
        <p className="text-sm text-muted" data-testid="ai-usage">
          AI used {r.tokens.toLocaleString()} tokens, {cost}.
        </p>
      );
    }
  },
);
