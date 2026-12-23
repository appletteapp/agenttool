import { Component, PureComponent } from "react";
import { observer } from "mobx-react";
import { Link } from "react-router";
import { CheckCircleIcon, CircleIcon, SpinnerGapIcon } from "@phosphor-icons/react";
import { Button } from "../components/Button";
import { Panel } from "../components/Panel";
import { Tag } from "../components/Tag";
import type { Finding, Severity } from "../lib/api";
import { withRouter, type RouterProps } from "../lib/adapters/withRouter";
import { groupBySeverity, STAGES, ScanStore, type LiveFinding } from "../stores/ScanStore";
import type { AiStore } from "../stores/AiStore";
import { AiFooter, AiStatus, AskPanel, FindingAi, LocalModelPanel, SummaryPanel } from "./ReportAi";

const SEVERITY_WORD: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

class LiveRow extends PureComponent<{ f: LiveFinding }> {
  override render() {
    const { f } = this.props;
    return (
      <li className="tag-drop flex flex-wrap items-center gap-2">
        <Tag kind={f.severity} /> <span>{f.title}</span>
      </li>
    );
  }
}

const Live = observer(
  class Live extends Component<{ store: ScanStore }> {
    override render() {
      const { store } = this.props;
      return (
        <div className="grid gap-6 lg:grid-cols-[18rem_1fr]">
          <Panel title="Progress">
            <ol className="flex flex-col gap-3" aria-label="Scan stages">
              {STAGES.map((s) => {
                const st = store.stages[s.id];
                const Icon = st?.state === "done" ? CheckCircleIcon : st?.state === "started" ? SpinnerGapIcon : CircleIcon;
                return (
                  <li key={s.id} className="flex items-start gap-2" data-state={st?.state}>
                    <Icon size={20} aria-hidden="true" className={st?.state === "done" ? "text-tag-green" : "text-muted"} />
                    <span>
                      {s.label}
                      <span className="sr-only">: {st?.state}</span>
                      {st?.detail ? <span className="block text-sm text-muted">{st.detail}</span> : null}
                    </span>
                  </li>
                );
              })}
            </ol>
            <Button
              variant="secondary"
              className="mt-6"
              onClick={() => {
                void store.cancel();
              }}
            >
              Cancel scan
            </Button>
          </Panel>
          <Panel title={`Found so far (${store.live.length})`}>
            {store.live.length === 0 ? (
              <p className="text-muted">Nothing yet. Findings appear here as each check finishes.</p>
            ) : (
              <ul className="flex flex-col gap-2" aria-live="polite">
                {store.live.map((f) => (
                  <LiveRow key={f.key} f={f} />
                ))}
              </ul>
            )}
            <details className="mt-6">
              <summary className="cursor-pointer text-sm text-muted">Raw log</summary>
              <pre className="mt-2 max-h-64 overflow-auto font-mono text-xs whitespace-pre-wrap">{store.log.join("\n")}</pre>
            </details>
          </Panel>
        </div>
      );
    }
  },
);

class FindingDetail extends PureComponent<{ f: Finding; ai: AiStore }> {
  override render() {
    const { f, ai } = this.props;
    return (
      <article aria-label="Finding details" className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Tag kind={f.severity} />
          <span className="text-sm text-muted">{f.confidence.replace("_", " ")}</span>
        </div>
        <h2 className="text-xl font-semibold">{f.title}</h2>
        <p className="font-mono text-sm break-all">{f.location}</p>
        <section>
          <h3 className="font-semibold">Why it matters</h3>
          <p>{f.impact}</p>
        </section>
        <section>
          <h3 className="font-semibold">Evidence</h3>
          {/* Evidence is untrusted text from the scanned site: always rendered as text. */}
          <pre className="mt-1 overflow-auto rounded-input border border-rule bg-page p-3 font-mono text-xs whitespace-pre-wrap">
            {f.evidence}
          </pre>
        </section>
        <section>
          <h3 className="font-semibold">How to fix it</h3>
          <p>{f.fix}</p>
        </section>
        <FindingAi ai={ai} f={f} />
        <p className="text-sm text-muted">
          {f.cwe ? (
            <a className="underline" href={`https://cwe.mitre.org/data/definitions/${f.cwe}.html`} target="_blank" rel="noreferrer noopener">
              CWE-{f.cwe}
            </a>
          ) : null}
          {f.cwe && f.owasp ? " · " : null}
          {f.owasp}
        </p>
      </article>
    );
  }
}

interface ReportState {
  selected: string | null;
  hidden: Severity[];
}

const ReportView = observer(
  class ReportView extends Component<{ store: ScanStore }, ReportState> {
    override state: ReportState = { selected: null, hidden: [] };

    private toggle(s: Severity) {
      this.setState((st) => ({ hidden: st.hidden.includes(s) ? st.hidden.filter((x) => x !== s) : [...st.hidden, s] }));
    }

    override render() {
      const report = this.props.store.report;
      const ai = this.props.store.ai;
      if (!report) return null;
      const pick = (id: string) => {
        this.setState({ selected: id });
      };
      const { scan, findings } = report;
      const groups = groupBySeverity(findings);
      const visible = groups.filter(([s]) => !this.state.hidden.includes(s));
      const selected = findings.find((f) => f.id === this.state.selected) ?? visible[0]?.[1][0] ?? null;
      return (
        <div className="flex flex-col gap-6">
          {scan.workspace_id ? null : (
            <p className="flex flex-wrap items-center gap-3 rounded-panel border border-rule bg-surface p-3" data-testid="save-bar">
              Guest reports are deleted after 24 hours.
              <Link className="font-medium text-accent underline" to="/signup">
                Save this report
              </Link>
              <span className="text-sm text-muted">Create a free account in this browser and your guest scans move into it.</span>
            </p>
          )}
          <section className="flex flex-wrap items-center gap-6" aria-label="Result">
            <p className="font-expanded text-7xl leading-none font-bold" data-testid="grade">
              {scan.grade}
            </p>
            <div>
              <p className="text-2xl font-semibold">
                <span data-testid="score">{scan.score}</span>/100 ship-readiness
              </p>
              <p className="max-w-[70ch]">{scan.summary}</p>
              {scan.stack && scan.stack.items.length > 0 ? (
                <p className="mt-1 text-sm" data-testid="stack">
                  Built with {scan.stack.items.map((i) => i.name).join(", ")} · checked with the {scan.stack.pack} pack
                </p>
              ) : null}
              {scan.downgraded_reason ? (
                <p className="mt-2 max-w-[70ch] rounded-input border border-tag-amber p-2 text-sm" role="status">
                  {scan.downgraded_reason}
                </p>
              ) : null}
              <p className="mt-1 text-sm text-muted">
                {scan.requests_made} requests · {scan.workspace_id ? "kept until" : "guest report, deleted"}{" "}
                {new Date(scan.expires_at).toLocaleString()}
              </p>
            </div>
          </section>
          <AiStatus ai={ai} />
          <SummaryPanel ai={ai} findings={findings} onPick={pick} />
          {findings.length === 0 ? (
            <Panel>
              <p>No issues found by the checks in Quick check.</p>
            </Panel>
          ) : (
            <>
              <fieldset className="flex flex-wrap gap-2">
                <legend className="sr-only">Show severities</legend>
                {groups.map(([s, list]) => (
                  <Button
                    key={s}
                    variant={this.state.hidden.includes(s) ? "ghost" : "secondary"}
                    aria-pressed={!this.state.hidden.includes(s)}
                    onClick={() => {
                      this.toggle(s);
                    }}
                  >
                    {SEVERITY_WORD[s]} ({list.length})
                  </Button>
                ))}
              </fieldset>
              <div className="grid gap-6 lg:grid-cols-[1fr_1.2fr]">
                <div className="flex min-w-0 flex-col gap-4">
                  {visible.map(([s, list]) => (
                    <section key={s}>
                      <h2 className="mb-2 font-semibold">
                        {SEVERITY_WORD[s]} ({list.length})
                      </h2>
                      <ul className="flex flex-col gap-1">
                        {list.map((f) => (
                          <li key={f.id}>
                            <button
                              type="button"
                              aria-current={selected?.id === f.id}
                              onClick={() => {
                                this.setState({ selected: f.id });
                              }}
                              className={`flex w-full items-center gap-2 rounded-input px-2 py-1 text-left hover:bg-surface ${selected?.id === f.id ? "bg-surface font-semibold" : ""}`}
                            >
                              <Tag kind={f.severity} />
                              <span className="min-w-0">{f.title}</span>
                            </button>
                          </li>
                        ))}
                      </ul>
                    </section>
                  ))}
                </div>
                <Panel className="min-w-0">{selected ? <FindingDetail f={selected} ai={ai} /> : <p>Pick a finding.</p>}</Panel>
              </div>
              {scan.workspace_id ? <AskPanel ai={ai} findings={findings} onPick={pick} /> : null}
              {ai.busy ? null : <LocalModelPanel ai={ai} />}
            </>
          )}
          <AiFooter ai={ai} />
        </div>
      );
    }
  },
);

interface State {
  store: ScanStore | null;
}

class ScanPageInner extends Component<RouterProps, State> {
  override state: State = { store: null };

  override componentDidMount() {
    this.open();
  }

  override componentDidUpdate(prev: RouterProps) {
    if (prev.params.id !== this.props.params.id) {
      this.state.store?.dispose();
      this.open();
    }
  }

  override componentWillUnmount() {
    this.state.store?.dispose();
  }

  private open() {
    const id = this.props.params.id ?? "";
    const store = new ScanStore(id);
    this.setState({ store });
    void store.start();
  }

  override render() {
    const { store } = this.state;
    if (!store) return null;
    return <ScanBody store={store} />;
  }
}

const ScanBody = observer(
  class ScanBody extends Component<{ store: ScanStore }> {
    override render() {
      const { store } = this.props;
      const scan = store.report?.scan;
      return (
        <main className="mx-auto max-w-6xl px-4 py-8">
          <p className="text-sm">
            <Link to="/" className="underline">
              New scan
            </Link>
          </p>
          <h1 className="mt-2 font-mono text-lg break-all">{scan?.target_url ?? "Loading..."}</h1>
          <p className="text-sm text-muted">Quick check · passive only, unverified domain</p>
          {store.error ? (
            <p role="alert" className="mt-6 text-danger">
              {store.error}
            </p>
          ) : null}
          {store.skipped > 0 ? (
            <p className="mt-4 rounded-panel border border-rule bg-surface p-3 text-sm">
              {store.skipped} active checks skipped. Verify ownership to run them.
            </p>
          ) : null}
          <div className="mt-6">
            {store.ended === "done" && scan?.status === "done" ? (
              <ReportView store={store} />
            ) : store.ended === "failed" ? (
              <p role="alert">The scan couldn't finish: {store.endMessage ?? scan?.error ?? "unknown error"}</p>
            ) : store.ended === "cancelled" ? (
              <p role="status">Scan cancelled. Nothing more was sent to the site.</p>
            ) : scan ? (
              <Live store={store} />
            ) : null}
          </div>
        </main>
      );
    }
  },
);

export const ScanPage = withRouter(ScanPageInner);
