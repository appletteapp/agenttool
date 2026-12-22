import { Component, PureComponent, type SyntheticEvent } from "react";
import { Button } from "../../components/Button";
import { Input } from "../../components/Input";
import { Panel } from "../../components/Panel";
import { Tag } from "../../components/Tag";
import { api, ApiError, type Domain, type Workspace } from "../../lib/api";

const METHODS: { id: Domain["method"]; label: string; note: string }[] = [
  { id: "dns", label: "DNS TXT record", note: "Also covers subdomains." },
  { id: "file", label: "File on the site", note: "This exact host only." },
  { id: "meta", label: "Meta tag", note: "For hosted subdomains such as *.lovable.app or *.vercel.app." },
];

function canManage(ws: Workspace): boolean {
  return ws.role === "owner" || ws.role === "admin";
}

class Instructions extends PureComponent<{ d: Domain }> {
  override render() {
    const { d } = this.props;
    // The token is public by design: the owner publishes it on their site.
    switch (d.method) {
      case "dns":
        return (
          <p>
            Add a TXT record on <span className="font-mono text-sm">{d.host}</span> with the value{" "}
            <code className="font-mono text-sm break-all">sealant-verify={d.token}</code>
          </p>
        );
      case "file":
        return (
          <p>
            Publish <code className="font-mono text-sm break-all">{d.token}</code> as the whole content of{" "}
            <code className="font-mono text-sm break-all">https://{d.host}/.well-known/sealant-verify.txt</code>
          </p>
        );
      case "meta":
        return (
          <p>
            Add to the home page's head:{" "}
            <code className="font-mono text-sm break-all">{`<meta name="sealant-verify" content="${d.token}">`}</code>
          </p>
        );
    }
  }
}

interface RowProps {
  d: Domain;
  ws: Workspace;
  onChange: () => Promise<void>;
}

class DomainRow extends Component<RowProps, { busy: boolean; error: string | null }> {
  override state = { busy: false, error: null as string | null };
  private timer: number | undefined;

  override componentWillUnmount() {
    window.clearTimeout(this.timer);
  }

  private check = async () => {
    this.setState({ busy: true, error: null });
    try {
      await api.checkDomain(this.props.ws.workspace_id, this.props.d.id);
      // The worker checks; poll for its answer for up to 30 seconds.
      const before = this.props.d.last_checked_at;
      let tries = 0;
      const poll = async () => {
        tries += 1;
        await this.props.onChange();
        if (this.props.d.last_checked_at !== before || tries >= 15) {
          this.setState({ busy: false });
          return;
        }
        this.timer = window.setTimeout(() => void poll(), 2000);
      };
      this.timer = window.setTimeout(() => void poll(), 1000);
    } catch (e) {
      this.setState({ busy: false, error: e instanceof ApiError ? e.message : "Couldn't start the check." });
    }
  };

  private remove = async () => {
    try {
      await api.deleteDomain(this.props.ws.workspace_id, this.props.d.id);
      await this.props.onChange();
    } catch (e) {
      this.setState({ error: e instanceof ApiError ? e.message : "Couldn't remove the domain." });
    }
  };

  override render() {
    const { d, ws } = this.props;
    const { busy, error } = this.state;
    return (
      <li className="flex flex-col gap-2 border-t border-rule py-4" data-testid={`domain-${d.host}`}>
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-mono">{d.host}</span>
          {d.verified_at ? <Tag kind="fixed" label="Verified" /> : <Tag kind="info" label="Not verified" />}
          <span className="text-sm text-muted">{METHODS.find((m) => m.id === d.method)?.label}</span>
        </div>
        {d.verified_at ? null : <Instructions d={d} />}
        {d.last_error && !d.verified_at ? <p className="text-sm text-danger">{d.last_error}</p> : null}
        {error ? <p className="text-sm text-danger">{error}</p> : null}
        {canManage(ws) ? (
          <div className="flex flex-wrap gap-3">
            <Button variant="secondary" disabled={busy} onClick={() => void this.check()}>
              {busy ? "Checking..." : "Check now"}
            </Button>
            <Button variant="ghost" onClick={() => void this.remove()}>
              Remove
            </Button>
          </div>
        ) : null}
      </li>
    );
  }
}

interface State {
  domains: Domain[] | null;
  host: string;
  method: Domain["method"];
  error: string | null;
}

export class SitesPage extends Component<{ ws: Workspace }, State> {
  override state: State = { domains: null, host: "", method: "dns", error: null };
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

  private load = async () => {
    try {
      const domains = await api.domains(this.props.ws.workspace_id, this.abort.signal);
      this.setState({ domains });
    } catch (e) {
      if (!this.abort.signal.aborted) this.setState({ error: e instanceof ApiError ? e.message : "Couldn't load domains." });
    }
  };

  private add = async (e: SyntheticEvent) => {
    e.preventDefault();
    this.setState({ error: null });
    try {
      await api.addDomain(this.props.ws.workspace_id, this.state.host, this.state.method);
      this.setState({ host: "" });
      await this.load();
    } catch (err) {
      this.setState({ error: err instanceof ApiError ? err.message : "Couldn't add the domain." });
    }
  };

  override render() {
    const { ws } = this.props;
    const { domains, host, method, error } = this.state;
    return (
      <div className="flex flex-col gap-6">
        <h1 className="text-2xl font-semibold">Sites</h1>
        <p className="max-w-[70ch]">
          Verify that you own a site to unlock active checks on it. Without verification, every scan stays passive.
        </p>
        {canManage(ws) ? (
          <Panel title="Add a domain">
            <form className="flex flex-col gap-4" onSubmit={(e) => void this.add(e)}>
              <Input id="domain-host" label="Domain" mono placeholder="app.example.com" value={host} onChange={(e) => {
                this.setState({ host: e.target.value });
              }} {...(error ? { error } : {})} />
              <fieldset className="flex flex-col gap-2">
                <legend className="text-sm font-medium">How to verify</legend>
                {METHODS.map((m) => (
                  <label key={m.id} className="flex items-start gap-2">
                    <input type="radio" name="method" value={m.id} checked={method === m.id} onChange={() => {
                      this.setState({ method: m.id });
                    }} />
                    <span>
                      {m.label} <span className="text-sm text-muted">{m.note}</span>
                    </span>
                  </label>
                ))}
              </fieldset>
              <Button type="submit" disabled={!host}>
                Add domain
              </Button>
            </form>
          </Panel>
        ) : null}
        <Panel title="Domains">
          {domains === null ? (
            <p className="text-muted">Loading...</p>
          ) : domains.length === 0 ? (
            <p className="text-muted">No domains yet. Add one above to verify it.</p>
          ) : (
            <ul>
              {domains.map((d) => (
                <DomainRow key={d.id} d={d} ws={ws} onChange={this.load} />
              ))}
            </ul>
          )}
        </Panel>
      </div>
    );
  }
}
