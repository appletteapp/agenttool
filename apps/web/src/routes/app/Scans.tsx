import { Component, PureComponent, type SyntheticEvent } from "react";
import { Link } from "react-router";
import { Button } from "../../components/Button";
import { Input } from "../../components/Input";
import { Panel } from "../../components/Panel";
import { api, ApiError, type Preset, type ScanRow, type Workspace } from "../../lib/api";
import { withRouter, type RouterProps } from "../../lib/adapters/withRouter";

class Row extends PureComponent<{ s: ScanRow }> {
  override render() {
    const { s } = this.props;
    return (
      <tr className="border-t border-rule">
        <td className="py-2 pr-4">
          <Link className="font-mono text-sm underline" to={`/app/scans/${s.id}`}>
            {s.target_url}
          </Link>
        </td>
        <td className="py-2 pr-4">{s.grade ?? "-"}</td>
        <td className="py-2 pr-4">{s.status}</td>
        <td className="py-2 pr-4">{s.verified ? "Verified" : "Passive"}</td>
        <td className="py-2 text-sm text-muted">{new Date(s.created_at).toLocaleString()}</td>
      </tr>
    );
  }
}

export class ScanTable extends Component<{ rows: ScanRow[] }> {
  override render() {
    if (this.props.rows.length === 0) return <p className="text-muted">No scans yet. Paste a URL to run your first check.</p>;
    return (
      <div className="overflow-x-auto">
        <table className="w-full text-left">
          <thead className="text-sm text-muted">
            <tr>
              <th className="pr-4 font-medium">Site</th>
              <th className="pr-4 font-medium">Grade</th>
              <th className="pr-4 font-medium">Status</th>
              <th className="pr-4 font-medium">Mode</th>
              <th className="font-medium">Started</th>
            </tr>
          </thead>
          <tbody>
            {this.props.rows.map((s) => (
              <Row key={s.id} s={s} />
            ))}
          </tbody>
        </table>
      </div>
    );
  }
}

interface NewScanState {
  url: string;
  preset: string;
  presets: Preset[];
  busy: boolean;
  error: string | null;
}

class NewScanForm extends Component<RouterProps & { ws: Workspace }, NewScanState> {
  override state: NewScanState = { url: "", preset: "vibe-audit", presets: [], busy: false, error: null };
  private abort = new AbortController();

  override componentDidMount() {
    api
      .presets(this.abort.signal)
      .then((presets) => {
        this.setState({ presets });
      })
      .catch(() => undefined);
  }

  override componentWillUnmount() {
    this.abort.abort();
  }

  private onSubmit = async (e: SyntheticEvent) => {
    e.preventDefault();
    this.setState({ busy: true, error: null });
    try {
      const { id } = await api.createScan(this.state.url, this.state.preset, this.props.ws.workspace_id);
      await this.props.navigate(`/app/scans/${id}`);
    } catch (err) {
      this.setState({ busy: false, error: err instanceof ApiError ? err.message : "Couldn't start the scan." });
    }
  };

  override render() {
    const { url, preset, presets, busy, error } = this.state;
    const canScan = this.props.ws.role !== "viewer";
    return (
      <Panel title="New scan">
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => void this.onSubmit(e)}>
          <Input
            id="new-scan-url"
            label="Site address"
            type="url"
            mono
            className="min-w-64 flex-1"
            placeholder="https://your-app.lovable.app"
            value={url}
            onChange={(e) => {
              this.setState({ url: e.target.value });
            }}
            {...(error ? { error } : {})}
          />
          <div className="flex flex-col gap-1">
            <label htmlFor="new-scan-preset" className="text-sm font-medium">
              Preset
            </label>
            <select
              id="new-scan-preset"
              className="min-h-10 rounded-input border border-rule bg-surface px-3"
              value={preset}
              onChange={(e) => {
                this.setState({ preset: e.target.value });
              }}
            >
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <Button type="submit" disabled={busy || !url || !canScan}>
            {busy ? "Starting..." : "Scan site"}
          </Button>
        </form>
        {canScan ? null : <p className="mt-2 text-sm text-muted">Viewers can read reports but not start scans.</p>}
      </Panel>
    );
  }
}
export const NewScan = withRouter(NewScanForm);

interface ListState {
  rows: ScanRow[] | null;
  error: string | null;
}

/** Loads the workspace's scans; reloads when the workspace changes. */
export class ScansList extends Component<{ ws: Workspace; limit?: number }, ListState> {
  override state: ListState = { rows: null, error: null };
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

  private async load() {
    this.abort.abort();
    this.abort = new AbortController();
    try {
      const rows = await api.scans(this.props.ws.workspace_id, this.abort.signal);
      this.setState({ rows: this.props.limit ? rows.slice(0, this.props.limit) : rows, error: null });
    } catch (e) {
      if (!this.abort.signal.aborted) this.setState({ error: e instanceof ApiError ? e.message : "Couldn't load scans." });
    }
  }

  override render() {
    const { rows, error } = this.state;
    if (error) return <p className="text-danger">{error}</p>;
    if (!rows) return <p className="text-muted">Loading...</p>;
    return <ScanTable rows={rows} />;
  }
}

export class ScansPage extends Component<{ ws: Workspace }> {
  override render() {
    return (
      <div className="flex flex-col gap-6">
        <h1 className="text-2xl font-semibold">Scans</h1>
        <NewScan ws={this.props.ws} />
        <Panel title="History">
          <ScansList ws={this.props.ws} />
        </Panel>
      </div>
    );
  }
}

export class Overview extends Component<{ ws: Workspace }> {
  override render() {
    const { ws } = this.props;
    return (
      <div className="flex flex-col gap-6">
        <h1 className="text-2xl font-semibold">{ws.name}</h1>
        <NewScan ws={ws} />
        <Panel title="Recent scans">
          <ScansList ws={ws} limit={5} />
          <Link className="mt-3 inline-block text-sm underline" to="/app/scans">
            All scans
          </Link>
        </Panel>
      </div>
    );
  }
}
