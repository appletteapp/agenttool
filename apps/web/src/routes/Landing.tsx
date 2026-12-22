import { Component, createRef, type SyntheticEvent } from "react";
import { Link } from "react-router";
import { ShieldCheckIcon } from "@phosphor-icons/react";
import { Button } from "../components/Button";
import { Input } from "../components/Input";
import { Tag } from "../components/Tag";
import { Turnstile } from "../components/Turnstile";
import { api, ApiError, type Preset } from "../lib/api";
import { withRouter, type RouterProps } from "../lib/adapters/withRouter";

interface State {
  url: string;
  preset: string;
  presets: Preset[];
  siteKey: string | null;
  token: string | null;
  busy: boolean;
  error: string | null;
}

class LandingPage extends Component<RouterProps, State> {
  override state: State = { url: "", preset: "quick-check", presets: [], siteKey: null, token: null, busy: false, error: null };
  private abort = new AbortController();
  private turnstile = createRef<Turnstile>();
  private urlInput = createRef<HTMLDivElement>();

  override componentDidMount() {
    document.addEventListener("keydown", this.onKey);
    void this.load();
  }

  private async load() {
    try {
      const [cfg, presets] = await Promise.all([api.config(this.abort.signal), api.presets(this.abort.signal)]);
      this.setState({ siteKey: cfg.turnstile_site_key, presets });
    } catch {
      if (!this.abort.signal.aborted) this.setState({ error: "Sealant can't be reached right now. Try again in a minute." });
    }
  }

  override componentWillUnmount() {
    this.abort.abort();
    document.removeEventListener("keydown", this.onKey);
  }

  // "/" focuses the URL field (docs/DESIGN.md keyboard).
  private onKey = (e: KeyboardEvent) => {
    const t = e.target as HTMLElement | null;
    if (e.key === "/" && t?.tagName !== "INPUT" && t?.tagName !== "SELECT") {
      e.preventDefault();
      this.urlInput.current?.querySelector("input")?.focus();
    }
  };

  private onSubmit = async (e: SyntheticEvent) => {
    e.preventDefault();
    this.setState({ busy: true, error: null });
    try {
      const { id } = await this.createScan();
      void this.props.navigate(`/scans/${id}`);
    } catch (err) {
      this.setState({ busy: false, error: err instanceof ApiError ? err.message : "Couldn't start the scan. Try again." });
    }
  };

  /** Starts a guest session first if there isn't one (the cookie is HttpOnly, so we just try). */
  private async createScan(): Promise<{ id: string }> {
    try {
      return await api.createScan(this.state.url, this.state.preset);
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 401) throw err;
      const token = this.state.token;
      if (!token) throw new ApiError(400, "Finish the browser check first.");
      try {
        await api.startGuestSession(token);
      } finally {
        this.turnstile.current?.reset();
      }
      return api.createScan(this.state.url, this.state.preset);
    }
  }

  override render() {
    const { url, preset, presets, siteKey, token, busy, error } = this.state;
    return (
      <>
      <header className="mx-auto flex max-w-6xl items-center gap-4 px-4 pt-4">
        <span className="font-expanded text-xl font-bold">Sealant</span>
        <Link className="ml-auto underline" to="/signin">
          Sign in
        </Link>
        <Link className="inline-flex min-h-10 items-center rounded-input bg-accent px-4 font-medium text-on-accent" to="/signup">
          Create free account
        </Link>
      </header>
      <main className="mx-auto grid max-w-6xl gap-10 px-4 py-12 lg:grid-cols-[1.1fr_1fr] lg:py-20">
        <section>
          <h1 className="font-expanded text-4xl leading-tight font-bold sm:text-5xl">See what your AI-built app is leaking</h1>
          <p className="mt-4 max-w-[60ch] text-lg">
            Paste a URL. In about a minute you get exposed files, missing protections and certificate problems, each with
            the fix.
          </p>
          <form className="mt-8 flex flex-col gap-4" onSubmit={(e) => void this.onSubmit(e)} noValidate>
            <div ref={this.urlInput}>
              <Input
                id="scan-url"
                label="Site address"
                type="url"
                mono
                required
                autoComplete="url"
                placeholder="https://your-app.lovable.app"
                value={url}
                onChange={(e) => {
                  this.setState({ url: e.target.value });
                }}
                {...(error ? { error } : {})}
              />
            </div>
            <div className="flex flex-wrap items-end gap-3">
              <div className="flex flex-col gap-1">
                <label htmlFor="scan-preset" className="text-sm font-medium">
                  Preset
                </label>
                <select
                  id="scan-preset"
                  className="min-h-10 rounded-input border border-rule bg-surface px-3"
                  value={preset}
                  onChange={(e) => {
                    this.setState({ preset: e.target.value });
                  }}
                >
                  {(presets.length ? presets : [{ id: "quick-check", name: "Quick check", pages: 6 }]).map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </div>
              <Button type="submit" disabled={busy || url.trim() === "" || (!token && siteKey === null)}>
                {busy ? "Starting..." : "Scan site"}
              </Button>
            </div>
            {siteKey ? (
              <Turnstile
                ref={this.turnstile}
                siteKey={siteKey}
                onToken={(t) => {
                  this.setState({ token: t });
                }}
              />
            ) : null}
            <p className="flex items-center gap-2 text-sm text-muted">
              <ShieldCheckIcon size={20} aria-hidden="true" />
              Passive by default. Active tests only on domains you verify.
            </p>
          </form>
        </section>

        <aside aria-label="Example report" className="rounded-panel border border-rule bg-surface p-4">
          <p className="font-mono text-sm text-muted">specimen: express.vuln-lab.test</p>
          <ul className="mt-4 flex flex-col gap-3">
            <li className="flex flex-wrap items-center gap-2">
              <Tag kind="critical" /> <code className="font-mono text-sm">/.env</code> downloadable by anyone
            </li>
            <li className="flex flex-wrap items-center gap-2">
              <Tag kind="high" /> CORS lets any site read logged-in responses
            </li>
            <li className="flex flex-wrap items-center gap-2">
              <Tag kind="medium" /> No Content-Security-Policy
            </li>
            <li className="flex flex-wrap items-center gap-2">
              <Tag kind="low" /> DMARC only monitors
            </li>
          </ul>
          <p className="mt-6 text-sm text-muted">
            From a scan of our deliberately vulnerable test app. <Link className="underline" to="/design-system">Design system</Link>
          </p>
        </aside>
      </main>
      </>
    );
  }
}

export const Landing = withRouter(LandingPage);
