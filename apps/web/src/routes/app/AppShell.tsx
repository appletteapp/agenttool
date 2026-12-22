import { Component, type ReactNode } from "react";
import { observer } from "mobx-react";
import { Link } from "react-router";
import { GaugeIcon, GearSixIcon, GlobeIcon, ListChecksIcon, SignOutIcon } from "@phosphor-icons/react";
import { Button } from "../../components/Button";
import { Rail } from "../../components/Rail";
import type { Workspace } from "../../lib/api";
import { withMediaQuery } from "../../lib/adapters/withMediaQuery";
import { withRouter, type RouterProps } from "../../lib/adapters/withRouter";
import type { SessionStore } from "../../stores/SessionStore";

const ITEMS = [
  { to: "/app", label: "Overview", Icon: GaugeIcon },
  { to: "/app/scans", label: "Scans", Icon: ListChecksIcon },
  { to: "/app/sites", label: "Sites", Icon: GlobeIcon },
  { to: "/app/settings", label: "Settings", Icon: GearSixIcon },
];

interface Props extends RouterProps {
  session: SessionStore;
  /** Phone width: start with the rail collapsed to icons. */
  matches: boolean;
  children: (ws: Workspace) => ReactNode;
}

const Shell = observer(
  class Shell extends Component<Props, { error: string | null }> {
    override state = { error: null as string | null };
    private abort = new AbortController();

    override componentDidMount() {
      const { session } = this.props;
      if (session.loaded && session.signedIn) return;
      session
        .load(this.abort.signal)
        .then(() => {
          this.gate();
        })
        .catch(() => {
          this.setState({ error: "Sealant can't be reached right now. Try again in a minute." });
        });
    }

    override componentWillUnmount() {
      this.abort.abort();
    }

    private gate() {
      const { session, navigate } = this.props;
      if (session.me?.mfa_required) void navigate("/auth/2fa");
      else if (!session.signedIn) void navigate("/signin");
    }

    private signOut = async () => {
      await this.props.session.logout();
      await this.props.navigate("/");
    };

    override render() {
      const { session, matches, children } = this.props;
      const ws = session.current;
      if (this.state.error) return <p className="p-8">{this.state.error}</p>;
      if (!session.signedIn || !ws) return <p className="p-8 text-muted">Loading...</p>;
      return (
        <div className="flex min-h-screen">
          <Rail items={ITEMS} defaultCollapsed={matches} />
          <div className="flex min-w-0 flex-1 flex-col">
            <header className="flex flex-wrap items-center gap-3 border-b border-rule px-4 py-2">
              <Link to="/app" className="font-expanded font-bold">
                Sealant
              </Link>
              <label htmlFor="workspace" className="sr-only">
                Workspace
              </label>
              <select
                id="workspace"
                className="min-h-10 rounded-input border border-rule bg-surface px-3"
                value={ws.workspace_id}
                onChange={(e) => {
                  session.select(e.target.value);
                }}
              >
                {session.workspaces.map((w) => (
                  <option key={w.workspace_id} value={w.workspace_id}>
                    {w.name} ({w.role})
                  </option>
                ))}
              </select>
              <span className="ml-auto text-sm text-muted">{session.me?.user?.email}</span>
              <Button variant="ghost" onClick={() => void this.signOut()}>
                <SignOutIcon size={20} aria-hidden="true" /> Sign out
              </Button>
            </header>
            <main className="flex-1 p-4 sm:p-6">{children(ws)}</main>
          </div>
        </div>
      );
    }
  },
);

export const AppShell = withMediaQuery("(max-width: 640px)", withRouter(Shell));
