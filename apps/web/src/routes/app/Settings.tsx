import { Component, PureComponent, type SyntheticEvent } from "react";
import { observer } from "mobx-react";
import { Button } from "../../components/Button";
import { Input } from "../../components/Input";
import { Panel } from "../../components/Panel";
import { api, ApiError, type AuditRow, type Invitation, type Member, type Role, type SessionInfo, type Workspace } from "../../lib/api";
import type { SessionStore } from "../../stores/SessionStore";
import { AiSettingsPanel } from "./AiSettings";

const msg = (e: unknown, fallback: string) => (e instanceof ApiError ? e.message : fallback);
const ROLES: Role[] = ["owner", "admin", "member", "viewer"];

class AuditList extends PureComponent<{ rows: AuditRow[] }> {
  override render() {
    if (this.props.rows.length === 0) return <p className="text-muted">Nothing yet.</p>;
    return (
      <ul className="flex flex-col gap-1 text-sm">
        {this.props.rows.map((r) => (
          <li key={r.id} className="flex flex-wrap gap-2">
            <span className="text-muted">{new Date(r.at).toLocaleString()}</span>
            <span className="font-medium">{r.action}</span>
            {r.target ? <span className="font-mono break-all">{r.target}</span> : null}
            {r.actor ? <span className="text-muted">by {r.actor}</span> : null}
          </li>
        ))}
      </ul>
    );
  }
}

// Account -----------------------------------------------------------------------

interface TwoFaState {
  setup: { setup_key: string; otpauth_uri: string } | null;
  code: string;
  recovery: string[] | null;
  error: string | null;
}

const TwoFactorPanel = observer(
  class TwoFactorPanel extends Component<{ session: SessionStore }, TwoFaState> {
    override state: TwoFaState = { setup: null, code: "", recovery: null, error: null };

    private start = async () => {
      try {
        this.setState({ setup: await api.setup2fa(), error: null });
      } catch (e) {
        this.setState({ error: msg(e, "Couldn't start setup.") });
      }
    };

    private enable = async (e: SyntheticEvent) => {
      e.preventDefault();
      try {
        const { recovery_codes } = await api.enable2fa(this.state.code);
        this.setState({ recovery: recovery_codes, setup: null, code: "", error: null });
        await this.props.session.load();
      } catch (err) {
        this.setState({ error: msg(err, "That code didn't work.") });
      }
    };

    private disable = async (e: SyntheticEvent) => {
      e.preventDefault();
      try {
        await api.disable2fa(this.state.code);
        this.setState({ code: "", error: null });
        await this.props.session.load();
      } catch (err) {
        this.setState({ error: msg(err, "Couldn't turn it off.") });
      }
    };

    override render() {
      const on = this.props.session.me?.user?.two_factor ?? false;
      const { setup, code, recovery, error } = this.state;
      return (
        <Panel title="Two-factor authentication">
          {recovery ? (
            <div className="mb-4" data-testid="recovery-codes">
              <p className="font-medium">Save these recovery codes now. Each works once, and they won't be shown again.</p>
              <ul className="mt-2 grid grid-cols-2 gap-1 font-mono text-sm">
                {recovery.map((c) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
            </div>
          ) : null}
          {on ? (
            <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => void this.disable(e)}>
              <p className="w-full">On. You'll be asked for a code at each sign-in.</p>
              <Input id="disable-code" label="Current code, to turn it off" inputMode="numeric" mono value={code} onChange={(e) => {
                this.setState({ code: e.target.value });
              }} {...(error ? { error } : {})} />
              <Button variant="secondary" type="submit" disabled={!code}>
                Turn off
              </Button>
            </form>
          ) : setup ? (
            <form className="flex flex-col gap-3" onSubmit={(e) => void this.enable(e)}>
              <p>Add this key to your authenticator app, or open the link on your phone.</p>
              <p className="font-mono text-sm break-all" data-testid="setup-key">
                {setup.setup_key}
              </p>
              <a className="text-sm underline" href={setup.otpauth_uri}>
                Open in authenticator app
              </a>
              <Input id="enable-code" label="Code from the app" inputMode="numeric" autoComplete="one-time-code" mono value={code} onChange={(e) => {
                this.setState({ code: e.target.value });
              }} {...(error ? { error } : {})} />
              <Button type="submit" disabled={!code}>
                Turn on
              </Button>
            </form>
          ) : (
            <>
              <p>Off. Turn it on to require a code from an authenticator app at sign-in.</p>
              {error ? <p className="text-danger">{error}</p> : null}
              <Button className="mt-3" onClick={() => void this.start()}>
                Set up two-factor authentication
              </Button>
            </>
          )}
        </Panel>
      );
    }
  },
);

class PasswordPanel extends Component<{ hasPassword: boolean }, { current: string; next: string; note: string | null; error: string | null }> {
  override state = { current: "", next: "", note: null as string | null, error: null as string | null };

  private submit = async (e: SyntheticEvent) => {
    e.preventDefault();
    try {
      await api.changePassword(this.props.hasPassword ? this.state.current : null, this.state.next);
      this.setState({ current: "", next: "", note: "Password saved. Other sessions were signed out.", error: null });
    } catch (err) {
      this.setState({ error: msg(err, "Couldn't change the password."), note: null });
    }
  };

  override render() {
    const { current, next, note, error } = this.state;
    return (
      <Panel title={this.props.hasPassword ? "Change password" : "Set a password"}>
        <form className="flex flex-col gap-3" onSubmit={(e) => void this.submit(e)}>
          {this.props.hasPassword ? (
            <Input id="pw-current" label="Current password" type="password" autoComplete="current-password" value={current} onChange={(e) => {
              this.setState({ current: e.target.value });
            }} />
          ) : null}
          <Input id="pw-new" label="New password" type="password" autoComplete="new-password" hint="At least 10 characters." value={next} onChange={(e) => {
            this.setState({ next: e.target.value });
          }} {...(error ? { error } : {})} />
          {note ? <p className="text-sm">{note}</p> : null}
          <Button type="submit" disabled={next.length < 10}>
            Save password
          </Button>
        </form>
      </Panel>
    );
  }
}

class SessionsPanel extends Component<object, { list: SessionInfo[]; current: string | null; activity: AuditRow[] }> {
  override state = { list: [] as SessionInfo[], current: null as string | null, activity: [] as AuditRow[] };
  private abort = new AbortController();

  override componentDidMount() {
    void this.load();
  }

  override componentWillUnmount() {
    this.abort.abort();
  }

  private load = async () => {
    try {
      const [s, activity] = await Promise.all([api.sessions(this.abort.signal), api.myAudit(this.abort.signal)]);
      this.setState({ list: s.sessions, current: s.current, activity });
    } catch {
      // Shown as empty; the rest of the page still works.
    }
  };

  override render() {
    return (
      <Panel title="Sessions and sign-in activity">
        <ul className="flex flex-col gap-2">
          {this.state.list.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-3">
              <span className="text-sm">{s.user_agent || "Unknown browser"}</span>
              <span className="font-mono text-sm text-muted">{s.ip_prefix}</span>
              <span className="text-sm text-muted">last seen {new Date(s.last_seen_at).toLocaleString()}</span>
              {s.id === this.state.current ? (
                <span className="text-sm font-medium">This browser</span>
              ) : (
                <Button variant="ghost" onClick={() => void api.revokeSession(s.id).then(this.load)}>
                  Sign out
                </Button>
              )}
            </li>
          ))}
        </ul>
        <h3 className="mt-4 mb-2 font-semibold">Recent activity</h3>
        <AuditList rows={this.state.activity} />
      </Panel>
    );
  }
}

// Workspace -----------------------------------------------------------------------

interface WsState {
  members: Member[];
  invites: Invitation[];
  audit: AuditRow[] | null;
  name: string;
  inviteEmail: string;
  inviteRole: Role;
  newTeam: string;
  error: string | null;
}

const WorkspacePanel = observer(
  class WorkspacePanel extends Component<{ ws: Workspace; session: SessionStore }, WsState> {
    override state: WsState = {
      members: [],
      invites: [],
      audit: null,
      name: this.props.ws.name,
      inviteEmail: "",
      inviteRole: "member",
      newTeam: "",
      error: null,
    };
    private abort = new AbortController();

    override componentDidMount() {
      void this.load();
    }

    override componentDidUpdate(prev: { ws: Workspace }) {
      if (prev.ws.workspace_id !== this.props.ws.workspace_id) {
        this.setState({ name: this.props.ws.name });
        void this.load();
      }
    }

    override componentWillUnmount() {
      this.abort.abort();
    }

    private get admin(): boolean {
      return this.props.ws.role === "owner" || this.props.ws.role === "admin";
    }

    private load = async () => {
      const id = this.props.ws.workspace_id;
      try {
        const m = await api.members(id, this.abort.signal);
        const audit = this.admin ? await api.audit(id, this.abort.signal) : null;
        this.setState({ members: m.members, invites: m.invites, audit, error: null });
      } catch (e) {
        if (!this.abort.signal.aborted) this.setState({ error: msg(e, "Couldn't load the workspace.") });
      }
    };

    private act = async (f: () => Promise<unknown>, after?: () => Promise<void>) => {
      try {
        await f();
        this.setState({ error: null });
        await (after ?? this.load)();
      } catch (e) {
        this.setState({ error: msg(e, "That didn't work.") });
      }
    };

    override render() {
      const { ws, session } = this.props;
      const { members, invites, audit, name, inviteEmail, inviteRole, newTeam, error } = this.state;
      const id = ws.workspace_id;
      const reloadSession = async () => {
        await session.load();
        await this.load();
      };
      return (
        <>
          <Panel title={`Workspace: ${ws.name}`}>
            {error ? <p className="mb-3 text-danger">{error}</p> : null}
            {this.admin ? (
              <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => {
                e.preventDefault();
                void this.act(() => api.patchWorkspace(id, { name }), reloadSession);
              }}>
                <Input id="ws-name" label="Name" value={name} onChange={(e) => {
                  this.setState({ name: e.target.value });
                }} />
                <Button variant="secondary" type="submit">
                  Rename
                </Button>
              </form>
            ) : null}
            {ws.role === "owner" ? (
              <label className="mt-4 flex items-center gap-2">
                <input type="checkbox" checked={ws.require_owner_2fa} onChange={(e) => {
                  void this.act(() => api.patchWorkspace(id, { require_owner_2fa: e.target.checked }), reloadSession);
                }} />
                Require two-factor authentication for owners
              </label>
            ) : null}
          </Panel>
          <Panel title="Members">
            <ul className="flex flex-col gap-2">
              {members.map((m) => (
                <li key={m.user_id} className="flex flex-wrap items-center gap-3">
                  <span>{m.email}</span>
                  {m.two_factor ? <span className="text-sm text-muted">2FA on</span> : null}
                  {this.admin ? (
                    <>
                      <label className="sr-only" htmlFor={`role-${m.user_id}`}>
                        Role for {m.email}
                      </label>
                      <select id={`role-${m.user_id}`} className="min-h-10 rounded-input border border-rule bg-surface px-2" value={m.role} onChange={(e) => {
                        void this.act(() => api.setRole(id, m.user_id, e.target.value as Role), reloadSession);
                      }}>
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                      {ws.kind === "team" ? (
                        <Button variant="ghost" onClick={() => void this.act(() => api.removeMember(id, m.user_id), reloadSession)}>
                          Remove
                        </Button>
                      ) : null}
                    </>
                  ) : (
                    <span className="text-sm text-muted">{m.role}</span>
                  )}
                </li>
              ))}
            </ul>
            {this.admin && ws.kind === "team" ? (
              <form className="mt-4 flex flex-wrap items-end gap-3" onSubmit={(e) => {
                e.preventDefault();
                void this.act(() => api.invite(id, inviteEmail, inviteRole)).then(() => {
                  this.setState({ inviteEmail: "" });
                });
              }}>
                <Input id="invite-email" label="Invite by email" type="email" value={inviteEmail} onChange={(e) => {
                  this.setState({ inviteEmail: e.target.value });
                }} />
                <div className="flex flex-col gap-1">
                  <label htmlFor="invite-role" className="text-sm font-medium">
                    Role
                  </label>
                  <select id="invite-role" className="min-h-10 rounded-input border border-rule bg-surface px-2" value={inviteRole} onChange={(e) => {
                    this.setState({ inviteRole: e.target.value as Role });
                  }}>
                    {ROLES.filter((r) => r !== "owner").map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </div>
                <Button type="submit" disabled={!inviteEmail}>
                  Send invite
                </Button>
              </form>
            ) : null}
            {invites.length ? (
              <>
                <h3 className="mt-4 mb-2 font-semibold">Pending invites</h3>
                <ul className="flex flex-col gap-1">
                  {invites.map((i) => (
                    <li key={i.id} className="flex flex-wrap items-center gap-3">
                      <span>{i.email}</span>
                      <span className="text-sm text-muted">{i.role}</span>
                      <Button variant="ghost" onClick={() => void this.act(() => api.revokeInvite(id, i.id))}>
                        Revoke
                      </Button>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
          </Panel>
          {audit ? (
            <Panel title="Audit log">
              <AuditList rows={audit} />
            </Panel>
          ) : null}
          <Panel title="New team workspace">
            <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => {
              e.preventDefault();
              void this.act(async () => {
                const { id: created } = await api.createWorkspace(newTeam);
                await session.load();
                session.select(created);
                this.setState({ newTeam: "" });
              }, () => Promise.resolve());
            }}>
              <Input id="new-team" label="Name" value={newTeam} onChange={(e) => {
                this.setState({ newTeam: e.target.value });
              }} />
              <Button variant="secondary" type="submit" disabled={!newTeam.trim()}>
                Create workspace
              </Button>
            </form>
          </Panel>
        </>
      );
    }
  },
);

export const SettingsPage = observer(
  class SettingsPage extends Component<{ ws: Workspace; session: SessionStore }> {
    override render() {
      const { ws, session } = this.props;
      return (
        <div className="flex max-w-3xl flex-col gap-6">
          <h1 className="text-2xl font-semibold">Settings</h1>
          <TwoFactorPanel session={session} />
          <PasswordPanel hasPassword={session.me?.user?.has_password ?? false} />
          <SessionsPanel />
          <WorkspacePanel ws={ws} session={session} />
          {ws.role === "viewer" ? null : <AiSettingsPanel ws={ws} />}
        </div>
      );
    }
  },
);
