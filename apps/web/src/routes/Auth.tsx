import { Component, type ReactNode, type SyntheticEvent } from "react";
import { Link } from "react-router";
import { EnvelopeSimpleIcon, GithubLogoIcon, GoogleLogoIcon } from "@phosphor-icons/react";
import { Button } from "../components/Button";
import { Input } from "../components/Input";
import { Panel } from "../components/Panel";
import { api, ApiError } from "../lib/api";
import { withRouter, type RouterProps } from "../lib/adapters/withRouter";
import type { SessionStore } from "../stores/SessionStore";

interface SessionProps {
  session: SessionStore;
}

const OAUTH_ERRORS: Record<string, string> = {
  expired: "That sign-in took too long or came from another browser. Try again.",
  provider: "The sign-in provider didn't confirm who you are. Try again.",
  unverified_email: "Your email at that provider isn't verified. Verify it there, or sign in with email.",
  internal: "Something went wrong on our side. Try again.",
};

function message(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

class Frame extends Component<{ title: string; children: ReactNode }> {
  override render() {
    return (
      <main className="mx-auto flex max-w-md flex-col gap-6 px-4 py-16">
        <Link to="/" className="font-expanded text-xl font-bold">
          Sealant
        </Link>
        <Panel>
          <h1 className="mb-4 text-2xl font-semibold">{this.props.title}</h1>
          {this.props.children}
        </Panel>
      </main>
    );
  }
}

/** After a first factor: finish 2FA if needed, else go to the app (or a pending invite). */
async function afterSignIn(props: RouterProps & SessionProps, mfa: boolean): Promise<void> {
  if (mfa) {
    await props.navigate("/auth/2fa");
    return;
  }
  await props.session.load();
  let invite: string | null = null;
  try {
    invite = sessionStorage.getItem("sealant.invite");
  } catch {
    // ignore
  }
  await props.navigate(invite ? "/invite" : "/app");
}

interface SignInState {
  email: string;
  password: string;
  busy: boolean;
  error: string | null;
  sent: string | null;
  oauth: string[];
}

class SignInPage extends Component<RouterProps & SessionProps, SignInState> {
  override state: SignInState = { email: "", password: "", busy: false, error: null, sent: null, oauth: [] };
  private abort = new AbortController();

  override componentDidMount() {
    const err = new URLSearchParams(this.props.location.search).get("error");
    if (err) this.setState({ error: OAUTH_ERRORS[err] ?? OAUTH_ERRORS.internal ?? null });
    api
      .config(this.abort.signal)
      .then((c) => {
        this.setState({ oauth: c.oauth });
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
      const r = await api.login(this.state.email, this.state.password);
      await afterSignIn(this.props, r.mfa_required);
    } catch (err) {
      this.setState({ busy: false, error: message(err, "Couldn't sign in. Try again.") });
    }
  };

  private onMagic = async () => {
    this.setState({ busy: true, error: null });
    try {
      await api.magicLink(this.state.email);
      this.setState({ busy: false, sent: this.state.email });
    } catch (err) {
      this.setState({ busy: false, error: message(err, "Couldn't send the link. Try again.") });
    }
  };

  override render() {
    const { email, password, busy, error, sent, oauth } = this.state;
    if (sent) {
      return (
        <Frame title="Check your email">
          <p>
            If <span className="font-mono text-sm">{sent}</span> can sign in, a link is on its way. It works for 15 minutes.
          </p>
        </Frame>
      );
    }
    return (
      <Frame title="Sign in">
        <form className="flex flex-col gap-4" onSubmit={(e) => void this.onSubmit(e)}>
          <Input id="email" label="Email" type="email" autoComplete="email" required value={email} onChange={(e) => {
            this.setState({ email: e.target.value });
          }} />
          <Input id="password" label="Password" type="password" autoComplete="current-password" value={password} onChange={(e) => {
            this.setState({ password: e.target.value });
          }} {...(error ? { error } : {})} />
          <div className="flex flex-wrap gap-3">
            <Button type="submit" disabled={busy || !email || !password}>
              Sign in
            </Button>
            <Button variant="secondary" disabled={busy || !email} onClick={() => void this.onMagic()}>
              <EnvelopeSimpleIcon size={20} aria-hidden="true" /> Email me a link
            </Button>
          </div>
        </form>
        {oauth.length ? (
          <div className="mt-6 flex flex-col gap-2 border-t border-rule pt-4">
            {oauth.includes("github") ? (
              <a className="inline-flex min-h-10 items-center gap-2 rounded-input border border-rule px-4" href="/api/auth/oauth/github/start">
                <GithubLogoIcon size={20} aria-hidden="true" /> Continue with GitHub
              </a>
            ) : null}
            {oauth.includes("google") ? (
              <a className="inline-flex min-h-10 items-center gap-2 rounded-input border border-rule px-4" href="/api/auth/oauth/google/start">
                <GoogleLogoIcon size={20} aria-hidden="true" /> Continue with Google
              </a>
            ) : null}
          </div>
        ) : null}
        <p className="mt-6 text-sm">
          New here? <Link className="underline" to="/signup">Create a free account</Link>
        </p>
      </Frame>
    );
  }
}
export const SignIn = withRouter(SignInPage);

interface SignUpState {
  email: string;
  password: string;
  busy: boolean;
  error: string | null;
  sent: boolean;
}

export class SignUp extends Component<object, SignUpState> {
  override state: SignUpState = { email: "", password: "", busy: false, error: null, sent: false };

  private onSubmit = async (e: SyntheticEvent) => {
    e.preventDefault();
    this.setState({ busy: true, error: null });
    try {
      await api.signup(this.state.email, this.state.password);
      this.setState({ busy: false, sent: true });
    } catch (err) {
      this.setState({ busy: false, error: message(err, "Couldn't create the account. Try again.") });
    }
  };

  override render() {
    const { email, password, busy, error, sent } = this.state;
    if (sent) {
      return (
        <Frame title="Check your email">
          <p>
            We sent a link to <span className="font-mono text-sm">{email}</span>. Open it in this browser to finish, and any
            scans you ran as a guest move into your account.
          </p>
        </Frame>
      );
    }
    return (
      <Frame title="Create a free account">
        <form className="flex flex-col gap-4" onSubmit={(e) => void this.onSubmit(e)}>
          <Input id="email" label="Email" type="email" autoComplete="email" required value={email} onChange={(e) => {
            this.setState({ email: e.target.value });
          }} />
          <Input id="password" label="Password" type="password" autoComplete="new-password" hint="At least 10 characters." value={password} onChange={(e) => {
            this.setState({ password: e.target.value });
          }} {...(error ? { error } : {})} />
          <Button type="submit" disabled={busy || !email || password.length < 10}>
            Create account
          </Button>
        </form>
        <p className="mt-6 text-sm">
          Have an account? <Link className="underline" to="/signin">Sign in</Link>
        </p>
      </Frame>
    );
  }
}

/** `/auth/link#purpose=...&token=...`: the token stays out of server logs. */
class AuthLinkPage extends Component<RouterProps & SessionProps, { error: string | null }> {
  override state = { error: null as string | null };
  private started = false;

  override componentDidMount() {
    if (this.started) return;
    this.started = true;
    const params = new URLSearchParams(this.props.location.hash.replace(/^#/, ""));
    const purpose = params.get("purpose") ?? "";
    const token = params.get("token") ?? "";
    window.history.replaceState(null, "", "/auth/link");
    api
      .consume(purpose, token)
      .then((r) => afterSignIn(this.props, r.mfa_required))
      .catch((e: unknown) => {
        this.setState({ error: message(e, "This link didn't work. Ask for a new one.") });
      });
  }

  override render() {
    return (
      <Frame title={this.state.error ? "That link didn't work" : "Signing you in"}>
        {this.state.error ? (
          <p>
            {this.state.error} <Link className="underline" to="/signin">Back to sign in</Link>
          </p>
        ) : (
          <p className="text-muted">One moment.</p>
        )}
      </Frame>
    );
  }
}
export const AuthLink = withRouter(AuthLinkPage);

interface TwoFactorState {
  code: string;
  recovery: boolean;
  busy: boolean;
  error: string | null;
}

class TwoFactorPage extends Component<RouterProps & SessionProps, TwoFactorState> {
  override state: TwoFactorState = { code: "", recovery: false, busy: false, error: null };

  override componentDidMount() {
    // A pending session still gets a CSRF token from /api/me.
    void this.props.session.load().catch(() => undefined);
  }

  private onSubmit = async (e: SyntheticEvent) => {
    e.preventDefault();
    this.setState({ busy: true, error: null });
    try {
      const body = this.state.recovery ? { recovery_code: this.state.code } : { code: this.state.code };
      await api.verify2fa(body);
      await afterSignIn(this.props, false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await this.props.navigate("/signin");
        return;
      }
      this.setState({ busy: false, error: message(err, "That code didn't work.") });
    }
  };

  override render() {
    const { code, recovery, busy, error } = this.state;
    return (
      <Frame title="Two-factor authentication">
        <form className="flex flex-col gap-4" onSubmit={(e) => void this.onSubmit(e)}>
          <Input
            id="code"
            label={recovery ? "Recovery code" : "Code from your authenticator app"}
            inputMode={recovery ? "text" : "numeric"}
            autoComplete="one-time-code"
            mono
            value={code}
            onChange={(e) => {
              this.setState({ code: e.target.value });
            }}
            {...(error ? { error } : {})}
          />
          <div className="flex flex-wrap gap-3">
            <Button type="submit" disabled={busy || !code}>
              Continue
            </Button>
            <Button variant="ghost" onClick={() => {
              this.setState({ recovery: !recovery, code: "", error: null });
            }}>
              {recovery ? "Use an app code" : "Use a recovery code"}
            </Button>
          </div>
        </form>
      </Frame>
    );
  }
}
export const TwoFactor = withRouter(TwoFactorPage);

/** `/invite#token=...`: accepts when signed in; otherwise keeps the token for after sign-in. */
class InvitePage extends Component<RouterProps & SessionProps, { error: string | null; needsSignIn: boolean }> {
  override state = { error: null as string | null, needsSignIn: false };

  override componentDidMount() {
    void this.accept();
  }

  private async accept() {
    const fromHash = new URLSearchParams(this.props.location.hash.replace(/^#/, "")).get("token");
    let token = fromHash;
    try {
      if (fromHash) sessionStorage.setItem("sealant.invite", fromHash);
      token ??= sessionStorage.getItem("sealant.invite");
    } catch {
      // ignore
    }
    window.history.replaceState(null, "", "/invite");
    if (!token) {
      this.setState({ error: "This invitation link is incomplete." });
      return;
    }
    await this.props.session.load().catch(() => undefined);
    if (!this.props.session.signedIn) {
      this.setState({ needsSignIn: true });
      return;
    }
    try {
      const { workspace_id } = await api.acceptInvite(token);
      try {
        sessionStorage.removeItem("sealant.invite");
      } catch {
        // ignore
      }
      await this.props.session.load();
      this.props.session.select(workspace_id);
      await this.props.navigate("/app");
    } catch (e) {
      this.setState({ error: message(e, "Couldn't accept the invitation.") });
    }
  }

  override render() {
    const { error, needsSignIn } = this.state;
    return (
      <Frame title="Workspace invitation">
        {error ? <p>{error}</p> : null}
        {needsSignIn ? (
          <p>
            <Link className="underline" to="/signin">Sign in</Link> or <Link className="underline" to="/signup">create an account</Link> with
            the invited address, then come back to this page.
          </p>
        ) : null}
        {!error && !needsSignIn ? <p className="text-muted">Accepting...</p> : null}
      </Frame>
    );
  }
}
export const Invite = withRouter(InvitePage);
