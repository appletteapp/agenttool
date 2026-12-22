import { Component, createRef } from "react";

// Cloudflare Turnstile, explicit rendering.
// Docs: https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/
// Load api.js from Cloudflare directly: proxying or caching it breaks future updates.
const SCRIPT = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

interface TurnstileApi {
  render(el: HTMLElement, opts: { sitekey: string; callback: (token: string) => void; "error-callback"?: () => void; "expired-callback"?: () => void }): string;
  reset(id: string): void;
  remove(id: string): void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

let loading: Promise<TurnstileApi> | null = null;

function loadScript(): Promise<TurnstileApi> {
  if (window.turnstile) return Promise.resolve(window.turnstile);
  loading ??= new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = SCRIPT;
    s.async = true;
    s.onload = () => {
      if (window.turnstile) resolve(window.turnstile);
      else reject(new Error("Turnstile didn't load"));
    };
    s.onerror = () => {
      loading = null;
      reject(new Error("Turnstile didn't load"));
    };
    document.head.appendChild(s);
  });
  return loading;
}

interface Props {
  siteKey: string;
  onToken: (token: string | null) => void;
}

interface State {
  failed: boolean;
}

export class Turnstile extends Component<Props, State> {
  override state: State = { failed: false };
  private box = createRef<HTMLDivElement>();
  private widget: string | null = null;
  private api: TurnstileApi | null = null;
  private unmounted = false;

  override componentDidMount() {
    void this.mount();
  }

  private async mount() {
    try {
      const api = await loadScript();
      if (this.unmounted || !this.box.current) return;
      this.api = api;
      this.widget = api.render(this.box.current, {
        sitekey: this.props.siteKey,
        callback: (t) => {
          this.props.onToken(t);
        },
        "expired-callback": () => {
          this.props.onToken(null);
        },
        "error-callback": () => {
          this.props.onToken(null);
        },
      });
    } catch {
      if (!this.unmounted) this.setState({ failed: true });
    }
  }

  override componentWillUnmount() {
    this.unmounted = true;
    if (this.api && this.widget) this.api.remove(this.widget);
  }

  /** Tokens are single-use: call after spending one. */
  reset() {
    this.props.onToken(null);
    if (this.api && this.widget) this.api.reset(this.widget);
  }

  override render() {
    return (
      <div>
        <div ref={this.box} data-testid="turnstile" />
        {this.state.failed ? (
          <p className="text-sm text-danger">The browser check couldn't load. Check your connection and reload.</p>
        ) : null}
      </div>
    );
  }
}
