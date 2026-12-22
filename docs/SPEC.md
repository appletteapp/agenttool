## Decisions locked in

These ten choices are settled. Claude Code should treat them as constraints, not suggestions.

| Area | Decision | Why |
| --- | --- | --- |
| Scan depth | Passive checks for anyone. Active, attack-style checks only after the user proves they own the domain | Probing sites you don’t own can break computer-misuse laws, including Ghana’s Cybersecurity Act 2020 |
| Scan inputs | Live URL first (M1 to M6). GitHub repo, ZIP upload and OpenAPI/Postman files arrive in M8, before public launch | The URL scan is the product’s core and its demo. Code scanning reuses the same findings model |
| Payments | Paystack for card subscriptions, Hubtel for mobile money and local cards | Both serve Ghana. Stripe does not onboard Ghana-registered businesses directly |
| AI costs | Hybrid: paid plans include AI credits; anyone can bring their own key or use Ollama, which never uses credits | Free tiers stay cheap to run, and paid users get AI with no setup |
| AI providers | Anthropic (Claude), OpenAI, Google Gemini, any OpenAI-compatible API (OpenRouter, Groq, Mistral, DeepSeek, LM Studio), Ollama | One provider trait, many backends, no lock-in |
| Users | Guest mode with tight limits, or a free account. Guest scans move to the account on sign-up | Lowest-friction first scan, with a reason to register |
| Backend | Rust: Axum, Tokio, SQLx, PostgreSQL, headless Chromium over CDP | Fast, memory-safe scanning with high concurrency |
| Frontend | React 19 class components, TypeScript strict, Vite, Tailwind CSS v4 | Your stated stack |
| Deployment | Docker Compose for dev and production; a self-hosted edition in M9 | Same images everywhere; self-hosting unlocks local-only Ollama setups |
| Name | Sealant, tagline “Find the leaks before you ship” | Placeholder; rename in one config file before launch |

## Product overview and users

The core promise: paste a URL and, in about two minutes, get a ranked list of real issues, each with evidence, the impact in plain words, and a fix prompt for the tool that built the app.

### Who it serves

- **Solo builders** on Lovable, Bolt, v0, Replit, Base44, Cursor or Claude Code who shipped fast and don’t know what they leak. They need plain language and copy-paste fixes.
- **Agencies and small teams** shipping client apps. They need history, monitoring, team seats and white-label PDF reports.
- **Developers who know security.** They need raw requests and responses, CWE and OWASP references, and SARIF export.

### Guest mode

- No sign-up. A Cloudflare Turnstile check runs before the first scan.
- An anonymous session cookie (HttpOnly, Secure, SameSite=Lax) lasts 24 hours.
- Limits: 3 Quick Check scans a day per session and per IP (per /64 for IPv6). Passive presets only.
- Secret values and exposed file contents are always redacted for guests.
- Reports live 24 hours and can’t be shared.
- AI: a rule-based summary by default. A guest can paste their own key for one scan (held in memory, never stored) or use Ollama through the browser bridge (see the AI section).
- “Save this report” opens sign-up, and the guest’s scans move into the new account.

### Accounts

- Sign in with email and password (Argon2id, email verification), a magic link, GitHub or Google.
- TOTP two-factor auth, required for workspace owners on Team plans and above. Passkeys in M9.
- A personal workspace plus team workspaces with Owner, Admin, Member and Viewer roles.
- Each workspace holds verified domains, scan history, monitors, AI keys and billing.

### Domain verification

Active checks unlock only for domains the workspace has verified, by one of three methods:

1. A DNS TXT record `sealant-verify=<token>` on the domain. Only this method also covers subdomains.
2. A file at `/.well-known/sealant-verify.txt` containing the token.
3. A `<meta name="sealant-verify" content="<token>">` tag on the home page. This suits hosted subdomains such as `*.lovable.app` or `*.vercel.app`, where the builder doesn’t control DNS.

The worker re-checks the token before every active scan. If it’s gone, the scan drops to passive and the report says why.

### Core flows

1. Paste a URL on the landing page, pick a preset, pass Turnstile, watch the live scan, read the report.
2. Sign up, claim guest scans, verify the domain, run an active preset.
3. Open a finding, read the evidence, copy the fix prompt, redeploy, click “Re-test this finding”.
4. Set a weekly monitor and get alerts on new findings by email, Slack, Discord or webhook.
5. Connect AI providers or Ollama and pick a model for each task.

## Architecture and stack

One Rust workspace and one React app, run together by Docker Compose. The API never touches target sites; only the sandboxed worker does, and only through the egress proxy.

```mermaid
flowchart TB
  browser["Your browser<br/>React + TypeScript app<br/>Live progress over SSE"]
  ollama["Ollama (optional)<br/>Local AI on your machine<br/>Set OLLAMA_ORIGINS"]
  api["API (Axum)<br/>Auth, quotas, billing<br/>Domain verification"]
  pay["Paystack, Hubtel<br/>Card subscriptions<br/>Mobile money"]
  db[("PostgreSQL<br/>Jobs, scans, findings<br/>Events, encrypted keys")]
  subgraph sandbox["Sandboxed scan network"]
    worker["Worker<br/>Runs checks and AI tasks<br/>Pulls queued jobs"]
    chrome["Headless Chromium<br/>Renders each page<br/>Records all traffic"]
    egress["Egress proxy<br/>Blocks private ranges and cloud metadata<br/>Pins IPs, caps sizes"]
  end
  ai["Cloud AI providers<br/>Claude, OpenAI, Gemini<br/>OpenRouter and others"]
  target["Target site<br/>Passive for everyone<br/>Active once verified"]

  browser <-->|HTTPS + SSE| api
  pay -->|webhooks| api
  browser <-->|localhost:11434| ollama
  api <--> db
  db <-->|jobs and events| worker
  worker -->|CDP| chrome
  worker -->|safe-http| egress
  chrome -->|all traffic| egress
  egress --> ai
  egress --> target
```

Only the sandboxed worker reaches target sites, and only through the egress proxy.

In hosted mode Ollama runs on the user’s machine and the browser bridges it; in the self-hosted edition it sits on the Compose network beside the worker.

### Repo layout

```text
sealant/
├── CLAUDE.md
├── docs/                     # split from this brief in M0
├── crates/
│   ├── api/                  # Axum HTTP API, auth, SSE progress, billing webhooks
│   ├── worker/               # pulls scan jobs, runs checks, calls AI
│   ├── scanner-core/         # Check trait, scan context, findings model, scheduler
│   ├── checks/               # one module per check family
│   ├── safe-http/            # SSRF-safe client + egress proxy for Chromium
│   ├── browser/              # headless Chromium over CDP
│   ├── js-analysis/          # bundle parsing, secrets, endpoints, source maps
│   ├── ai/                   # LlmProvider trait, providers, prompts, JSON schemas
│   ├── billing/              # Paystack + Hubtel clients, entitlements
│   ├── db/                   # SQLx models and migrations
│   ├── crypto/               # envelope encryption for stored keys
│   └── cli/                  # `sealant scan <url>` (M9), same engine
├── apps/web/                 # React 19 + TypeScript + Tailwind v4
├── fixtures/vuln-lab/        # deliberately vulnerable apps for tests
├── deploy/                   # docker-compose.yml, Caddyfile, egress firewall rules
└── .claude/agents/security-reviewer.md
```

### Backend crates

| Need | Choice |
| --- | --- |
| HTTP server | axum 0.8, tower, tower-http (tracing, compression, request IDs, timeouts) |
| Database | PostgreSQL 16+, sqlx with offline query checking and migrations |
| Job queue | A Postgres jobs table polled with `FOR UPDATE SKIP LOCKED`. No Redis until load demands it |
| Outbound HTTP | reqwest (rustls) wrapped by `safe-http`; hickory-resolver so we resolve and pin IPs ourselves |
| Headless browser | chromiumoxide (Chrome DevTools Protocol), Chromium in its own container |
| HTML and JS parsing | lol\_html or scraper for HTML; oxc\_parser for JavaScript bundles |
| Pattern matching | regex + aho-corasick for the secret rule set |
| TLS and DNS | tokio-rustls + x509-parser for certificates; openssl only to detect legacy TLS 1.0/1.1; hickory-resolver for TXT, CAA, MX and CNAME |
| Auth | argon2, tower-sessions with a Postgres store, oauth2, totp-rs |
| Encryption | chacha20poly1305 envelope encryption, master key from env or a KMS |
| Rate limiting | governor, per user, per IP and per target host |
| API contract | utoipa generates OpenAPI; openapi-typescript generates frontend types |
| PDF reports | Chromium print-to-PDF of the report page |
| Observability | tracing, OpenTelemetry export |
| Supply chain | cargo-deny and cargo-audit in CI |

### Frontend packages

| Need | Choice |
| --- | --- |
| Core | React 19, TypeScript strict, Vite |
| Styling | Tailwind CSS v4 via `@tailwindcss/vite`, tokens in a CSS `@theme` block |
| Routing | React Router 7 in declarative mode, plus a home-made `withRouter` HOC (v6 removed the official one) |
| State | MobX 6 stores with mobx-react `observer()`, which works on class components |
| Icons | Phosphor Icons (`@phosphor-icons/react`), regular and duotone weights |
| Accessible primitives | Radix UI dialogs, popovers, menus, tabs and tooltips, rendered inside our class components |
| Charts | Recharts |
| Motion | Motion (`motion/react`), only for transitions a user triggers |
| Code and diffs | Shiki for syntax highlighting of evidence and patches |
| Validation | zod |
| Toasts | sonner, called imperatively |
| Tests | Vitest + Testing Library, Playwright for end-to-end flows |

### Class component rules

- Every component is `class X extends React.Component<Props, State>`; list rows use `PureComponent`.
- Data loads in `componentDidMount` and `componentDidUpdate`, with an `AbortController` cancelled in `componentWillUnmount`.
- Each route sits inside an error boundary class with a useful fallback.
- Hook-only libraries get wrapped once in `src/lib/adapters/` (`withRouter`, `withTheme`, `withMediaQuery`). No hooks anywhere else; an ESLint rule enforces it.

## Scan pipeline from pasted URL to report

Every scan runs the same seven stages. The preset decides which checks run inside them; the domain’s verification status decides whether active checks may run at all.

1. **Intake.** Normalise the URL (scheme, IDN to punycode, drop fragments), run the SSRF guard, look up verification for the host, resolve the preset against the plan’s limits, enqueue a job. Rejected input gets a specific error, such as “That address points to a private network.”
2. **Recon.** DNS (A, AAAA, CNAME chain, MX, TXT, CAA), TLS handshake and certificate, an HTTP fetch that follows redirects one hop at a time, `robots.txt`, `sitemap.xml`, `/.well-known/security.txt`, headers and cookies. Fingerprint the stack: framework, host, backend service, and the AI builder (Lovable, Bolt, v0, Replit, Base44 and others) from markers in HTML, headers and bundles.
3. **Render and crawl.** Load the site in headless Chromium through the egress proxy. Record every request and response, JS bundle, cookie, localStorage and sessionStorage key, console error and WebSocket. Find routes from links, the sitemap and the router config inside bundles. Default limits: 25 pages, depth 3, same origin.
4. **Analyse what the browser received.** Parse each bundle with oxc. Run the secret rules with entropy scoring, extract API endpoints and backend config (Supabase URL and keys, Firebase config), fetch public source maps, detect library versions, find dangerous sinks.
5. **Run checks.** The scheduler runs each check the preset enables, filtered by mode (passive, active-safe, active-intrusive) and by what it needs (verified domain, test accounts, source code). Each target host gets a rate limiter set by the intensity preset. A per-scan kill switch and a global one stop all traffic within one second.
6. **AI pass.** Merge duplicates, flag weak findings, write plain-language explanations, generate fixes and builder-specific fix prompts, link related findings into attack paths, write the summary. Deterministic findings never depend on the AI: it can add notes, merge, or mark “likely false positive” for a person to confirm, never delete.
7. **Score and report.** Severity, confidence, grade and ship-readiness score. Store the report, send “done” over SSE, fire notifications.

Live progress: the worker writes stage events to a `scan_events` table, and the API streams them over Server-Sent Events at `GET /api/scans/:id/events`, resuming from `Last-Event-ID`.

### Check trait

```rust
pub enum Mode { Passive, ActiveSafe, ActiveIntrusive }

pub struct Needs { pub verified_domain: bool, pub test_accounts: bool, pub source_code: bool }

#[async_trait]
pub trait Check: Send + Sync {
    fn id(&self) -> &'static str;          // "secrets.supabase_service_role"
    fn family(&self) -> Family;            // Secrets, Backend, Headers, Auth, Llm, ...
    fn mode(&self) -> Mode;
    fn needs(&self) -> Needs;
    fn default_severity(&self) -> Severity;
    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError>;
}
```

### Finding fields

| Field | Meaning |
| --- | --- |
| `check_id`, `title` | Which check fired, and a one-line name a beginner understands |
| `severity` | critical, high, medium, low, info |
| `confidence` | confirmed (proved by a response), likely (strong signal), needs\_review (heuristic or AI-only) |
| `cwe`, `owasp` | CWE ID plus OWASP Top 10 or OWASP Top 10 for LLM Applications 2025 category |
| `location` | URL, method and parameter, or bundle file and line |
| `evidence` | Request and response excerpts with redaction markers, 8 KB max |
| `secret_fingerprint` | SHA-256 of a found secret plus its first 4 and last 4 characters. Never the full value |
| `impact`, `fix` | Plain-language impact; fix steps and an optional patch |
| `fix_prompts` | One prompt per builder: Lovable, Bolt, v0, Cursor, Claude Code, Replit |
| `status` | open, fixed, accepted\_risk, false\_positive |
| `dedupe_key`, `first_seen`, `last_seen` | Track a finding across scans for diffs and monitors |

### Scoring

- Severity follows CVSS 4.0 base metrics where they apply, mapped to five levels. Context can raise it, such as a leaked key confirmed live or rows actually readable.
- Ship-readiness score: start at 100 and subtract per open finding, 40 for critical, 15 for high, 5 for medium, 1 for low, floored at 0. Only confirmed and likely findings count.
- Grade: A+ at 97 and up, A at 90, B at 80, C at 65, D at 40, F below. Any open confirmed critical forces an F.
