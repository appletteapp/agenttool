## Milestones

Eleven milestones, each a working vertical slice with its own UI and tests. M1 is the first public demo, M6 opens a paid beta, M9 is launch. Claude Code stops after each one for review.

```mermaid
flowchart TB
  subgraph P1["Foundation"]
    M0["M0: Foundations<br/>Repo, CI, Docker Compose, design system, vuln-lab"]
    M1["M1: Paste a URL, get a passive report<br/>safe-http, job queue, live progress, Quick check, guest mode"]
  end
  G1{{"Gate: public demo<br/>SSRF suite green, Quick check under 60 seconds"}}
  subgraph P2["Depth"]
    M2["M2: Deep client analysis<br/>Headless Chromium, bundle parsing, secret rules, stack packs"]
    M3["M3: Accounts and verification<br/>Sign-in, workspaces, domain verification, dashboard shell"]
    M4["M4: AI engine<br/>Five providers, own keys, Ollama bridge, fix prompts, evals"]
    M5["M5: Active checks and presets<br/>Verified-only probes, test accounts, intensity, kill switch"]
  end
  subgraph P3["Business"]
    M6["M6: Plans and billing<br/>Paystack, Hubtel, credits, quotas, pricing page"]
  end
  G2{{"Gate: paid beta<br/>Verified webhooks, quotas enforced, forged events rejected"}}
  subgraph P4["Polish and launch"]
    M7["M7: Reports and monitoring<br/>Exports, share links, monitors, alerts, final landing page"]
    M8["M8: Code and API inputs<br/>GitHub repos, ZIP uploads, OpenAPI files, slopsquatting"]
    M9["M9: Hardening and launch<br/>Pentest, load test, passkeys, self-hosted edition, CLI"]
  end
  G3{{"Gate: public launch<br/>Pentest highs fixed, 50 concurrent scans hold"}}
  subgraph P5["After launch"]
    M10["M10: After launch<br/>GitHub Action, MCP server, deploy hooks, browser extension"]
  end
  M0 --> M1 --> G1 --> M2 --> M3 --> M4 --> M5 --> M6 --> G2 --> M7 --> M8 --> M9 --> G3 --> M10
```

A gate opens only when its criteria pass; Claude Code stops for review at the end of every milestone, not just at gates.

### M0. Foundations

Builds: Cargo workspace and React app; Docker Compose (Postgres, API, worker, Chromium, web, Caddy, optional Ollama); CI with fmt, clippy, tests, tsc, ESLint, Vitest, Playwright, cargo-deny and cargo-audit; CLAUDE.md and the docs split; design tokens and base class components (Button, Input, Tag, Panel, Dialog, Rail) on a `/design-system` route; the security-reviewer subagent; vuln-lab with its first two apps.

- [ ] `docker compose up` serves the web app and `/healthz` responds
- [x] CI passes on a clean clone
- [x] `/design-system` shows every token and component in light and dark
- [x] ESLint fails on a hook used outside `src/lib/adapters/`

### M1. Paste a URL, get a passive report (first demo)

Builds: `safe-http` with the full SSRF suite; Postgres job queue; worker; SSE progress; recon checks (headers, TLS, cookies, redirects, exposed-file signatures, DNS and email, `security.txt`); the Quick check preset; landing hero with a working URL field; live scan view; report view; Turnstile and guest quotas.

- [x] Every URL in the SSRF test list is blocked, in unit and integration tests
- [x] A scan of the vuln-lab Express app finds every planted header, TLS and file issue
- [x] Quick check finishes in under 60 seconds against the fixture
- [x] A guest’s fourth scan in a day is refused with a clear message

### M2. Deep client analysis

Builds: headless Chromium behind the egress proxy; crawl and network capture; oxc bundle parsing; secret rules for 80+ providers; JWT decoding; source maps; endpoint extraction; Supabase and Firebase config extraction; stack fingerprints and stack packs; CVE fingerprints with OSV.dev; passive parts of the Vibe-coded app audit.

- [ ] On the Vite + Supabase fixture: `service_role` key, `VITE_` secret, source map and `dangerouslyAllowBrowser` all found
- [ ] The clean twin produces no family A findings
- [ ] A fixture page that calls `fetch('http://169.254.169.254')` cannot reach it
- [ ] The stack is identified correctly on five fixture apps

### M3. Accounts, workspaces, verification, dashboard shell

Builds: email and password, magic link, GitHub and Google sign-in; TOTP; sessions and CSRF; workspaces and roles; Postgres row-level security; guest-scan claiming; all three verification methods; redaction rules for unverified domains; dashboard shell, overview, scans list, sites and settings; audit log.

- [ ] A guest’s scans move into the new account on sign-up
- [ ] Our own IDOR suite passes: user A can’t read user B’s scans by ID
- [ ] Each verification method works and is re-checked before every active scan
- [ ] 2FA can be required for workspace owners

### M4. AI engine

Builds: `LlmProvider` with Anthropic, OpenAI, Gemini, OpenAI-compatible and Ollama (server and browser bridge); BYOK with envelope encryption; model per task; all AI tasks; redaction before AI; prompt-injection defences; cost tracking; evals; fix prompt tabs in the report.

- [ ] Each provider passes contract tests on recorded responses, plus a live smoke test behind an env flag
- [ ] The injection canary page changes no result
- [ ] Default models return schema-valid output on at least 98% of eval cases
- [ ] Generated fixes for the 10 most common findings stop their checks firing on the fixtures
- [ ] A scan with AI turned off still completes with a full report

### M5. Active checks and presets

Builds: verified-only active checks across families B to E; test-account login (form recipe or session cookie); opt-in intrusive checks with confirm dialogs; intensity throttling; per-scan and global kill switches; preset TOML files and the custom preset builder; active parts of the stack packs.

- [ ] The worker refuses active checks on an unverified domain even when the API is bypassed
- [ ] An RLS-off Supabase table on the fixture is reported with its row count, and no row contents are stored
- [ ] IDOR is found on the fixture using two test accounts
- [ ] The global kill switch stops all traffic within 1 second, measured
- [ ] Request rates never exceed the intensity preset, measured at the fixture server

### M6. Plans, billing and quotas (paid beta)

Builds: plans and entitlements; Paystack subscriptions (monthly and yearly, GHS and USD); Hubtel mobile money with prepaid periods; verified webhooks; upgrades, downgrades and dunning; credits and top-ups; usage page; live pricing page.

- [ ] A Paystack test-mode checkout activates the plan only through a verified webhook
- [ ] A forged webhook is rejected and a replayed one is processed once
- [ ] A Hubtel sandbox payment activates only after the status API confirms it
- [ ] Running out of quota blocks new scans with an upgrade prompt
- [ ] After the grace period, a downgraded workspace keeps its data

### M7. Reports, monitoring and polish

Builds: PDF, Markdown, JSON and SARIF exports; share links; badge; monitors with diffs; notifications by email, Slack, Discord and webhook; scan comparison; attack-path graph; “Ask about this report”; the final landing page with a real vuln-lab replay and the benchmark; phone layouts.

- [ ] SARIF output validates and uploads to GitHub code scanning
- [ ] A monitor catches a newly planted `.env` on the fixture and alerts within one cycle
- [ ] Landing page scores 95+ for Lighthouse performance and accessibility
- [ ] axe-core reports no serious violations on any page

### M8. Code and API inputs

Builds: a read-only GitHub App; ZIP upload (50 MB cap, never executed, unpacked in a sandbox); OpenAPI and Postman import; family G checks including slopsquatting.

- [ ] Zip-slip and zip-bomb fixtures are rejected
- [ ] Secrets in the fixture repo’s git history are found
- [ ] A made-up package in a fixture `package.json` is flagged
- [ ] Every endpoint in the fixture OpenAPI file is tested for auth

### M9. Hardening, self-hosting and launch

Builds: threat-model review; an external pentest; load test at 50 concurrent scans; backup and restore drill; passkeys; self-hosted edition with licence keys; the `sealant` CLI on the same engine; legal pages, status page, scanner info and opt-out page.

- [ ] Pentest findings rated high or critical are fixed
- [ ] 50 concurrent scans run with p95 Quick check time under 90 seconds
- [ ] A restore from backup brings back a working system
- [ ] The self-hosted edition runs fully offline with Ollama

### M10. After launch

A GitHub Action that fails a pull request on new critical findings; an MCP server exposing `scan_url`, `get_findings` and `get_fix_prompt` so coding agents can check their own deploys; Vercel and Netlify preview-deploy hooks; a browser extension; an agent-driven exploration mode with strict guardrails.
