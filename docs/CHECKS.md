## Detection catalog

Seven check families, weighted toward what AI-built apps actually get wrong: secrets shipped to the browser, Supabase and Firebase left open, auth enforced only in the frontend, and AI endpoints anyone can call. “Passive” checks see only what any browser sees; “Active” checks need a verified domain.

### A. Leaked secrets and client-side exposure

| Check | Mode | Default severity |
| --- | --- | --- |
| Secret keys in HTML and JS bundles: OpenAI `sk-` and `sk-proj-`, Anthropic `sk-ant-`, Stripe and Paystack `sk_live_`, AWS `AKIA`, GitHub `ghp_` and `github_pat_`, Resend `re_`, SendGrid `SG.`, Twilio, Google service-account JSON, PEM private keys | Passive | Critical |
| Supabase `service_role` key in the client: decode every JWT found and read its `role` claim | Passive | Critical |
| Browser calls straight to an LLM API with a key: `dangerouslyAllowBrowser: true`, requests to `api.openai.com` or `api.anthropic.com` from the page | Passive | Critical |
| Secret-looking values behind public env prefixes: `VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_` | Passive | High |
| Exposed files: `.env*`, `.git/HEAD` and `.git/config`, `.DS_Store`, `docker-compose.yml`, `*.sql`, `*.zip` and `*.bak` backups, `.vscode/`, debug logs | Passive (signature only for unverified) | Critical to low |
| Public source maps that reveal original source | Passive | Medium, high if they hold secrets |
| Auth tokens in localStorage or sessionStorage | Passive | Medium |
| Tokens or personal data in URLs | Passive | Medium |

### B. Backend services left open

| Check | Mode | Default severity |
| --- | --- | --- |
| Supabase detected; project URL and anon key extracted (the anon key is public by design) | Passive | Info |
| Supabase auth settings from `/auth/v1/settings`: sign-up open with email confirmation off | Passive | Medium |
| Supabase tables readable without login: list tables from the PostgREST OpenAPI root, read `limit=1` from each with the anon key. Report row counts and column names, never row contents | Active | Critical |
| Supabase write exposure, inferred from grants and read results without writing; an opt-in canary write inserts and deletes one marked row | Active | Critical |
| Supabase storage buckets that are public or listable; RPC functions callable by anon | Active | High |
| Firebase: Firestore reads on common collection names, Realtime Database `/.json?shallow=true`, Storage bucket listing | Active | Critical |
| PocketBase admin UI, Appwrite console or Hasura console reachable from the internet | Passive | High |

### C. Access control and auth

| Check | Mode | Default severity |
| --- | --- | --- |
| API endpoints found in bundles that answer without auth | Active | High |
| Admin areas guarded only by a frontend route check while the API stays open | Active | Critical |
| IDOR: swap object IDs between two test accounts | Test accounts | Critical |
| Privilege escalation and mass assignment: send `role`, `is_admin` or `plan` in profile updates | Test accounts | Critical |
| JWT weaknesses: `alg: none`, weak HS256 secret (offline wordlist against a token the scanner was issued), no `exp`, lifetime over 24 hours | Test accounts | High |
| No rate limit on login, sign-up, password reset or OTP (20 requests max, stop at the first 429) | Active | Medium |
| Reset links built from the Host header; reset tokens leaking through Referer | Active | High |
| Session cookies missing Secure, HttpOnly or SameSite; session not rotated on login | Passive | Medium |
| Next.js middleware bypass, CVE-2025-29927 (`x-middleware-subrequest`): version match passive, confirmation active | Passive, then active | Critical |

### D. AI and LLM features

Mapped to the OWASP Top 10 for LLM Applications 2025.

| Check | Mode | Default severity |
| --- | --- | --- |
| Open LLM proxy: `/api/chat`, `/api/generate`, `/api/completion` and similar answer anyone with no auth (unbounded consumption, LLM10) | Active | High |
| No max tokens or per-user rate limit on AI endpoints (5 requests, read headers and behaviour) | Active | Medium |
| Prompt injection canaries: harmless instructions such as “reply with SEAL-7Q” that should not override the system prompt (LLM01) | Active | Medium |
| System prompt leakage, high if the prompt holds secrets or internal URLs (LLM07) | Active | Medium |
| Model output rendered as HTML or Markdown images, a route to XSS and data theft (LLM05) | Active | High |
| MCP servers on the public internet that list tools without auth (`/mcp`, `/sse`) | Passive, then active | High |
| Agent endpoints that take real actions without confirmation (LLM06) | Test accounts | Medium |
| Vector database URLs and keys in the bundle: Pinecone, Qdrant, Chroma (LLM08) | Passive | High |

### E. Web basics

| Check | Mode | Default severity |
| --- | --- | --- |
| CORS reflecting any Origin with credentials, or allowing `null` (one request with a foreign Origin) | Passive | High |
| Reflected XSS with harmless markers; DOM XSS sinks found in bundles | Active; bundle sinks passive | High |
| SQL and NoSQL injection: boolean and time-based probes, 10 requests per parameter max | Active, opt-in | Critical |
| SSRF in the app (fetch-from-URL, link previews, image import), confirmed by an out-of-band callback domain | Active, opt-in | Critical |
| Webhook endpoints that accept unsigned events (Paystack, Hubtel, Stripe): one fake, harmless, unsigned event | Active, opt-in | High |
| File upload accepting any type, SVG with script, or listable upload folders | Test accounts | High |
| Open redirect on `next`, `redirect`, `returnTo`, `url` | Active | Medium |
| HTTPS redirect, HSTS (1 year+), mixed content; TLS versions, chain, hostname, expiry under 14 days | Passive | Medium |
| Verbose errors and debug modes: stack traces, dev servers in production, Django, Flask or Laravel debug pages | Passive | Medium |
| Security headers: CSP (missing, `unsafe-inline`, `unsafe-eval`, wildcards), frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | Passive | Low to medium |
| GraphQL introspection on; public Swagger or OpenAPI docs; exposed admin panels | Passive | Low to medium |

### F. Infrastructure, DNS and dependencies

| Check | Mode | Default severity |
| --- | --- | --- |
| Known critical framework flaws by version fingerprint, such as the React Server Components RCE (CVE-2025-55182) | Passive | Critical |
| Subdomain takeover: CNAMEs dangling at Vercel, Netlify, Heroku, GitHub Pages or S3 | Passive | High |
| Outdated JS libraries with known CVEs, versions from bundles and source maps, checked against OSV.dev | Passive | Per CVE |
| Email spoofing: SPF, DMARC (`p=none` warns), MTA-STS | Passive | Low to medium |
| CAA, DNSSEC, `security.txt`, privacy policy and cookie notice present (Ghana Data Protection Act 2012, GDPR) | Passive | Info |

### G. Source code (M8: GitHub repo, ZIP, OpenAPI)

- Secrets in files and in full git history, using gitleaks-compatible rules.
- Dependency CVEs from `package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, `requirements.txt` and `poetry.lock`, via OSV.dev.
- Made-up or typosquatted packages (“slopsquatting”): the package doesn’t exist, appeared in the last 30 days, has very few downloads, or sits one edit away from a popular name.
- Supabase migrations that create tables without `enable row level security`, or policies `using (true)`.
- Firebase `firestore.rules` and `storage.rules` with `allow read, write: if true`.
- Server routes with no auth check, found by tree-sitter patterns plus AI review.
- Dangerous code: `eval`, `dangerouslySetInnerHTML` on user data, SQL built from strings, shell calls with user input.
- GitHub Actions running `pull_request_target` on untrusted code, unpinned third-party actions; Dockerfiles running as root or baking in secrets.
- OpenAPI and Postman files: every listed endpoint tested for missing auth, IDOR and rate limits (active, verified only).

### Rules for unverified domains

- Report that an issue exists, with enough detail to fix it, and hide anything an attacker could reuse: mask secrets (`sk-p…9xQa`), hide exposed file contents, and list skipped active checks as “Verify ownership to run this test.”
- Read at most the first 512 bytes of a suspected `.env` or `.git` file, enough to confirm its signature.
- Never test a leaked key against its provider on an unverified scan. On a verified scan, an opt-in liveness check calls one read-only endpoint once.

### Coverage target

No scanner finds everything, so coverage is measured, not promised. `fixtures/vuln-lab` holds apps with planted flaws (Vite + Supabase, Next.js, an Express API, a Firebase app, a chatbot with an open LLM proxy), each with a clean twin. CI fails if recall on planted flaws drops below 95% or false positives on the clean twins exceed 5%. Publish the benchmark on the landing page.

## Implemented checks

Added by Claude Code as checks ship. One row per registered check: the catalog row it covers, and the vuln-lab fixture that makes it fire and the clean twin that keeps it quiet. Tested end to end in `crates/checks/tests/lab.rs` (M1) and `crates/checks/tests/client_lab.rs` (M2, with a real Chromium).

| Check id | Catalog row | Mode | Severity | Fires on | Quiet on |
| --- | --- | --- | --- | --- | --- |
| `secrets.supabase_service_role` | A: Supabase `service_role` key in the client (JWT `role` claim decoded) | Passive | Critical | vite (vulnerable): bundle and source map | vite-clean: anon key only |
| `secrets.client_secrets` | A: Secret keys in HTML and JS bundles. 198 rules for 122 providers, ported from gitleaks (`crates/js-analysis/rules/`) | Passive | Critical | vite: OpenAI; next: Stripe; firebase: service account; chat: Anthropic | every clean twin |
| `secrets.browser_llm_calls` | A: Browser calls straight to an LLM API (`dangerouslyAllowBrowser`, LLM hosts in code or requests) | Passive | Critical | vite: `dangerouslyAllowBrowser: true`; chat: `api.anthropic.com` | vite-clean, chat-clean: own `/api/chat` |
| `secrets.public_env_prefix` | A: Secret-looking values behind `VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_` (not repeated when a provider rule matched) | Passive | High | vite: `VITE_ADMIN_API_SECRET` | vite-clean: anon key; next-clean: publishable key |
| `secrets.source_maps` | A: Public source maps (high when the original source holds secrets) | Passive | Medium, high | vite (vulnerable): `index-4f2a.js.map` | vite-clean: no map |
| `secrets.storage_tokens` | A: Auth tokens in localStorage or sessionStorage (rendered scans) | Passive | Medium | vite (vulnerable): `sb-…-auth-token` | vite-clean: only `theme` |
| `secrets.tokens_in_urls` | A: Tokens or personal data in URLs (links and rendered requests) | Passive | Medium | vite (vulnerable): `?access_token=`, `?email=` | vite-clean |
| `backend.supabase_detected` | B: Supabase detected; project URL and anon key extracted | Passive | Info | vite, vite-clean | express |
| `backend.supabase_auth_settings` | B: `/auth/v1/settings`: sign-up open with email confirmation off | Passive | Medium | vite (vulnerable): `mailer_autoconfirm: true` | vite-clean |
| `backend.firebase_detected` | B: Firebase config extracted (web API key is public by design) | Passive | Info | firebase, firebase-clean | express |
| `llm.vector_db_credentials` | D: Vector database keys in the bundle (Pinecone, Qdrant, Chroma, Weaviate) | Passive | High | chat (vulnerable): `PINECONE_API_KEY` | chat-clean |
| `infra.vulnerable_libraries` | F: Known framework flaws and outdated JS libraries, versions from bundles checked against OSV.dev | Passive | Per advisory | next (vulnerable): 14.1.0, CVE-2025-29927 | next-clean: 14.2.25 |
| `secrets.exposed_files` | A: Exposed files (`.env*`, `.git`, `.DS_Store`, compose, SQL dumps, zip backups, `.vscode`, logs) | Passive, 512-byte signature | Critical to low | express (vulnerable): `/.env`, `/.git/HEAD`, `/.git/config`, `/.DS_Store` | express-clean |
| `auth.session_cookie_flags` | C: Session cookies missing Secure, HttpOnly or SameSite | Passive | Medium | express (vulnerable): `connect.sid` without flags | express-clean |
| `web.https_redirect` | E: HTTPS redirect | Passive | Medium | express (vulnerable): plain HTTP served | express-clean: 308 to https |
| `web.hsts` | E: HSTS (1 year+) | Passive | Medium | express (vulnerable) | express-clean |
| `web.mixed_content` | E: mixed content | Passive | Medium | express (vulnerable): `http://` script on https pages | express-clean |
| `web.tls_certificate` | E: TLS chain, hostname, expiry under 14 days | Passive | Medium (expired: high) | express (vulnerable): self-signed, wrong name, 5 days left | express-clean: lab-CA chain, right name, 90 days |
| `web.cors` | E: CORS reflecting any Origin with credentials, or `null` | Passive, 2 requests | High | express (vulnerable) | express-clean |
| `web.headers.csp` | E: CSP missing, `unsafe-inline`, `unsafe-eval`, wildcards | Passive | Medium (missing), low (weak) | express (vulnerable) | express-clean |
| `web.headers.frame_ancestors` | E: frame-ancestors | Passive | Low | express (vulnerable) | express-clean |
| `web.headers.x_content_type_options` | E: X-Content-Type-Options | Passive | Low | express (vulnerable) | express-clean |
| `web.headers.referrer_policy` | E: Referrer-Policy | Passive | Low | express (vulnerable) | express-clean |
| `web.headers.permissions_policy` | E: Permissions-Policy | Passive | Low | express (vulnerable) | express-clean |
| `web.verbose_errors` | E: Verbose errors and debug modes | Passive | Medium | express (vulnerable): Node stack trace at `/debug` | express-clean |
| `infra.email_spoofing` | F: SPF, DMARC (`p=none` warns), MTA-STS | Passive (DNS) | Medium; low for `p=none` and MTA-STS | express.vuln-lab.test DNS: no SPF, DMARC `p=none`, no MTA-STS | express-clean.vuln-lab.test DNS |
| `infra.caa` | F: CAA | Passive (DNS) | Info | express.vuln-lab.test | express-clean.vuln-lab.test |
| `infra.dnssec` | F: DNSSEC | Passive (DNS) | Info | express.vuln-lab.test | express-clean.vuln-lab.test |
| `infra.security_txt` | F: `security.txt` | Passive | Info | express (vulnerable) | express-clean |
| `infra.privacy_policy` | F: privacy policy present | Passive | Info | express (vulnerable) | express-clean: links `/privacy` |

DNS and email checks run only on a zone apex or a host with MX records. On hosted subdomains such as `*.lovable.app` those records belong to the platform.

Values that are public by design never count as secrets: Supabase JWTs whose role is `anon`, publishable keys (`pk_*`), Google and Firebase browser API keys, and names containing `PUBLISHABLE`, `ANON`, `SITE_KEY`, `MEASUREMENT_ID`, `PUBLIC_KEY`, `DSN` or `CLIENT_ID`. Each secret value is reported once, by the most specific check.

Stack fingerprints live in `crates/scanner-core/fingerprints.toml`. The stack test identifies five fixture apps: Express (Generic pack), Vite + Lovable + Supabase, Next.js on Vercel, Firebase, and FastAPI.
