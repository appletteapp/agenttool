## Scan presets

Nine presets cover the common jobs, so most users pick one card and press Scan. Every preset caps itself at passive when the domain isn’t verified, and says so in the report.

| Preset | For | What runs | Needs | From plan |
| --- | --- | --- | --- | --- |
| Quick check | A first look in about 60 seconds | Home page plus 5 pages; families A, E and F passive; rule-based summary | Nothing | Guest |
| Vibe-coded app audit (default when signed in) | Apps from Lovable, Bolt, v0, Replit, Base44, Cursor | Full render and crawl (25 pages), all passive checks; active backend, auth and AI checks when verified; AI explanations and fix prompts | Nothing; more when verified | Free |
| Pre-launch hardening | The week before going live | Every active-safe check in every family, including rate limits, CORS, open redirects and XSS markers | Verified domain | Builder |
| Authenticated deep scan | Apps with user accounts and roles | IDOR, privilege escalation, mass assignment, uploads, JWT and session handling | Verified domain + two test accounts | Team |
| AI feature red-team | Chatbots, agents, MCP servers | All of family D, plus output-rendering XSS and cost-abuse limits | Verified domain | Team |
| API scan (M8) | Backends with an OpenAPI or Postman file | Each listed endpoint tested for auth, IDOR and rate limits | Verified domain + spec file | Team |
| Code scan (M8) | A GitHub repo or ZIP upload | Family G | Repo access or upload | Builder |
| Monitor | Sites already live | A saved preset re-run daily or weekly; alerts on new or returning findings, certificate expiry, new exposed files | A saved scan | Builder |
| Custom | Users who know what they want | Pick families or single checks, intensity, page limit, depth, AI model, auth, excluded paths | Depends on choices | Builder |

### Stack packs

The recon stage detects the builder and backend, then adds a stack pack automatically. Users can override it. Each pack adds stack-specific checks and makes fix prompts speak that tool’s language.

- **Lovable + Supabase:** RLS per table, storage buckets, edge functions called without auth, `service_role` in the bundle.
- **Bolt.new and StackBlitz exports:** Vite env leaks, client-only auth, open Supabase or Firebase.
- **v0 and Next.js on Vercel:** middleware bypass, server actions without auth, `NEXT_PUBLIC_` leaks, preview deployments left public.
- **Replit:** secrets in public repls and deployments, Replit DB endpoints.
- **Firebase Studio:** Firestore, Realtime Database and Storage rules.
- **Base44 and other hosted builders:** platform-specific API routes and public data endpoints.
- **Generic:** Express, FastAPI, Django, Laravel and Rails fingerprints.

### Intensity

| Intensity | Requests per second per host | Concurrent requests | When |
| --- | --- | --- | --- |
| Gentle | 2 | 1 | Default for unverified domains |
| Standard | 5 | 3 | Default for verified domains |
| Fast | 15 | 8 | Verified domains on Team and up, after the user confirms the site can take the load |

Intrusive checks (SQL and NoSQL injection, SSRF, unsigned webhooks, canary writes) stay off even inside verified presets until the user turns each one on. A confirm dialog says exactly what each sends. Every preset accepts excluded paths (for example `/logout`, `/checkout`) and custom headers (for staging behind basic auth).

### Preset files

Presets live as TOML in `crates/scanner-core/presets/` so they are versioned, reviewed and tested like code.

```toml
id = "vibe-audit"
name = "Vibe-coded app audit"
families = ["secrets", "backend", "auth", "llm", "web", "infra"]
max_mode = "active_safe"    # forced to passive when the domain isn't verified
pages = 25
depth = 3
intensity = "standard"
ai_tasks = ["triage", "explain", "fix_prompts", "summary"]
min_plan = "free"
```
