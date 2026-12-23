## Brainstorm and open questions

The wedge is the fix prompt: other scanners tell a builder what’s wrong, Sealant hands them the exact words to paste into the tool that built the app. Everything below supports that.

### Ideas worth building

- **Re-test in seconds:** re-run one check on one finding after a fix, without a full scan.
- **Agents that check themselves:** the M10 MCP server lets Claude Code or Cursor scan a preview deploy, read findings and fix them in a loop.
- **Ship-readiness badge:** a footer or README badge linking to a public summary with the grade only, no details.
- **Two reading levels:** Builder and Engineer explanations, each with a short lesson so users stop repeating the mistake.
- **Attack stories:** “How someone would actually use this” told in four sentences from the attack-path graph.
- **Agency mode:** white-label PDFs, client workspaces, and a monthly report emailed to each client.
- **Privacy mode:** Ollama-only scanning sells to teams that can’t send data to cloud AI.
- **Regional reach:** reports in English and French first for West Africa; a student and bootcamp plan; partnerships with Ghanaian tech hubs.
- **Yearly research report:** opt-in, anonymised stats on what AI-built apps leak most. Good press and a reason to link to the site.

### Risks

| Risk | Mitigation |
| --- | --- |
| False positives erode trust | Confidence levels, evidence on every finding, one-click “false positive”, the published benchmark |
| Misuse against other people’s sites | Passive-only without verification, shared per-host limits, opt-out, identifiable scanner, acceptable-use terms |
| AI costs outrun revenue | Per-scan token budgets, cost-based credits, cheap models for triage, BYOK and Ollama |
| Builder platforms change their markers | Fingerprint rules kept as data files that update without a deploy |
| Mobile money can’t auto-renew | Prepaid periods with reminders; card subscriptions through Paystack for auto-renew |

### Open questions

- [ ] Final product name and domain (“Sealant” is a placeholder)
- [ ] Hosting provider and region, given clients in Ghana and possibly the EU
- [ ] GHS price for each plan
- [ ] Registered business details for the Paystack and Hubtel merchant accounts
- [x] Transactional email provider: Resend, Postmark or Amazon SES. **Resend** (decided at the start of M3)
- [ ] Should Free keep active checks on one verified domain, or move them to Builder to drive upgrades?
- [ ] Who runs the external pentest in M9?

## Raised during the build

Added by Claude Code. Ideas and gaps that belong to a later milestone.

- [ ] Legacy TLS 1.0/1.1 detection (catalog E). rustls can't serve or speak TLS 1.0, so it needs OpenSSL in the worker and the fixture. Deferred from M1.
- [ ] Remaining passive checks in families E and F: GraphQL introspection, public Swagger/OpenAPI docs, exposed admin panels, subdomain takeover. (Framework CVE fingerprints and outdated JS libraries shipped in M2 as `infra.vulnerable_libraries`.)
- [ ] DOM XSS sinks in bundles (catalog E). Every React bundle contains `innerHTML`, so this needs taint tracking to stay under the 5% false-positive bar. Planned with reflected XSS in M5.
- [ ] A Chromium seccomp profile, derived and tested on a Docker host (M2 left Docker's default in place).
- [ ] Feed router paths found in bundles back into the rendered crawl.
- [ ] HMAC secret fingerprints with a server key. Deferred again from M4: fingerprints are never sent to a model or shown outside the report, so the plain SHA-256 isn't an oracle anyone can query yet. Do it before shareable reports (M7).
- [ ] One Chromium per scan, or a seccomp profile that lets Chromium's own sandbox run, before test-account sessions (M5).
- [ ] Google API keys are treated as public (Firebase, Maps). An unrestricted key can still be abused; an active, verified-only check could test its restrictions.
- [ ] OWASP Top 10 references use the 2021 edition. Switch to 2025 once its category list is confirmed from owasp.org.
- [ ] utoipa-generated OpenAPI and openapi-typescript types. M1 uses a hand-written `apps/web/src/lib/api.ts`.
- [x] Guest "Save this report" opens sign-up once accounts exist (M3). Done in M3.
- [ ] A QR code for TOTP setup (M3 shows the setup key and an otpauth:// link).
- [ ] Finding status changes (fixed, accepted risk, false positive) and per-workspace finding tracks, with M7's monitors and scan comparison.
- [x] A dedicated `sealant_app` login role in production, instead of `SET ROLE` from one login role. Done in M3.
- [ ] A guest's one-scan AI key (docs/SPEC.md: "held in memory, never stored"). The AI pass runs in the worker, so a key would have to cross processes; M4 offers guests browser Ollama instead. Option: run the guest's pass in the API process, key in memory only.
- [ ] Streaming completions (`LlmProvider::stream`) for "Ask about this report". M4 answers with one non-streamed call.
- [ ] Credits: platform AI is metered per call in `ai_usage` from M4. Deducting credits per plan, and the per-plan token budget (M4 uses one 300k default), arrive with plans in M6.
- [ ] Prices for OpenAI and Gemini models in `crates/ai/prices.toml`, read from each provider's pricing page. Until then their calls show tokens without a cost.
- [ ] Gemini: confirm the `generateContent` request's `contents` field and the `models.list` wrapper against the live API (`TODO(docs)` in crates/ai/src/providers.rs). Google's docs now lead with the Interactions API.
- [ ] Nightly evals in CI need a provider key as a secret, once the repository has CI hosting.
