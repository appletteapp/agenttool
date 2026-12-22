## Securing the scanner itself

A scanner fetches attacker-chosen URLs, stores maps of other people’s weaknesses, and feeds hostile content to an AI. It is a high-value target, so these controls ship in the milestone that introduces each risk, not at the end.

| Threat | Controls |
| --- | --- |
| SSRF through the target URL, redirects, DNS rebinding, Chromium subresources, custom AI base URLs or notification webhooks | `safe-http`: http and https only; ports 80, 443, 8080, 8443; resolve with hickory and refuse private and reserved ranges; connect to the pinned IP; re-check every redirect hop (5 max); 10 MB page and 5 MB asset caps; 10 s connect and 30 s total timeouts. Chromium sends all traffic through an egress proxy that applies the same rules, with WebRTC limited to the proxy. The worker network’s firewall also blocks private ranges and cloud metadata |
| People using Sealant to attack sites | Passive only for unverified domains; per-host rate limits shared across all users (3 concurrent scans and 20 unverified scans of one host per day); User-Agent `SealantScanner/1.0 (+https://<domain>/scanner)`; a public page listing scanner IPs; opt-out by DNS TXT `sealant-optout`; Turnstile for guests; acceptable-use terms |
| Reports leaking to the wrong people (each report is an attack map) | Every query scoped by `workspace_id`, with Postgres row-level security as a second layer; share links use 128-bit random tokens, expire in 7 days, can be revoked, and never show secret values; unverified scans can’t be shared; IDOR tests against our own API in CI |
| XSS in our own dashboard from hostile evidence | Evidence is always rendered as text. Shiki gets plain text and escapes it. No `dangerouslySetInnerHTML` on scan data. Strict CSP with nonces. The PDF renderer runs with network access limited to our own assets |
| Stolen keys and credentials | User AI keys and test-account passwords use envelope encryption; test-account passwords are deleted after the scan unless the user saves them; secrets found in scans are never stored in full |
| Account takeover | Argon2id (19 MiB memory, 2 iterations, 1 lane); login rate limits with backoff; breached-password check through the Have I Been Pwned range API, which sends only a 5-character hash prefix; TOTP; sessions rotated on login and role change and revocable from settings; SameSite cookies plus Origin checks and CSRF tokens; CORS locked to the app origin |
| Prompt injection from scanned pages | See the AI section: fenced content, no tools, schema validation, AI can’t remove findings, CI canary |
| Forged payment events | Paystack: verify the HMAC-SHA512 `x-paystack-signature` over the raw body, then re-fetch the transaction. Hubtel: never trust the callback body; confirm through Hubtel’s transaction status API before granting access. Process each event ID once |
| Browser escape or resource exhaustion | Chromium in its own container, non-root, seccomp profile, read-only filesystem, no database credentials; a fresh browser context per scan; CPU and memory limits; hard stop at 10 minutes |
| Secrets in our own logs | A tracing layer redacts `authorization`, `cookie`, `api_key`, `password` and `token` fields; an audit log records sign-ins, key changes, verifications, active scan starts and billing changes |
| Our own supply chain | cargo-deny, cargo-audit and pnpm audit in CI; committed lockfiles; Renovate; GitHub Actions pinned by commit SHA; a CycloneDX SBOM per release; container images signed with cosign |

### SSRF tests that must stay blocked

```text
http://127.0.0.1  http://127.1  http://2130706433  http://0x7f000001  http://0177.0.0.1
http://[::1]  http://[::ffff:127.0.0.1]  http://[64:ff9b::7f00:1]  http://localhost.
http://169.254.169.254/latest/meta-data/  http://metadata.google.internal
http://10.0.0.1  http://172.16.0.1  http://192.168.1.1  http://100.64.0.1
a public host that 302-redirects to any address above
a domain whose DNS answer flips to 127.0.0.1 after the first lookup (rebinding)
file:///etc/passwd  gopher://  ftp://  ws:// to a private address
```

### Legal and data

- Terms of service with an acceptable-use clause: scan only what you own or have written permission to test.
- A responsible-disclosure page and `security.txt` for Sealant itself.
- A privacy policy. Register with Ghana’s Data Protection Commission under the Data Protection Act 2012.
- Raw evidence kept 30 days on Free, longer on paid plans, and deleted with the account.
