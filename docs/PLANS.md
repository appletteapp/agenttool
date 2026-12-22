## Plans and billing

Five public tiers plus a self-hosted licence, billed through Paystack (card subscriptions) and Hubtel (mobile money). List prices are in USD; GHS prices are set by hand in config and shown to Ghanaian cards and mobile money.

|  | Guest | Free | Builder | Team | Agency |
| --- | --- | --- | --- | --- | --- |
| Price per month | $0 | $0 | $19, or $15 billed yearly | $59, or $49 billed yearly | $149, or $124 billed yearly |
| Scans | 3 a day | 15 a month | 150 a month | 600 a month | 2,000 a month |
| Presets | Quick check | + Vibe-coded app audit | + Pre-launch, Code scan, Monitor, Custom | + Authenticated, AI red-team, API scan | All |
| Verified domains | None | 1 | 5 | 25 | 100 |
| Pages per scan | 5 | 25 | 100 | 250 | 500 |
| Included AI credits | Rules only | 100 | 1,000 | 5,000 | 15,000 |
| Own keys or Ollama | One-scan key or browser Ollama | Yes | Yes | Yes | Yes |
| Monitors | None | None | 3, weekly | 15, daily | 60, daily |
| History | 24 hours | 30 days | 1 year | 1 year | 2 years |
| Exports and sharing | None | Markdown | + PDF, JSON, SARIF, share links, badge | + API access, Slack, Discord, webhooks | + white-label PDF, client workspaces |
| Seats | 1 | 1 | 1 | 5, then $9 each | 15, then $7 each |
| Support | None | Community | Email | Priority email | Priority + onboarding call |

**Enterprise and self-hosted:** custom annual licence. Docker images, offline Ollama, SSO (SAML and OIDC), audit-log export, no data leaving the customer’s network.

**Add-ons:** AI credit packs and scan packs, bought once, valid 12 months.

**Credits:** 1 credit equals US$0.001 of provider list cost, so credits track real token spend. Measure typical scans in M4, then tune the included amounts before launch.

### Billing design

- A `PaymentProvider` trait in the `billing` crate, implemented for Paystack and Hubtel.
- Entitlements are separate from providers: `plans` (limits as JSON), `subscriptions` (provider, reference, status, period end), `usage_counters` (scans and credits per period). The API checks quota before enqueueing; the worker checks again before running.
- **Paystack:** create monthly and yearly Plans in GHS and USD; initialise a transaction, send the user to checkout, activate on the verified `charge.success` and `subscription.create` webhooks; handle `invoice.payment_failed` and `subscription.disable`. Renewals reuse the saved card authorisation.
- **Hubtel:** Online Checkout for MTN MoMo, Telecel Cash, AT Money and cards. Mobile money usually can’t auto-renew, so sell prepaid periods of 1, 3 or 12 months, with reminders 7 days and 1 day before expiry by email and SMS. If Hubtel offers recurring debits on the merchant account, add auto-renew; Claude Code must confirm this in Hubtel’s current docs.
- **Changing plans:** upgrades apply at once and charge the difference as a one-off payment; downgrades apply at period end.
- **Failed payments:** emails on day 0, 3 and 7; after a 7-day grace period the workspace drops to Free, keeps its data, and pauses monitors.
- **Invoices:** PDF receipts with tax lines. Confirm Ghana VAT and levies with an accountant before launch.
