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
- [ ] Transactional email provider: Resend, Postmark or Amazon SES
- [ ] Should Free keep active checks on one verified domain, or move them to Builder to drive upgrades?
- [ ] Who runs the external pentest in M9?
