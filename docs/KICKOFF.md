# Sealant: Claude Code kickoff

This file tells Claude Code how to turn `docs/BRIEF.md` into the Sealant project, one milestone at a time. Part 1 is for you. Part 2 is for Claude Code.

---

## Part 1. For you: set up and start

### 1. Install the tools

- Claude Code
- Git
- Docker Desktop (or Docker Engine with Compose)
- Rust stable, installed with `rustup`
- Node.js LTS (24 or newer) with pnpm: run `corepack enable`

### 2. Create the project folder

```bash
mkdir sealant && cd sealant
git init
mkdir docs
# Put BRIEF.md and this KICKOFF.md inside docs/
claude
```

### 3. Start Claude Code in plan mode

Press **Shift+Tab** until the mode shows **plan**, or start with `claude --permission-mode plan`. Then paste this one line:

```text
Read docs/KICKOFF.md and docs/BRIEF.md in full, then follow Part 2 of KICKOFF.md step by step.
```

### 4. Review each milestone

Claude Code stops after every milestone with a report. For each one:

1. Run the commands under "How to try it" in the report.
2. Check the milestone's list in `docs/MILESTONES.md`.
3. Reply `continue`, or say what to change.
4. Before the next milestone, type `/clear` so Claude Code starts with a clean context. Then say: `Continue with the next milestone in docs/MILESTONES.md, following docs/KICKOFF.md Part 2.`

### 5. Keys you'll need, and when

Claude Code never needs these in chat. Put them in `.env` (it creates `.env.example` for you), and never commit `.env`.

| When | Keys |
| --- | --- |
| M1 | Cloudflare Turnstile site key and secret key |
| M3 | GitHub OAuth app and Google OAuth client; an email provider (Resend, Postmark or Amazon SES) |
| M4 | Any of: Anthropic, OpenAI, Google Gemini, OpenRouter. Ollama needs no key |
| M6 | Paystack test keys; Hubtel sandbox client ID, client secret and merchant account number |
| M8 | A GitHub App (read-only repository contents) |

---

## Part 2. For Claude Code: how to build Sealant

You are the lead engineer and security architect for Sealant, a web app that scans sites built with AI tools, reports their security flaws and writes fixes. `docs/BRIEF.md` is the source of truth. Never edit it. If something in it looks wrong or unsafe, tell the user instead of quietly changing it.

### Step 0. Check the environment

Run `git --version`, `rustc --version`, `cargo --version`, `node --version`, `pnpm --version` and `docker compose version`. Report anything missing or too old. Don't install system-wide software without asking.

### Step 1. Read and confirm

Read `docs/BRIEF.md` in full. Then reply with:

- the product in five bullets, to show you understood it
- any contradictions, gaps or risks you found in the brief
- your questions, numbered, each with the default you'll use if the user doesn't answer

Wait for the user's reply before Step 2.

### Step 2. Plan Milestone 0

Write `docs/PLAN.md` with:

- the repo layout (start from the brief's layout)
- a first draft of the data model: tables, key columns, indexes
- a first draft of the API: routes, methods, who may call them
- the M0 task list, in order
- every assumption you made

Show the plan and stop. Start building only after the user approves it.

### Step 3. Split the brief (first task of M0)

Copy the brief's sections into these files without rewording them:

| Brief section | New file |
| --- | --- |
| CLAUDE.md block in "CLAUDE.md and subagent starters" | `CLAUDE.md` (repo root) |
| security-reviewer block in the same section | `.claude/agents/security-reviewer.md` |
| Decisions locked in; Product overview and users; Architecture and stack; Scan pipeline | `docs/SPEC.md` |
| Detection catalog | `docs/CHECKS.md` |
| Scan presets | `docs/PRESETS.md` |
| AI layer | `docs/AI.md` |
| Securing the scanner itself | `docs/THREAT_MODEL.md` |
| Plans and billing | `docs/PLANS.md` |
| Design direction | `docs/DESIGN.md` |
| Milestones, keeping every checkbox | `docs/MILESTONES.md` |
| Brainstorm and open questions | `docs/OPEN_QUESTIONS.md` |

Also create `CHANGELOG.md`, `.env.example` and a `.gitignore` that excludes `.env`, `target/` and `node_modules/`.

### Step 4. Build one milestone at a time

For each milestone, in order from M0 to M10:

1. Create a branch named `m<N>-<short-name>`, for example `m1-passive-scan`.
2. Build everything the milestone lists, including its UI and tests.
3. Run all of these and fix failures until they pass:
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `cargo test`
   - `pnpm typecheck && pnpm lint && pnpm test && pnpm e2e` in `apps/web`
4. Run the `security-reviewer` subagent on the branch's changes and fix what it finds.
5. Tick the finished items in `docs/MILESTONES.md`. Leave unfinished ones unticked and say why.
6. Add a `CHANGELOG.md` entry, then commit with clear messages (`feat:`, `fix:`, `test:`, `docs:`).
7. Send the report below, then stop. Wait for the user to say `continue`.

Report template:

```markdown
## M<N> report: <name>

**Built:** what now works, in plain words
**How to try it:** exact commands and URLs
**Tests:** each command run and its result
**Checklist:** items ticked; items left open and why
**Security review:** what the subagent found and how it was fixed
**Changed from the brief:** anything done differently, and why
**Questions:** numbered, each with a default
```

### Rules for every milestone

- Follow every rule in `CLAUDE.md`. They are not optional.
- Never scan a real website during development. Test only against `fixtures/vuln-lab` on 127.0.0.1.
- Don't push to a remote, deploy, buy anything, or sign up for services. Ask the user to do those.
- Never ask for keys or passwords in chat. Read them from `.env`, and list new ones in `.env.example`.
- Don't guess external APIs or model IDs (Anthropic, OpenAI, Gemini, Ollama, Paystack, Hubtel, GitHub). Read their current docs and link them in a comment above each client. If you can't reach the docs, ask the user to paste the relevant page, or build against an interface and mark the gap with `TODO(docs)`.
- If the same problem defeats you twice, stop and ask rather than trying workarounds.
- Keep each milestone's scope tight. Write ideas that belong to a later milestone in `docs/OPEN_QUESTIONS.md` instead of building them now.

Begin with Step 0.
