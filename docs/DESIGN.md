## Design direction: landing page and dashboard

The look borrows from industrial inspection, not hacker movies. Findings are inspection tags: the red, amber and green paper tags inspectors tie to equipment. That one motif is the memorable thing; everything around it stays quiet, light-first and precise.

### Tokens

| Token | Hex | Use |
| --- | --- | --- |
| Limestone | `#E6E9E3` | Light page background, a cool grey-green rather than cream |
| Harbor ink | `#15232A` | Text, dark surfaces |
| Deep harbor | `#12262B` | Dark-mode background, a real blue-green slate rather than near-black |
| Gauge steel | `#5D6B70` | Secondary text, rules, low-severity tags |
| Sealant teal | `#0B6B66` | Brand and primary actions |
| Tag red | `#C23B22` | Critical (filled tag) and high (outlined tag) |
| Tag amber | `#D99A1E` | Medium, always as a fill under ink text |
| Tag green | `#3B7A4A` | Fixed and passed |

- **Type:** Archivo (variable, width and weight axes) for everything. Headlines use its expanded width at weight 700; body uses normal width at 400, 16 px, line-height 1.55, lines under 75 characters. Martian Mono only for real code: URLs, secrets, requests, responses, patches. Self-host both through Fontsource so the CSP stays strict.
- **Shape:** tags have clipped top corners and a punched hole; inputs 2 px radius; panels 6 px; dialogs 10 px. 1 px borders in steel at 30% opacity. Shadows only on overlays.
- **Icons:** Phosphor regular at 20 px in navigation, bold at 16 px inside tags, duotone only in empty states.
- **Motion:** only where something changed: a tag drops in when the scan stream delivers a finding, and the score settles when the scan ends. No scroll-triggered entrances. Honour reduced motion.
- **Severity is never colour alone:** each tag carries its word and a distinct shape (filled, outlined, hatched).

```css
@import "tailwindcss";
@theme {
  --color-limestone: #E6E9E3;
  --color-ink: #15232A;
  --color-harbor: #12262B;
  --color-steel: #5D6B70;
  --color-teal: #0B6B66;
  --color-tag-red: #C23B22;
  --color-tag-amber: #D99A1E;
  --color-tag-green: #3B7A4A;
  --font-sans: "Archivo Variable", system-ui, sans-serif;
  --font-mono: "Martian Mono Variable", ui-monospace, monospace;
  --radius-input: 2px;
  --radius-panel: 6px;
  --radius-dialog: 10px;
}
```

### Avoid, so it doesn’t read as AI-generated

- Purple-to-blue gradients, glowing blobs, glassmorphism, dark backgrounds with neon green.
- Rows of identical rounded cards with the same soft shadow; one radius on everything.
- ALL-CAPS labels above headings, one highlighted word in a headline, “→” on every button, emoji.
- Invented stats (“10,000+ apps secured”), stock illustrations, fake testimonials.
- Fade-and-slide-up on every section.

### Landing page

```text
+------------------------------------------------------------------------+
| Sealant       How it works   Checks   Pricing   Docs     Sign in  [Scan]|
+-----------------------------------+------------------------------------+
| See what your AI-built app        |  specimen: demo-shop.app           |
| is leaking                        |  +------------------------------+  |
|                                   |  | [nav ............]  <Critical>|  |
| Paste a URL. In about two minutes |  | [hero ...........]  service_  |  |
| you get leaked keys, open tables, |  | [grid .. .. .. ..]  role key  |  |
| unguarded endpoints, and the      |  |  <High> /api/chat open        |  |
| prompt that fixes each one.       |  |  <Medium> no CSP              |  |
|                                   |  +------------------------------+  |
| [https://your-app.lovable.app ] [Quick check v] [Scan site]            |
| Passive by default. Active tests only on domains you verify.           |
+------------------------------------------------------------------------+
```

1. **Hero:** left-aligned headline and URL field; on the right, a replay of a real vuln-lab scan where tags pin themselves to a wireframe of the scanned page. The URL field works right there.
2. **What we keep finding:** a ledger, not cards. Each line pairs a severity tag with a concrete example: “`service_role` key shipped in `main-4f2a.js`”, “`profiles` table readable without login”, “`/api/chat` answering anyone”.
3. **How it works:** a real sequence, so numbered: paste, watch, fix. Step 3 shows an actual fix prompt with a Copy button.
4. **Built for how you built it:** builder names as plain text with what each stack pack checks. No third-party logos.
5. **Your AI, your rules:** “Run it on our credits, your own keys, or a model on your machine,” listing Claude, OpenAI, Gemini, OpenRouter and Ollama.
6. **Safe by design:** passive by default, ownership verification, redaction. This answers “Is this legal?” before anyone asks.
7. **Sample report:** a real screenshot of a vuln-lab report, plus the published coverage benchmark.
8. **Pricing:** monthly or yearly switch, USD or GHS switch, payment options shown as “Card” and “Mobile money”.
9. **Questions:** legality, what data is kept, false positives, local models.
10. **Footer:** scanner info and opt-out page, responsible disclosure, `security.txt`, status, terms, privacy.

### Dashboard

```text
+--------+---------------------------------------------------------------+
| Over-  | demo-shop.app   [Lovable] [Supabase] [Vercel]        F  23/100  |
| view   | Vibe-coded app audit, 21 Dec, Claude Sonnet, 212 credits      |
| Scans  +--------------------------------+------------------------------+
| Sites  | Critical (2)                   | service_role key in bundle   |
| Moni-  | <> service_role key in bundle  | What's wrong [Builder|Eng.]  |
| tors   | <> profiles readable by anyone | Evidence  sk-p####9xQa       |
| AI     | High (3)                       | Fix steps        Patch       |
| Team   | <> /api/chat answers anyone    | Fix prompt [Lovable|Cursor]  |
| Billing| ...                            | [Copy prompt]  [Re-test]     |
+--------+--------------------------------+------------------------------+
```

- **Shell:** a 240 px rail that collapses to icons; top bar with workspace switcher, ⌘K command palette, credits meter, account menu. On phones the rail becomes a bottom sheet.
- **Overview:** one row per site with grade, score, open findings as tag counts, last scan and monitor state. Below it, “Fix next”: the three findings that matter most, each with Copy fix prompt. A stacked bar chart of open findings by severity over the last 12 scans. Usage meters.
- **New scan:** URL field, preset picker, an Advanced drawer (intensity, pages, depth, auth, AI model, “Keep data off cloud AI”), and the domain’s verification state.
- **Live scan:** stage timeline on the left with times and counts; findings arriving as tags on the right; a collapsible raw log; Cancel. Unverified domains get a banner: “6 active checks skipped. Verify ownership to run them.”
- **Report:** the grade letter in expanded Archivo is the page’s one loud element. Filters for severity, family, status and confidence. The finding drawer holds what’s wrong (Builder or Engineer reading level), evidence with redactions drawn as hatched blocks, impact, fix steps, patch diff, fix prompt tabs per builder, CWE and OWASP links, and actions: Mark fixed, Re-test, Accept risk with a reason, False positive.
- **Also:** attack-path graph, scan comparison (new, fixed, still open, returned), a verification wizard with DNS, file and meta tabs and a live “Check now”, AI providers and models per task with the Ollama bridge status, team roles, billing with card and mobile money.
- **Guests** see the same report without the rail, with a “Save this report” bar.
- **Keyboard:** ⌘K palette, `/` focuses the URL field, `j` and `k` move between findings, `c` copies the fix prompt.
- **Empty states** give the next action: “No scans yet. Paste a URL to run your first check.”
- **Accessibility:** WCAG 2.2 AA, 2 px teal focus rings, full keyboard use, reduced motion respected.
