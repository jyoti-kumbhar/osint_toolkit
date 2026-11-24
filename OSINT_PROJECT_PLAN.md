# OSINT Toolkit — Project Plan

> A localhost-only, passive OSINT dashboard. Each open-source tool lives in its own card, is installed manually from GitHub, and is plugged into the app through a small adapter. Results can be exported as PDF or Word. UI supports **English, Hindi (हिन्दी), Marathi (मराठी)**.

---

## 1. Goals & Constraints

| # | Requirement | How we meet it |
|---|-------------|----------------|
| 1 | UI like the reference (osint.rocks): one card per tool, grouped by category tabs | Category tab bar + card grid, one card = one tool |
| 2 | Passive, open-source tools from GitHub, installed by me | Tools are cloned into `tools_repo/`; the app never downloads or installs anything itself |
| 3 | Tools integrated into the project | Plugin system: manifest + adapter per tool |
| 4 | Marathi, Hindi, English | i18n JSON files, local Devanagari fonts, language switcher |
| 5 | No API key, no login, no database | No auth layer, no DB, results held in memory / temp files only |
| 6 | Reports downloadable as PDF and Word | Server-side report generator (HTML→PDF, python-docx) |
| 7 | Tools added one by one | Plugin folder drop-in; no core code changes per tool |
| – | Runs on localhost for now | Bind to `127.0.0.1` only |

**Non-goals (for now):** user accounts, cloud hosting, active scanning/exploitation, storing search history, paid APIs.

---

## 2. Scope & Ethics Guardrails

- **Passive only.** No port scanning, brute-forcing, login attempts, or anything that touches the target directly. Only tools that query public sources.
- **Show a disclaimer** on first load (in all 3 languages): use only for lawful purposes, respect privacy laws (including India's DPDP Act 2023), do not harass or stalk.
- **Tool vetting checklist** before adding any tool (see §10): confirm it is passive, check license, check last commit date, read the code for network calls.
- **No data persistence.** Nothing about a target is saved after the session/report.

---

## 3. Reference UI (from screenshot)

```
┌──────────────────────────────────────────────────────────────┐
│                  osint-toolkit   [logo]        [EN | हिं | मरा]│
│                                                              │
│        [👤 Person] [✉ Email] [📱 Phone] [🌐 Domain]          │  ← category tabs
│                                                              │
│  ┌────────────┐   ┌────────────┐   ┌────────────┐            │
│  │  tool logo │   │  tool logo │   │  tool logo │            │  ← one card per tool
│  ├────────────┤   ├────────────┤   ├────────────┤            │
│  │[input ][i][🔍]│ │[input ][i][🔍]│ │[input ][i][🔍]│          │
│  └────────────┘   └────────────┘   └────────────┘            │
│                                                              │
│  © footer            Terms · Privacy                         │
└──────────────────────────────────────────────────────────────┘
```

**Behavior**
- Dark theme, rounded cards, gradient title — match the reference.
- Active tab highlights (white button in the screenshot).
- Card contains: logo, input field with placeholder example, ⓘ button (tool description, source repo link, what it checks), 🔍 run button.
- Clicking 🔍 runs **only that tool**. Results open in a side panel or modal under the card (streamed live).
- Each result panel has: **Add to report**, **Copy**, **Clear**.
- A floating **“Report (n)”** button collects all selected results for export.

**Categories (initial)**
1. Person / Username
2. Email
3. Phone
4. Domain / IP / Web

More categories can be added by editing a config file, not code.

---

## 4. Tech Stack (proposed)

| Layer | Choice | Why |
|-------|--------|-----|
| Backend | **Python 3.11+ / FastAPI** | Most passive OSINT tools (Holehe, Sherlock, Maigret, GHunt, PhoneInfoga wrappers, theHarvester) are Python or CLI — easy to call |
| Tool execution | `subprocess` with argv list (never `shell=True`) | Safe, language-agnostic: works for Python, Go, Node binaries |
| Live output | Server-Sent Events (SSE) | Stream tool progress to the card without a DB or websockets |
| Frontend | Plain HTML + CSS + **Alpine.js** (or vanilla JS), served by FastAPI | No build step, simple for a first version. Can upgrade to React later |
| i18n | JSON dictionaries + small JS helper | Offline, no library needed |
| PDF | **Playwright (Chromium) print-to-PDF** *or* WeasyPrint | Correct Devanagari shaping (see §8) |
| Word | **python-docx** | Reliable .docx generation |
| Config | YAML (`manifest.yaml` per tool) | Human-editable |

> **Windows note:** WeasyPrint needs GTK/Pango installed on Windows, which can be annoying. Playwright's Chromium is the easier route and renders Marathi/Hindi correctly.

---

## 5. Architecture

```
Browser (localhost:8000)
   │  1. user picks tab → card → enters input → 🔍
   ▼
FastAPI
   ├── /api/tools                 → list tools discovered from plugins/
   ├── /api/run/{tool_id}         → validate input → run adapter → stream results (SSE)
   ├── /api/report/pdf            → POST selected results → returns PDF
   ├── /api/report/docx           → POST selected results → returns DOCX
   └── static/ (UI, fonts, i18n)
   │
   ▼
Plugin Loader  ──►  plugins/<tool_id>/manifest.yaml + adapter.py
   │
   ▼
tools_repo/<tool_id>/   (git-cloned by me, outside app control)
   │
   ▼
subprocess (timeout, no shell, sanitized args)
```

**Stateless by design**
- Results live in browser memory (JS state) while the page is open.
- When exporting a report, the browser POSTs the chosen results to the server; the server renders the file and returns it, then forgets it.
- Any temp files (tool output) go to an OS temp directory and are deleted after the run.

---

## 6. Folder Structure

```
osint-toolkit/
├── README.md
├── OSINT_PROJECT_PLAN.md
├── requirements.txt
├── run.py                       # starts uvicorn on 127.0.0.1:8000
│
├── app/
│   ├── main.py                  # FastAPI app
│   ├── core/
│   │   ├── plugin_loader.py     # scans plugins/, validates manifests
│   │   ├── runner.py            # safe subprocess runner (timeout, kill, stream)
│   │   ├── validators.py        # email / phone / domain / username validation
│   │   ├── schema.py            # Result schema (pydantic)
│   │   └── i18n.py
│   ├── report/
│   │   ├── builder.py           # normalizes results → report model
│   │   ├── pdf.py
│   │   ├── docx.py
│   │   └── templates/report.html
│   └── static/
│       ├── index.html
│       ├── css/
│       ├── js/
│       ├── fonts/               # Noto Sans Devanagari, Mukta, Inter (local files)
│       ├── i18n/
│       │   ├── en.json
│       │   ├── hi.json
│       │   └── mr.json
│       └── logos/               # one logo per tool
│
├── plugins/                     # one folder per integrated tool
│   └── holehe/
│       ├── manifest.yaml
│       ├── adapter.py
│       └── logo.png
│
└── tools_repo/                  # I git-clone the tools here (git-ignored)
    └── holehe/
```

---

## 7. Plugin System (core of “add tools one by one”)

### 7.1 `manifest.yaml`

```yaml
id: holehe
name: Holehe
category: email                 # person | email | phone | domain
input_type: email               # used for validation + placeholder
placeholder: example@example.com
logo: logo.png
repo_url: https://github.com/megadose/holehe
license: GPL-3.0
passive: true
requires_api_key: false
requires_login: false
timeout_seconds: 120
install_path: ../../tools_repo/holehe
command: ["python", "-m", "holehe", "{input}", "--only-used", "--no-color"]
description:
  en: Checks which websites an email address is registered on.
  hi: जाँचता है कि कोई ईमेल पता किन वेबसाइटों पर पंजीकृत है।
  mr: ईमेल पत्ता कोणत्या वेबसाइटवर नोंदणीकृत आहे ते तपासते.
```

### 7.2 `adapter.py` contract

```python
class Adapter:
    def build_command(self, user_input: str) -> list[str]: ...
    def parse_line(self, line: str) -> dict | None: ...      # optional live parsing
    def parse_output(self, raw: str) -> list[Finding]: ...   # final structured result
```

### 7.3 Normalized result schema

```json
{
  "tool_id": "holehe",
  "tool_name": "Holehe",
  "input": "example@example.com",
  "status": "success | partial | error | timeout",
  "started_at": "ISO-8601",
  "duration_ms": 8421,
  "findings": [
    { "label": "Instagram", "value": "Registered", "url": null, "confidence": "high" }
  ],
  "raw": "…original tool output…",
  "errors": []
}
```

All tools output this same shape, so **the report generator never needs to know about individual tools.**

### 7.4 Steps to add a tool (my workflow)

1. `git clone <repo> tools_repo/<tool_id>` and install its dependencies (pip / go / npm).
2. Copy `plugins/_template/` → `plugins/<tool_id>/`.
3. Fill `manifest.yaml`, add `logo.png`.
4. Implement `parse_output()` in `adapter.py`.
5. Restart app → card appears automatically in the right tab.
6. Test with a known input; run the §10 checklist.

---

## 8. Multi-language (Marathi / Hindi / English)

**UI**
- `i18n/en.json`, `hi.json`, `mr.json` — every label, button, tooltip, error, disclaimer.
- Language switcher in the header; choice saved in `localStorage` (not a database, stays in the browser).
- Never hard-code text in HTML — use keys like `data-i18n="card.search"`.
- Bundle fonts locally (**Noto Sans Devanagari** or **Mukta**) so it works offline.

**Tool output**
- Raw tool findings (site names, usernames, URLs) stay in their original form — we don’t machine-translate evidence.
- Only labels around the data (headings, status words like “Found / Not found”) are translated.

**Report**
- Report language is chosen **independently** of UI language at export time.
- PDF: use Chromium print-to-PDF (or WeasyPrint) with embedded Devanagari font — ReportLab/FPDF break Marathi/Hindi conjunct characters, so avoid them.
- Word: use python-docx and set the font for **complex scripts** (`w:cs` / `w:rFonts cs`) to a Devanagari font, otherwise Word may render boxes or wrong glyphs.
- Test with tricky conjuncts: `क्ष`, `ज्ञ`, `श्र`, `द्ध`, and Marathi-specific `ळ`.

---

## 9. Report Generation

**Report contents**
1. Title page — report title, generated date/time, selected language
2. Disclaimer (translated)
3. Summary table — tool, input, status, number of findings
4. Per-tool section — findings table + optional raw output (collapsed/appendix)
5. Footer — tool names/versions/repo links used (for transparency and reproducibility)

**Flow**
1. User ticks **Add to report** on any results.
2. Clicks **Report** → picks language + format (PDF / Word).
3. Browser POSTs selected results JSON to `/api/report/{pdf|docx}`.
4. Server renders HTML template (PDF) or builds .docx, returns it as a download.
5. Nothing is saved on the server.

**Optional later:** Markdown / JSON export, redaction toggle (mask parts of emails/phones).

---

## 10. Per-Tool Checklist (use every time)

- [ ] Open source license compatible with my use
- [ ] Actively maintained (recent commits, open issues checked)
- [ ] **Passive** — only queries public sources, no active probing
- [ ] **No API key and no login required** (if it needs one, mark it “not supported” or skip it)
- [ ] Runs from CLI and has parseable output (JSON preferred)
- [ ] Timeout and failure handling tested
- [ ] Input validation added for its input type
- [ ] Manifest + translated description (en/hi/mr)
- [ ] Logo added
- [ ] Output mapped to the normalized result schema
- [ ] Appears correctly in PDF and Word report

---

## 11. Candidate Tools (to evaluate — I decide what to install)

| Category | Candidate | Notes |
|----------|-----------|-------|
| Email | **Holehe** | Checks registered sites; no key |
| Email | **GHunt** | ⚠ Needs Google account cookies → conflicts with “no login”. Decide later or skip |
| Person / Username | **Sherlock** | Username search across sites |
| Person / Username | **Maigret** | Sherlock-like with more sites and parsing |
| Phone | **PhoneInfoga** | Basic info works without keys; some scanners need keys (disable those) |
| Domain | **theHarvester** | Some sources need keys — use only key-free sources |
| Domain | **Sublist3r / Subfinder (passive mode)** | Use passive sources only |
| Domain | WHOIS / DNS lookups | Simple CLI wrappers |

> The reference site also shows HudsonRock. That is a hosted web service, not a GitHub tool, so it’s out of scope unless a key-free public endpoint is explicitly added later as a separate “web lookup” plugin type.

---

## 12. Security & Safety (localhost)

- Bind to `127.0.0.1` only. No CORS, no external access.
- Use `subprocess.run([...], shell=False)` with an **argv list**; validate input per type *before* building the command (regex for email/domain/phone/username).
- Hard **timeout** + kill on every run; limit concurrent runs.
- Limit output size streamed to the browser.
- Escape all tool output before rendering in HTML (tools can return attacker-controlled strings → XSS).
- Run tools with a minimal environment (no inherited secrets/env vars).
- Keep `tools_repo/` out of git; pin tool versions/commits in a `TOOLS.md` for reproducibility.
- No telemetry, no external CDN calls — everything (fonts, JS, CSS) served locally.

---

## 13. Milestones

### Phase 0 — Setup (½ day)
- [x] Create repo, virtualenv, `requirements.txt`
- [x] FastAPI “hello world” on `127.0.0.1:8000`
- [x] Download and place local fonts

### Phase 1 — UI Shell (2–3 days)
- [ ] Dark theme layout, header, footer, gradient title
- [ ] Category tab bar (Person, Email, Phone, Domain)
- [ ] Reusable tool card component (logo, input, ⓘ, 🔍)
- [ ] Result panel component (loading, success, error)
- [ ] Responsive layout

### Phase 2 — i18n (1–2 days)
- [ ] en/hi/mr JSON files + switcher
- [ ] Devanagari fonts tested across all components
- [ ] Disclaimer modal in all 3 languages

### Phase 3 — Plugin Engine (2–3 days)
- [ ] Manifest schema + validation
- [ ] Plugin loader (auto-discovery)
- [ ] Safe subprocess runner with timeout + SSE streaming
- [ ] Input validators
- [ ] Normalized result schema
- [ ] `plugins/_template/`

### Phase 4 — First Tool End-to-End (1–2 days)
- [ ] Integrate **one** tool (suggest Holehe or Sherlock) fully
- [ ] Verify card → run → live output → structured result

### Phase 5 — Reports (3–4 days)
- [ ] “Add to report” + report basket UI
- [ ] HTML report template (3 languages)
- [ ] PDF export (Devanagari verified)
- [ ] Word export (Devanagari verified)

### Phase 6 — Add Tools One by One (ongoing)
- [ ] Tool #2, #3, … each following §7.4 and §10
- [ ] Maintain `TOOLS.md` (version, commit, date added)

### Phase 7 — Polish
- [ ] Error messages translated
- [ ] Packaging: `run.bat` / `run.sh` one-click start
- [ ] README with install steps for adding tools
- [ ] Optional: dark/light toggle, report redaction option

---

## 14. Risks & Open Questions

| Risk / Question | Mitigation / Decision needed |
|-----------------|------------------------------|
| Some tools need API keys or login (GHunt, parts of theHarvester/PhoneInfoga) | Support only the key-free modes; flag others as “unsupported” in the manifest |
| Tool output formats change between versions | Pin commit/version; keep parsers isolated per adapter |
| Devanagari rendering in PDF/Word | Use Chromium PDF + `w:cs` fonts; add test reports in all 3 languages |
| Tools are slow or hang | Timeouts, cancel button, concurrency limit |
| Mixed runtimes (Python, Go, Node) | Runner calls binaries via argv; each tool’s deps are installed by me |
| Legal / misuse risk | Passive-only rule, disclaimer, no data stored |
| Later hosting beyond localhost | Would require auth and rate limiting — explicitly out of scope now |

**Decisions to confirm**
1. Frontend: plain HTML + Alpine.js (simple) vs React (more scalable)?
2. PDF engine: Playwright/Chromium vs WeasyPrint?
3. Which tool should be first?
4. Is the “Person” tab for **username** search, **name** search, or both?

---

## 15. Definition of Done (v1)

- App starts with one command and opens at `http://127.0.0.1:8000`.
- At least 3 tools integrated, one per different category.
- UI fully usable in English, Hindi, and Marathi.
- Any combination of results can be exported to PDF and Word with correct Devanagari text.
- No API keys, no login, no database anywhere in the project.
- Adding a new tool requires only a new `plugins/<tool>/` folder — no core code changes.
