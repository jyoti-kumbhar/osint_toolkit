# OSINT Toolkit

A localhost-only, passive OSINT dashboard. Each open-source tool lives in its own card, is installed manually from GitHub into `tools_repo/`, and is plugged into the app through a manifest and adapter plugin. Results can be exported as PDF or Word.

Supports **English**, **Hindi (हिन्दी)**, and **Marathi (मराठी)**.

**Live Deployment:** https://osint-toolkit-bf2z.onrender.com/

---

## Architecture & Features

- **Passive Only:** Strictly queries public sources (WHOIS, RDAP, DNS, search engines). Never attacks, port scans, or probes target infrastructure.
- **Multilingual (i18n):** Localized UI with local offline Devanagari fonts (`Noto Sans Devanagari`, `Mukta`) ensuring proper rendering of Marathi and Hindi conjunct characters (`क्ष`, `ज्ञ`, `श्र`, `द्ध`, `ळ`).
- **Plugin Architecture:** Tools drop into `plugins/<tool_id>/` with a `manifest.yaml` and `adapter.py`. Core code remains untouched.
- **Real-Time Subprocess Streaming:** Tools execute safely via `subprocess.Popen(shell=False)` with argv lists, strict timeouts, and Server-Sent Events (SSE).
- **Report Basket & Export:**
  - Save findings from any tool to a session basket.
  - Export reports to **PDF** (via Playwright / Chromium with native Devanagari support) or **Word (.docx)** with complex script formatting.
  - Choose report language independently of UI language.

---

## Directory Structure

```
osint_tool/
├── OSINT_PROJECT_PLAN.md      # Blueprint & phase progress
├── TOOLS.md                   # Integrated tools log & vetting checklist
├── requirements.txt           # Python dependencies
├── run.py                     # Server starter (127.0.0.1:8000)
├── run.bat                    # One-click Windows runner
├── run.sh                     # Linux/macOS runner
│
├── app/
│   ├── main.py                # FastAPI routes (tools, SSE run, PDF/DOCX export)
│   ├── core/
│   │   ├── schema.py          # Pydantic models (Manifest, ToolResult, Finding)
│   │   ├── runner.py          # Safe subprocess runner with SSE streaming
│   │   ├── validators.py      # Input validation (IP, Domain, Email, Phone, Username)
│   │   ├── plugin_loader.py   # Auto-discovers manifests & adapters in plugins/
│   │   └── i18n.py            # Backend translation helper
│   ├── report/
│   │   ├── builder.py         # Report context normalizer
│   │   ├── pdf.py             # Playwright PDF generator
│   │   ├── docx.py            # python-docx generator with w:cs font support
│   │   └── templates/
│   │       └── report.html    # Multilingual HTML report template
│   └── static/
│       ├── css/               # fonts.css, style.css
│       ├── js/                # alpine.min.js, app.js
│       ├── fonts/             # Offline Noto Sans Devanagari, Mukta, Inter
│       ├── i18n/              # en.json, hi.json, mr.json
│       ├── logos/             # SVG tool logos
│       └── index.html         # Responsive dark dashboard
│
├── plugins/
│   ├── _template/             # Template for adding new tools
│   ├── ipwhois/               # IPWhois plugin (RDAP IP lookup)
│   └── whois/                 # Domain WHOIS plugin
│
└── tools_repo/                # Cloned tool repositories (git-ignored)
    ├── ipwhois/
    └── whois/
```

---

## Quick Start

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Run the dashboard:**
   - On Windows: double-click `run.bat` or run:
     ```bash
     python run.py
     ```
   - On Linux/macOS:
     ```bash
     chmod +x run.sh && ./run.sh
     ```

3. **Open in browser:**
   ```
   http://127.0.0.1:8000
   ```

---

## Adding a New Tool

1. **Clone the repo:**
   ```bash
   git clone <repo_url> tools_repo/<tool_id>
   pip install -e tools_repo/<tool_id>
   ```

2. **Copy the plugin template:**
   ```bash
   cp -r plugins/_template plugins/<tool_id>
   ```

3. **Configure `manifest.yaml`:**
   Define `id`, `name`, `category`, `input_type`, `command`, and descriptions in `en`, `hi`, and `mr`.

4. **Implement `adapter.py`:**
   Implement `build_command(input)` and `parse_output(raw)`.

5. **Restart:**
   The tool card will automatically appear in the appropriate category tab!
