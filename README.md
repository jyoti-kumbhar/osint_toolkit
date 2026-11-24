# OSINT Toolkit

A localhost-only, passive OSINT dashboard. Each open-source tool lives in its own card, is installed manually from GitHub, and is plugged into the app through a small adapter. Results can be exported as PDF or Word. UI supports **English, Hindi (हिन्दी), Marathi (मराठी)**.

## Project Structure

```
osint_tool/
├── OSINT_PROJECT_PLAN.md      # Detailed blueprint and architecture
├── requirements.txt           # Python dependencies
├── run.py                     # Entry point (uvicorn on 127.0.0.1:8000)
├── app/
│   ├── main.py                # FastAPI backend
│   ├── core/                  # Engine, plugin loader, runner, validators
│   ├── report/                # PDF and Word export builders
│   └── static/                # Dashboard UI, CSS, local fonts, i18n
│       ├── css/
│       ├── fonts/             # Noto Sans Devanagari, Mukta, Inter (offline)
│       └── index.html
├── plugins/                   # Integrated tool plugins
└── tools_repo/                # Cloned GitHub tool repositories (git-ignored)
    ├── ipwhois/
    └── whois/
```

## Quick Start

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Run the server:**
   ```bash
   python run.py
   ```

3. **Open in browser:**
   ```
   http://127.0.0.1:8000
   ```
