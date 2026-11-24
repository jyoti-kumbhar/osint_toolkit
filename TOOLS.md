# OSINT Toolkit — Installed & Integrated Tools Record

This document tracks all tools cloned into `tools_repo/` and integrated into the OSINT Toolkit according to Section 10 of `OSINT_PROJECT_PLAN.md`.

---

## 1. Integrated Tools

| Tool ID | Tool Name | Category | Version | Commit Hash | License | Passive Verified | Added Date |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| `ipwhois` | IPWhois (RDAP) | Domain / IP | `1.3.0` | `b8c79c4e902467ccac0d841ad6ef820b1627e357` | BSD-2-Clause | Yes (RDAP/WHOIS) | 2026-11-24 |
| `whois` | Domain WHOIS | Domain / Web | `0.9.6` | `f686713155810ba125d59a30e962a38933f12dfe` | MIT | Yes (TLD Registry) | 2026-11-24 |
| `dns` | DNS Records | Domain / DNS | `2.9.2` | (system package) | ISC | Yes (Nameserver Query) | 2026-11-24 |

---

## 2. Candidate Tools Vetting Checklist

| Tool Candidate | Category | License | No API Key / Login | Passive Query Only | Status |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Holehe** | Email | GPL-3.0 | Yes | Yes (Password reset / registration probe) | Ready for integration |
| **Sherlock** | Person / Username | MIT | Yes | Yes (HTTP profile check) | Ready for integration |
| **Maigret** | Person / Username | MIT | Yes | Yes (Public page parse) | Ready for integration |
| **PhoneInfoga**| Phone | GPL-3.0 | Yes (Basic mode) | Yes (Number format & search) | Ready for integration |
| **theHarvester**| Domain | GPL-2.0 | Yes (Key-free sources) | Yes (Public search engine scraping) | Ready for integration |

---

## 3. Tool Addition Workflow

1. Clone repo: `git clone <repo_url> tools_repo/<tool_id>`
2. Install package: `pip install -e tools_repo/<tool_id>`
3. Create plugin directory: `plugins/<tool_id>/`
4. Add `manifest.yaml` and `adapter.py` (copy from `plugins/_template/`)
5. Verify card, live run, and report export.
