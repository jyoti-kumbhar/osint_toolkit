# OSINT Toolkit — Installed & Integrated Tools Record

This document tracks all tools cloned into `tools_repo/` and integrated into the OSINT Toolkit according to Section 10 of `OSINT_PROJECT_PLAN.md`.

---

## 1. Integrated Tools (Rearranged by Input & Category)

| Tool ID | Tool Name | Category Tab | Accepted Input | Version | License | Passive Verified | Added Date |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **Domain / IP** | | | | | | | |
| `ipwhois` | IPWhois (RDAP) | Domain / IP | IPv4 / IPv6 (`8.8.8.8`) | `1.3.0` | BSD-2-Clause | Yes (RDAP/WHOIS) | 2026-11-24 |
| `whois` | Domain WHOIS | Domain / IP | Domain (`github.com`) | `0.9.6` | MIT | Yes (TLD Registry) | 2026-11-24 |
| `theharvester` | theHarvester | Domain / IP | Domain (`example.com`) | `4.6.0` | GPL-2.0 | Yes (Passive search engines & certs) | 2026-11-24 |
| **Person / Username** | | | | | | | |
| `instagramprivsniffer` | InstagramPrivSniffer | Person | Username (`keyloggerluvr`) | `3.0.0` | MIT | Yes (Public profile & collab post lookup) | 2026-11-25 |
| `socialanalyzer` | Social Analyzer | Person | Username (`johndoe`) | `0.45` | AGPL-3.0 | Yes (Top-site profile detection & rating) | 2026-11-29 |
| **Email** | | | | | | | |
| `holehe` | Holehe | Email | Email address (`target@example.com`) | `1.61` | GPL-3.0 | Yes (Passive password recovery probe) | 2026-11-24 |
| **Phone** | | | | | | | |
| `phoneinfoga` | Phone Recon | Phone | Phone number (`+14155552671`) | `8.13.55` | GPL-3.0 | Yes (E.164 parsing & metadata) | 2026-11-24 |
| **Files / Metadata** | | | | | | | |
| `exiftool` | ExifTool | Files / Metadata | Image / File path or URL | `13.0` | Artistic-1.0 | Yes (Passive EXIF & GPS extraction) | 2026-11-24 |

---

## 2. Category Assignment Policy

- **Strict Input-Based Categorization**: Tools are placed in category tabs based strictly on what inputs they accept:
  - **Email**: ONLY tools that accept email addresses (e.g., `holehe`).
  - **Domain / IP**: Tools that accept hostnames, domains, or IP addresses (`ipwhois`, `whois`, `theharvester`).
  - **Person**: Tools that accept usernames or human names (`instagramprivsniffer`, `socialanalyzer`).
  - **Phone**: Tools that accept international phone numbers (`phoneinfoga`).
  - **Files / Metadata**: Tools that accept uploaded images, documents, or media URLs (`exiftool`).

---

## 3. Tool Addition Workflow

1. Clone repo: `git clone <repo_url> tools_repo/<tool_id>`
2. Install package: `pip install -e tools_repo/<tool_id>`
3. Create plugin directory: `plugins/<tool_id>/`
4. Add `manifest.yaml` and `adapter.py` (copy from `plugins/_template/`)
5. Verify card, live run, and report export.
