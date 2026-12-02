"""
Adapter for theHarvester tool.
Runs theHarvester passively across cert transparency and OSINT sources.
"""

import json
from typing import Any


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        clean_domain = user_input.strip().lower()
        if "://" in clean_domain:
            clean_domain = clean_domain.split("://")[1]
        clean_domain = clean_domain.split("/")[0].split(":")[0]

        script = """
import sys, json, os, tempfile
clean_domain = sys.argv[1].strip()
print(f"[*] Starting theHarvester passive recon for: {clean_domain}")

with tempfile.TemporaryDirectory() as tmpdir:
    out_prefix = os.path.join(tmpdir, "th_out")
    # Query certspotter and hackertarget for fast, reliable passive discovery without hanging
    sys.argv = ['theHarvester', '-d', clean_domain, '-b', 'certspotter,hackertarget', '-l', '25', '-f', out_prefix]
    try:
        from theHarvester.theHarvester import main
        main()
    except SystemExit:
        pass
    except Exception as exc:
        print(f"[!] theHarvester execution error: {exc}", file=sys.stderr)

    json_path = out_prefix + ".json"
    data = {}
    if os.path.exists(json_path):
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            pass

    print("[DATA_JSON] " + json.dumps(data))
"""
        return ["python", "-c", script, clean_domain]

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        findings = []
        try:
            data = None
            for line in raw.splitlines():
                if line.startswith("[DATA_JSON] "):
                    data = json.loads(line[12:].strip())
                    break

            if not data:
                start_idx = raw.find("{")
                end_idx = raw.rfind("}")
                if start_idx != -1 and end_idx != -1:
                    data = json.loads(raw[start_idx : end_idx + 1])

            if data:
                hosts = data.get("hosts") or []
                clean_hosts = []
                for h in hosts:
                    h_clean = str(h).split(":")[0].strip()
                    if h_clean and h_clean not in clean_hosts:
                        clean_hosts.append(h_clean)

                if clean_hosts:
                    findings.append({
                        "label": "Subdomains Discovered",
                        "value": ", ".join(clean_hosts[:15]) + (f" (+{len(clean_hosts) - 15} more)" if len(clean_hosts) > 15 else ""),
                        "confidence": "high"
                    })
                    findings.append({
                        "label": "Total Subdomains Count",
                        "value": str(len(clean_hosts)),
                        "confidence": "high"
                    })

                ips = data.get("ips") or []
                if ips:
                    findings.append({
                        "label": "Discovered IP Addresses",
                        "value": ", ".join([str(ip) for ip in ips[:8]]),
                        "confidence": "high"
                    })

                emails = data.get("emails") or []
                if emails:
                    findings.append({
                        "label": "Discovered Public Emails",
                        "value": ", ".join([str(e) for e in emails[:10]]),
                        "confidence": "high"
                    })

                asns = data.get("asns") or []
                if asns:
                    findings.append({
                        "label": "Associated ASNs",
                        "value": ", ".join([str(a) for a in asns[:5]]),
                        "confidence": "high"
                    })
        except Exception:
            pass

        # Fallback to line parsing if JSON was empty
        if not findings:
            hosts = []
            emails = []
            ips = []
            current_section = None
            for line in raw.splitlines():
                line_str = line.strip()
                if "Hosts found" in line_str:
                    current_section = "hosts"
                    continue
                elif "No Hosts found" in line_str:
                    current_section = None
                    continue
                elif "Emails found" in line_str:
                    current_section = "emails"
                    continue
                elif "IPs found" in line_str:
                    current_section = "ips"
                    continue
                elif line_str.startswith("---") or line_str.startswith("[*]"):
                    continue

                if current_section == "hosts" and line_str and not line_str.startswith("*"):
                    hosts.append(line_str)
                elif current_section == "emails" and line_str:
                    emails.append(line_str)
                elif current_section == "ips" and line_str:
                    ips.append(line_str)

            if hosts:
                findings.append({
                    "label": "Subdomains Discovered",
                    "value": ", ".join(hosts[:15]),
                    "confidence": "high"
                })
            if emails:
                findings.append({
                    "label": "Discovered Public Emails",
                    "value": ", ".join(emails[:10]),
                    "confidence": "high"
                })
            if ips:
                findings.append({
                    "label": "Discovered IP Addresses",
                    "value": ", ".join(ips[:8]),
                    "confidence": "high"
                })

        return findings
