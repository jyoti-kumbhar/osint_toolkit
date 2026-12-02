"""
Adapter for Domain WHOIS tool (python-whois).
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
import sys, json, datetime
import whois

domain = sys.argv[1].strip()
print(f"[*] Querying WHOIS servers for domain: {domain}")

def clean_val(v):
    if isinstance(v, (datetime.datetime, datetime.date)):
        return v.strftime('%Y-%m-%d %H:%M:%S')
    if isinstance(v, (list, tuple, set)):
        items = []
        for x in v:
            cv = clean_val(x)
            if cv and cv not in items:
                items.append(cv)
        return items
    s = str(v).strip()
    return s

try:
    w = whois.whois(domain)
    data = {}
    for k, v in w.items():
        if v:
            cv = clean_val(v)
            if cv:
                data[k] = cv

    # Clean single primary date if multiple returned
    for date_key in ['expiration_date', 'creation_date', 'updated_date']:
        val = data.get(date_key)
        if isinstance(val, list) and val:
            data[date_key] = val[0]

    # Clean status URLs
    status_val = data.get('status')
    if isinstance(status_val, list):
        clean_status = []
        for s in status_val:
            base = str(s).split(' ')[0].strip()
            if base and base not in clean_status:
                clean_status.append(base)
        data['status'] = ', '.join(clean_status)
    elif isinstance(status_val, str) and 'http' in status_val:
        data['status'] = status_val.split(' ')[0].strip()

    # Clean Name Servers
    ns_val = data.get('name_servers')
    if isinstance(ns_val, list):
        data['name_servers'] = ', '.join(ns_val)

    # Clean Emails
    emails_val = data.get('emails')
    if isinstance(emails_val, list):
        data['emails'] = ', '.join(emails_val)

    # Print streaming terminal logs
    if data.get('domain_name'):
        print(f"[+] Domain: {data.get('domain_name')}")
    if data.get('registrar'):
        print(f"[+] Registrar: {data.get('registrar')}")
    if data.get('creation_date'):
        print(f"[+] Registered: {data.get('creation_date')}")
    if data.get('expiration_date'):
        print(f"[+] Expires: {data.get('expiration_date')}")
    if data.get('status'):
        print(f"[+] Status: {data.get('status')}")
    if data.get('name_servers'):
        print(f"[+] Name Servers: {data.get('name_servers')}")

    print("[DATA_JSON] " + json.dumps({k: str(v) for k, v in data.items() if v}))

except Exception as exc:
    print(f"[!] WHOIS lookup failed: {exc}", file=sys.stderr)
    sys.exit(1)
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
                mapping = [
                    ("domain_name", "Domain Name"),
                    ("registrar", "Registrar"),
                    ("creation_date", "Creation Date"),
                    ("expiration_date", "Expiration Date"),
                    ("updated_date", "Updated Date"),
                    ("whois_server", "WHOIS Server"),
                    ("status", "Domain Status"),
                    ("name_servers", "Name Servers"),
                    ("dnssec", "DNSSEC"),
                    ("emails", "Abuse / Contact Email"),
                    ("country", "Registrant Country"),
                    ("org", "Organization"),
                ]

                for key, label in mapping:
                    if key in data and data[key]:
                        val = str(data[key]).strip()
                        # Clean up any leftover list repr
                        if val.startswith("['") and val.endswith("']"):
                            val = ", ".join([v.strip("'\" ") for v in val[2:-2].split("', '")])
                        findings.append({"label": label, "value": val, "confidence": "high"})
        except Exception:
            for line in raw.splitlines():
                if ":" in line and not line.strip().startswith("{") and not line.strip().startswith("[DATA_JSON]"):
                    k, v = line.split(":", 1)
                    findings.append({"label": k.replace("[+]", "").strip(), "value": v.strip(), "confidence": "medium"})

        return findings
