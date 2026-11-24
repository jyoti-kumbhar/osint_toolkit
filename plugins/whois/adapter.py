"""
Adapter for Domain WHOIS tool (python-whois).
"""

import json
from typing import Any


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        # Clean domain
        clean_domain = user_input.strip().lower()
        if clean_domain.startswith("http://") or clean_domain.startswith("https://"):
            clean_domain = clean_domain.split("://")[1].split("/")[0]

        script = (
            "import whois, json, sys; "
            "w = whois.whois(sys.argv[1]); "
            "print(json.dumps({k: str(v) for k, v in w.items() if v}))"
        )
        return ["python", "-c", script, clean_domain]

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        findings = []
        try:
            start_idx = raw.find("{")
            end_idx = raw.rfind("}")
            if start_idx != -1 and end_idx != -1:
                data = json.loads(raw[start_idx : end_idx + 1])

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
                        val = data[key]
                        # Clean up python list representation if stringified
                        if val.startswith("['") and val.endswith("']"):
                            val = ", ".join([v.strip("'\" ") for v in val[2:-2].split("', '")])
                        findings.append({"label": label, "value": str(val), "confidence": "high"})
        except Exception:
            for line in raw.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    findings.append({"label": k.strip(), "value": v.strip(), "confidence": "medium"})

        return findings
