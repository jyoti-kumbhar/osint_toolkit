"""
Adapter for DNS Records tool (using dnspython).
"""

import json
from typing import Any


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        clean_domain = user_input.strip().lower()
        if clean_domain.startswith("http://") or clean_domain.startswith("https://"):
            clean_domain = clean_domain.split("://")[1].split("/")[0]

        script = """
import sys, json, dns.resolver

domain = sys.argv[1]
records = {}

for rtype in ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME']:
    try:
        answers = dns.resolver.resolve(domain, rtype, lifetime=5)
        records[rtype] = [str(r.to_text()).strip('\"') for r in answers]
    except Exception:
        pass

print(json.dumps(records))
"""
        return ["python", "-c", script, clean_domain]

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        findings = []
        try:
            start = raw.find("{")
            end = raw.rfind("}")
            if start != -1 and end != -1:
                data = json.loads(raw[start : end + 1])
                for rtype, values in data.items():
                    if values:
                        val_str = ", ".join(values)
                        findings.append({
                            "label": f"{rtype} Records",
                            "value": val_str,
                            "confidence": "high"
                        })
        except Exception:
            pass
        return findings
