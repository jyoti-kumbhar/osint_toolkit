"""
Adapter for Holehe tool.
Passive email registration OSINT across 120+ platforms.
"""

import json
from typing import Any


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        clean_email = user_input.strip().lower()
        script = """
import sys, json, os
import httpx, trio
from holehe.core import import_submodules, get_functions, launch_module, is_email

email = sys.argv[1].strip().lower()
print(f"[*] Starting Holehe passive email audit for: {email}")

if not is_email(email):
    print(f"[!] '{email}' is not recognized as a valid email address.", file=sys.stderr)
    sys.exit(1)

class ScanArgs:
    nopasswordrecovery = False
    timeout = 5

modules = import_submodules("holehe.modules")
websites = get_functions(modules, ScanArgs())
print(f"[*] Loaded {len(websites)} platform modules for passive check...")

out = []
async def run_scan():
    client = httpx.AsyncClient(timeout=5)
    async with trio.open_nursery() as nursery:
        for w in websites:
            nursery.start_soon(launch_module, w, email, client, out)
    await client.aclose()

try:
    trio.run(run_scan)
except Exception as exc:
    print(f"[!] Scan error: {exc}", file=sys.stderr)

registered = []
rate_limited = []
for item in sorted(out, key=lambda i: i.get("name", "")):
    name = item.get("name", "Unknown")
    domain = item.get("domain", "")
    if item.get("exists"):
        registered.append({"name": name, "domain": domain})
        print(f"[+] Registered on {name.capitalize()} ({domain})")
    elif item.get("rateLimit"):
        rate_limited.append(name)

print(f"[*] Completed check across {len(out)} platforms: {len(registered)} registered account(s) detected.")
clean_payload = {
    "email": email,
    "registered": registered,
    "total_checked": len(out),
    "rate_limited_count": len(rate_limited)
}
print("[DATA_JSON] " + json.dumps(clean_payload))
"""
        return ["python", "-c", script, clean_email]

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        findings = []
        try:
            data = None
            for line in raw.splitlines():
                if line.startswith("[DATA_JSON] "):
                    data = json.loads(line[12:].strip())
                    break

            if data:
                registered = data.get("registered", [])
                if registered:
                    findings.append({
                        "label": "Total Registered Platforms",
                        "value": str(len(registered)),
                        "confidence": "high"
                    })
                    for reg in registered:
                        name = reg.get("name", "").capitalize()
                        domain = reg.get("domain", "")
                        findings.append({
                            "label": name,
                            "value": f"Registered ({domain})" if domain else "Registered",
                            "confidence": "high"
                        })
                else:
                    findings.append({
                        "label": "Email Registration Status",
                        "value": f"No public registered accounts detected across {data.get('total_checked', 120)} platforms.",
                        "confidence": "high"
                    })
        except Exception:
            pass

        return findings
