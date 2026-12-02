"""
Adapter for ipwhois tool.
Executes RDAP query via python ipwhois and parses into structured findings.
"""

import json
from typing import Any


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        clean_ip = user_input.strip()
        script = """
import sys, json, socket, ipaddress
from ipwhois import IPWhois

target = sys.argv[1].strip()
print(f"[*] Starting RDAP passive query for: {target}")

# Resolve domain to IP if a domain name was provided
ip = target
try:
    ipaddress.ip_address(ip)
except ValueError:
    try:
        resolved_ip = socket.gethostbyname(target)
        print(f"[*] Resolved domain '{target}' to IP: {resolved_ip}")
        ip = resolved_ip
    except Exception as e:
        print(f"[!] Could not resolve '{target}' to an IP address: {e}", file=sys.stderr)
        sys.exit(1)

try:
    obj = IPWhois(ip)
    res = obj.lookup_rdap(depth=1)

    asn = res.get("asn")
    asn_desc = res.get("asn_description")
    rir = res.get("asn_registry")
    cidr = res.get("asn_cidr")
    country = res.get("asn_country_code")
    net = (res.get("network") or {}).get("name")
    ip_range = f"{(res.get('network') or {}).get('start_address')} - {(res.get('network') or {}).get('end_address')}"

    org = None
    for obj_k, obj_v in (res.get("objects") or {}).items():
        contact = (obj_v.get("contact") or {})
        if contact.get("name"):
            org = contact.get("name")
            break

    print(f"[+] Target IP: {ip}")
    if asn:
        print(f"[+] ASN: AS{asn} ({asn_desc or 'N/A'})")
    if rir:
        print(f"[+] RIR Registry: {str(rir).upper()} (Country: {country or 'N/A'})")
    if cidr:
        print(f"[+] CIDR Range: {cidr}")
    if net:
        print(f"[+] Network Name: {net}")
    if org:
        print(f"[+] Organization: {org}")

    clean_payload = {
        "query": ip,
        "asn": asn,
        "asn_description": asn_desc,
        "asn_registry": rir,
        "asn_cidr": cidr,
        "asn_country_code": country,
        "network_name": net,
        "ip_range": ip_range if "None" not in ip_range else None,
        "organization": org,
    }
    print("[DATA_JSON] " + json.dumps(clean_payload))

except Exception as exc:
    print(f"[!] IPWhois error: {exc}", file=sys.stderr)
    sys.exit(1)
"""
        return ["python", "-c", script, clean_ip]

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
                if data.get("query"):
                    findings.append({"label": "IP Address", "value": str(data["query"]), "confidence": "high"})
                if data.get("asn"):
                    findings.append({"label": "ASN", "value": f"AS{data['asn']}", "confidence": "high"})
                if data.get("asn_description"):
                    findings.append({"label": "ASN Description", "value": str(data["asn_description"]), "confidence": "high"})
                if data.get("asn_registry"):
                    findings.append({"label": "RIR Registry", "value": str(data["asn_registry"]).upper(), "confidence": "high"})
                if data.get("asn_cidr"):
                    findings.append({"label": "CIDR Block", "value": str(data["asn_cidr"]), "confidence": "high"})
                if data.get("asn_country_code"):
                    findings.append({"label": "Country Code", "value": str(data["asn_country_code"]), "confidence": "high"})
                if data.get("network_name"):
                    findings.append({"label": "Network Name", "value": str(data["network_name"]), "confidence": "high"})
                elif (data.get("network") or {}).get("name"):
                    findings.append({"label": "Network Name", "value": str(data["network"]["name"]), "confidence": "high"})
                if data.get("ip_range"):
                    findings.append({"label": "IP Range", "value": str(data["ip_range"]), "confidence": "high"})
                if data.get("organization"):
                    findings.append({"label": "Organization", "value": str(data["organization"]), "confidence": "high"})
        except Exception:
            for line in raw.splitlines():
                if ":" in line and not line.strip().startswith("{") and not line.strip().startswith("[DATA_JSON]"):
                    k, v = line.split(":", 1)
                    findings.append({"label": k.replace("[+]", "").strip(), "value": v.strip(), "confidence": "medium"})

        return findings
