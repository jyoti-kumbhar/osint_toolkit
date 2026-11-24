"""
Adapter for ipwhois tool.
Executes ipwhois CLI and parses JSON into structured findings.
"""

import json
from typing import Any


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        return ["python", "-m", "ipwhois.scripts.ipwhois_cli", "--addr", user_input.strip(), "--json"]

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        findings = []
        try:
            # Locate JSON in raw output (sometimes preceded by warnings)
            start_idx = raw.find("{")
            end_idx = raw.rfind("}")
            if start_idx != -1 and end_idx != -1:
                json_str = raw[start_idx : end_idx + 1]
                data = json.loads(json_str)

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

                network = data.get("network") or {}
                if network.get("name"):
                    findings.append({"label": "Network Name", "value": str(network["name"]), "confidence": "high"})
                if network.get("start_address") and network.get("end_address"):
                    findings.append({"label": "IP Range", "value": f"{network['start_address']} - {network['end_address']}", "confidence": "high"})

                # Objects / Entities
                objects = data.get("objects") or {}
                for obj_key, obj_val in objects.items():
                    contact = obj_val.get("contact") or {}
                    if contact.get("name"):
                        findings.append({"label": "Organization", "value": str(contact["name"]), "confidence": "high"})
                        break
        except Exception:
            # Fallback line extraction
            for line in raw.splitlines():
                if ":" in line and not line.strip().startswith("{"):
                    k, v = line.split(":", 1)
                    findings.append({"label": k.strip(), "value": v.strip(), "confidence": "medium"})

        return findings
