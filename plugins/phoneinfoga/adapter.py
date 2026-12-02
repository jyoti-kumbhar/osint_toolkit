"""
Adapter for Phone Reconnaissance tool.
Performs passive international phone number analysis, carrier lookup,
geocoding, line type detection, and footprint generation using phonenumbers.
"""

import json
from typing import Any


class Adapter:
    def build_command(self, user_input: str, default_country: str = "IN") -> list[str]:
        clean_phone = user_input.strip()
        country = (default_country or "IN").strip().upper()
        script = """
import sys, json, os
import phonenumbers
from phonenumbers import geocoder, carrier, timezone, PhoneNumberType

raw_phone = sys.argv[1].strip()
default_country = (sys.argv[2] if len(sys.argv) > 2 else os.environ.get("OSINT_DEFAULT_COUNTRY", "IN")).strip().upper()
print(f"[*] Starting passive phone number reconnaissance for: {raw_phone}")

try:
    compact = raw_phone.replace(" ", "").replace("-", "").replace("(", "").replace(")", "").replace(".", "")
    if compact.startswith("+"):
        p = phonenumbers.parse(compact, None)
    else:
        p = None
        try:
            cand = phonenumbers.parse(compact, default_country)
            if phonenumbers.is_valid_number(cand):
                p = cand
        except Exception:
            p = None
        if p is None:
            p = phonenumbers.parse("+" + compact, None)

    is_valid = phonenumbers.is_valid_number(p)
    is_possible = phonenumbers.is_possible_number(p)

    e164 = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    natl = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.NATIONAL)
    rfc3966 = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.RFC3966)

    country_code = p.country_code
    national_number = p.national_number

    region = geocoder.description_for_number(p, "en")
    c_name = carrier.name_for_number(p, "en")
    tz_list = list(timezone.time_zones_for_number(p))

    type_map = {
        PhoneNumberType.FIXED_LINE: "Fixed Line (Landline)",
        PhoneNumberType.MOBILE: "Mobile",
        PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
        PhoneNumberType.TOLL_FREE: "Toll Free",
        PhoneNumberType.PREMIUM_RATE: "Premium Rate",
        PhoneNumberType.SHARED_COST: "Shared Cost",
        PhoneNumberType.VOIP: "VOIP",
        PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
        PhoneNumberType.PAGER: "Pager",
        PhoneNumberType.UAN: "Universal Access Number (UAN)",
        PhoneNumberType.VOICEMAIL: "Voicemail",
        PhoneNumberType.UNKNOWN: "Unknown Type"
    }
    line_type = type_map.get(phonenumbers.number_type(p), "Standard")

    print(f"[+] Formatted (E.164): {e164}")
    print(f"[+] International: {intl}")
    print(f"[+] National Format: {natl}")
    print(f"[+] Country Code: +{country_code}")
    print(f"[+] Location / Region: {region or 'Global / Unknown'}")
    print(f"[+] Telecom Carrier: {c_name or 'N/A'}")
    print(f"[+] Line Type: {line_type}")
    if tz_list:
        print(f"[+] Timezone(s): {', '.join(tz_list)}")
    print(f"[+] Validity Status: {'Valid Registered Range' if is_valid else 'Invalid / Unassigned Number'}")

    dorks = [
        f'\"{e164}\"',
        f'\"{intl}\"',
        f'\"{natl}\"',
        f'site:facebook.com \"{e164}\"',
        f'site:linkedin.com \"{e164}\"',
        f'site:truecaller.com \"{national_number}\"'
    ]

    clean_payload = {
        "raw": raw_phone,
        "valid": is_valid,
        "possible": is_possible,
        "e164": e164,
        "international": intl,
        "national": natl,
        "country_code": f"+{country_code}",
        "region": region or "N/A",
        "carrier": c_name or "N/A",
        "line_type": line_type,
        "timezones": ", ".join(tz_list) if tz_list else "N/A",
        "dorks_count": len(dorks)
    }
    print("[DATA_JSON] " + json.dumps(clean_payload))

except Exception as exc:
    print(f"[!] Phone reconnaissance error: {exc}", file=sys.stderr)
    sys.exit(1)
"""
        return ["python", "-c", script, clean_phone, country]

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        findings = []
        try:
            data = None
            for line in raw.splitlines():
                if line.startswith("[DATA_JSON] "):
                    data = json.loads(line[12:].strip())
                    break

            if data:
                is_valid = bool(data.get("valid"))
                findings.append({"label": "Formatted (E.164)", "value": data.get("e164", ""), "confidence": "high"})
                findings.append({"label": "International Format", "value": data.get("international", ""), "confidence": "high"})
                findings.append({"label": "National Format", "value": data.get("national", ""), "confidence": "high"})
                findings.append({"label": "Country Code", "value": data.get("country_code", ""), "confidence": "high"})
                findings.append({"label": "Region / Location", "value": data.get("region", "N/A"), "confidence": "high"})
                findings.append({"label": "Telecom Carrier", "value": data.get("carrier", "N/A"), "confidence": "high"})
                findings.append({"label": "Line Type", "value": data.get("line_type", "Standard"), "confidence": "high"})
                findings.append({"label": "Timezone(s)", "value": data.get("timezones", "N/A"), "confidence": "high"})
                findings.append({
                    "label": "Validation Status",
                    "value": "Valid Active Range" if is_valid else "Invalid / Unassigned Number",
                    "confidence": "high" if is_valid else "low",
                })
        except Exception:
            pass

        return findings
