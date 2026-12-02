"""
Input validation and sanitization for OSINT Toolkit.
Ensures arguments are strictly validated before subprocess execution.
"""

import ipaddress
import re
from app.core.schema import InputType

# Regex patterns
DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
)
PHONE_REGEX = re.compile(
    r"^\+?[1-9]\d{6,14}$"
)
USERNAME_REGEX = re.compile(
    r"^[a-zA-Z0-9_\-\.]{1,64}$"
)


def validate_input(input_type: InputType | str, value: str) -> tuple[bool, str]:
    """
    Validates user input according to the expected input type.
    Returns (is_valid, error_message).
    """
    if not value or not value.strip():
        return False, "Input cannot be empty."

    val = value.strip()

    # Generic check for dangerous characters that shouldn't be in OSINT inputs
    if any(char in val for char in [";", "&", "|", "`", "$", "\n", "\r", "\0"]):
        return False, "Input contains invalid or dangerous characters."

    itype = str(input_type).lower()
    if "." in itype:
        itype = itype.split(".")[-1]

    if itype == "ip":
        try:
            ipaddress.ip_address(val)
            return True, ""
        except ValueError:
            # Also allow resolvable domain name
            clean_d = re.sub(r"^https?://", "", val).split("/")[0].split(":")[0]
            if DOMAIN_REGEX.match(clean_d):
                return True, ""
            return False, f"'{val}' is not a valid IPv4/IPv6 address or domain name."

    elif itype == "domain":
        # Strip protocol or trailing slash if user typed http://
        clean_val = re.sub(r"^https?://", "", val).split("/")[0].split(":")[0]
        if DOMAIN_REGEX.match(clean_val):
            return True, ""
        return False, f"'{val}' is not a valid domain name."

    elif itype == "email":
        if EMAIL_REGEX.match(val):
            return True, ""
        return False, f"'{val}' is not a valid email address."

    elif itype == "phone":
        clean_phone = val.replace(" ", "").replace("-", "").replace("(", "").replace(")", "").replace(".", "")
        if PHONE_REGEX.match(clean_phone) or PHONE_REGEX.match("+" + clean_phone.lstrip("+")):
            return True, ""
        # Also allow valid local numbers (e.g. 10-digit Indian numbers without +91)
        if clean_phone.isdigit():
            try:
                import phonenumbers
                parsed = phonenumbers.parse(clean_phone, "IN")
                if phonenumbers.is_valid_number(parsed):
                    return True, ""
            except Exception:
                pass
        return False, f"'{val}' is not a valid phone number (e.g. +14155552671 or 9876543210)."

    elif itype == "username":
        clean_user = val.lstrip("@")
        if USERNAME_REGEX.match(clean_user):
            return True, ""
        return False, f"'{val}' is not a valid username (alphanumeric, dots, dashes, underscores only)."

    elif itype == "generic":
        if len(val) <= 256:
            return True, ""
        return False, "Input too long (maximum 256 characters)."

    return True, ""


def sanitize_input(value: str) -> str:
    """Strip leading/trailing whitespace and remove harmful null bytes."""
    if not value:
        return ""
    return value.strip().replace("\0", "")
