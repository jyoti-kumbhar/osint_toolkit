"""
Unified Input Classifier & Execution Planner for OSINT Toolkit.
Auto-detects input types (Email, Phone, IP, Domain, Profile URL, Username),
applies safe default country normalization for local phone numbers, and plans
direct + safe-pivot tool executions (strictly excluding ExifTool).
"""

import ipaddress
import re
from enum import Enum
from typing import Literal, Optional
from urllib.parse import urlparse

import phonenumbers
from pydantic import BaseModel, Field

from app.core.validators import (
    DOMAIN_REGEX,
    EMAIL_REGEX,
    USERNAME_REGEX,
    sanitize_input,
)

EXCLUDED_TOOLS = {"exiftool"}

# Free / public webmail domains where domain WHOIS/subdomains add noise rather than target intel
FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.co.in",
    "yahoo.co.uk",
    "ymail.com",
    "rocketmail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "aol.com",
    "zoho.com",
    "zohomail.com",
    "yandex.com",
    "yandex.ru",
    "mail.com",
    "gmx.com",
    "gmx.net",
    "rediffmail.com",
    "tutanota.com",
    "tuta.io",
    "fastmail.com",
    "hey.com",
    "duck.com",
    "guerrillamail.com",
    "mailinator.com",
    "tempmail.com",
    "10minutemail.com",
}

# Common IANA TLDs + ccTLDs to distinguish real domains (github.com) from dotted usernames (john.doe)
KNOWN_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "name",
    "pro", "aero", "coop", "museum", "io", "ai", "co", "me", "tv", "cc",
    "ws", "bz", "nu", "tk", "ml", "ga", "cf", "gq", "ly", "gg", "sh", "to",
    "fm", "am", "im", "vc", "ag", "lc", "sc", "ac", "app", "dev", "page",
    "cloud", "tech", "online", "site", "website", "space", "store", "shop",
    "club", "xyz", "top", "vip", "win", "bid", "click", "link", "live",
    "life", "world", "today", "news", "media", "digital", "network", "email",
    "systems", "solutions", "services", "studio", "design", "agency", "works",
    "center", "group", "team", "company", "capital", "ventures", "fund",
    "finance", "bank", "security", "cyber", "tools", "wiki", "blog", "zone",
    "in", "us", "uk", "ca", "au", "de", "fr", "jp", "cn", "ru", "br", "za",
    "nz", "sg", "my", "ae", "sa", "il", "tr", "it", "es", "nl", "be", "ch",
    "at", "se", "no", "dk", "fi", "pl", "cz", "pt", "gr", "ie", "kr", "tw",
    "hk", "id", "ph", "th", "vn", "pk", "bd", "lk", "np", "eu", "asia",
}

FILE_EXTENSIONS = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".tiff", ".tif",
    ".bmp", ".svg", ".raw", ".cr2", ".nef", ".pdf", ".mp4", ".mov", ".avi",
)

SOCIAL_PROFILE_HOSTS = {
    "instagram.com": {"reserved": {"p", "reel", "reels", "explore", "accounts", "stories", "direct", "tv"}},
    "github.com": {"reserved": {"orgs", "topics", "explore", "features", "settings", "marketplace", "sponsors", "login", "signup"}},
    "x.com": {"reserved": {"home", "explore", "search", "i", "hashtag", "settings", "notifications", "messages"}},
    "twitter.com": {"reserved": {"home", "explore", "search", "i", "hashtag", "settings", "notifications", "messages"}},
    "facebook.com": {"reserved": {"groups", "pages", "watch", "marketplace", "events", "profile.php", "login", "help"}},
    "t.me": {"reserved": {"s", "joinchat", "addstickers", "share"}},
    "reddit.com": {"prefix": ("user", "u")},
    "linkedin.com": {"prefix": ("in",)},
}

TOOL_DISPLAY_NAMES = {
    "ipwhois": "IPWhois (RDAP)",
    "whois": "Domain WHOIS",
    "theharvester": "theHarvester",
    "holehe": "Holehe",
    "phoneinfoga": "Phone Recon",
    "instagramprivsniffer": "InstagramPrivSniffer",
    "socialanalyzer": "Social Analyzer",
}


class UnifiedInputType(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    IP = "ip"
    DOMAIN = "domain"
    USERNAME = "username"
    PROFILE_URL = "profile_url"
    FILE_UNSUPPORTED = "file_unsupported"


class PlannedTool(BaseModel):
    tool_id: str
    tool_name: str
    target: str
    stage: Literal["direct", "pivot"] = "direct"
    reason: str = ""


class ClassificationPlan(BaseModel):
    raw_input: str
    normalized_input: str
    detected_type: UnifiedInputType
    confidence: Literal["high", "medium"] = "high"
    default_country: str = "IN"
    is_supported: bool = True
    error: Optional[str] = None
    hint: Optional[str] = None
    alternate_types: list[dict[str, str]] = Field(default_factory=list)
    direct_tools: list[PlannedTool] = Field(default_factory=list)
    pivot_tools: list[PlannedTool] = Field(default_factory=list)
    pivot_note: Optional[str] = None


def _make_tool(tool_id: str, target: str, stage: Literal["direct", "pivot"], reason: str) -> PlannedTool:
    return PlannedTool(
        tool_id=tool_id,
        tool_name=TOOL_DISPLAY_NAMES.get(tool_id, tool_id),
        target=target,
        stage=stage,
        reason=reason,
    )


def _domain_tools(domain: str, stage: Literal["direct", "pivot"], reason_prefix: str) -> list[PlannedTool]:
    return [
        _make_tool("whois", domain, stage, f"{reason_prefix}: registrar & WHOIS records"),
        _make_tool("ipwhois", domain, stage, f"{reason_prefix}: resolved IP & ASN/RDAP info"),
        _make_tool("theharvester", domain, stage, f"{reason_prefix}: passive subdomains, IPs & public emails"),
    ]


def _username_tools(username: str, reason_prefix: str = "Username lookup") -> list[PlannedTool]:
    return [
        _make_tool("socialanalyzer", username, "direct", f"{reason_prefix}: multi-site verified social profile scan"),
        _make_tool("instagramprivsniffer", username, "direct", f"{reason_prefix}: Instagram visibility & public/collab posts"),
    ]


def _looks_like_file_path(val: str) -> bool:
    low = val.lower()
    if low.startswith(("uploads/", "uploads\\", "c:\\", "d:\\", "e:\\", "f:\\", "g:\\", "/tmp/", "/users/", "/home/")):
        return True
    if any(low.endswith(ext) for ext in FILE_EXTENSIONS):
        return True
    return False


def _extract_profile_username(url_val: str) -> tuple[Optional[str], Optional[str]]:
    """
    If url_val is a known social profile URL, returns (username, host).
    Otherwise returns (None, host).
    """
    parsed = urlparse(url_val)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    parts = [p for p in parsed.path.split("/") if p]
    if not host or not parts:
        return None, host

    spec = SOCIAL_PROFILE_HOSTS.get(host)
    if not spec:
        return None, host

    if "prefix" in spec:
        if len(parts) >= 2 and parts[0].lower() in spec["prefix"]:
            candidate = parts[1].lstrip("@")
            if USERNAME_REGEX.match(candidate):
                return candidate, host
        return None, host

    candidate = parts[0].lstrip("@")
    if candidate.lower() in spec.get("reserved", set()):
        return None, host
    if USERNAME_REGEX.match(candidate):
        return candidate, host
    return None, host


def _parse_phone(val: str, default_country: str) -> tuple[bool, Optional[str], Optional[str]]:
    """
    Tries to parse and strictly validate a phone number.
    Returns (is_valid_phone, e164_formatted, error_detail).
    """
    compact = val.replace(" ", "").replace("-", "").replace("(", "").replace(")", "").replace(".", "")
    if not compact:
        return False, None, None

    if compact.startswith("+"):
        digits = compact[1:]
        if not digits.isdigit() or not (7 <= len(digits) <= 15):
            return False, None, "Invalid international phone format."
        try:
            parsed = phonenumbers.parse(compact, None)
            if phonenumbers.is_valid_number(parsed):
                return True, phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164), None
            return False, None, f"'{val}' is not a valid active phone number."
        except phonenumbers.NumberParseException:
            return False, None, f"'{val}' could not be parsed as an international phone number."

    if compact.isdigit():
        region = (default_country or "IN").strip().upper()
        try:
            parsed = phonenumbers.parse(compact, region)
            if phonenumbers.is_valid_number(parsed):
                return True, phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164), None
        except phonenumbers.NumberParseException:
            pass

    return False, None, None


def classify_input(
    raw_input: str,
    default_country: str = "IN",
    override_type: Optional[str] = None,
) -> ClassificationPlan:
    """
    Classifies any OSINT target string and constructs a direct + safe-pivot plan.
    ExifTool is strictly excluded.
    """
    clean = sanitize_input(raw_input)
    country = (default_country or "IN").strip().upper()
    if country not in phonenumbers.SUPPORTED_REGIONS:
        country = "IN"

    if not clean:
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input="",
            detected_type=UnifiedInputType.USERNAME,
            default_country=country,
            is_supported=False,
            error="Input cannot be empty.",
        )

    if len(clean) > 256:
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=clean[:256],
            detected_type=UnifiedInputType.USERNAME,
            default_country=country,
            is_supported=False,
            error="Input too long (maximum 256 characters).",
        )

    if any(ch in clean for ch in [";", "&", "|", "`", "$", "\n", "\r", "\0"]):
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=clean,
            detected_type=UnifiedInputType.USERNAME,
            default_country=country,
            is_supported=False,
            error="Input contains invalid or dangerous characters.",
        )

    if _looks_like_file_path(clean):
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=clean,
            detected_type=UnifiedInputType.FILE_UNSUPPORTED,
            default_country=country,
            is_supported=False,
            error="Files and images are analyzed with ExifTool under the 'Files / Metadata' tab.",
            hint="Switch to the Files / Metadata tab to upload or scan image/document metadata.",
        )

    forced = override_type.strip().lower() if override_type else None

    # 1. Forced override handling
    if forced == "email":
        if not EMAIL_REGEX.match(clean):
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=clean,
                detected_type=UnifiedInputType.EMAIL,
                default_country=country,
                is_supported=False,
                error=f"'{clean}' is not a valid email address.",
            )
    elif forced == "phone":
        is_valid, e164, err = _parse_phone(clean, country)
        if not is_valid or not e164:
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=clean,
                detected_type=UnifiedInputType.PHONE,
                default_country=country,
                is_supported=False,
                error=err or f"'{clean}' is not a valid phone number for region {country}.",
            )
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=e164,
            detected_type=UnifiedInputType.PHONE,
            confidence="high",
            default_country=country,
            direct_tools=[_make_tool("phoneinfoga", e164, "direct", "E.164 phone parsing, carrier & region lookup")],
            alternate_types=[{"type": "username", "label": "Username"}],
        )
    elif forced == "ip":
        try:
            ip_obj = ipaddress.ip_address(clean)
            ip_str = str(ip_obj)
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=ip_str,
                detected_type=UnifiedInputType.IP,
                confidence="high",
                default_country=country,
                direct_tools=[_make_tool("ipwhois", ip_str, "direct", "RDAP registry, ASN & network block lookup")],
                pivot_note="Passive reverse DNS (PTR) check will run for safe domain pivot.",
            )
        except ValueError:
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=clean,
                detected_type=UnifiedInputType.IP,
                default_country=country,
                is_supported=False,
                error=f"'{clean}' is not a valid IPv4 or IPv6 address.",
            )
    elif forced == "domain":
        dom = re.sub(r"^https?://", "", clean.lower()).split("/")[0].split(":")[0].removeprefix("www.")
        if not DOMAIN_REGEX.match(dom):
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=clean,
                detected_type=UnifiedInputType.DOMAIN,
                default_country=country,
                is_supported=False,
                error=f"'{clean}' is not a valid domain name.",
            )
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=dom,
            detected_type=UnifiedInputType.DOMAIN,
            confidence="high",
            default_country=country,
            direct_tools=_domain_tools(dom, "direct", "Domain recon"),
            alternate_types=[{"type": "username", "label": "Username"}],
        )
    elif forced == "username":
        user = clean.lstrip("@")
        if not USERNAME_REGEX.match(user):
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=clean,
                detected_type=UnifiedInputType.USERNAME,
                default_country=country,
                is_supported=False,
                error=f"'{clean}' is not a valid username.",
            )
        alts = []
        if DOMAIN_REGEX.match(clean.lower()):
            alts.append({"type": "domain", "label": "Domain"})
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=user,
            detected_type=UnifiedInputType.USERNAME,
            confidence="high",
            default_country=country,
            direct_tools=_username_tools(user),
            alternate_types=alts,
        )

    # 2. Automatic Detection
    # 2a. Email
    if EMAIL_REGEX.match(clean):
        norm_email = clean.lower()
        email_domain = norm_email.split("@", 1)[1]
        direct = [_make_tool("holehe", norm_email, "direct", "Passive email registration check across 120+ services")]
        pivots: list[PlannedTool] = []
        if email_domain not in FREE_WEBMAIL_DOMAINS and DOMAIN_REGEX.match(email_domain):
            pivots = _domain_tools(email_domain, "pivot", f"Email domain pivot ({email_domain})")
            pivot_note = f"Custom domain '{email_domain}' extracted from email for infrastructure recon."
        else:
            pivot_note = f"Free webmail domain '{email_domain}' skipped to avoid irrelevant provider noise."
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=norm_email,
            detected_type=UnifiedInputType.EMAIL,
            confidence="high",
            default_country=country,
            direct_tools=direct,
            pivot_tools=pivots,
            pivot_note=pivot_note,
        )

    # 2b. IPv4 / IPv6
    try:
        ip_obj = ipaddress.ip_address(clean)
        ip_str = str(ip_obj)
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=ip_str,
            detected_type=UnifiedInputType.IP,
            confidence="high",
            default_country=country,
            direct_tools=[_make_tool("ipwhois", ip_str, "direct", "RDAP registry, ASN & network block lookup")],
            pivot_note="Passive reverse DNS (PTR) check will run for safe domain pivot.",
        )
    except ValueError:
        pass

    # 2c. URL (http:// or https://)
    if clean.lower().startswith(("http://", "https://")):
        profile_user, host = _extract_profile_username(clean)
        if profile_user:
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=profile_user,
                detected_type=UnifiedInputType.PROFILE_URL,
                confidence="high",
                default_country=country,
                hint=f"Extracted username '@{profile_user}' from {host} profile URL.",
                direct_tools=_username_tools(profile_user, f"Profile URL (@{profile_user})"),
                alternate_types=[{"type": "domain", "label": f"Domain ({host})"}] if host else [],
            )
        if host and DOMAIN_REGEX.match(host):
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=host,
                detected_type=UnifiedInputType.DOMAIN,
                confidence="high",
                default_country=country,
                hint=f"Extracted domain '{host}' from URL.",
                direct_tools=_domain_tools(host, "direct", "Domain recon"),
            )

    # 2d. Phone number
    if clean.startswith("+") or clean.replace(" ", "").replace("-", "").replace("(", "").replace(")", "").isdigit():
        is_valid_phone, e164, phone_err = _parse_phone(clean, country)
        if is_valid_phone and e164:
            alts = []
            if not clean.startswith("+") and USERNAME_REGEX.match(clean):
                alts.append({"type": "username", "label": "Username"})
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=e164,
                detected_type=UnifiedInputType.PHONE,
                confidence="high",
                default_country=country,
                hint=f"Normalized to {e164} (default region: {country})." if not clean.startswith("+") else None,
                direct_tools=[_make_tool("phoneinfoga", e164, "direct", "E.164 phone parsing, carrier & region lookup")],
                alternate_types=alts,
            )
        if clean.startswith("+") and phone_err:
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=clean,
                detected_type=UnifiedInputType.PHONE,
                default_country=country,
                is_supported=False,
                error=phone_err,
            )

    # 2e. Domain vs dotted username
    low = clean.lower().removeprefix("www.")
    if not clean.startswith("@") and DOMAIN_REGEX.match(low):
        tld = low.rsplit(".", 1)[-1]
        if tld in KNOWN_TLDS:
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=low,
                detected_type=UnifiedInputType.DOMAIN,
                confidence="high",
                default_country=country,
                direct_tools=_domain_tools(low, "direct", "Domain recon"),
                alternate_types=[{"type": "username", "label": "Username"}],
            )
        # Dotted string with non-standard TLD (e.g., john.doe) -> treat as username first
        if USERNAME_REGEX.match(clean):
            return ClassificationPlan(
                raw_input=raw_input,
                normalized_input=clean,
                detected_type=UnifiedInputType.USERNAME,
                confidence="medium",
                default_country=country,
                hint=f"'.{tld}' is not a standard domain TLD; treating as username.",
                direct_tools=_username_tools(clean),
                alternate_types=[{"type": "domain", "label": "Domain"}],
            )

    # 2f. Username
    clean_user = clean.lstrip("@")
    if USERNAME_REGEX.match(clean_user):
        return ClassificationPlan(
            raw_input=raw_input,
            normalized_input=clean_user,
            detected_type=UnifiedInputType.USERNAME,
            confidence="high",
            default_country=country,
            direct_tools=_username_tools(clean_user),
        )

    return ClassificationPlan(
        raw_input=raw_input,
        normalized_input=clean,
        detected_type=UnifiedInputType.USERNAME,
        default_country=country,
        is_supported=False,
        error=f"Unable to classify '{clean}'. Enter an email, phone number, username, domain, IP, or URL.",
    )
