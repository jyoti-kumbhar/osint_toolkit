"""
Strict Verifier & Cross-Tool Aggregator for OSINT Toolkit.
Filters low-confidence/unverified noise, cross-checks conflicting tool results,
corroborates overlapping entities across tools with multi-source provenance,
and preserves safe pivots separately from direct target findings.
"""

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from app.core.classifier import ClassificationPlan, UnifiedInputType
from app.core.validators import EMAIL_REGEX

SOCIAL_RATE_RE = re.compile(r"(\d+(?:\.\d+)?)")
ASN_NUM_RE = re.compile(r"(\d+)")


def _extract_data_json(raw: str) -> Optional[dict[str, Any]]:
    """Extracts the [DATA_JSON] payload from a tool's raw output if present."""
    if not raw:
        return None
    for line in raw.splitlines():
        if line.startswith("[DATA_JSON] "):
            try:
                parsed = json.loads(line[12:].strip())
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                return None
    return None


def _parse_rate(rate_val: Any, label: str = "") -> Optional[float]:
    """Parses numeric rate percentage from values like '%100.0', '85%', or 'site (%90.0)'."""
    for candidate in (rate_val, label):
        if candidate is None:
            continue
        text = str(candidate).strip()
        if not text:
            continue
        match = SOCIAL_RATE_RE.search(text)
        if match:
            try:
                return float(match.group(1))
            except ValueError:
                continue
    return None


def _normalize_asn(val: str) -> str:
    """Normalizes ASN strings like '15169' or 'AS15169' -> 'AS15169'."""
    text = str(val).strip().upper()
    match = ASN_NUM_RE.search(text)
    if match:
        return f"AS{match.group(1)}"
    return text


def _is_valid_ip(val: str) -> Optional[str]:
    """Returns canonical IP string if valid IPv4/IPv6, else None."""
    try:
        return str(ipaddress.ip_address(str(val).strip()))
    except ValueError:
        return None


def _is_valid_email(val: str) -> Optional[str]:
    """Returns normalized lowercase email if valid, else None."""
    cleaned = str(val).strip().lower()
    if EMAIL_REGEX.match(cleaned):
        return cleaned
    return None


def _split_csv(val: str) -> list[str]:
    """Splits comma-separated finding strings while stripping '(+N more)' suffixes."""
    if not val:
        return []
    cleaned = re.sub(r"\s*\(\+\d+\s+more\)\s*$", "", str(val).strip())
    return [part.strip() for part in cleaned.split(",") if part.strip()]


def _make_item(
    label: str,
    value: str,
    sources: list[str],
    url: Optional[str] = None,
    verified: bool = True,
) -> dict[str, Any]:
    return {
        "label": label,
        "value": value,
        "url": url,
        "sources": sources,
        "verified": verified,
    }


def _filter_socialanalyzer(
    result: dict[str, Any],
    strict: bool = True,
) -> tuple[list[dict[str, Any]], int]:
    """
    Applies strict verification to Social Analyzer results.
    Keeps only status == 'good' (confidence == 'high') and numeric rate >= 80%.
    Returns (verified_profiles, excluded_count).
    """
    profiles: list[dict[str, Any]] = []
    excluded = 0
    seen_urls: set[str] = set()

    raw_json = _extract_data_json(result.get("raw", ""))
    candidates: list[dict[str, Any]] = []

    if raw_json and isinstance(raw_json.get("profiles"), list):
        for p in raw_json["profiles"]:
            if not isinstance(p, dict):
                continue
            url = str(p.get("url") or "").strip()
            site = str(p.get("site") or "").strip()
            rate = str(p.get("rate") or "").strip()
            status = str(p.get("status") or "good").strip().lower()
            candidates.append({
                "site": site or urlparse(url).netloc.removeprefix("www.") or "Profile",
                "url": url,
                "rate": rate,
                "status": status,
                "confidence": "high" if status == "good" else "medium",
                "label": f"{site} ({rate})" if (site and rate) else (site or "Profile"),
            })
    else:
        for f in result.get("findings", []):
            lbl = str(f.get("label") or "")
            val = str(f.get("value") or "").strip()
            if lbl in ("Total Discovered Profiles", "Profiles Discovered"):
                continue
            if not (val.startswith("http://") or val.startswith("https://")):
                continue
            status = str(f.get("status") or "").strip().lower()
            conf = str(f.get("confidence") or "high").strip().lower()
            if not status:
                status = "good" if conf == "high" else "maybe"
            rate = f.get("rate")
            site = lbl.split(" (")[0].strip() or urlparse(val).netloc.removeprefix("www.")
            candidates.append({
                "site": site,
                "url": str(f.get("url") or val).strip(),
                "rate": str(rate).strip() if rate is not None else "",
                "status": status,
                "confidence": conf,
                "label": lbl,
            })

    for item in candidates:
        url = item["url"]
        if not url or url in seen_urls:
            continue
        seen_urls.add(url)

        rate_num = _parse_rate(item.get("rate"), item.get("label", ""))
        is_good = item["status"] == "good" and item["confidence"] == "high"

        if strict:
            if not is_good:
                excluded += 1
                continue
            if rate_num is not None and rate_num < 80.0:
                excluded += 1
                continue

        profiles.append(item)

    return profiles, excluded


def _analyze_instagram(result: dict[str, Any]) -> dict[str, Any]:
    """
    Analyzes InstagramPrivSniffer output.
    Determines whether profile existence is verified or confirmed not found / errored.
    """
    raw_json = _extract_data_json(result.get("raw", ""))
    findings = result.get("findings", [])

    if raw_json:
        account_type = raw_json.get("account_type")
        error_msg = raw_json.get("error")
        profile_url = raw_json.get("profile_url")
        posts = raw_json.get("posts") or []

        if error_msg and not account_type:
            return {
                "verified_exists": False,
                "confirmed_absent": True,
                "error": str(error_msg),
                "profile_url": profile_url,
                "account_type": None,
                "posts": [],
            }
        if account_type:
            return {
                "verified_exists": True,
                "confirmed_absent": False,
                "error": None,
                "profile_url": profile_url,
                "account_type": str(account_type),
                "posts": posts,
            }

    labels_map = {str(f.get("label", "")): str(f.get("value", "")) for f in findings}
    account_type = labels_map.get("Account Visibility")
    status_err = labels_map.get("Status")
    profile_url = labels_map.get("Instagram Profile")

    if status_err and not account_type:
        return {
            "verified_exists": False,
            "confirmed_absent": True,
            "error": status_err,
            "profile_url": profile_url,
            "account_type": None,
            "posts": [],
        }

    posts = []
    for f in findings:
        lbl = str(f.get("label", ""))
        val = str(f.get("value", ""))
        if ("Image Post" in lbl or "Video / Reel" in lbl) and val.startswith("http"):
            posts.append({"type": lbl.split(" #")[0], "url": val})

    if account_type or profile_url:
        return {
            "verified_exists": bool(account_type),
            "confirmed_absent": not bool(account_type) and result.get("status") == "error",
            "error": None if account_type else "; ".join(result.get("errors", []) or []),
            "profile_url": profile_url,
            "account_type": account_type,
            "posts": posts,
        }

    return {
        "verified_exists": False,
        "confirmed_absent": result.get("status") == "error",
        "error": "; ".join(result.get("errors", []) or []) or None,
        "profile_url": None,
        "account_type": None,
        "posts": [],
    }


def _filter_whois(result: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str], bool]:
    """
    Validates WHOIS findings: requires at least one core registration field
    (Domain Name, Registrar, Creation Date). Returns (verified_findings, emails, has_core_record).
    """
    findings = result.get("findings", [])
    valid_findings: list[dict[str, Any]] = []
    emails: list[str] = []
    has_core = False

    for f in findings:
        lbl = str(f.get("label", "")).strip()
        val = str(f.get("value", "")).strip()
        if not val or val.lower() in ("none", "n/a", "null", "[]"):
            continue
        if lbl in ("Domain Name", "Registrar", "Creation Date"):
            has_core = True
        if lbl == "Abuse / Contact Email":
            for candidate in _split_csv(val):
                em = _is_valid_email(candidate)
                if em and em not in emails:
                    emails.append(em)
        valid_findings.append({
            "label": lbl,
            "value": val,
            "url": f.get("url"),
            "confidence": f.get("confidence", "high"),
        })

    if not has_core:
        return [], [], False

    return valid_findings, emails, True


def _filter_ipwhois(result: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """
    Validates IPWhois findings. Returns (verified_findings, valid_ips, normalized_asns).
    """
    findings = result.get("findings", [])
    valid_findings: list[dict[str, Any]] = []
    ips: list[str] = []
    asns: list[str] = []

    for f in findings:
        lbl = str(f.get("label", "")).strip()
        val = str(f.get("value", "")).strip()
        if not val or val.lower() in ("none", "n/a", "null"):
            continue
        if lbl == "IP Address":
            ip_norm = _is_valid_ip(val)
            if ip_norm:
                if ip_norm not in ips:
                    ips.append(ip_norm)
                valid_findings.append({"label": lbl, "value": ip_norm, "confidence": "high"})
            continue
        if lbl == "ASN":
            asn_norm = _normalize_asn(val)
            if asn_norm not in asns:
                asns.append(asn_norm)
            valid_findings.append({"label": lbl, "value": asn_norm, "confidence": "high"})
            continue
        valid_findings.append({
            "label": lbl,
            "value": val,
            "url": f.get("url"),
            "confidence": f.get("confidence", "high"),
        })

    return valid_findings, ips, asns


def _filter_theharvester(
    result: dict[str, Any],
    target_domain: str,
) -> tuple[list[dict[str, Any]], list[str], list[str], list[str], list[str]]:
    """
    Strictly normalizes and validates theHarvester subdomains, IPs, emails, and ASNs.
    Returns (verified_findings, hosts, ips, emails, asns).
    """
    raw_json = _extract_data_json(result.get("raw", ""))
    target_dom = target_domain.strip().lower().removeprefix("www.")

    raw_hosts: list[str] = []
    raw_ips: list[str] = []
    raw_emails: list[str] = []
    raw_asns: list[str] = []

    if raw_json:
        raw_hosts = [str(h).split(":")[0].strip() for h in (raw_json.get("hosts") or [])]
        raw_ips = [str(ip).strip() for ip in (raw_json.get("ips") or [])]
        raw_emails = [str(e).strip() for e in (raw_json.get("emails") or [])]
        raw_asns = [str(a).strip() for a in (raw_json.get("asns") or [])]
    else:
        for f in result.get("findings", []):
            lbl = str(f.get("label", "")).strip()
            val = str(f.get("value", "")).strip()
            if lbl == "Subdomains Discovered":
                raw_hosts.extend(_split_csv(val))
            elif lbl == "Discovered IP Addresses":
                raw_ips.extend(_split_csv(val))
            elif lbl == "Discovered Public Emails":
                raw_emails.extend(_split_csv(val))
            elif lbl == "Associated ASNs":
                raw_asns.extend(_split_csv(val))

    hosts: list[str] = []
    seen_hosts: set[str] = set()
    for h in raw_hosts:
        hl = h.lower().strip(".")
        if not hl or hl.startswith("*"):
            continue
        if target_dom and not (hl == target_dom or hl.endswith("." + target_dom)):
            continue
        if hl not in seen_hosts:
            seen_hosts.add(hl)
            hosts.append(hl)

    ips: list[str] = []
    for ip_cand in raw_ips:
        ip_norm = _is_valid_ip(ip_cand)
        if ip_norm and ip_norm not in ips:
            ips.append(ip_norm)

    emails: list[str] = []
    for em_cand in raw_emails:
        em_norm = _is_valid_email(em_cand)
        if em_norm and em_norm not in emails:
            emails.append(em_norm)

    asns: list[str] = []
    for asn_cand in raw_asns:
        asn_norm = _normalize_asn(asn_cand)
        if asn_norm and asn_norm not in asns:
            asns.append(asn_norm)

    verified_findings: list[dict[str, Any]] = []
    if hosts:
        verified_findings.append({
            "label": "Subdomains Discovered",
            "value": ", ".join(hosts[:20]) + (f" (+{len(hosts) - 20} more)" if len(hosts) > 20 else ""),
            "confidence": "high",
        })
        verified_findings.append({
            "label": "Total Subdomains Count",
            "value": str(len(hosts)),
            "confidence": "high",
        })
    if ips:
        verified_findings.append({
            "label": "Discovered IP Addresses",
            "value": ", ".join(ips),
            "confidence": "high",
        })
    if emails:
        verified_findings.append({
            "label": "Discovered Public Emails",
            "value": ", ".join(emails),
            "confidence": "high",
        })
    if asns:
        verified_findings.append({
            "label": "Associated ASNs",
            "value": ", ".join(asns),
            "confidence": "high",
        })

    return verified_findings, hosts, ips, emails, asns


def _filter_holehe(result: dict[str, Any]) -> tuple[list[dict[str, Any]], int, int]:
    """
    Extracts strictly confirmed registered services from Holehe plus total_checked and rate_limited_count.
    """
    raw_json = _extract_data_json(result.get("raw", ""))
    verified_findings: list[dict[str, Any]] = []
    total_checked = 0
    rate_limited_count = 0

    if raw_json:
        total_checked = int(raw_json.get("total_checked") or 0)
        rate_limited_count = int(raw_json.get("rate_limited_count") or 0)
        registered = raw_json.get("registered") or []
        if registered:
            verified_findings.append({
                "label": "Total Registered Platforms",
                "value": str(len(registered)),
                "confidence": "high",
            })
            for reg in registered:
                name = str(reg.get("name", "")).strip().capitalize()
                domain = str(reg.get("domain", "")).strip()
                if not name:
                    continue
                verified_findings.append({
                    "label": name,
                    "value": f"Registered ({domain})" if domain else "Registered",
                    "confidence": "high",
                })
        return verified_findings, total_checked, rate_limited_count

    for f in result.get("findings", []):
        lbl = str(f.get("label", "")).strip()
        val = str(f.get("value", "")).strip()
        if lbl in ("Total Registered Platforms", "Email Registration Status"):
            continue
        if val.startswith("Registered"):
            verified_findings.append({
                "label": lbl,
                "value": val,
                "confidence": "high",
            })
    if verified_findings:
        verified_findings.insert(0, {
            "label": "Total Registered Platforms",
            "value": str(len(verified_findings)),
            "confidence": "high",
        })

    return verified_findings, total_checked, rate_limited_count


def _filter_phoneinfoga(result: dict[str, Any], strict: bool = True) -> tuple[list[dict[str, Any]], bool, Optional[str]]:
    """
    Verifies phoneinfoga output. Requires valid == True in strict mode.
    Returns (verified_findings, is_valid, warning_message).
    """
    raw_json = _extract_data_json(result.get("raw", ""))
    findings = result.get("findings", [])

    is_valid = False
    if raw_json is not None and "valid" in raw_json:
        is_valid = bool(raw_json.get("valid"))
    else:
        for f in findings:
            if str(f.get("label", "")).strip() == "Validation Status":
                val = str(f.get("value", "")).lower()
                is_valid = "valid" in val and "invalid" not in val
                break

    if strict and not is_valid:
        e164 = (raw_json or {}).get("e164") or result.get("input", "")
        warn = (
            f"Phone number '{e164}' failed active range validation (Invalid / Unassigned Number); "
            "unverified carrier and region estimates were withheld."
        )
        return [], False, warn

    verified_findings = [
        {
            "label": str(f.get("label", "")),
            "value": str(f.get("value", "")),
            "confidence": "high",
        }
        for f in findings
        if str(f.get("value", "")).strip() not in ("", "N/A")
    ]
    return verified_findings, is_valid, None


def _build_network_items(
    tool_results: list[dict[str, Any]],
    target_domain: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """
    Processes whois, ipwhois, and theharvester results for a single scope (direct or pivot).
    Cross-corroborates IPs, emails, and ASNs across tools with multi-tool provenance.
    Returns (network_section_items, updated_tool_results, excluded_count).
    """
    network_items: list[dict[str, Any]] = []
    updated_results: list[dict[str, Any]] = []
    excluded_count = 0

    whois_items: list[dict[str, Any]] = []
    ipwhois_items: list[dict[str, Any]] = []
    harvester_hosts: list[str] = []

    ip_sources: dict[str, list[str]] = {}
    email_sources: dict[str, list[str]] = {}
    asn_sources: dict[str, list[str]] = {}

    def _add_provenance(bucket: dict[str, list[str]], key: str, source_name: str):
        if key not in bucket:
            bucket[key] = [source_name]
        elif source_name not in bucket[key]:
            bucket[key].append(source_name)

    for res in tool_results:
        tid = res.get("tool_id")
        tname = res.get("tool_name", tid)
        copy_res = dict(res)

        if tid == "whois":
            v_findings, w_emails, has_core = _filter_whois(res)
            if not has_core:
                excluded_count += len(res.get("findings", []))
                copy_res["findings"] = []
                updated_results.append(copy_res)
                continue
            copy_res["findings"] = v_findings
            for f in v_findings:
                if f["label"] == "Abuse / Contact Email":
                    continue
                whois_items.append(_make_item(f["label"], f["value"], [tname], f.get("url")))
            for em in w_emails:
                _add_provenance(email_sources, em, tname)
            updated_results.append(copy_res)

        elif tid == "ipwhois":
            v_findings, i_ips, i_asns = _filter_ipwhois(res)
            copy_res["findings"] = v_findings
            for ip in i_ips:
                _add_provenance(ip_sources, ip, tname)
            for asn in i_asns:
                _add_provenance(asn_sources, asn, tname)
            for f in v_findings:
                if f["label"] in ("IP Address", "ASN"):
                    continue
                ipwhois_items.append(_make_item(f["label"], f["value"], [tname], f.get("url")))
            updated_results.append(copy_res)

        elif tid == "theharvester":
            v_findings, h_hosts, h_ips, h_emails, h_asns = _filter_theharvester(res, target_domain)
            copy_res["findings"] = v_findings
            harvester_hosts.extend(h_hosts)
            for ip in h_ips:
                _add_provenance(ip_sources, ip, tname)
            for em in h_emails:
                _add_provenance(email_sources, em, tname)
            for asn in h_asns:
                _add_provenance(asn_sources, asn, tname)
            updated_results.append(copy_res)

        else:
            updated_results.append(copy_res)

    # Emit WHOIS core items
    network_items.extend(whois_items)

    # Emit corroborated IP addresses
    if ip_sources:
        for ip, srcs in ip_sources.items():
            network_items.append(_make_item("IP Address", ip, srcs))

    # Emit corroborated ASNs
    if asn_sources:
        for asn, srcs in asn_sources.items():
            network_items.append(_make_item("ASN", asn, srcs))

    # Emit IPWhois metadata
    network_items.extend(ipwhois_items)

    # Emit corroborated public/contact emails
    if email_sources:
        for em, srcs in email_sources.items():
            network_items.append(_make_item("Public / Contact Email", em, srcs))

    # Emit deduplicated subdomains
    if harvester_hosts:
        unique_hosts = list(dict.fromkeys(harvester_hosts))
        network_items.append(
            _make_item(
                "Subdomains Discovered",
                ", ".join(unique_hosts[:25]) + (f" (+{len(unique_hosts) - 25} more)" if len(unique_hosts) > 25 else ""),
                ["theHarvester"],
            )
        )
        network_items.append(
            _make_item("Total Subdomains Count", str(len(unique_hosts)), ["theHarvester"])
        )

    return network_items, updated_results, excluded_count


def aggregate_results(
    plan: ClassificationPlan,
    direct_results: list[dict[str, Any]],
    pivot_results: Optional[list[dict[str, Any]]] = None,
    pivot_context: Optional[str] = None,
    duration_ms: int = 0,
    strict: bool = True,
) -> dict[str, Any]:
    """
    Aggregates direct and pivot tool results under Strict Verified Mode.
    Cross-correlates overlapping findings, suppresses unverified/conflicting matches,
    and builds both structured Bento UI sections and report-ready ToolResult dicts.
    """
    pivot_results = pivot_results or []
    excluded_uncertain = 0
    warnings: list[str] = []

    sections: dict[str, list[dict[str, Any]]] = {
        "network": [],
        "email_accounts": [],
        "social_profiles": [],
        "phone_intel": [],
    }

    verified_direct_tool_results: list[dict[str, Any]] = []
    verified_pivot_tool_results: list[dict[str, Any]] = []

    # --- 1. Network tools in direct stage (whois / ipwhois / theharvester) ---
    network_direct_raw = [r for r in direct_results if r.get("tool_id") in ("whois", "ipwhois", "theharvester")]
    other_direct_raw = [r for r in direct_results if r.get("tool_id") not in ("whois", "ipwhois", "theharvester")]

    if network_direct_raw:
        net_target = plan.normalized_input if plan.detected_type == UnifiedInputType.DOMAIN else ""
        net_items, net_updated, net_excl = _build_network_items(network_direct_raw, net_target)
        sections["network"].extend(net_items)
        verified_direct_tool_results.extend(net_updated)
        excluded_uncertain += net_excl

    # --- 2. Username / Social tools (cross-checking instagramprivsniffer & socialanalyzer) ---
    ig_raw = next((r for r in other_direct_raw if r.get("tool_id") == "instagramprivsniffer"), None)
    sa_raw = next((r for r in other_direct_raw if r.get("tool_id") == "socialanalyzer"), None)

    ig_info = _analyze_instagram(ig_raw) if ig_raw else None
    instagram_url_handled = False

    if ig_raw and ig_info:
        copy_ig = dict(ig_raw)
        if ig_info["verified_exists"]:
            instagram_url_handled = True
            ig_findings: list[dict[str, Any]] = []
            ig_sources = ["InstagramPrivSniffer"]

            # Check if Social Analyzer also verified Instagram to annotate corroboration
            if sa_raw:
                sa_profiles_pre, _ = _filter_socialanalyzer(sa_raw, strict=strict)
                if any("instagram.com" in p["url"].lower() for p in sa_profiles_pre):
                    ig_sources.append("Social Analyzer")

            if ig_info.get("profile_url"):
                sections["social_profiles"].append(
                    _make_item("Instagram Profile", ig_info["profile_url"], ig_sources, url=ig_info["profile_url"])
                )
                ig_findings.append({"label": "Instagram Profile", "value": ig_info["profile_url"], "url": ig_info["profile_url"], "confidence": "high"})

            if ig_info.get("account_type"):
                sections["social_profiles"].append(
                    _make_item("Instagram Visibility", ig_info["account_type"], ["InstagramPrivSniffer"])
                )
                ig_findings.append({"label": "Account Visibility", "value": ig_info["account_type"], "confidence": "high"})

            posts = ig_info.get("posts") or []
            sections["social_profiles"].append(
                _make_item(
                    "Instagram Posts Discovered",
                    str(len(posts)) if posts else "0 (No public or collaborated posts found)",
                    ["InstagramPrivSniffer"],
                )
            )
            ig_findings.append({
                "label": "Posts Discovered",
                "value": str(len(posts)) if posts else "0 (No public or collaborated posts found)",
                "confidence": "high",
            })

            for idx, post in enumerate(posts, 1):
                purl = post.get("url", "")
                if purl:
                    ptype = post.get("type", "Post")
                    sections["social_profiles"].append(
                        _make_item(f"Instagram {ptype} #{idx}", purl, ["InstagramPrivSniffer"], url=purl)
                    )
                    ig_findings.append({"label": f"{ptype} #{idx}", "value": purl, "url": purl, "confidence": "high"})

            copy_ig["findings"] = ig_findings
        else:
            copy_ig["findings"] = []
            if ig_info.get("confirmed_absent"):
                warnings.append(
                    f"Instagram profile '@{plan.normalized_input}' could not be verified ({ig_info.get('error') or 'Not found'})."
                )
        verified_direct_tool_results.append(copy_ig)

    if sa_raw:
        sa_profiles, sa_excl = _filter_socialanalyzer(sa_raw, strict=strict)
        excluded_uncertain += sa_excl
        copy_sa = dict(sa_raw)
        sa_findings: list[dict[str, Any]] = []

        filtered_profiles: list[dict[str, Any]] = []
        for prof in sa_profiles:
            is_ig = "instagram.com" in prof["url"].lower()
            if is_ig and ig_info:
                if ig_info["confirmed_absent"]:
                    # Cross-tool suppression: InstagramPrivSniffer confirmed profile does not exist
                    excluded_uncertain += 1
                    warnings.append(
                        "Suppressed conflicting Social Analyzer Instagram match because InstagramPrivSniffer could not verify the account."
                    )
                    continue
                if instagram_url_handled:
                    # Deduplicate: already combined into Instagram Profile row with multi-tool provenance
                    sa_findings.append({
                        "label": prof["label"],
                        "value": prof["url"],
                        "url": prof["url"],
                        "confidence": "high",
                    })
                    continue

            filtered_profiles.append(prof)
            sections["social_profiles"].append(
                _make_item(prof["label"], prof["url"], ["Social Analyzer"], url=prof["url"])
            )
            sa_findings.append({
                "label": prof["label"],
                "value": prof["url"],
                "url": prof["url"],
                "confidence": "high",
            })

        if sa_findings:
            sa_findings.insert(0, {
                "label": "Total Discovered Profiles",
                "value": str(len(sa_findings)),
                "confidence": "high",
            })
        copy_sa["findings"] = sa_findings
        verified_direct_tool_results.append(copy_sa)

    # --- 3. Email (Holehe) ---
    for res in other_direct_raw:
        tid = res.get("tool_id")
        if tid == "holehe":
            v_findings, total_checked, rate_limited = _filter_holehe(res)
            copy_res = dict(res)
            copy_res["findings"] = v_findings
            verified_direct_tool_results.append(copy_res)

            for f in v_findings:
                if f["label"] == "Total Registered Platforms":
                    continue
                sections["email_accounts"].append(
                    _make_item(f["label"], f["value"], ["Holehe"])
                )
            if total_checked:
                sections["email_accounts"].append(
                    _make_item("Platforms Checked", str(total_checked), ["Holehe"])
                )
            if rate_limited:
                sections["email_accounts"].append(
                    _make_item("Rate-Limited (Unconfirmed)", str(rate_limited), ["Holehe"])
                )
                warnings.append(
                    f"Holehe: {rate_limited} platform(s) returned rate-limit responses and were excluded from verified registrations."
                )

        elif tid == "phoneinfoga":
            v_findings, is_valid, phone_warn = _filter_phoneinfoga(res, strict=strict)
            copy_res = dict(res)
            copy_res["findings"] = v_findings
            verified_direct_tool_results.append(copy_res)

            if phone_warn:
                warnings.append(phone_warn)
                excluded_uncertain += len(res.get("findings", []))
            else:
                for f in v_findings:
                    sections["phone_intel"].append(
                        _make_item(f["label"], f["value"], ["Phone Recon"])
                    )

    # --- 4. Safe Pivots (strictly separated from direct findings) ---
    pivots: list[dict[str, Any]] = []
    if pivot_results:
        pivot_target = ""
        for pr in pivot_results:
            if pr.get("input"):
                pivot_target = str(pr["input"])
                break

        pivot_items, pivot_updated, pivot_excl = _build_network_items(pivot_results, pivot_target)
        excluded_uncertain += pivot_excl
        verified_pivot_tool_results.extend(pivot_updated)

        if pivot_items:
            if pivot_context:
                pivot_title = pivot_context
            elif plan.detected_type == UnifiedInputType.EMAIL:
                pivot_title = f"Derived from Email Domain: {pivot_target}"
            elif plan.detected_type == UnifiedInputType.IP:
                pivot_title = f"Derived from Reverse DNS: {pivot_target}"
            else:
                pivot_title = f"Derived Safe Pivot: {pivot_target}"

            pivots.append({
                "title": pivot_title,
                "target": pivot_target,
                "items": pivot_items,
            })

    # --- 5. Synthesize Combined Summary ToolResult for PDF/DOCX Reports ---
    direct_verified_count = sum(len(v) for v in sections.values())
    pivot_verified_count = sum(len(p["items"]) for p in pivots)
    verified_findings_count = direct_verified_count + pivot_verified_count

    summary_findings: list[dict[str, Any]] = [
        {"label": "Target Input", "value": plan.normalized_input, "confidence": "high"},
        {"label": "Detected Type", "value": plan.detected_type.value.upper(), "confidence": "high"},
        {"label": "Strict Verified Findings", "value": str(verified_findings_count), "confidence": "high"},
        {"label": "Filtered Uncertain / Unverified", "value": str(excluded_uncertain), "confidence": "high"},
    ]

    for sec_name, sec_items in sections.items():
        for item in sec_items:
            src_str = " + ".join(item["sources"])
            summary_findings.append({
                "label": f"{item['label']} [{src_str}]",
                "value": item["value"],
                "url": item.get("url"),
                "confidence": "high",
            })

    for pgroup in pivots:
        for item in pgroup["items"]:
            src_str = " + ".join(item["sources"])
            summary_findings.append({
                "label": f"[Pivot: {pgroup['target']}] {item['label']} [{src_str}]",
                "value": item["value"],
                "url": item.get("url"),
                "confidence": "high",
            })

    tools_run = [
        r.get("tool_name", r.get("tool_id", ""))
        for r in (direct_results + pivot_results)
        if r.get("tool_id")
    ]

    combined_tool_result = {
        "tool_id": "combined_verified",
        "tool_name": "Combined Verified Summary",
        "input": plan.normalized_input,
        "status": "success" if verified_findings_count > 0 or not warnings else "partial",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "duration_ms": duration_ms,
        "findings": summary_findings,
        "raw": "\n".join(
            [f"Target: {plan.normalized_input} ({plan.detected_type.value})"]
            + [f"Tools: {', '.join(tools_run)}"]
            + [f"Verified: {verified_findings_count}, Excluded Uncertain: {excluded_uncertain}"]
            + warnings
        ),
        "errors": [],
    }

    report_tool_results = [combined_tool_result] + [
        {
            "tool_id": r.get("tool_id", ""),
            "tool_name": r.get("tool_name", ""),
            "input": r.get("input", plan.normalized_input),
            "status": r.get("status", "success"),
            "started_at": r.get("started_at", datetime.now(timezone.utc).isoformat()),
            "duration_ms": r.get("duration_ms", 0),
            "findings": r.get("findings", []),
            "raw": r.get("raw", ""),
            "errors": r.get("errors", []),
        }
        for r in (verified_direct_tool_results + verified_pivot_tool_results)
    ]

    return {
        "summary": {
            "raw_input": plan.raw_input,
            "normalized_input": plan.normalized_input,
            "detected_type": plan.detected_type.value,
            "default_country": plan.default_country,
            "verified_findings_count": verified_findings_count,
            "excluded_uncertain_count": excluded_uncertain,
            "tools_run": tools_run,
            "duration_ms": duration_ms,
            "strict_mode": strict,
        },
        "sections": sections,
        "pivots": pivots,
        "warnings": warnings,
        "tool_results": report_tool_results,
    }
