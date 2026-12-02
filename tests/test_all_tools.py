"""
End-to-end integration tests for OSINT Toolkit.
Verifies all integrated tools, SSE execution, input validation, and PDF/DOCX multi-language reports.
"""

import json
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_check():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["plugins_count"] >= 7


def test_tools_list():
    response = client.get("/api/tools")
    assert response.status_code == 200
    tools = {t["id"]: t for t in response.json()}
    expected_tools = [
        "ipwhois", "whois", "theharvester", "holehe",
        "phoneinfoga", "instagramprivsniffer", "exiftool", "socialanalyzer"
    ]
    for tool_id in expected_tools:
        assert tool_id in tools, f"Missing tool in /api/tools: {tool_id}"

    removed_tools = [
        "sherlock", "maigret", "userscanner", "cupidcr4wl", "dns", "ignorant"
    ]
    for tool_id in removed_tools:
        assert tool_id not in tools, f"Removed tool still present in /api/tools: {tool_id}"


def test_invalid_input_validation():
    # Invalid domain/ip
    response = client.get("/api/run/whois?input=invalid..domain!!")
    assert response.status_code == 400

    # Invalid phone
    response = client.get("/api/run/phoneinfoga?input=abc")
    assert response.status_code == 400

    # Invalid username for InstagramPrivSniffer
    response = client.get("/api/run/instagramprivsniffer?input=bad/user!")
    assert response.status_code == 400

    # Non-existent tool
    response = client.get("/api/run/nonexistent_tool?input=test")
    assert response.status_code == 404


def test_upload_endpoint():
    files = {"file": ("test.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00", "image/jpeg")}
    response = client.post("/api/upload", files=files)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "filepath" in data


def run_tool_sse(tool_id: str, input_val: str):
    with client.stream("GET", f"/api/run/{tool_id}?input={input_val}") as stream:
        assert stream.status_code == 200, f"SSE stream failed for {tool_id}: {stream.status_code}"
        complete_event = None
        for line in stream.iter_lines():
            if line.startswith("data: "):
                data_str = line[6:]
                event = json.loads(data_str)
                if event.get("type") == "complete":
                    complete_event = event["data"]
        assert complete_event is not None, f"No complete event received for {tool_id}"
        return complete_event


def test_ipwhois_execution():
    result = run_tool_sse("ipwhois", "8.8.8.8")
    assert result["status"] == "success"
    assert len(result["findings"]) > 0


def test_ipwhois_domain_resolution():
    result = run_tool_sse("ipwhois", "example.com")
    assert result["status"] == "success"
    assert len(result["findings"]) > 0


def test_whois_execution():
    result = run_tool_sse("whois", "example.com")
    assert result["status"] == "success"
    assert len(result["findings"]) > 0


def test_email_category_strict():
    """Ensure that only tools accepting email as input are placed in the email category."""
    response = client.get("/api/tools")
    assert response.status_code == 200
    tools = response.json()
    email_tools = [t for t in tools if "email" in t.get("categories", [])]
    # Only holehe accepts email
    for tool in email_tools:
        assert tool["input_type"] == "email", f"Tool {tool['id']} has email category but input_type is {tool['input_type']}"
    assert any(t["id"] == "holehe" for t in email_tools)
    assert not any(t["id"] == "theharvester" for t in email_tools)


def test_exiftool_execution_with_gps():
    result = run_tool_sse("exiftool", "uploads/sample_with_gps.jpg")
    assert result["status"] == "success"
    labels = {f["label"]: f["value"] for f in result["findings"]}
    assert "GPS Coordinates" in labels
    assert "GPS Map Location" in labels
    assert "18.922" in labels["GPS Coordinates"]
    assert "72.834" in labels["GPS Coordinates"]


def test_exiftool_execution_without_gps():
    result = run_tool_sse("exiftool", "uploads/1795529040_sem4marks.pdf.jpg")
    assert result["status"] == "success"
    labels = {f["label"]: f["value"] for f in result["findings"]}
    assert "Geolocation (GPS)" in labels
    assert "Not embedded" in labels["Geolocation (GPS)"]


def test_phoneinfoga_execution():
    result = run_tool_sse("phoneinfoga", "+14155552671")
    assert result["status"] == "success"
    assert len(result["findings"]) > 0


def test_instagramprivsniffer_adapter_parse():
    from app.core.plugin_loader import get_plugin

    plugin = get_plugin("instagramprivsniffer")
    assert plugin is not None
    assert plugin.manifest.category.value == "person"
    assert plugin.manifest.input_type.value == "username"

    cmd = plugin.build_command("@keyloggerluvr")
    assert cmd[0] == "python"
    assert cmd[1] == "-c"
    assert cmd[3] == "keyloggerluvr"

    sample_json = {
        "username": "keyloggerluvr",
        "profile_url": "https://www.instagram.com/keyloggerluvr/",
        "account_type": "Private profile",
        "posts": [
            {"type": "Image Post", "url": "https://www.instagram.com/keyloggerluvr/p/ABC123"},
            {"type": "Video / Reel", "url": "https://www.instagram.com/keyloggerluvr/reel/XYZ789"},
        ],
        "error": None,
    }
    findings = plugin.parse_output("[DATA_JSON] " + json.dumps(sample_json))
    labels = {f["label"]: f["value"] for f in findings}
    assert labels["Instagram Profile"] == "https://www.instagram.com/keyloggerluvr/"
    assert labels["Account Visibility"] == "Private profile"
    assert labels["Posts Discovered"] == "2"
    assert labels["Image Post #1"] == "https://www.instagram.com/keyloggerluvr/p/ABC123"
    assert labels["Video / Reel #2"] == "https://www.instagram.com/keyloggerluvr/reel/XYZ789"


def test_instagramprivsniffer_execution():
    result = run_tool_sse("instagramprivsniffer", "keyloggerluvr")
    assert result["status"] == "success"
    labels = {f["label"]: f["value"] for f in result["findings"]}
    assert labels["Instagram Profile"] == "https://www.instagram.com/keyloggerluvr/"
    assert labels["Account Visibility"] == "Private profile"
    assert int(labels["Posts Discovered"]) >= 1


def test_socialanalyzer_adapter_parse():
    from app.core.plugin_loader import get_plugin

    plugin = get_plugin("socialanalyzer")
    assert plugin is not None
    assert plugin.manifest.category.value == "person"
    assert plugin.manifest.input_type.value == "username"

    cmd = plugin.build_command("@torvalds")
    assert cmd[0] == "python"
    assert cmd[1] == "-c"
    assert cmd[3] == "torvalds"

    sample_json = {
        "username": "torvalds",
        "profiles": [
            {
                "site": "facebook.com",
                "url": "https://facebook.com/torvalds",
                "rate": "%100.0",
                "status": "good",
                "title": "Patrick Torvalds",
            }
        ],
    }
    findings = plugin.parse_output("[DATA_JSON] " + json.dumps(sample_json))
    labels = {f["label"]: f["value"] for f in findings}
    assert labels["Total Discovered Profiles"] == "1"
    assert labels["facebook.com (%100.0)"] == "https://facebook.com/torvalds"


def test_socialanalyzer_execution():
    result = run_tool_sse("socialanalyzer", "torvalds")
    assert result["status"] == "success"
    assert len(result["findings"]) > 0


def test_reports_multilingual():
    for lang in ["en", "hi", "mr"]:
        payload = {
            "title": f"Investigation Report ({lang})",
            "language": lang,
            "target_summary": "example.com / +14155552671",
            "results": [
                {
                    "tool_id": "whois",
                    "tool_name": "Domain WHOIS",
                    "input": "example.com",
                    "status": "success",
                    "findings": [{"label": "Domain Name", "value": "EXAMPLE.COM", "confidence": "high"}],
                    "raw": "WHOIS lookup successful",
                    "duration_ms": 120,
                },
                {
                    "tool_id": "phoneinfoga",
                    "tool_name": "Phone Recon",
                    "input": "+14155552671",
                    "status": "success",
                    "findings": [{"label": "Country", "value": "United States", "confidence": "high"}],
                    "raw": "Phone parsed",
                    "duration_ms": 50,
                },
            ],
        }

        # DOCX report
        docx_res = client.post("/api/report/docx", json=payload)
        assert docx_res.status_code == 200, f"DOCX failed for {lang}: {docx_res.text}"
        assert len(docx_res.content) > 1000

        # PDF report
        pdf_res = client.post("/api/report/pdf", json=payload)
        assert pdf_res.status_code == 200, f"PDF failed for {lang}: {pdf_res.text}"
        assert len(pdf_res.content) > 1000


def test_unified_classifier():
    from app.core.classifier import UnifiedInputType, classify_input

    # Free webmail email -> no domain pivot
    free_email = classify_input("User@Gmail.com")
    assert free_email.is_supported is True
    assert free_email.detected_type == UnifiedInputType.EMAIL
    assert free_email.normalized_input == "user@gmail.com"
    assert [t.tool_id for t in free_email.direct_tools] == ["holehe"]
    assert free_email.pivot_tools == []

    # Custom domain email -> safe domain pivot (whois, ipwhois, theharvester)
    custom_email = classify_input("admin@example.com")
    assert custom_email.is_supported is True
    assert custom_email.detected_type == UnifiedInputType.EMAIL
    assert [t.tool_id for t in custom_email.direct_tools] == ["holehe"]
    assert [t.tool_id for t in custom_email.pivot_tools] == ["whois", "ipwhois", "theharvester"]
    assert all(t.stage == "pivot" and t.target == "example.com" for t in custom_email.pivot_tools)

    # International phone
    intl_phone = classify_input("+14155552671")
    assert intl_phone.is_supported is True
    assert intl_phone.detected_type == UnifiedInputType.PHONE
    assert intl_phone.normalized_input == "+14155552671"
    assert [t.tool_id for t in intl_phone.direct_tools] == ["phoneinfoga"]

    # Local 10-digit Indian phone -> normalized to +91
    local_in_phone = classify_input("9876543210", default_country="IN")
    assert local_in_phone.is_supported is True
    assert local_in_phone.detected_type == UnifiedInputType.PHONE
    assert local_in_phone.normalized_input == "+919876543210"

    # Invalid 10-digit number -> falls back to username
    invalid_num = classify_input("1111111111", default_country="IN")
    assert invalid_num.is_supported is True
    assert invalid_num.detected_type == UnifiedInputType.USERNAME

    # IPv4 & IPv6
    ipv4 = classify_input("8.8.8.8")
    assert ipv4.detected_type == UnifiedInputType.IP
    assert [t.tool_id for t in ipv4.direct_tools] == ["ipwhois"]

    ipv6 = classify_input("2001:4860:4860::8888")
    assert ipv6.detected_type == UnifiedInputType.IP
    assert [t.tool_id for t in ipv6.direct_tools] == ["ipwhois"]

    # Domain vs dotted username
    dom = classify_input("github.com")
    assert dom.detected_type == UnifiedInputType.DOMAIN
    assert [t.tool_id for t in dom.direct_tools] == ["whois", "ipwhois", "theharvester"]
    assert any(alt["type"] == "username" for alt in dom.alternate_types)

    dotted_user = classify_input("john.doe")
    assert dotted_user.detected_type == UnifiedInputType.USERNAME
    assert any(alt["type"] == "domain" for alt in dotted_user.alternate_types)

    # @username
    at_user = classify_input("@torvalds")
    assert at_user.detected_type == UnifiedInputType.USERNAME
    assert at_user.normalized_input == "torvalds"
    assert [t.tool_id for t in at_user.direct_tools] == ["socialanalyzer", "instagramprivsniffer"]

    # Social profile URL
    soc_url = classify_input("https://github.com/torvalds")
    assert soc_url.detected_type == UnifiedInputType.PROFILE_URL
    assert soc_url.normalized_input == "torvalds"
    assert [t.tool_id for t in soc_url.direct_tools] == ["socialanalyzer", "instagramprivsniffer"]

    # File path rejected from unified search with ExifTool hint
    file_plan = classify_input("uploads/sample_with_gps.jpg")
    assert file_plan.is_supported is False
    assert file_plan.detected_type == UnifiedInputType.FILE_UNSUPPORTED
    assert "ExifTool" in (file_plan.error or "")


def test_unified_strict_aggregator():
    from app.core.aggregator import aggregate_results
    from app.core.classifier import classify_input

    # 1. Social Analyzer strict filtering + Instagram 404 cross-tool suppression
    user_plan = classify_input("ghostuser")
    sa_raw = {
        "username": "ghostuser",
        "profiles": [
            {"site": "github.com", "url": "https://github.com/ghostuser", "rate": "%100.0", "status": "good"},
            {"site": "reddit.com", "url": "https://reddit.com/user/ghostuser", "rate": "%60.0", "status": "maybe"},
            {"site": "tiktok.com", "url": "https://tiktok.com/@ghostuser", "rate": "%50.0", "status": "good"},
            {"site": "instagram.com", "url": "https://instagram.com/ghostuser", "rate": "%95.0", "status": "good"},
        ],
    }
    ig_raw = {
        "username": "ghostuser",
        "profile_url": "https://www.instagram.com/ghostuser/",
        "account_type": None,
        "posts": [],
        "error": "User not found (404)",
    }
    direct_mock = [
        {
            "tool_id": "socialanalyzer",
            "tool_name": "Social Analyzer",
            "input": "ghostuser",
            "status": "success",
            "findings": [],
            "raw": "[DATA_JSON] " + json.dumps(sa_raw),
        },
        {
            "tool_id": "instagramprivsniffer",
            "tool_name": "InstagramPrivSniffer",
            "input": "ghostuser",
            "status": "error",
            "findings": [{"label": "Status", "value": "User not found (404)", "confidence": "high"}],
            "raw": "[DATA_JSON] " + json.dumps(ig_raw),
            "errors": ["User not found (404)"],
        },
    ]
    agg_user = aggregate_results(user_plan, direct_mock, duration_ms=500, strict=True)
    social_urls = [item["value"] for item in agg_user["sections"]["social_profiles"]]
    assert social_urls == ["https://github.com/ghostuser"]
    assert agg_user["summary"]["excluded_uncertain_count"] >= 3
    assert agg_user["tool_results"][0]["tool_name"] == "Combined Verified Summary"

    # 2. Cross-tool deduplication (IPs, Emails, ASNs) + separated pivots
    email_plan = classify_input("alice@example.com")
    holehe_mock = {
        "tool_id": "holehe",
        "tool_name": "Holehe",
        "input": "alice@example.com",
        "status": "success",
        "findings": [{"label": "GitHub", "value": "Registered (github.com)", "confidence": "high"}],
        "raw": "[DATA_JSON] " + json.dumps({
            "email": "alice@example.com",
            "registered": [{"name": "github", "domain": "github.com"}],
            "total_checked": 120,
            "rate_limited_count": 3,
        }),
    }
    pivot_mock = [
        {
            "tool_id": "whois",
            "tool_name": "Domain WHOIS",
            "input": "example.com",
            "status": "success",
            "findings": [
                {"label": "Domain Name", "value": "EXAMPLE.COM", "confidence": "high"},
                {"label": "Registrar", "value": "RESERVED-Internet Assigned Numbers Authority", "confidence": "high"},
                {"label": "Abuse / Contact Email", "value": "abuse@example.com", "confidence": "high"},
            ],
            "raw": "",
        },
        {
            "tool_id": "ipwhois",
            "tool_name": "IPWhois (RDAP)",
            "input": "example.com",
            "status": "success",
            "findings": [
                {"label": "IP Address", "value": "93.184.216.34", "confidence": "high"},
                {"label": "ASN", "value": "AS15133", "confidence": "high"},
            ],
            "raw": "",
        },
        {
            "tool_id": "theharvester",
            "tool_name": "theHarvester",
            "input": "example.com",
            "status": "success",
            "findings": [],
            "raw": "[DATA_JSON] " + json.dumps({
                "hosts": ["www.example.com", "WWW.EXAMPLE.COM", "unrelated.org"],
                "ips": ["93.184.216.34", "not-an-ip"],
                "emails": ["abuse@example.com", "security@example.com", "bad-email"],
                "asns": ["15133"],
            }),
        },
    ]
    agg_email = aggregate_results(email_plan, [holehe_mock], pivot_results=pivot_mock, duration_ms=900, strict=True)
    assert agg_email["sections"]["network"] == []  # Email pivot must stay separated from direct sections
    assert len(agg_email["pivots"]) == 1
    pivot_items = agg_email["pivots"][0]["items"]

    ip_rows = [it for it in pivot_items if it["label"] == "IP Address"]
    assert len(ip_rows) == 1
    assert ip_rows[0]["value"] == "93.184.216.34"
    assert set(ip_rows[0]["sources"]) == {"IPWhois (RDAP)", "theHarvester"}

    asn_rows = [it for it in pivot_items if it["label"] == "ASN"]
    assert len(asn_rows) == 1
    assert asn_rows[0]["value"] == "AS15133"
    assert set(asn_rows[0]["sources"]) == {"IPWhois (RDAP)", "theHarvester"}

    email_rows = {it["value"]: it["sources"] for it in pivot_items if it["label"] == "Public / Contact Email"}
    assert set(email_rows.keys()) == {"abuse@example.com", "security@example.com"}
    assert set(email_rows["abuse@example.com"]) == {"Domain WHOIS", "theHarvester"}

    sub_rows = [it for it in pivot_items if it["label"] == "Subdomains Discovered"]
    assert len(sub_rows) == 1
    assert sub_rows[0]["value"] == "www.example.com"


def _run_unified_sse(target: str):
    with client.stream("GET", f"/api/unified/run?input={target}") as stream:
        assert stream.status_code == 200
        classified = None
        unified_complete = None
        tool_completes = []
        for line in stream.iter_lines():
            if line.startswith("data: "):
                ev = json.loads(line[6:])
                if ev.get("type") == "classified":
                    classified = ev["data"]
                elif ev.get("type") == "tool_complete":
                    tool_completes.append(ev["data"])
                elif ev.get("type") == "unified_complete":
                    unified_complete = ev["data"]
        assert classified is not None
        assert unified_complete is not None
        return classified, tool_completes, unified_complete


def test_unified_sse_endpoints():
    # Classify endpoint
    c_resp = client.get("/api/unified/classify?input=9876543210&default_country=IN")
    assert c_resp.status_code == 200
    c_data = c_resp.json()
    assert c_data["detected_type"] == "phone"
    assert c_data["normalized_input"] == "+919876543210"

    # Domain SSE
    c_dom, dom_tools, dom_res = _run_unified_sse("example.com")
    assert c_dom["detected_type"] == "domain"
    assert dom_res["summary"]["verified_findings_count"] > 0
    assert len(dom_res["sections"]["network"]) > 0
    assert not any(t["tool_id"] == "exiftool" for t in dom_tools)

    # IP SSE (with PTR pivot)
    c_ip, _, ip_res = _run_unified_sse("8.8.8.8")
    assert c_ip["detected_type"] == "ip"
    assert len(ip_res["sections"]["network"]) > 0

    # Phone SSE
    c_ph, _, ph_res = _run_unified_sse("%2B14155552671")
    assert c_ph["detected_type"] == "phone"
    assert len(ph_res["sections"]["phone_intel"]) > 0

    # Username SSE
    c_user, user_tools, user_res = _run_unified_sse("keyloggerluvr")
    assert c_user["detected_type"] == "username"
    assert any(t["tool_id"] == "instagramprivsniffer" for t in user_tools)
    assert len(user_res["sections"]["social_profiles"]) > 0


if __name__ == "__main__":
    print("Running tests...")
    test_health_check()
    print("✓ health_check passed")
    test_tools_list()
    print("✓ tools_list passed")
    test_invalid_input_validation()
    print("✓ invalid_input_validation passed")
    test_ipwhois_execution()
    print("✓ ipwhois_execution passed")
    test_ipwhois_domain_resolution()
    print("✓ ipwhois_domain_resolution passed")
    test_whois_execution()
    print("✓ whois_execution passed")
    test_phoneinfoga_execution()
    print("✓ phoneinfoga_execution passed")
    test_email_category_strict()
    print("✓ email_category_strict passed")
    test_exiftool_execution_with_gps()
    print("✓ exiftool_execution_with_gps passed")
    test_exiftool_execution_without_gps()
    print("✓ exiftool_execution_without_gps passed")
    test_reports_multilingual()
    print("✓ reports_multilingual passed")
    print("\nALL INTEGRATION TESTS PASSED SUCCESSFULLY!")
