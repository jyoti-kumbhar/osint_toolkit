"""
Adapter for Social Analyzer (qeeqbox/social-analyzer).
Passively searches and rates social media profiles by username across top websites.
"""

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REPO_DIR = str(
    Path(__file__).resolve().parent.parent.parent
    / "tools_repo"
    / "social-analyzer"
)


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        clean_user = user_input.strip().lstrip("@")
        script = r"""
import json
import os
import subprocess
import sys
from urllib.parse import urlparse

target_user = sys.argv[1].strip().lstrip("@")
repo_dir = sys.argv[2]
app_py = os.path.join(repo_dir, "app.py")

print(f"[*] Starting Social Analyzer passive lookup for username: '{target_user}'")

if not os.path.exists(app_py):
    print(f"[!] Social Analyzer not found at: {app_py}", file=sys.stderr)
    sys.exit(1)

cmd = [
    sys.executable,
    app_py,
    "--username", target_user,
    "--top", "25",
    "--output", "json",
    "--filter", "good,maybe",
]

env = os.environ.copy()
env["PYTHONIOENCODING"] = "utf-8"

proc = subprocess.Popen(
    cmd,
    cwd=repo_dir,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    encoding="utf-8",
    errors="replace",
    env=env,
    bufsize=1,
)

detected = []
for raw_line in proc.stdout:
    line = raw_line.strip()
    if not line:
        continue
    if line.startswith("{") and '"detected"' in line:
        try:
            parsed = json.loads(line)
            detected = parsed.get("detected", []) or []
            continue
        except Exception:
            pass
    if line.startswith("[init]") or line.startswith("[!]"):
        print(line)

stderr_out = proc.stderr.read().strip()
if stderr_out:
    for err_line in stderr_out.splitlines():
        if err_line.strip():
            print(f"[!] {err_line.strip()}", file=sys.stderr)

proc.wait()

profiles = []
seen_links = set()
for item in detected:
    if not isinstance(item, dict):
        continue
    link = (item.get("link") or "").strip()
    if not link or link in seen_links:
        continue
    seen_links.add(link)
    host = urlparse(link).netloc.lower().removeprefix("www.") or "Profile"
    rate = str(item.get("rate") or "").strip()
    status = str(item.get("status") or "good").strip().lower()
    title = str(item.get("title") or "").strip()
    profiles.append({
        "site": host,
        "url": link,
        "rate": rate,
        "status": status,
        "title": title,
    })
    rate_suffix = f" ({rate})" if rate else ""
    print(f"[+] Found {host}: {link}{rate_suffix}")

payload = {
    "username": target_user,
    "profiles": profiles,
}
print(f"[*] Social Analyzer completed for '{target_user}'. Found {len(profiles)} profile(s).")
print("[DATA_JSON] " + json.dumps(payload))
"""
        return ["python", "-c", script, clean_user, REPO_DIR]

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        try:
            data = None
            for line in raw.splitlines():
                if line.startswith("[DATA_JSON] "):
                    data = json.loads(line[12:].strip())
                    break

            if data and data.get("profiles"):
                for item in data["profiles"]:
                    url = item.get("url", "")
                    if not url:
                        continue
                    site = item.get("site") or urlparse(url).netloc.removeprefix("www.") or "Profile"
                    rate = str(item.get("rate", "")).strip()
                    status = str(item.get("status", "good")).strip().lower()
                    label = f"{site} ({rate})" if rate else site
                    findings.append({
                        "label": label,
                        "value": url,
                        "url": url,
                        "rate": rate,
                        "status": status,
                        "confidence": "high" if status == "good" else "medium",
                    })
                if findings:
                    findings.insert(0, {
                        "label": "Total Discovered Profiles",
                        "value": str(len(findings)),
                        "confidence": "high",
                    })
                return findings
        except Exception:
            pass

        # Fallback regex parsing
        for line in raw.splitlines():
            match = re.search(r"^\[\+\]\s+Found\s+([^:]+):\s+(https?://\S+)", line.strip())
            if match:
                site = match.group(1).strip()
                url = match.group(2).strip()
                findings.append({
                    "label": site,
                    "value": url,
                    "url": url,
                    "confidence": "high",
                })

        if findings:
            findings.insert(0, {
                "label": "Total Discovered Profiles",
                "value": str(len(findings)),
                "confidence": "high",
            })
        elif "completed" in raw.lower():
            findings.append({
                "label": "Profiles Discovered",
                "value": "No public profiles detected across top checked websites.",
                "confidence": "high",
            })

        return findings
