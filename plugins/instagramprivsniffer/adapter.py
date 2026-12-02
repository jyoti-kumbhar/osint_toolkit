"""
Adapter for InstagramPrivSniffer (obitouka/InstagramPrivSniffer).
Passively inspects Instagram profiles for private/public visibility and
extracts public or collaborated posts/reels returned by Instagram.
"""

import json
import re
from pathlib import Path
from typing import Any

REPO_DIR = str(
    Path(__file__).resolve().parent.parent.parent
    / "tools_repo"
    / "instagramprivsniffer"
)


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        clean_user = user_input.strip().lstrip("@")
        script = r"""
import json
import os
import re
import subprocess
import sys

target_user = sys.argv[1].strip().lstrip("@")
repo_dir = sys.argv[2]
main_py = os.path.join(repo_dir, "main.py")

print(f"[*] Starting InstagramPrivSniffer passive lookup for: '@{target_user}'")

if not os.path.exists(main_py):
    print(f"[!] InstagramPrivSniffer not found at: {main_py}", file=sys.stderr)
    sys.exit(1)

ansi_re = re.compile(r"\x1b\[[0-9;]*m")
cmd = [sys.executable, main_py, "-n", target_user, "--debug"]

env = os.environ.copy()
env["PYTHONIOENCODING"] = "utf-8"

proc = subprocess.Popen(
    cmd,
    cwd=repo_dir,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
    encoding="utf-8",
    errors="replace",
    env=env,
    bufsize=1,
)

account_type = None
posts = []
seen_urls = set()
error_msg = None

for raw_line in proc.stdout:
    line = ansi_re.sub("", raw_line).strip()
    if not line:
        continue

    # Extract tagged messages like: [15:00:07]  [TYPE]         Private profile
    tag_match = re.match(r"^(?:\[\d{2}:\d{2}:\d{2}\]\s*)?\[([A-Z0-9_:]+)\]\s*(.+)$", line)
    if tag_match:
        tag = tag_match.group(1).strip()
        msg = tag_match.group(2).strip()

        if tag == "INFO":
            print(f"[*] {msg}")
        elif tag == "TYPE":
            account_type = msg
            print(f"[+] Account Visibility: {msg}")
        elif tag in ("IMAGE", "VIDEO"):
            post_kind = "Video / Reel" if tag == "VIDEO" else "Image Post"
            if msg not in seen_urls:
                seen_urls.add(msg)
                posts.append({"type": post_kind, "url": msg})
                print(f"[+] {post_kind}: {msg}")
        elif tag == "POST":
            print(f"[*] {msg}")
        elif tag.startswith("ERROR") or tag.startswith("WARNING"):
            error_msg = msg
            print(f"[!] {tag}: {msg}", file=sys.stderr)
        elif tag == "DEBUG":
            print(f"[*] {msg}")
    elif ":" in line and not line.startswith("+---") and not set(line) <= set("01*|-= "):
        # Print diagnostic key: value lines when --debug triggers on errors
        if any(line.startswith(prefix) for prefix in (
            "HTTP status", "Final URL", "Page title", "Result"
        )):
            print(f"[*] {line}")

proc.wait()

payload = {
    "username": target_user,
    "profile_url": f"https://www.instagram.com/{target_user}/",
    "account_type": account_type,
    "posts": posts,
    "error": error_msg,
}

print(f"[*] InstagramPrivSniffer completed for '@{target_user}'. Discovered {len(posts)} post(s).")
print("[DATA_JSON] " + json.dumps(payload))

if error_msg and not account_type:
    sys.exit(1)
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

            if data:
                profile_url = data.get("profile_url")
                account_type = data.get("account_type")
                posts = data.get("posts", [])
                error_msg = data.get("error")

                if error_msg and not account_type:
                    findings.append({
                        "label": "Target Username",
                        "value": f"@{data.get('username', '')}",
                        "confidence": "high",
                    })
                    findings.append({
                        "label": "Status",
                        "value": error_msg,
                        "confidence": "high",
                    })
                    if profile_url:
                        findings.append({
                            "label": "Instagram Profile",
                            "value": profile_url,
                            "type": "url",
                            "confidence": "medium",
                        })
                    return findings

                if profile_url:
                    findings.append({
                        "label": "Instagram Profile",
                        "value": profile_url,
                        "type": "url",
                        "confidence": "high",
                    })

                if account_type:
                    findings.append({
                        "label": "Account Visibility",
                        "value": account_type,
                        "confidence": "high",
                    })

                findings.append({
                    "label": "Posts Discovered",
                    "value": str(len(posts)) if posts else "0 (No public or collaborated posts found)",
                    "confidence": "high",
                })

                for idx, item in enumerate(posts, 1):
                    url = item.get("url", "")
                    if url:
                        post_type = item.get("type", "Post")
                        findings.append({
                            "label": f"{post_type} #{idx}",
                            "value": url,
                            "type": "url",
                            "confidence": "high",
                        })
                return findings
        except Exception:
            pass

        # Fallback parsing for non-JSON output
        clean_raw = re.sub(r"\x1b\[[0-9;]*m", "", raw)
        for line in clean_raw.splitlines():
            m_type = re.search(r"\[TYPE\]\s+(.+)$", line)
            if m_type:
                findings.append({
                    "label": "Account Visibility",
                    "value": m_type.group(1).strip(),
                    "confidence": "high",
                })
            m_media = re.search(r"\[(IMAGE|VIDEO)\]\s+(https?://\S+)", line)
            if m_media:
                kind = "Video / Reel" if m_media.group(1) == "VIDEO" else "Image Post"
                findings.append({
                    "label": kind,
                    "value": m_media.group(2).strip(),
                    "type": "url",
                    "confidence": "high",
                })

        return findings
