"""
PDF report generation using Playwright (Edge/Chromium).
Guarantees native rendering for Marathi & Hindi conjunct characters.
"""

from pathlib import Path
from jinja2 import Template
from playwright.sync_api import sync_playwright
from app.core.schema import ReportRequest
from app.report.builder import build_report_context

TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "report.html"


def generate_pdf(request: ReportRequest) -> bytes:
    """Renders HTML template and converts it to PDF using Playwright."""
    context = build_report_context(request)

    with open(TEMPLATE_PATH, "r", encoding="utf-8") as f:
        tmpl = Template(f.read())
    html_content = tmpl.render(**context)

    with sync_playwright() as p:
        # Launch using system edge or fallback to chromium
        try:
            browser = p.chromium.launch(channel="msedge", headless=True)
        except Exception:
            browser = p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )

        page = browser.new_page()
        page.set_content(html_content, wait_until="networkidle")
        pdf_bytes = page.pdf(
            format="A4",
            print_background=True,
            margin={"top": "20mm", "bottom": "20mm", "left": "15mm", "right": "15mm"},
        )
        browser.close()

    return pdf_bytes
