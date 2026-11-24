"""
Plugin Adapter template.
Implement build_command and parse_output for your tool.
"""

from typing import Any


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        """Return the argv list to execute for user_input."""
        return ["python", "-m", "example_module", user_input]

    def parse_line(self, line: str) -> dict[str, Any] | None:
        """Optional: parse a live output line as it streams."""
        return None

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """
        Parse final raw stdout/stderr into list of finding dictionaries:
        [{ 'label': 'Key', 'value': 'Val', 'url': None, 'confidence': 'high' }]
        """
        findings = []
        # Example:
        # findings.append({"label": "Result", "value": raw.strip(), "confidence": "high"})
        return findings
