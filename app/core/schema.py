"""
Data schemas and contracts for OSINT Toolkit.
Pydantic v2 compliant.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field, model_validator


class InputType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    EMAIL = "email"
    PHONE = "phone"
    USERNAME = "username"
    GENERIC = "generic"


class Category(str, Enum):
    DOMAIN = "domain"
    PERSON = "person"
    EMAIL = "email"
    PHONE = "phone"
    METADATA = "metadata"


class ResultStatus(str, Enum):
    SUCCESS = "success"
    PARTIAL = "partial"
    ERROR = "error"
    TIMEOUT = "timeout"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Finding(BaseModel):
    label: str
    value: str
    url: Optional[str] = None
    confidence: Confidence = Confidence.HIGH


class ToolResult(BaseModel):
    tool_id: str
    tool_name: str
    input: str
    status: ResultStatus = ResultStatus.SUCCESS
    started_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_ms: int = 0
    findings: list[Finding] = Field(default_factory=list)
    raw: str = ""
    errors: list[str] = Field(default_factory=list)


class ManifestDescription(BaseModel):
    en: str
    hi: Optional[str] = None
    mr: Optional[str] = None


class ToolManifest(BaseModel):
    id: str
    name: str
    category: Category
    categories: list[Category] = Field(default_factory=list)
    input_type: InputType
    placeholder: str = ""
    logo: str = "default.svg"
    repo_url: str = ""
    license: str = "Open Source"
    passive: bool = True
    requires_api_key: bool = False
    requires_login: bool = False
    timeout_seconds: int = 60
    install_path: Optional[str] = None
    command: list[str] = Field(default_factory=list)
    description: ManifestDescription

    @model_validator(mode="after")
    def ensure_categories(self) -> "ToolManifest":
        if not self.categories and self.category:
            self.categories = [self.category]
        elif self.categories and self.category not in self.categories:
            self.categories.insert(0, self.category)
        return self


class ReportRequest(BaseModel):
    title: str = "OSINT Investigation Report"
    language: str = "en"  # "en" | "hi" | "mr"
    target_summary: Optional[str] = None
    results: list[ToolResult]
