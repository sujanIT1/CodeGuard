from enum import Enum
from pydantic import BaseModel


class Category(str, Enum):
    security = "security"
    programming_error = "programming_error"
    code_quality = "code_quality"
    refactor_suggestion = "refactor_suggestion"


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Confidence(str, Enum):
    confirmed = "confirmed"
    likely = "likely"
    needs_review = "needs_review"


class EvidenceStep(BaseModel):
    role: str  # "source", "propagation" or "sink"
    file: str
    line: int
    code: str


class Finding(BaseModel):
    id: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    file: str
    line_start: int
    line_end: int
    snippet: str
    detection_method: str  # "ruff", "ast_rule", "taint"
    message: str
    evidence: list[EvidenceStep] = []
