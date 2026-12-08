"""
core/schemas.py — Pydantic models for pipeline data flow
"""
from pydantic import BaseModel, Field
from typing import Optional
from enum import Enum


class Verdict(str, Enum):
    PHISHING = "phishing"
    SAFE = "safe"
    UNCERTAIN = "uncertain"


# ── Input ──────────────────────────────────────────────
class EmailInput(BaseModel):
    email_id: Optional[str] = None
    subject: str = ""
    body: str
    sender: str = ""
    reply_to: str = ""
    headers: dict = Field(default_factory=dict)
    urls: list[str] = Field(default_factory=list)
    attachments: list[dict] = Field(default_factory=list)
    # attachment: {"filename": "invoice.exe", "content_type": "application/octet-stream"}


# ── Preprocessed ───────────────────────────────────────
class PreprocessedEmail(BaseModel):
    original: EmailInput
    clean_text: str
    urls: list[str]
    metadata: dict
    attachments: list[dict]
    embedding: Optional[list[float]] = None


# ── Agent outputs ──────────────────────────────────────
class AgentResult(BaseModel):
    agent: str
    verdict: Verdict
    score: float = Field(ge=0.0, le=1.0)
    reason: str
    details: dict = Field(default_factory=dict)


# ── Scoring ────────────────────────────────────────────
class ScoringResult(BaseModel):
    final_score: float
    text_score: float
    url_score: float
    metadata_score: float
    attachment_score: float
    agent_results: list[AgentResult]
    llm_needed: bool
    llm_trigger_reason: Optional[str] = None


# ── Final output ───────────────────────────────────────
class FinalOutput(BaseModel):
    email_id: Optional[str]
    verdict: Verdict
    confidence: float
    explanation: str
    from_cache: bool = False
    agent_breakdown: Optional[list[AgentResult]] = None
    scoring: Optional[ScoringResult] = None


# ── Memory entry ───────────────────────────────────────
class MemoryEntry(BaseModel):
    email_id: str
    embedding: list[float]
    final_output: FinalOutput
