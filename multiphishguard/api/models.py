"""
api/models.py — Extra request/response models for API endpoints
"""
from pydantic import BaseModel
from core.schemas import EmailInput, FinalOutput


class BatchEmailRequest(BaseModel):
    emails: list[EmailInput]


class BatchEmailResponse(BaseModel):
    results: list[FinalOutput]
    total: int
    phishing_count: int
    safe_count: int


class HealthResponse(BaseModel):
    status: str
    pipeline_ready: bool
