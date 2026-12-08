"""
agents/attachment_agent.py — Detect malicious attachments by type, name, content
"""
import re
from loguru import logger
from core.schemas import AgentResult, Verdict, PreprocessedEmail


# High-risk file extensions
HIGH_RISK_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".scr", ".pif", ".vbs",
    ".js", ".jse", ".wsf", ".wsh", ".ps1", ".msi", ".dll",
    ".hta", ".lnk", ".jar",
}

# Medium-risk (macros possible)
MEDIUM_RISK_EXTENSIONS = {
    ".doc", ".xls", ".ppt", ".docm", ".xlsm", ".pptm",
    ".zip", ".rar", ".7z", ".gz", ".tar", ".iso",
}

# Suspicious naming patterns
SUSPICIOUS_NAME_PATTERNS = [
    r"invoice", r"payment", r"receipt", r"statement", r"refund",
    r"urgent", r"important", r"verify", r"confirm", r"account",
    r"password", r"credential", r"update", r"secure", r"alert",
]

# Double extension trick: "photo.jpg.exe"
DOUBLE_EXT_PATTERN = re.compile(
    r"\.(jpg|png|gif|pdf|txt|docx?|xlsx?)\.(exe|bat|cmd|scr|vbs|js)$",
    re.IGNORECASE,
)

# MIME type mismatches
SUSPICIOUS_MIME = {
    "application/x-msdownload",
    "application/x-executable",
    "application/x-sh",
    "application/javascript",
    "application/x-bat",
}


class AttachmentAgent:
    """Analyze email attachments for malicious indicators."""

    def analyze(self, email: PreprocessedEmail) -> AgentResult:
        attachments = email.attachments

        if not attachments:
            return AgentResult(
                agent="attachment_agent",
                verdict=Verdict.SAFE,
                score=0.05,
                reason="No attachments present.",
            )

        att_scores = [self._score_attachment(a) for a in attachments]
        max_score = max(s for s, _ in att_scores)
        max_reason = next(r for s, r in att_scores if s == max_score)

        verdict = self._to_verdict(max_score)
        return AgentResult(
            agent="attachment_agent",
            verdict=verdict,
            score=round(max_score, 4),
            reason=max_reason,
            details={
                "attachment_count": len(attachments),
                "per_attachment": [
                    {"filename": a.get("filename", "?"), "score": round(s, 3), "reason": r}
                    for a, (s, r) in zip(attachments, att_scores)
                ],
            },
        )

    def _score_attachment(self, attachment: dict) -> tuple[float, str]:
        filename = attachment.get("filename", "").lower()
        content_type = attachment.get("content_type", "").lower()
        reasons = []
        score = 0.0

        # 1. Double extension
        if DOUBLE_EXT_PATTERN.search(filename):
            score += 0.8
            reasons.append(f"Double extension trick: {filename}")

        # 2. High-risk extension
        ext = "." + filename.rsplit(".", 1)[-1] if "." in filename else ""
        if ext in HIGH_RISK_EXTENSIONS:
            score += 0.7
            reasons.append(f"High-risk extension: {ext}")
        elif ext in MEDIUM_RISK_EXTENSIONS:
            score += 0.3
            reasons.append(f"Medium-risk extension: {ext}")

        # 3. Suspicious MIME type
        if content_type in SUSPICIOUS_MIME:
            score += 0.5
            reasons.append(f"Suspicious MIME type: {content_type}")

        # 4. Suspicious filename patterns
        for pat in SUSPICIOUS_NAME_PATTERNS:
            if re.search(pat, filename):
                score += 0.15
                reasons.append(f"Suspicious filename keyword: {pat}")
                break  # count once

        # 5. No extension (hidden)
        if "." not in filename and filename:
            score += 0.2
            reasons.append("Attachment has no file extension")

        # 6. Executable disguised as PDF
        if "pdf" in filename and content_type not in ("application/pdf",):
            score += 0.4
            reasons.append("PDF filename with non-PDF MIME type")

        final = min(score, 1.0)
        reason = "; ".join(reasons) if reasons else f"File looks benign: {filename}"
        return final, reason

    def _to_verdict(self, score: float) -> Verdict:
        if score >= 0.70:
            return Verdict.PHISHING
        if score <= 0.35:
            return Verdict.SAFE
        return Verdict.UNCERTAIN
