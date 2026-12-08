"""
core/preprocessor.py — Clean + structure raw email input
"""
import re
import html
from loguru import logger
from core.schemas import EmailInput, PreprocessedEmail


# Common phishing URL patterns
URL_REGEX = re.compile(
    r"https?://[^\s\"'<>]+|www\.[^\s\"'<>]+",
    re.IGNORECASE,
)

HTML_TAG_REGEX = re.compile(r"<[^>]+>")
WHITESPACE_REGEX = re.compile(r"\s+")


class Preprocessor:
    """Extract, clean, structure email components."""

    def process(self, email: EmailInput) -> PreprocessedEmail:
        logger.debug(f"Preprocessing email: {email.email_id or 'unknown'}")

        clean_text = self._clean_text(email.subject + " " + email.body)
        urls = self._extract_urls(email.body, email.urls)
        metadata = self._extract_metadata(email)
        attachments = self._normalize_attachments(email.attachments)

        return PreprocessedEmail(
            original=email,
            clean_text=clean_text,
            urls=urls,
            metadata=metadata,
            attachments=attachments,
        )

    def _clean_text(self, text: str) -> str:
        text = html.unescape(text)
        text = HTML_TAG_REGEX.sub(" ", text)
        text = WHITESPACE_REGEX.sub(" ", text).strip()
        return text

    def _extract_urls(self, body: str, existing_urls: list[str]) -> list[str]:
        found = URL_REGEX.findall(body)
        all_urls = list(set(existing_urls + found))
        return all_urls

    def _extract_metadata(self, email: EmailInput) -> dict:
        sender_domain = self._extract_domain(email.sender)
        reply_domain = self._extract_domain(email.reply_to) if email.reply_to else None

        return {
            "sender": email.sender,
            "sender_domain": sender_domain,
            "reply_to": email.reply_to,
            "reply_to_domain": reply_domain,
            "sender_reply_mismatch": (
                reply_domain is not None and sender_domain != reply_domain
            ),
            "headers": email.headers,
            "spf": email.headers.get("spf", "").lower(),
            "dkim": email.headers.get("dkim", "").lower(),
        }

    def _extract_domain(self, email_or_domain: str) -> str:
        match = re.search(r"@([\w.\-]+)", email_or_domain)
        if match:
            return match.group(1).lower()
        return email_or_domain.lower().strip()

    def _normalize_attachments(self, attachments: list[dict]) -> list[dict]:
        normalized = []
        for att in attachments:
            normalized.append(
                {
                    "filename": att.get("filename", "unknown"),
                    "content_type": att.get("content_type", "application/octet-stream"),
                    "size": att.get("size", 0),
                }
            )
        return normalized
