"""
agents/metadata_agent.py — Email authenticity: SPF, DKIM, sender spoofing
"""
import re
import dns.resolver
from loguru import logger
from core.schemas import AgentResult, Verdict, PreprocessedEmail


class MetadataAgent:
    """Check email headers for authentication failures and spoofing signals."""

    def analyze(self, email: PreprocessedEmail) -> AgentResult:
        meta = email.metadata
        score = 0.0
        reasons = []

        # 1. SPF check
        spf = meta.get("spf", "")
        if "fail" in spf:
            score += 0.4
            reasons.append("SPF FAIL")
        elif "softfail" in spf or "neutral" in spf:
            score += 0.2
            reasons.append(f"SPF {spf.upper()}")
        elif "pass" in spf:
            score -= 0.1  # positive signal

        # 2. DKIM check
        dkim = meta.get("dkim", "")
        if "fail" in dkim:
            score += 0.4
            reasons.append("DKIM FAIL")
        elif not dkim or dkim in ("none", ""):
            score += 0.15
            reasons.append("DKIM absent")
        elif "pass" in dkim:
            score -= 0.1

        # 3. Sender vs reply-to mismatch
        if meta.get("sender_reply_mismatch"):
            score += 0.35
            reasons.append(
                f"Sender domain ({meta['sender_domain']}) != Reply-To domain ({meta['reply_to_domain']})"
            )

        # 4. Suspicious sender domain patterns
        sender_domain = meta.get("sender_domain", "")
        if self._is_suspicious_domain(sender_domain):
            score += 0.3
            reasons.append(f"Suspicious sender domain: {sender_domain}")

        # 5. No-reply / spoofed display name
        sender_raw = meta.get("sender", "")
        if self._has_display_name_spoof(sender_raw):
            score += 0.25
            reasons.append("Display name spoofs known brand")

        # 6. Missing/malformed headers
        headers = meta.get("headers", {})
        if not headers.get("message-id"):
            score += 0.1
            reasons.append("Missing Message-ID header")
        if not headers.get("date"):
            score += 0.05
            reasons.append("Missing Date header")

        # 7. Live DNS check (optional — may timeout in some environments)
        dns_score = self._dns_check(sender_domain)
        score += dns_score
        if dns_score > 0:
            reasons.append(f"DNS anomaly for {sender_domain}")

        final = max(0.0, min(score, 1.0))
        verdict = self._to_verdict(final)

        return AgentResult(
            agent="metadata_agent",
            verdict=verdict,
            score=round(final, 4),
            reason="; ".join(reasons) if reasons else "All authentication checks passed",
            details={
                "spf": spf,
                "dkim": dkim,
                "sender_domain": sender_domain,
                "mismatch": meta.get("sender_reply_mismatch", False),
            },
        )

    def _is_suspicious_domain(self, domain: str) -> bool:
        if not domain:
            return False
        suspicious_patterns = [
            r"\d{4,}",           # many numbers
            r"[a-z]{15,}",       # very long random string
            r"(secure|login|account|update|verify|support)\d*\.",
            r"\.(tk|ml|ga|cf|gq)$",
        ]
        return any(re.search(p, domain) for p in suspicious_patterns)

    def _has_display_name_spoof(self, sender: str) -> bool:
        """Check if display name contains brand names while domain differs."""
        brands = ["paypal", "amazon", "microsoft", "apple", "google",
                  "facebook", "netflix", "instagram", "bank", "wells fargo", "chase"]
        sender_lower = sender.lower()
        for brand in brands:
            if brand in sender_lower:
                # If brand in display name but domain doesn't match
                domain_match = re.search(r"@([\w.\-]+)", sender_lower)
                if domain_match:
                    domain = domain_match.group(1)
                    if brand not in domain:
                        return True
        return False

    def _dns_check(self, domain: str) -> float:
        """Quick DNS sanity check. Returns extra score if domain has no MX records."""
        if not domain:
            return 0.0
        try:
            dns.resolver.resolve(domain, "MX", lifetime=2.0)
            return 0.0  # has MX — looks legit
        except dns.resolver.NXDOMAIN:
            return 0.4  # domain doesn't exist
        except dns.resolver.NoAnswer:
            return 0.2  # no MX records
        except Exception:
            return 0.0  # timeout or other — don't penalize

    def _to_verdict(self, score: float) -> Verdict:
        if score >= 0.70:
            return Verdict.PHISHING
        if score <= 0.35:
            return Verdict.SAFE
        return Verdict.UNCERTAIN

# ── Patch MetadataAgent to use learned sender patterns ─────────────────────
from agents.learned_rules import get_learned_rules as _glr
_orig_analyze = MetadataAgent.analyze

def _patched_analyze(self, email):
    result = _orig_analyze(self, email)
    sender = email.metadata.get("sender","").lower()
    learned = _glr().get("sender_patterns", [])
    hits = [p for p in learned if p and p.lower() in sender]
    if hits:
        bump = min(result.score + 0.2, 1.0)
        result.score = round(bump, 4)
        result.reason += f"; learned-sender: {', '.join(hits[:3])}"
        from core.schemas import Verdict
        if result.score >= 0.70: result.verdict = Verdict.PHISHING
    return result

MetadataAgent.analyze = _patched_analyze
