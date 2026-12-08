"""
tests/test_pipeline.py — Unit + integration tests for MultiPhishGuard
Run with: pytest tests/ -v
"""
import pytest
from unittest.mock import patch, MagicMock

from core.schemas import EmailInput, Verdict
from core.preprocessor import Preprocessor
from core.scoring import ScoringEngine, AgentResult
from agents.url_agent import URLAgent
from agents.attachment_agent import AttachmentAgent
from agents.metadata_agent import MetadataAgent


# ── Sample Emails ──────────────────────────────────────

PHISHING_EMAIL = EmailInput(
    email_id="test-phish-001",
    subject="URGENT: Verify your PayPal account immediately",
    body="Your account has been suspended. Click here to verify: http://paypa1.secure-login.tk/verify",
    sender="security@paypa1-support.com",
    reply_to="noreply@gmail.com",
    headers={"spf": "fail", "dkim": "fail"},
    urls=["http://paypa1.secure-login.tk/verify?redirect=http://evil.com"],
    attachments=[{"filename": "invoice.pdf.exe", "content_type": "application/x-msdownload"}],
)

SAFE_EMAIL = EmailInput(
    email_id="test-safe-001",
    subject="Your order has shipped",
    body="Hi, your order #12345 has shipped. Expected delivery: Monday.",
    sender="orders@amazon.com",
    reply_to="orders@amazon.com",
    headers={"spf": "pass", "dkim": "pass"},
    urls=["https://amazon.com/track/12345"],
    attachments=[],
)

AMBIGUOUS_EMAIL = EmailInput(
    email_id="test-ambig-001",
    subject="Action required on your account",
    body="We noticed some activity on your account. Please review.",
    sender="info@company-support.net",
    reply_to="info@company-support.net",
    headers={"spf": "neutral"},
    urls=["https://company-support.net/review"],
    attachments=[],
)


# ── Preprocessor Tests ────────────────────────────────

class TestPreprocessor:
    def setup_method(self):
        self.prep = Preprocessor()

    def test_cleans_html(self):
        email = EmailInput(body="<b>Click here</b> to verify", sender="x@y.com")
        result = self.prep.process(email)
        assert "<b>" not in result.clean_text
        assert "Click here" in result.clean_text

    def test_extracts_urls_from_body(self):
        email = EmailInput(
            body="Go to https://evil.com/phish and http://another.tk",
            sender="x@y.com"
        )
        result = self.prep.process(email)
        assert any("evil.com" in u for u in result.urls)

    def test_detects_sender_reply_mismatch(self):
        email = EmailInput(body="test", sender="user@paypal.com", reply_to="harvest@evil.com")
        result = self.prep.process(email)
        assert result.metadata["sender_reply_mismatch"] is True

    def test_no_mismatch_same_domain(self):
        email = EmailInput(body="test", sender="a@company.com", reply_to="b@company.com")
        result = self.prep.process(email)
        assert result.metadata["sender_reply_mismatch"] is False


# ── URL Agent Tests ───────────────────────────────────

class TestURLAgent:
    def setup_method(self):
        self.agent = URLAgent()

    def _prep(self, urls):
        from core.schemas import PreprocessedEmail
        email = EmailInput(body="test", sender="x@y.com", urls=urls)
        prep = Preprocessor()
        p = prep.process(email)
        p.urls = urls
        return p

    def test_flags_ip_host(self):
        p = self._prep(["http://192.168.1.1/login"])
        result = self.agent.analyze(p)
        assert result.score > 0.5

    def test_flags_url_shortener(self):
        p = self._prep(["https://bit.ly/abc123"])
        result = self.agent.analyze(p)
        assert result.score >= 0.4

    def test_flags_brand_in_subdomain(self):
        p = self._prep(["http://paypal.phishing-site.com/secure"])
        result = self.agent.analyze(p)
        assert result.score > 0.5

    def test_safe_known_domain(self):
        p = self._prep(["https://amazon.com/orders"])
        result = self.agent.analyze(p)
        assert result.score < 0.5

    def test_no_urls(self):
        p = self._prep([])
        result = self.agent.analyze(p)
        assert result.verdict == Verdict.SAFE


# ── Attachment Agent Tests ────────────────────────────

class TestAttachmentAgent:
    def setup_method(self):
        self.agent = AttachmentAgent()

    def _prep(self, attachments):
        from core.schemas import PreprocessedEmail
        email = EmailInput(body="test", sender="x@y.com", attachments=attachments)
        prep = Preprocessor()
        p = prep.process(email)
        p.attachments = attachments
        return p

    def test_flags_exe(self):
        p = self._prep([{"filename": "setup.exe", "content_type": "application/x-msdownload"}])
        result = self.agent.analyze(p)
        assert result.score >= 0.7

    def test_flags_double_extension(self):
        p = self._prep([{"filename": "photo.jpg.exe", "content_type": "application/octet-stream"}])
        result = self.agent.analyze(p)
        assert result.score >= 0.7

    def test_safe_pdf(self):
        p = self._prep([{"filename": "report.pdf", "content_type": "application/pdf"}])
        result = self.agent.analyze(p)
        assert result.score < 0.5

    def test_no_attachments(self):
        p = self._prep([])
        result = self.agent.analyze(p)
        assert result.verdict == Verdict.SAFE


# ── Scoring Engine Tests ──────────────────────────────

class TestScoringEngine:
    def setup_method(self):
        self.engine = ScoringEngine()

    def _make_agents(self, text, url, meta, att):
        return [
            AgentResult(agent="text_agent", verdict=Verdict.PHISHING if text >= 0.7 else Verdict.SAFE, score=text, reason=""),
            AgentResult(agent="url_agent", verdict=Verdict.PHISHING if url >= 0.7 else Verdict.SAFE, score=url, reason=""),
            AgentResult(agent="metadata_agent", verdict=Verdict.PHISHING if meta >= 0.7 else Verdict.SAFE, score=meta, reason=""),
            AgentResult(agent="attachment_agent", verdict=Verdict.PHISHING if att >= 0.7 else Verdict.SAFE, score=att, reason=""),
        ]

    def test_high_score_no_llm(self):
        agents = self._make_agents(0.9, 0.9, 0.8, 0.8)
        result = self.engine.score(agents)
        assert result.final_score >= 0.7
        # No LLM needed if score >= threshold_phishing
        assert not result.llm_needed

    def test_low_score_no_llm(self):
        agents = self._make_agents(0.1, 0.1, 0.1, 0.1)
        result = self.engine.score(agents)
        assert result.final_score <= 0.35
        assert not result.llm_needed

    def test_uncertain_triggers_llm_condition1(self):
        agents = self._make_agents(0.5, 0.5, 0.5, 0.5)
        result = self.engine.score(agents)
        assert 0.35 < result.final_score < 0.70
        assert result.llm_needed

    def test_2v2_split_triggers_llm_condition2(self):
        # 2 phishing, 2 safe — regardless of score
        agents = [
            AgentResult(agent="text_agent", verdict=Verdict.PHISHING, score=0.8, reason=""),
            AgentResult(agent="url_agent", verdict=Verdict.PHISHING, score=0.75, reason=""),
            AgentResult(agent="metadata_agent", verdict=Verdict.SAFE, score=0.1, reason=""),
            AgentResult(agent="attachment_agent", verdict=Verdict.SAFE, score=0.05, reason=""),
        ]
        result = self.engine.score(agents)
        assert result.llm_needed
        assert "2v2" in (result.llm_trigger_reason or "")

    def test_weighted_formula(self):
        agents = self._make_agents(1.0, 0.0, 0.0, 0.0)
        result = self.engine.score(agents)
        assert abs(result.final_score - 0.4) < 0.001  # 0.4 * 1.0 + rest = 0.4


# ── Integration Test (mocked LLM) ────────────────────

class TestPipelineIntegration:
    @patch("core.llm_orchestrator.Anthropic")
    def test_phishing_email_detected(self, mock_anthropic):
        from core.pipeline import PhishingDetectionPipeline

        pipeline = PhishingDetectionPipeline()
        result = pipeline.run(PHISHING_EMAIL)
        # Should be phishing (high score from URL + attachment + metadata)
        assert result.verdict == Verdict.PHISHING
        assert result.confidence > 0.5

    @patch("core.llm_orchestrator.Anthropic")
    def test_safe_email_passes(self, mock_anthropic):
        from core.pipeline import PhishingDetectionPipeline

        pipeline = PhishingDetectionPipeline()
        result = pipeline.run(SAFE_EMAIL)
        assert result.verdict == Verdict.SAFE
