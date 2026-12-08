"""
core/pipeline.py — Main detection pipeline: wires all modules together
"""
import uuid
from loguru import logger
from core.config import get_settings
from core.schemas import EmailInput, FinalOutput, Verdict
from core.preprocessor import Preprocessor
from core.memory import MemoryStore
from core.scoring import ScoringEngine
from core.llm_orchestrator import LLMOrchestrator
from agents.text_agent import TextAgent
from agents.url_agent import URLAgent
from agents.metadata_agent import MetadataAgent
from agents.attachment_agent import AttachmentAgent


class PhishingDetectionPipeline:
    """
    Full pipeline:
    Email → Preprocess → FAISS Cache → Agents → Score → [LLM?] → Output → Memory Update
    """

    def __init__(self):
        self.settings = get_settings()
        self.preprocessor = Preprocessor()
        self.memory = MemoryStore()
        self.scoring = ScoringEngine()
        self.llm = LLMOrchestrator()
        self.text_agent = TextAgent()
        self.url_agent = URLAgent()
        self.metadata_agent = MetadataAgent()
        self.attachment_agent = AttachmentAgent()

    def run(self, email: EmailInput) -> FinalOutput:
        # Assign ID if missing
        if not email.email_id:
            email.email_id = str(uuid.uuid4())

        logger.info(f"▶ Pipeline start | email_id={email.email_id}")

        # ── Step 1: Preprocess ─────────────────────────
        processed = self.preprocessor.process(email)
        logger.debug("✓ Preprocessing done")

        # ── Step 2: FAISS Memory Check ─────────────────
        cache_hit, cached_result = self.memory.check_cache(processed)
        if cache_hit and cached_result:
            logger.info("✓ Cache hit — returning stored result")
            return cached_result

        # ── Step 3: Multi-Agent Detection (parallel possible, sequential here) ──
        logger.debug("Running agents...")
        agent_results = [
            self.text_agent.analyze(processed),
            self.url_agent.analyze(processed),
            self.metadata_agent.analyze(processed),
            self.attachment_agent.analyze(processed),
        ]
        for r in agent_results:
            logger.debug(f"  {r.agent}: {r.verdict} ({r.score:.3f}) — {r.reason[:60]}")

        # ── Step 4: Weighted Scoring + Threshold Decision ──
        scoring_result = self.scoring.score(agent_results)

        # ── Step 5: Direct verdict (no LLM needed) ────
        if not scoring_result.llm_needed:
            final_score = scoring_result.final_score
            if final_score >= self.settings.threshold_phishing:
                verdict = Verdict.PHISHING
                explanation = self._top_reason(agent_results, "phishing")
            else:
                verdict = Verdict.SAFE
                explanation = "All signals within acceptable thresholds. Email appears legitimate."

            output = FinalOutput(
                email_id=email.email_id,
                verdict=verdict,
                confidence=round(final_score, 4),
                explanation=explanation,
                from_cache=False,
                agent_breakdown=agent_results,
                scoring=scoring_result,
            )
        else:
            # ── Step 6: LLM Orchestrator ───────────────
            logger.info(f"⚡ LLM triggered: {scoring_result.llm_trigger_reason}")
            output = self.llm.analyze(processed, scoring_result)

        # ── Step 7: Memory Update ──────────────────────
        self.memory.update(processed, output)
        logger.info(f"✓ Pipeline done | verdict={output.verdict} | confidence={output.confidence}")

        return output

    def _top_reason(self, agents, direction: str) -> str:
        """Build explanation from top phishing agents."""
        if direction == "phishing":
            top = sorted(agents, key=lambda r: r.score, reverse=True)
            parts = [f"{r.agent.replace('_agent','').title()} ({r.score:.2f}): {r.reason[:80]}"
                     for r in top[:2]]
            return "Phishing indicators: " + " | ".join(parts)
        return "No significant phishing indicators detected."
