"""
core/scoring.py — Weighted scoring engine + dual-condition LLM trigger
"""
from loguru import logger
from core.schemas import AgentResult, ScoringResult, Verdict
from core.config import get_settings


class ScoringEngine:
    """Combine agent scores. Decide if LLM needed (Condition 1 or 2)."""

    def __init__(self):
        s = get_settings()
        self.w_text = s.weight_text
        self.w_url = s.weight_url
        self.w_meta = s.weight_metadata
        self.w_att = s.weight_attachment
        self.thresh_phishing = s.threshold_phishing
        self.thresh_safe = s.threshold_safe

    def score(self, agents: list[AgentResult]) -> ScoringResult:
        agent_map = {r.agent: r for r in agents}

        text_score = agent_map.get("text_agent", AgentResult(
            agent="text_agent", verdict=Verdict.SAFE, score=0.0, reason="N/A")).score
        url_score = agent_map.get("url_agent", AgentResult(
            agent="url_agent", verdict=Verdict.SAFE, score=0.0, reason="N/A")).score
        meta_score = agent_map.get("metadata_agent", AgentResult(
            agent="metadata_agent", verdict=Verdict.SAFE, score=0.0, reason="N/A")).score
        att_score = agent_map.get("attachment_agent", AgentResult(
            agent="attachment_agent", verdict=Verdict.SAFE, score=0.0, reason="N/A")).score

        final = (
            self.w_text * text_score
            + self.w_url * url_score
            + self.w_meta * meta_score
            + self.w_att * att_score
        )
        final = round(final, 4)

        # ── Condition 1: uncertain zone ────────────────
        cond1 = self.thresh_safe < final < self.thresh_phishing
        cond1_reason = f"Score {final:.2f} in uncertain zone ({self.thresh_safe}–{self.thresh_phishing})" if cond1 else None

        # ── Condition 2: 2v2 agent split ──────────────
        phishing_agents = [r for r in agents if r.verdict == Verdict.PHISHING]
        safe_agents = [r for r in agents if r.verdict == Verdict.SAFE]
        cond2 = len(phishing_agents) == 2 and len(safe_agents) == 2
        cond2_reason = "Agents split 2v2 (fundamental disagreement)" if cond2 else None

        llm_needed = cond1 or cond2
        trigger = "; ".join(filter(None, [cond1_reason, cond2_reason])) if llm_needed else None

        logger.debug(
            f"Score={final:.4f} | Cond1={cond1} | Cond2={cond2} | LLM={llm_needed}"
        )

        return ScoringResult(
            final_score=final,
            text_score=text_score,
            url_score=url_score,
            metadata_score=meta_score,
            attachment_score=att_score,
            agent_results=agents,
            llm_needed=llm_needed,
            llm_trigger_reason=trigger,
        )
