"""
agents/text_agent.py — BERT/DistilBERT + keyword rules + adversarially-learned keywords
"""
import re
from loguru import logger
from transformers import pipeline, Pipeline
from core.schemas import AgentResult, Verdict, PreprocessedEmail
from core.config import get_settings
from agents.learned_rules import get_learned_rules

URGENCY_PATTERNS = [
    r"\bact\s+now\b", r"\burgent\b", r"\bimmediately\b", r"\bverify\s+immediately\b",
    r"\baccount\s+(suspended|locked|disabled)\b", r"\bsuspicious\s+activity\b",
    r"\bwithin\s+\d+\s+hours?\b", r"\blast\s+chance\b", r"\bexpires?\s+(soon|today|in)\b",
]
MANIPULATION_PATTERNS = [
    r"\bconfirm\s+your\s+(identity|account|password|information)\b",
    r"\bclick\s+(here|below|the\s+link)\b",
    r"\bupdate\s+your\s+(billing|payment|account)\b",
    r"\byour\s+(account|password)\s+(will\s+be|has\s+been)\b",
    r"\bwon\b.*\bprize\b", r"\bcongratulations\b.*\bselected\b",
    r"\bsocial\s+security\b", r"\bbank\s+account\s+number\b",
    r"\bverify\s+your\s+(email|identity|account)\b",
]
CREDENTIAL_PATTERNS = [
    r"\bpassword\b", r"\bpin\b", r"\bsocial\s+security\s+number\b",
    r"\bcredit\s+card\s+number\b", r"\bcvv\b", r"\bssn\b",
]


class TextAgent:
    def __init__(self):
        self.settings = get_settings()
        self._clf: Pipeline | None = None

    def _load_model(self) -> Pipeline:
        if self._clf is None:
            logger.info("Loading DistilBERT classifier…")
            self._clf = pipeline("zero-shot-classification",
                model="typeform/distilbert-base-uncased-mnli", device=-1)
        return self._clf

    def analyze(self, email: PreprocessedEmail) -> AgentResult:
        text = email.clean_text[:512]
        keyword_score, keyword_reason = self._keyword_score(text)
        bert_score = self._bert_score(text)
        combined = round(0.4 * keyword_score + 0.6 * bert_score, 4)
        return AgentResult(
            agent="text_agent",
            verdict=self._verdict(combined),
            score=combined,
            reason=keyword_reason if keyword_score > 0.5 else f"BERT phishing probability: {bert_score:.2f}",
            details={"keyword_score": keyword_score, "bert_score": bert_score},
        )

    def _keyword_score(self, text: str) -> tuple[float, str]:
        t = text.lower()
        hits = []
        for pat in URGENCY_PATTERNS:
            if re.search(pat, t): hits.append(f"urgency:{pat}")
        for pat in MANIPULATION_PATTERNS:
            if re.search(pat, t): hits.append(f"manipulation:{pat}")
        for pat in CREDENTIAL_PATTERNS:
            if re.search(pat, t): hits.append(f"credential:{pat}")

        # ── ADVERSARIALLY LEARNED KEYWORDS ────────────────────────────────
        learned = get_learned_rules().get("keywords", [])
        learned_hits = []
        for kw in learned:
            if kw and re.search(r'\b' + re.escape(kw) + r'\b', t):
                learned_hits.append(f"learned:{kw}")
        hits.extend(learned_hits)
        if learned_hits:
            logger.debug(f"Text agent: {len(learned_hits)} learned keyword hits")
        # ──────────────────────────────────────────────────────────────────

        score = min(len(hits) * 0.18, 1.0)
        reason = "; ".join(hits[:5]) if hits else "No keyword triggers"
        return score, reason

    def _bert_score(self, text: str) -> float:
        try:
            result = self._load_model()(text,
                candidate_labels=["phishing email","legitimate email"],
                hypothesis_template="This is a {}.")
            return float(result["scores"][result["labels"].index("phishing email")])
        except Exception as e:
            logger.warning(f"BERT failed: {e}")
            return 0.5

    def _verdict(self, score: float) -> Verdict:
        if score >= 0.70: return Verdict.PHISHING
        if score <= 0.35: return Verdict.SAFE
        return Verdict.UNCERTAIN
