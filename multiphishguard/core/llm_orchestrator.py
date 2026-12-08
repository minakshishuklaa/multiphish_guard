"""
core/llm_orchestrator.py — Multi-LLM: Groq, Gemini, Sarvam AI, Anthropic
Set LLM_PROVIDER=groq|gemini|sarvam|anthropic in .env
"""
import json
import httpx
from loguru import logger
from core.config import get_settings
from core.schemas import ScoringResult, PreprocessedEmail, FinalOutput, Verdict

SYSTEM_PROMPT = """You are an expert cybersecurity analyst specializing in phishing email detection.
Review agent signals, resolve conflicts, produce final verdict.
Respond ONLY with valid JSON:
{"verdict": "phishing" or "safe", "confidence": <float 0.0-1.0>, "explanation": "<2-3 sentences>"}
No preamble. No markdown. JSON only."""


class LLMOrchestrator:
    def __init__(self):
        self.settings = get_settings()
        self.provider = self.settings.llm_provider.lower()
        logger.info(f"LLM provider: {self.provider}")

    def analyze(self, email: PreprocessedEmail, scoring: ScoringResult) -> FinalOutput:
        logger.info(f"LLM triggered [{self.provider}]: {scoring.llm_trigger_reason}")
        prompt = self._build_prompt(email, scoring)
        try:
            dispatch = {
                "groq": self._call_groq,
                "gemini": self._call_gemini,
                "sarvam": self._call_sarvam,
                "anthropic": self._call_anthropic,
            }
            fn = dispatch.get(self.provider, self._call_groq)
            raw = fn(prompt)
            return self._parse_response(raw, email, scoring)
        except Exception as e:
            logger.error(f"LLM call failed ({self.provider}): {e}")
            return self._fallback(email, scoring)

    def _call_groq(self, prompt: str) -> str:
        model = self.settings.groq_model or "llama-3.3-70b-versatile"
        r = httpx.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {self.settings.groq_api_key}", "Content-Type": "application/json"},
            json={"model": model, "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}], "max_tokens": 512, "temperature": 0.1},
            timeout=30,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"].strip()

    def _call_gemini(self, prompt: str) -> str:
        model = self.settings.gemini_model or "gemini-1.5-flash"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.settings.gemini_api_key}"
        r = httpx.post(url, json={
            "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": 512, "temperature": 0.1},
        }, timeout=30)
        r.raise_for_status()
        return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()

    def _call_sarvam(self, prompt: str) -> str:
        model = self.settings.sarvam_model or "sarvam-m"
        r = httpx.post(
            "https://api.sarvam.ai/v1/chat/completions",
            headers={"api-subscription-key": self.settings.sarvam_api_key, "Content-Type": "application/json"},
            json={"model": model, "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}], "max_tokens": 512, "temperature": 0.1},
            timeout=30,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"].strip()

    def _call_anthropic(self, prompt: str) -> str:
        model = self.settings.anthropic_model or "claude-sonnet-4-20250514"
        r = httpx.post(
            "https://api.anthropic.com/v1/messages",
            headers={"x-api-key": self.settings.anthropic_api_key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"},
            json={"model": model, "max_tokens": 512, "system": SYSTEM_PROMPT, "messages": [{"role": "user", "content": prompt}]},
            timeout=30,
        )
        r.raise_for_status()
        return r.json()["content"][0]["text"].strip()

    def _build_prompt(self, email: PreprocessedEmail, scoring: ScoringResult) -> str:
        agents = "\n".join(f"  - {r.agent}: verdict={r.verdict}, score={r.score:.2f}, reason={r.reason}" for r in scoring.agent_results)
        return f"""PHISHING ANALYSIS
Subject: {email.original.subject or 'N/A'}
Sender: {email.original.sender or 'N/A'}
Text: {email.clean_text[:300]}
URLs: {', '.join(email.urls[:5]) or 'None'}
Attachments: {', '.join(a.get('filename','?') for a in email.attachments) or 'None'}
Agents:\n{agents}
Weighted Score: {scoring.final_score:.4f}
Trigger: {scoring.llm_trigger_reason}"""

    def _parse_response(self, raw: str, email: PreprocessedEmail, scoring: ScoringResult) -> FinalOutput:
        try:
            clean = raw.strip().lstrip("```json").lstrip("```").rstrip("```").strip()
            data = json.loads(clean)
            verdict = Verdict.PHISHING if data.get("verdict","").lower() == "phishing" else Verdict.SAFE
            return FinalOutput(
                email_id=email.original.email_id,
                verdict=verdict,
                confidence=round(float(data.get("confidence", scoring.final_score)), 4),
                explanation=data.get("explanation", "LLM analysis complete."),
                from_cache=False, agent_breakdown=scoring.agent_results, scoring=scoring,
            )
        except Exception as e:
            logger.warning(f"Parse error: {e}")
            return self._fallback(email, scoring)

    def _fallback(self, email: PreprocessedEmail, scoring: ScoringResult) -> FinalOutput:
        score = scoring.final_score
        return FinalOutput(
            email_id=email.original.email_id,
            verdict=Verdict.PHISHING if score >= 0.60 else Verdict.SAFE,
            confidence=round(score, 4),
            explanation=f"LLM unavailable. Rule-based fallback. Score: {score:.2f}",
            from_cache=False, agent_breakdown=scoring.agent_results, scoring=scoring,
        )
