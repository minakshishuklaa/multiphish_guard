"""
utils/adversarial.py — Context-aware adversarial variant modifier (MultiPhishGuard)

Architecture change (per paper):
  OLD: Red team GENERATES emails from LLM knowledge (blind)
  NEW: Red team MODIFIES a real input email → evasive variant

Pipeline:
  Input email → red_team(email) → N variants → blue_team(variants) → learn from misses
  Each variant preserves original intent + structure but applies adversarial transforms.
  Transforms are chosen from what the blue team found hardest to detect previously.
"""
import json, random, httpx
from pathlib import Path
from datetime import datetime
from loguru import logger
from core.config import get_settings
from core.schemas import EmailInput


# ─────────────────────────────────────────────────────────────────────────────
# LLM CALL (multi-provider, shared)
# ─────────────────────────────────────────────────────────────────────────────

def _llm_call(prompt: str, system: str = "", temperature: float = 0.7) -> str:
    s = get_settings()
    p = s.llm_provider.lower()

    msgs_oa = ([{"role": "system", "content": system}] if system else []) + \
              [{"role": "user", "content": prompt}]

    if p == "groq":
        r = httpx.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {s.groq_api_key}", "Content-Type": "application/json"},
            json={"model": s.groq_model or "llama-3.3-70b-versatile",
                  "messages": msgs_oa, "max_tokens": 700, "temperature": temperature},
            timeout=60,
        )
    elif p == "gemini":
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{s.gemini_model or 'gemini-1.5-flash'}:generateContent?key={s.gemini_api_key}"
        r = httpx.post(url, json={
            "contents": [{"parts": [{"text": (system + "\n\n" + prompt) if system else prompt}]}],
            "generationConfig": {"maxOutputTokens": 700, "temperature": temperature},
        }, timeout=60)
    elif p == "sarvam":
        r = httpx.post(
            "https://api.sarvam.ai/v1/chat/completions",
            headers={"api-subscription-key": s.sarvam_api_key, "Content-Type": "application/json"},
            json={"model": s.sarvam_model or "sarvam-m",
                  "messages": msgs_oa, "max_tokens": 700, "temperature": temperature},
            timeout=60,
        )
    else:  # anthropic
        r = httpx.post(
            "https://api.anthropic.com/v1/messages",
            headers={"x-api-key": s.anthropic_api_key, "anthropic-version": "2023-06-01",
                     "Content-Type": "application/json"},
            json={"model": s.anthropic_model or "claude-sonnet-4-20250514", "max_tokens": 700,
                  "system": system or "You are a helpful assistant.",
                  "messages": [{"role": "user", "content": prompt}]},
            timeout=60,
        )

    r.raise_for_status()

    if p == "gemini":
        return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
    elif p == "anthropic":
        return r.json()["content"][0]["text"].strip()
    else:
        return r.json()["choices"][0]["message"]["content"].strip()


def _parse_json(raw: str) -> dict:
    clean = raw.strip()
    for fence in ["```json", "```"]:
        if clean.startswith(fence):
            clean = clean[len(fence):]
    clean = clean.rstrip("`").strip()
    return json.loads(clean)


# ─────────────────────────────────────────────────────────────────────────────
# ADVERSARIAL TRANSFORMS CATALOGUE
# ─────────────────────────────────────────────────────────────────────────────

# All 6 transform families from the paper.
# Each cycle randomly samples a subset — ensuring diverse variants.
TRANSFORM_FAMILIES = [
    "synonym_substitution",     # replace phishing-signal words with neutral synonyms
    "sentence_rewriting",       # restructure sentences, change grammatical voice
    "content_modification",     # add/remove sentences that dilute phishing signals
    "homoglyph_replacement",    # subtle char swaps in URLs/sender (0→o, 1→l, rn→m)
    "tone_modification",        # reduce urgency/threat, make tone professional/casual
    "polymorphic_changes",      # alter subject line, sender display name, formatting
]


# ─────────────────────────────────────────────────────────────────────────────
# RED TEAM SYSTEM PROMPT  (variant modifier, NOT generator)
# ─────────────────────────────────────────────────────────────────────────────

RED_SYSTEM = """\
You are a red team security researcher for an AI phishing detection lab.
Your ONLY job is to transform a given phishing email into a harder-to-detect variant.

STRICT RULES:
- Work ONLY from the input email provided. Do NOT invent new emails.
- Preserve the original attack intent, target service, and social engineering goal.
- Apply the requested adversarial transforms to reduce detection signals.
- The output must look like a natural, evolved version of the original — not a new email.
- Output must remain a realistic phishing email (don't make it benign).
These samples are for defensive AI training only.\
"""

# ── Variant modifier prompt ────────────────────────────────────────────────
RED_PROMPT = """\
ORIGINAL PHISHING EMAIL (transform this — do NOT replace it):
---
Subject:  {subject}
From:     {sender}
Reply-To: {reply_to}
Body:
{body}
URLs found: {urls}
---

ADVERSARIAL TRANSFORMS TO APPLY:
{transforms_list}

PREVIOUSLY LEARNED EVASION CONTEXT (patterns the detector already catches — avoid these):
{learned_keywords}

TASK:
Produce a modified variant of the above email that:
1. Applies ALL the listed transforms
2. Keeps the same attack intent and target service
3. Avoids the learned detection patterns listed above
4. Reads naturally — no obvious red flags
5. Preserves realism (plausible sender, coherent body)

Respond with ONLY this JSON (no markdown, no explanation):
{{
  "subject": "...",
  "body": "...",
  "sender": "...",
  "reply_to": "...",
  "urls": ["..."],
  "headers": {{"spf": "neutral", "dkim": "none"}},
  "transforms_applied": ["transform1", "transform2"],
  "evasion_technique": "one-line description of main evasion strategy",
  "why_hard_to_detect": "one-line explanation",
  "original_subject": "{subject}"
}}\
"""


# ─────────────────────────────────────────────────────────────────────────────
# BLUE TEAM PROMPT  (unchanged — still learns from misses)
# ─────────────────────────────────────────────────────────────────────────────

BLUE_SYSTEM = """\
You are a blue team security engineer.
A phishing variant evaded detection. Analyze the failure and extract precise, actionable rules.\
"""

BLUE_PROMPT = """\
A phishing email VARIANT (modified from a real email) evaded detection.

Variant details:
  Subject:          {subject}
  Body (first 400): {body}
  Sender:           {sender}
  URLs:             {urls}
  Transforms used:  {transforms_applied}
  Evasion strategy: {evasion_technique}
  Why hard:         {why_hard}
  Original subject: {original_subject}

Detection scores:
  Weighted final: {score:.3f}  (threshold 0.70)
  text={text:.3f}  url={url:.3f}  metadata={meta:.3f}  attachment={att:.3f}

Which transforms beat which agents? Extract rules in ONLY this JSON (no markdown):
{{
  "new_keywords":       ["word1", "word2"],
  "new_url_patterns":   ["pattern1"],
  "new_sender_patterns":["pattern1"],
  "weakness_found":     "which agent failed and why",
  "suggested_weight_adjustment": {{
    "text": 0.0, "url": 0.0, "metadata": 0.0, "attachment": 0.0
  }},
  "rule_explanation": "why these rules catch this transform family",
  "defeated_transforms": ["transform_name"]
}}\
"""


# ─────────────────────────────────────────────────────────────────────────────
# ADVERSARIAL LEARNER
# ─────────────────────────────────────────────────────────────────────────────

class AdversarialLearner:
    """
    Context-aware adversarial variant modifier.

    Cycle (requires a seed email):
      1. red_team(email, n)  → N variants of that email, each with different transforms
      2. blue_team(variants) → pipeline tests each, records hits/misses
      3. learn from misses   → extract rules, save to learned_rules.json
      4. log cycle stats     → dashboard shows progress + which transforms beat the system

    API:
      run_cycle(email_input, n=5)   — primary entry point
      red_team(email_input, n)       — generate N variants from one email
      blue_team(variants)            — test + learn
    """

    RULES_FILE   = Path("data/adversarial/learned_rules.json")
    HISTORY_FILE = Path("data/adversarial/cycle_history.json")
    SAMPLES_DIR  = Path("data/adversarial/samples")

    def __init__(self):
        self.settings = get_settings()
        self.SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
        self.rules   = self._load_rules()
        self.history = self._load_history()

    # ── Persistence ──────────────────────────────────────────────────────
    def _load_rules(self) -> dict:
        if self.RULES_FILE.exists():
            return json.loads(self.RULES_FILE.read_text(encoding="utf-8"))
        return {
            "keywords": [], "url_patterns": [], "sender_patterns": [],
            "weight_adjustments": {"text": 0.0, "url": 0.0, "metadata": 0.0, "attachment": 0.0},
            "defeated_transforms": {},   # transform_name → miss count
            "total_rules_learned": 0,
            "last_updated": None,
        }

    def _save_rules(self):
        self.RULES_FILE.write_text(json.dumps(self.rules, indent=2), encoding="utf-8")

    def _load_history(self) -> list:
        return json.loads(self.HISTORY_FILE.read_text(encoding="utf-8")) if self.HISTORY_FILE.exists() else []

    def _save_history(self):
        self.HISTORY_FILE.write_text(json.dumps(self.history, indent=2), encoding="utf-8")

    # ── Transform selection ───────────────────────────────────────────────
    def _pick_transforms(self, n_variants: int) -> list[list[str]]:
        """
        Each variant gets a different subset of transforms.
        Bias toward transforms that have evaded detection in previous cycles
        (they're harder — worth exploring more).
        """
        defeated = self.rules.get("defeated_transforms", {})
        # Weight: if a transform beat us before, use it more often
        weights = [1 + defeated.get(t, 0) * 0.5 for t in TRANSFORM_FAMILIES]
        total_w = sum(weights)
        probs = [w / total_w for w in weights]

        result = []
        for _ in range(n_variants):
            # Pick 2–4 transforms per variant, weighted
            k = random.randint(2, min(4, len(TRANSFORM_FAMILIES)))
            chosen = random.choices(TRANSFORM_FAMILIES, weights=probs, k=k * 3)
            # deduplicate preserving order
            seen, unique = set(), []
            for t in chosen:
                if t not in seen:
                    seen.add(t); unique.append(t)
                if len(unique) == k:
                    break
            result.append(unique)
        return result

    # ── RED TEAM: variant modifier ────────────────────────────────────────
    def red_team(self, email: EmailInput, n: int = 5) -> list[dict]:
        """
        Generate N adversarial variants of `email`.
        Each variant applies different transform combinations.
        Strictly based on the input — no new content invented.
        """
        logger.info(f"🔴 Red Team: generating {n} variants of '{email.subject[:50]}'…")

        # What the detector already catches — variants must avoid these
        learned_kw = ", ".join(self.rules["keywords"][-10:]) or "none yet"

        transform_sets = self._pick_transforms(n)
        variants = []

        for i, transforms in enumerate(transform_sets):
            transforms_list = "\n".join(f"  - {t}" for t in transforms)
            logger.info(f"  [{i+1}/{n}] transforms: {', '.join(transforms)}")

            # Truncate body to ~800 chars — enough context, avoids 413
            body_trunc = (email.body or "")[:800]
            if len(email.body or "") > 800:
                body_trunc += "\n[...truncated for processing...]"

            prompt = RED_PROMPT.format(
                subject         = (email.subject or "")[:120],
                sender          = (email.sender or "")[:80],
                reply_to        = (email.reply_to or "")[:80],
                body            = body_trunc,
                urls            = ", ".join(email.urls[:3]) or "none",
                transforms_list = transforms_list,
                learned_keywords= learned_kw,
            )

            try:
                try:
                    raw = _llm_call(prompt, system=RED_SYSTEM, temperature=0.75)
                except Exception as llm_err:
                    if "413" in str(llm_err) or "Payload Too Large" in str(llm_err):
                        # Retry with harder truncation
                        logger.warning(f"  413 on variant [{i+1}] — retrying with shorter body")
                        short_prompt = RED_PROMPT.format(
                            subject         = (email.subject or "")[:80],
                            sender          = (email.sender or "")[:60],
                            reply_to        = (email.reply_to or "")[:60],
                            body            = (email.body or "")[:300] + "\n[truncated]",
                            urls            = (email.urls[:1] and [email.urls[0][:80]]) or ["none"],
                            transforms_list = transforms_list,
                            learned_keywords= "avoid obvious phishing keywords",
                        )
                        raw = _llm_call(short_prompt, system=RED_SYSTEM, temperature=0.75)
                    else:
                        raise
                variant = _parse_json(raw)
                variant["_meta"] = {
                    "original_subject": email.subject,
                    "original_sender":  email.sender,
                    "transforms":       transforms,
                    "cycle":            len(self.history) + 1,
                    "variant_index":    i + 1,
                    "generated_at":     datetime.now().isoformat(),
                }
                variants.append(variant)
                logger.debug(f"    evasion: {variant.get('evasion_technique','')[:60]}")
            except Exception as e:
                logger.error(f"  Variant [{i+1}] failed: {e}")

        # Persist this batch
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = self.SAMPLES_DIR / f"cycle_{len(self.history)+1}_{ts}.json"
        path.write_text(json.dumps(variants, indent=2), encoding="utf-8")
        logger.info(f"  ✓ Saved {len(variants)} variants → {path.name}")
        return variants

    # ── BLUE TEAM: test + learn ───────────────────────────────────────────
    def blue_team(self, variants: list[dict]) -> dict:
        """
        Run variants through pipeline.
        Analyze misses. Extract rules. Save.
        """
        from core.pipeline import PhishingDetectionPipeline

        logger.info(f"🔵 Blue Team: testing {len(variants)} variants…")
        pipeline     = PhishingDetectionPipeline()
        hits, misses = [], []

        for i, v in enumerate(variants):
            email = EmailInput(
                subject     = v.get("subject", ""),
                body        = v.get("body", ""),
                sender      = v.get("sender", ""),
                reply_to    = v.get("reply_to", ""),
                urls        = v.get("urls", []),
                headers     = v.get("headers", {}),
                attachments = v.get("attachments", []),
            )
            try:
                result = pipeline.run(email)
                sc     = result.scoring
                entry  = {
                    "sample": v,
                    "verdict":      str(result.verdict),
                    "confidence":   result.confidence,
                    "score":        sc.final_score    if sc else 0,
                    "agent_scores": {
                        "text": sc.text_score        if sc else 0,
                        "url":  sc.url_score         if sc else 0,
                        "meta": sc.metadata_score    if sc else 0,
                        "att":  sc.attachment_score  if sc else 0,
                    },
                }
                if str(result.verdict) == "phishing":
                    hits.append(entry)
                    logger.info(f"  [{i+1}] ✅ DETECTED  conf={result.confidence:.2f}")
                else:
                    misses.append(entry)
                    logger.warning(
                        f"  [{i+1}] ❌ MISSED  score={entry['score']:.2f} "
                        f"transforms={v.get('_meta',{}).get('transforms',[])}'"
                    )
            except Exception as e:
                logger.error(f"  Pipeline error on variant [{i+1}]: {e}")

        # Learn from every miss
        new_rules = 0
        for miss in misses:
            rules = self._extract_rules(miss)
            if rules:
                new_rules += self._apply_rules(rules, miss)

        if new_rules:
            self.rules["last_updated"] = datetime.now().isoformat()
            self._save_rules()
            logger.info(f"  📚 +{new_rules} rules → {self.RULES_FILE}")

        rate = len(hits) / max(len(variants), 1)
        summary = {
            "cycle":          len(self.history) + 1,
            "timestamp":      datetime.now().isoformat(),
            "llm_provider":   self.settings.llm_provider,
            "mode":           "variant_modifier",          # marks new behavior
            "total":          len(variants),
            "detected":       len(hits),
            "missed":         len(misses),
            "detection_rate": round(rate, 4),
            "new_rules":      new_rules,
            "total_rules":    self.rules["total_rules_learned"],
            "missed_details": [{
                "subject":            m["sample"].get("subject", ""),
                "original_subject":   m["sample"].get("original_subject", ""),
                "transforms":         m["sample"].get("_meta", {}).get("transforms", []),
                "evasion":            m["sample"].get("evasion_technique", ""),
                "why_hard":           m["sample"].get("why_hard_to_detect", ""),
                "score":              m["score"],
            } for m in misses],
            "hits": [{
                "subject":    h["sample"].get("subject", ""),
                "confidence": h["confidence"],
            } for h in hits],
        }

        self.history.append(summary)
        self._save_history()
        logger.info(f"  📊 {len(hits)}/{len(variants)} detected ({rate:.0%})")
        return summary

    # ── Rule extraction ───────────────────────────────────────────────────
    def _extract_rules(self, miss: dict) -> dict | None:
        v  = miss["sample"]
        sc = miss["agent_scores"]
        meta = v.get("_meta", {})
        try:
            raw = _llm_call(
                BLUE_PROMPT.format(
                    subject           = v.get("subject", ""),
                    body              = v.get("body", "")[:400],
                    sender            = v.get("sender", ""),
                    urls              = str(v.get("urls", [])),
                    transforms_applied= str(meta.get("transforms", v.get("transforms_applied", []))),
                    evasion_technique = v.get("evasion_technique", ""),
                    why_hard          = v.get("why_hard_to_detect", ""),
                    original_subject  = v.get("original_subject", meta.get("original_subject", "")),
                    score = miss["score"],
                    text  = sc["text"], url = sc["url"],
                    meta  = sc["meta"], att = sc["att"],
                ),
                system=BLUE_SYSTEM,
                temperature=0.2,  # deterministic for rule extraction
            )
            return _parse_json(raw)
        except Exception as e:
            logger.warning(f"  Rule extraction failed: {e}")
            return None

    def _apply_rules(self, rules: dict, miss: dict) -> int:
        added = 0
        for kw in rules.get("new_keywords", []):
            kw = kw.lower().strip()
            if kw and len(kw) > 2 and kw not in self.rules["keywords"]:
                self.rules["keywords"].append(kw); added += 1

        for pat in rules.get("new_url_patterns", []):
            pat = pat.lower().strip()
            if pat and pat not in self.rules["url_patterns"]:
                self.rules["url_patterns"].append(pat); added += 1

        for pat in rules.get("new_sender_patterns", []):
            pat = pat.lower().strip()
            if pat and pat not in self.rules["sender_patterns"]:
                self.rules["sender_patterns"].append(pat); added += 1

        # Weight nudges (small, capped)
        for agent in ["text", "url", "metadata", "attachment"]:
            nudge = float(rules.get("suggested_weight_adjustment", {}).get(agent, 0.0))
            if nudge:
                cur = self.rules["weight_adjustments"].get(agent, 0.0)
                self.rules["weight_adjustments"][agent] = round(
                    max(-0.05, min(0.05, cur + nudge * 0.1)), 4
                )

        # Track which transforms evaded detection (feedback to _pick_transforms)
        for t in rules.get("defeated_transforms", []):
            dt = self.rules.setdefault("defeated_transforms", {})
            dt[t] = dt.get(t, 0) + 1

        self.rules["total_rules_learned"] += added
        return added

    # ── Full cycle (primary entry point) ─────────────────────────────────
    def run_cycle(self, n: int = 5) -> dict:
        """
        Pull next unprocessed seed from queue → generate N variants → learn.
        Raises ValueError if queue is empty.
        System self-evolves: every phishing email analyzed → queued → cycled.
        """
        from utils.seed_queue import pop_next, mark_processed

        entry = pop_next()
        if not entry:
            raise ValueError(
                "Seed queue is empty. Analyze a phishing email first — "
                "it will be auto-queued for adversarial learning."
            )

        seed_data = entry["email"]
        email_input = EmailInput(
            subject     = seed_data.get("subject", ""),
            body        = seed_data.get("body", ""),
            sender      = seed_data.get("sender", ""),
            reply_to    = seed_data.get("reply_to", ""),
            urls        = seed_data.get("urls", []),
            headers     = seed_data.get("headers", {}),
            attachments = seed_data.get("attachments", []),
        )

        cycle_num = len(self.history) + 1
        logger.info(f"\n{'='*60}")
        logger.info(f"  🔄 CYCLE {cycle_num} | provider={self.settings.llm_provider.upper()} | variants={n}")
        logger.info(f"  📧 Seed from queue [{entry['hash']}]: '{email_input.subject[:55]}'")
        logger.info(f"{'='*60}")

        variants = self.red_team(email_input, n)
        if not variants:
            logger.error("Red team produced no variants — likely 413 on all attempts.")
            # Mark seed processed anyway so it doesn't block queue
            from utils.seed_queue import mark_processed
            mark_processed(entry["hash"])
            raise ValueError(
                f"Red team failed for seed '{email_input.subject[:50]}'. "
                "Email body may be too large. Try a different email or reduce body size."
            )

        report = self.blue_team(variants)

        # Mark seed as processed so it is never reused
        mark_processed(entry["hash"])
        report["seed_subject"] = email_input.subject
        report["seed_hash"]    = entry["hash"]

        logger.info(f"\n  📋 CYCLE {cycle_num} RESULT")
        logger.info(f"     Seed:        '{email_input.subject[:50]}'")
        logger.info(f"     Detected:    {report['detected']}/{report['total']}  ({report['detection_rate']:.0%})")
        logger.info(f"     New rules:   +{report['new_rules']}  (total: {report['total_rules']})")
        logger.info(f"{'='*60}\n")
        return report

    # ── Dashboard data ────────────────────────────────────────────────────
    def get_dashboard_data(self) -> dict:
        from utils.seed_queue import get_status
        return {
            "history":             self.history,
            "rules":               self.rules,
            "total_cycles":        len(self.history),
            "total_rules":         self.rules["total_rules_learned"],
            "latest_rate":         self.history[-1]["detection_rate"] if self.history else None,
            "trend":               [h["detection_rate"] for h in self.history],
            "mode":                "variant_modifier",
            "defeated_transforms": self.rules.get("defeated_transforms", {}),
            "seed_queue":          get_status(),
        }


# ─────────────────────────────────────────────────────────────────────────────
# CLI usage
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    # Quick test with a hardcoded seed email
    seed = EmailInput(
        subject  = "URGENT: Your PayPal account has been limited",
        body     = "Dear Customer, We noticed suspicious activity. Verify immediately: http://paypa1.tk/verify",
        sender   = "security@paypa1-support.com",
        reply_to = "noreply@paypa1-support.com",
        urls     = ["http://paypa1.tk/verify"],
        headers  = {"spf": "fail", "dkim": "fail"},
    )
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    AdversarialLearner().run_cycle(seed, n=n)
