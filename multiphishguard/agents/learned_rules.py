"""
agents/learned_rules.py — Load adversarially-learned rules into agents at runtime.
Agents call get_learned_rules() to get patterns discovered by blue team learning.
"""
import json
from pathlib import Path
from loguru import logger

RULES_FILE = Path("data/adversarial/learned_rules.json")

_cached_rules: dict | None = None
_cache_mtime: float = 0.0


def get_learned_rules() -> dict:
    """Load rules from disk (cached, reloads if file changed)."""
    global _cached_rules, _cache_mtime

    if not RULES_FILE.exists():
        return {"keywords": [], "url_patterns": [], "sender_patterns": [],
                "weight_adjustments": {}, "total_rules_learned": 0}

    mtime = RULES_FILE.stat().st_mtime
    if _cached_rules is None or mtime != _cache_mtime:
        try:
            _cached_rules = json.loads(RULES_FILE.read_text())
            _cache_mtime = mtime
            n = _cached_rules.get("total_rules_learned", 0)
            if n > 0:
                logger.info(f"📚 Loaded {n} adversarially-learned rules")
        except Exception as e:
            logger.warning(f"Could not load learned rules: {e}")
            _cached_rules = {"keywords":[],"url_patterns":[],"sender_patterns":[],"weight_adjustments":{},"total_rules_learned":0}

    return _cached_rules
