"""
utils/seed_queue.py — Persistent seed email queue for adversarial learning.

Auto-fed by /detect — every phishing verdict pushes email here.
Dedup by content hash. Each seed used once only.
"""
import json, hashlib
from pathlib import Path
from datetime import datetime
from loguru import logger
from core.schemas import EmailInput, FinalOutput

QUEUE_FILE = Path("data/adversarial/seed_queue.json")


def _sanitize(obj):
    """Recursively convert any object to JSON-safe primitives."""
    if obj is None:
        return ""
    if isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, dict):
        return {str(k): _sanitize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize(i) for i in obj]
    # Pydantic model
    if hasattr(obj, "model_dump"):
        return _sanitize(obj.model_dump())
    if hasattr(obj, "dict"):
        return _sanitize(obj.dict())
    return str(obj)


def _email_to_dict(email: EmailInput) -> dict:
    """Safely serialize EmailInput — handles EML-parsed edge cases."""
    return {
        "subject":     str(email.subject or ""),
        "body":        str(email.body or ""),
        "sender":      str(email.sender or ""),
        "reply_to":    str(email.reply_to or ""),
        "urls":        [str(u) for u in (email.urls or [])],
        "headers":     _sanitize(email.headers or {}),
        "attachments": _sanitize(email.attachments or []),
    }


def _hash(email: EmailInput) -> str:
    raw = f"{email.subject}|{(email.body or '')[:300]}|{email.sender}".lower().strip()
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _load() -> list:
    if QUEUE_FILE.exists():
        try:
            return json.loads(QUEUE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return []
    return []


def _save(q: list):
    QUEUE_FILE.parent.mkdir(parents=True, exist_ok=True)
    QUEUE_FILE.write_text(json.dumps(q, indent=2, ensure_ascii=False), encoding="utf-8")


def push(email: EmailInput, result: FinalOutput) -> bool:
    """
    Queue email if verdict=phishing and not already seen.
    Returns True if added.
    """
    if str(result.verdict) != "phishing":
        return False

    q = _load()
    h = _hash(email)

    if h in {e["hash"] for e in q}:
        logger.debug(f"Seed queue: duplicate skipped ({(email.subject or '')[:40]})")
        return False

    try:
        entry = {
            "hash":                h,
            "queued_at":           datetime.now().isoformat(),
            "processed":           False,
            "email":               _email_to_dict(email),
            "original_verdict":    str(result.verdict),
            "original_confidence": float(result.confidence),
        }
        # Validate it's JSON-serializable before appending
        json.dumps(entry)
    except Exception as e:
        logger.error(f"Seed queue: serialization failed — {e}")
        return False

    q.append(entry)
    _save(q)
    logger.info(f"Seed queue: +1 '{(email.subject or '')[:50]}' — total: {len(q)}")
    return True


def pop_next() -> dict | None:
    """Oldest unprocessed entry. Does NOT mark as processed yet."""
    for e in _load():
        if not e.get("processed"):
            return e
    return None


def mark_processed(h: str):
    q = _load()
    for e in q:
        if e["hash"] == h:
            e["processed"]    = True
            e["processed_at"] = datetime.now().isoformat()
            break
    _save(q)


def get_status() -> dict:
    q         = _load()
    pending   = [e for e in q if not e.get("processed")]
    processed = [e for e in q if e.get("processed")]
    return {
        "total":     len(q),
        "pending":   len(pending),
        "processed": len(processed),
        "queue": [
            {
                "hash":      e["hash"],
                "subject":   (e["email"].get("subject") or "")[:60],
                "sender":    e["email"].get("sender",""),
                "queued_at": e["queued_at"],
                "processed": e.get("processed", False),
            }
            for e in q
        ],
    }
