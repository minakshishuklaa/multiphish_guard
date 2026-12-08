"""
api/app.py — FastAPI with UI serving + multi-LLM header support
"""
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from loguru import logger
from typing import Optional

from core.config import get_settings
from core.pipeline import PhishingDetectionPipeline
from core.schemas import EmailInput, FinalOutput
from api.models import BatchEmailRequest, BatchEmailResponse, HealthResponse

pipeline: PhishingDetectionPipeline | None = None
UI_PATH = Path(__file__).parent.parent / "ui" / "index.html"


@asynccontextmanager
async def lifespan(app: FastAPI):
    global pipeline
    logger.info("Initializing MultiPhishGuard pipeline...")
    pipeline = PhishingDetectionPipeline()
    logger.info("✓ Pipeline ready")
    yield
    logger.info("Shutting down...")


app = FastAPI(
    title="MultiPhishGuard",
    description="LLM-based Multi-Agent Phishing Email Detection System",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    """Serve the web UI."""
    if UI_PATH.exists():
        return HTMLResponse(UI_PATH.read_text(encoding="utf-8"))
    return HTMLResponse("<h2>UI not found. Run from project root.</h2>", status_code=404)


@app.get("/health", response_model=HealthResponse)
async def health():
    return HealthResponse(status="ok", pipeline_ready=pipeline is not None)


@app.post("/detect", response_model=FinalOutput)
async def detect(
    email: EmailInput,
    x_llm_provider: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    """Analyze a single email for phishing.
    Optionally pass X-LLM-Provider and X-API-Key headers to override LLM at runtime.
    """
    if pipeline is None:
        raise HTTPException(status_code=503, detail="Pipeline not ready")

    # Runtime LLM override from UI header
    if x_llm_provider and x_api_key:
        _patch_llm(pipeline, x_llm_provider.lower(), x_api_key)

    try:
        result = pipeline.run(email)
        # Auto-queue phishing emails as seeds for adversarial learning
        try:
            from utils.seed_queue import push as queue_push
            added = queue_push(email, result)
            if added:
                logger.info(f"✓ Seed queued: '{(email.subject or '')[:50]}' [{str(result.verdict)}]")
            else:
                logger.debug(f"Seed not queued: verdict={result.verdict} or duplicate")
        except Exception as qe:
            logger.warning(f"Queue push failed (non-fatal): {type(qe).__name__}: {qe}")
        return result
    except Exception as e:
        logger.error(f"Detection error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/detect/batch", response_model=BatchEmailResponse)
async def detect_batch(
    request: BatchEmailRequest,
    x_llm_provider: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    if pipeline is None:
        raise HTTPException(status_code=503, detail="Pipeline not ready")
    if len(request.emails) > 50:
        raise HTTPException(status_code=400, detail="Max 50 emails per batch")

    if x_llm_provider and x_api_key:
        _patch_llm(pipeline, x_llm_provider.lower(), x_api_key)

    results = []
    for email in request.emails:
        try:
            results.append(pipeline.run(email))
        except Exception as e:
            logger.error(f"Batch error: {e}")
            results.append(FinalOutput(
                email_id=email.email_id, verdict="uncertain",
                confidence=0.0, explanation=f"Error: {str(e)[:100]}"
            ))

    phishing_count = sum(1 for r in results if r.verdict == "phishing")
    return BatchEmailResponse(
        results=results, total=len(results),
        phishing_count=phishing_count, safe_count=len(results) - phishing_count,
    )


def _patch_llm(p: PhishingDetectionPipeline, provider: str, api_key: str):
    """Override LLM provider + key at runtime (from UI header)."""
    s = p.llm.settings
    s.__dict__["llm_provider"] = provider
    KEY_MAP = {
        "groq": "groq_api_key",
        "gemini": "gemini_api_key",
        "sarvam": "sarvam_api_key",
        "anthropic": "anthropic_api_key",
    }
    field = KEY_MAP.get(provider)
    if field:
        s.__dict__[field] = api_key
    p.llm.provider = provider
    logger.info(f"Runtime LLM override → {provider}")


# ── Adversarial Learning Endpoints ─────────────────────────────────────────
from pydantic import BaseModel as _BM

class CycleRequest(_BM):
    n_samples: int = 5

@app.post("/adversarial/run-cycle")
async def run_adversarial_cycle(req: CycleRequest):
    """
    Run one adversarial cycle using next seed from the auto-populated queue.
    Phishing emails detected via /detect are automatically queued as seeds.
    Each seed is used once — no repeats.
    """
    from utils.adversarial import AdversarialLearner
    from utils.seed_queue import get_status
    import asyncio, concurrent.futures

    # Return 400 with JSON if queue empty — never let ValueError reach FastAPI
    qs = get_status()
    if qs["pending"] == 0:
        raise HTTPException(
            status_code=400,
            detail=f"Seed queue is empty ({qs['processed']} already processed). "
                   "Analyze a phishing email on the detector page first."
        )

    def _run():
        learner = AdversarialLearner()
        return learner.run_cycle(n=req.n_samples)

    loop = asyncio.get_event_loop()
    try:
        with concurrent.futures.ThreadPoolExecutor() as pool:
            result = await loop.run_in_executor(pool, _run)
        if not result:
            raise HTTPException(status_code=500, detail="Cycle produced no result.")
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Adversarial cycle error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/adversarial/queue")
async def get_seed_queue():
    """Return current seed queue status — pending and processed seeds."""
    from utils.seed_queue import get_status
    return get_status()

@app.post("/adversarial/queue/add")
async def manually_add_to_queue(email: EmailInput):
    """
    Manually push an email to the seed queue.
    Use when auto-push from /detect is not working or for .eml uploads.
    """
    from utils.seed_queue import push as queue_push
    from core.schemas import FinalOutput, Verdict
    # Force phishing verdict so it gets queued regardless of detection result
    dummy_result = FinalOutput(
        email_id=None,
        verdict=Verdict.PHISHING,
        confidence=1.0,
        explanation="Manually added to adversarial seed queue."
    )
    added = queue_push(email, dummy_result)
    from utils.seed_queue import get_status
    qs = get_status()
    return {"added": added, "queue": qs}

@app.post("/adversarial/queue/force-add")
async def force_add_to_queue(email: EmailInput):
    """
    Force-add any email to seed queue regardless of detection verdict.
    Used by detector page after .eml analysis — bypasses verdict check.
    """
    from utils.seed_queue import _hash, _load, _save, get_status
    from datetime import datetime
    import json

    q = _load()
    h = _hash(email)
    if h in {e["hash"] for e in q}:
        qs = get_status()
        return {"added": False, "reason": "duplicate", "queue": qs}

    # Sanitize inline — same logic as seed_queue._sanitize
    def _s(obj):
        if obj is None: return ""
        if isinstance(obj, (str,int,float,bool)): return obj
        if isinstance(obj, dict): return {str(k):_s(v) for k,v in obj.items()}
        if isinstance(obj,(list,tuple)): return [_s(i) for i in obj]
        if hasattr(obj,"model_dump"): return _s(obj.model_dump())
        return str(obj)

    entry = {
        "hash": h,
        "queued_at": datetime.now().isoformat(),
        "processed": False,
        "email": {
            "subject":     str(email.subject or ""),
            "body":        str(email.body or ""),
            "sender":      str(email.sender or ""),
            "reply_to":    str(email.reply_to or ""),
            "urls":        [str(u) for u in (email.urls or [])],
            "headers":     _s(email.headers or {}),
            "attachments": _s(email.attachments or []),
        },
        "original_verdict":    "force_added",
        "original_confidence": 1.0,
    }
    try:
        json.dumps(entry)  # validate
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Serialization error: {e}")

    q.append(entry)
    _save(q)
    logger.info(f"Force-queued seed: '{(email.subject or '')[:50]}'")
    qs = get_status()
    return {"added": True, "queue": qs}

@app.delete("/adversarial/queue/clear")
async def clear_seed_queue():
    """Clear all processed entries from queue (keeps pending)."""
    from utils.seed_queue import _load, _save, get_status
    q = _load()
    q_clean = [e for e in q if not e.get("processed")]
    _save(q_clean)
    return {"removed": len(q) - len(q_clean), "remaining": len(q_clean)}

@app.get("/adversarial/dashboard")
async def adversarial_dashboard():
    """Return full adversarial learning history + rules for the dashboard."""
    from utils.adversarial import AdversarialLearner
    learner = AdversarialLearner()
    return learner.get_dashboard_data()

@app.get("/adversarial/rules")
async def get_learned_rules():
    """Return currently learned detection rules."""
    from utils.adversarial import AdversarialLearner
    learner = AdversarialLearner()
    return learner.rules

ADV_UI_PATH = Path(__file__).parent.parent / "ui" / "adversarial.html"

@app.get("/adversarial", response_class=HTMLResponse)
async def serve_adversarial_ui():
    """Serve the adversarial learning dashboard."""
    if ADV_UI_PATH.exists():
        return HTMLResponse(ADV_UI_PATH.read_text(encoding="utf-8"))
    return HTMLResponse("<h2>Adversarial UI not found.</h2>", status_code=404)
