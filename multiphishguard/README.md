# MultiPhishGuard v2

**LLM-based Multi-Agent Phishing Email Detection System**

---

## Architecture

```
Incoming Email
      │
      ▼
Preprocessing (clean text, extract URLs, metadata, attachments)
      │
      ▼
FAISS Memory Check ──── Cache HIT ──→ Output
      │ Cache MISS
      ▼
┌─────────────────────────────────────────────┐
│ Multi-Agent Detection (no LLM calls here)   │
│  Text Agent    → BERT + keyword rules       │
│  URL Agent     → heuristics + domain rep    │
│  Metadata Agent→ SPF/DKIM/sender checks     │
│  Attachment    → file type + naming rules   │
└─────────────────────────────────────────────┘
      │
      ▼
Weighted Scoring Engine
  Final = 0.4×text + 0.3×url + 0.2×meta + 0.1×attach
      │
      ├─ Score ≥ 0.70 → PHISHING (no LLM)
      ├─ Score ≤ 0.35 → SAFE (no LLM)
      ├─ 0.35 < score < 0.70 → LLM (Condition 1)
      └─ 2v2 agent split → LLM (Condition 2)
            │
            ▼
     LLM Orchestrator (Claude Sonnet)
     Only for ambiguous/conflicted cases
            │
            ▼
       Final Output
     verdict · confidence · explanation
            │
            ▼
      Memory Update (FAISS)
```

---

## Setup

### 1. Install

```bash
git clone <repo>
cd multiphishguard
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env — add ANTHROPIC_API_KEY
```

### 3. Run API

```bash
python main.py
# → http://localhost:8000
# → Docs: http://localhost:8000/docs
```

### 4. Docker

```bash
docker-compose up --build
```

---

## API Usage

### Single email detection

```bash
curl -X POST http://localhost:8000/detect \
  -H "Content-Type: application/json" \
  -d '{
    "subject": "Urgent: Verify your PayPal account",
    "body": "Your account has been suspended. Click here immediately.",
    "sender": "security@paypa1-support.com",
    "reply_to": "harvest@gmail.com",
    "headers": {"spf": "fail", "dkim": "fail"},
    "urls": ["http://paypa1.secure-login.tk/verify"],
    "attachments": [{"filename": "invoice.exe", "content_type": "application/x-msdownload"}]
  }'
```

**Response:**
```json
{
  "email_id": "...",
  "verdict": "phishing",
  "confidence": 0.89,
  "explanation": "Suspicious URL with homoglyph domain and SPF/DKIM failure detected.",
  "from_cache": false
}
```

### Batch detection

```bash
curl -X POST http://localhost:8000/detect/batch \
  -H "Content-Type: application/json" \
  -d '{"emails": [...]}'
```

### CLI (no server needed)

```bash
python -m utils.cli \
  --body "Your account is suspended. Act now." \
  --sender "support@paypa1.tk" \
  --url "http://bit.ly/login-now" \
  --spf "fail"

# Or from JSON file:
python -m utils.cli --file my_email.json
```

---

## Modules

| Module | File | Description |
|--------|------|-------------|
| Preprocessor | `core/preprocessor.py` | HTML clean, URL extract, metadata parse |
| Memory (FAISS) | `core/memory.py` | Vector similarity cache |
| Text Agent | `agents/text_agent.py` | DistilBERT zero-shot + keyword rules |
| URL Agent | `agents/url_agent.py` | Heuristics, homoglyphs, domain reputation |
| Metadata Agent | `agents/metadata_agent.py` | SPF/DKIM, sender mismatch, DNS |
| Attachment Agent | `agents/attachment_agent.py` | Extension, MIME, double-ext detection |
| Scoring Engine | `core/scoring.py` | Weighted formula + LLM trigger logic |
| LLM Orchestrator | `core/llm_orchestrator.py` | Claude Sonnet for ambiguous cases |
| Pipeline | `core/pipeline.py` | Wires all modules together |
| Adversarial | `utils/adversarial.py` | Offline red/blue team training |

---

## LLM Trigger Conditions

**Condition 1 — Uncertain score:** Final weighted score falls in 0.35–0.70 range.

**Condition 2 — 2v2 split:** Exactly 2 agents say phishing, 2 say safe. Fundamental disagreement → LLM regardless of weighted score.

This means LLM is only called for genuinely ambiguous cases, minimizing cost.

---

## Adversarial Learning (Offline)

```bash
python -m utils.adversarial
```

Runs red team (generates evasion emails via Claude) → blue team (tests detection) → produces improvement report in `data/adversarial/`.

---

## Tests

```bash
pytest tests/ -v
```

---

## Project Structure

```
multiphishguard/
├── main.py                    # Entrypoint
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── agents/
│   ├── text_agent.py
│   ├── url_agent.py
│   ├── metadata_agent.py
│   └── attachment_agent.py
├── core/
│   ├── config.py
│   ├── schemas.py
│   ├── preprocessor.py
│   ├── memory.py
│   ├── scoring.py
│   ├── llm_orchestrator.py
│   └── pipeline.py
├── api/
│   ├── app.py
│   └── models.py
├── utils/
│   ├── cli.py
│   └── adversarial.py
├── tests/
│   └── test_pipeline.py
└── data/
    ├── faiss_store/           # Auto-created
    └── adversarial/           # Auto-created
```
