# MultiPhishGuard v2 - Complete Project Overview

## 1. Project Overview

**MultiPhishGuard v2** is a Python-based phishing email detection platform that combines:

- Four specialized detection agents
- A weighted scoring engine
- Optional LLM analysis for uncertain or conflicting cases
- FAISS-based semantic caching
- A FastAPI backend
- A browser interface
- An adversarial red-team/blue-team learning system

The main goal is to detect phishing while limiting expensive LLM usage. Traditional heuristic and machine-learning analysis handles clear cases, while the LLM is used only for ambiguous emails.

## 2. High-Level Architecture

```text
Email Input
    |
    v
Preprocessing
    |
    +-- Clean HTML
    +-- Remove excess whitespace
    +-- Extract URLs
    +-- Normalize sender, headers, and attachments
    |
    v
FAISS Memory Cache
    |
    +-- Similar email found --> Return previous result
    |
    +-- Cache miss
         |
         v
Four Detection Agents
    +-- Text Agent
    +-- URL Agent
    +-- Metadata Agent
    +-- Attachment Agent
         |
         v
Weighted Scoring Engine
    |
    +-- Clearly phishing
    +-- Clearly safe
    +-- Ambiguous or conflicting
         |
         v
Optional LLM Analysis
    +-- Groq
    +-- Gemini
    +-- Sarvam
    +-- Anthropic
         |
         v
Final Verdict
    +-- phishing
    +-- safe
    +-- confidence
    +-- explanation
    +-- individual agent breakdown
         |
         v
Save result in FAISS memory
```

The pipeline orchestration is implemented in `core/pipeline.py`.

## 3. Technology Stack

### Backend

- Python
- FastAPI
- Pydantic and Pydantic Settings
- Uvicorn
- Loguru

### ML and NLP

- Hugging Face Transformers
- DistilBERT MNLI zero-shot classification
- SentenceTransformers
- FAISS vector similarity search
- NumPy
- PyTorch

### Email and URL Analysis

- Regex-based parsing
- `tldextract`
- `dnspython`
- HTML entity and tag cleaning

### LLM Providers

- Groq
- Google Gemini
- Sarvam AI
- Anthropic Claude

### Deployment

- Docker
- Docker Compose
- Persistent Docker volume for FAISS data, seed queue, adversarial history, and learned rules

## 4. Data Models

The Pydantic models are defined in `core/schemas.py`.

### Email Input

An email contains:

- `email_id`
- `subject`
- `body`
- `sender`
- `reply_to`
- `headers`
- `urls`
- `attachments`

Example:

```json
{
  "subject": "Urgent: Verify your account",
  "body": "Your account is suspended.",
  "sender": "security@paypa1-support.com",
  "reply_to": "response@gmail.com",
  "headers": {
    "spf": "fail",
    "dkim": "fail"
  },
  "urls": [
    "http://paypa1.secure-login.tk/verify"
  ],
  "attachments": []
}
```

### Agent Result

Each agent produces:

- Agent name
- Verdict: `phishing`, `safe`, or `uncertain`
- Numeric score between `0` and `1`
- Human-readable reason
- Additional details

### Final Result

The API returns:

- Email ID
- Final verdict
- Confidence score
- Explanation
- Whether the result came from cache
- Individual agent breakdown
- Scoring calculation

## 5. Email Preprocessing

Preprocessing is handled by `core/preprocessor.py`.

### Text Cleaning

- Converts HTML entities
- Removes HTML tags
- Normalizes whitespace
- Combines subject and body

For example:

```html
<b>Verify</b> your account
```

becomes:

```text
Verify your account
```

### URL Extraction

The preprocessor extracts:

- HTTP URLs
- HTTPS URLs
- URLs beginning with `www.`
- URLs supplied directly in the API request

Duplicate URLs are removed.

### Sender Metadata

It calculates:

- Sender domain
- Reply-To domain
- Sender/Reply-To mismatch
- SPF status
- DKIM status

### Attachment Normalization

Every attachment is converted into:

- Filename
- Content MIME type
- File size

## 6. Detection Agents

### 6.1 Text Agent

Implemented in `agents/text_agent.py`, the text agent performs two types of analysis.

#### Keyword Rules

It searches for:

- Urgency language
- Account suspension threats
- Credential requests
- Prize and lottery language
- Impersonation
- Social-security number requests
- Requests to click links
- Instructions to confirm identity or passwords

#### DistilBERT Classification

It loads:

```text
typeform/distilbert-base-uncased-mnli
```

It compares the email text against:

- `"phishing email"`
- `"legitimate email"`

The final text score is:

```text
40% keyword score + 60% BERT score
```

### Text Verdict

- Score greater than or equal to `0.70`: phishing
- Score less than or equal to `0.35`: safe
- Intermediate scores: uncertain

### 6.2 URL Agent

Implemented in `agents/url_agent.py`.

The URL agent checks:

- URL shorteners
- Suspicious top-level domains
- IP addresses used as hosts
- Homoglyph domains
- Brand names in subdomains
- Brand names in URL paths
- High-entropy domain names
- Excessive subdomains
- Redirect parameters
- HTTP instead of HTTPS
- Adversarially learned URL patterns

Examples of suspicious TLDs:

- `.tk`
- `.ml`
- `.ga`
- `.cf`
- `.xyz`
- `.top`
- `.click`
- `.online`
- `.info`

Known legitimate domains receive a score reduction.

The agent uses the strongest suspicious URL instead of averaging all URLs.

### 6.3 Metadata Agent

Implemented in `agents/metadata_agent.py`.

The metadata agent checks:

- SPF pass, fail, soft-fail, or neutral
- DKIM pass or failure
- Missing DKIM information
- Sender versus Reply-To domain mismatch
- Suspicious sender domains
- Brand names in display names
- Missing Message-ID header
- Missing Date header
- DNS/MX records

Example score additions:

- SPF failure: `+0.40`
- DKIM failure: `+0.40`
- Sender/Reply-To mismatch: `+0.35`
- Suspicious sender domain: `+0.30`
- Display-name spoofing: `+0.25`
- Missing Message-ID: `+0.10`

Passing SPF or DKIM reduces the score.

The DNS check identifies nonexistent domains or domains with no MX records.

### 6.4 Attachment Agent

Implemented in `agents/attachment_agent.py`.

The attachment agent detects:

- Executable file extensions
- Script files
- Macro-enabled Office documents
- Archives
- Double extensions
- Suspicious MIME types
- Suspicious filename keywords
- Files with no extension
- PDF filenames with non-PDF MIME types

High-risk extensions include:

```text
.exe  .bat  .vbs  .js  .ps1  .msi
.scr  .com  .cmd  .lnk  .jar
```

Double-extension examples include:

```text
photo.jpg.exe
invoice.pdf.exe
document.docx.scr
```

## 7. Weighted Scoring Engine

The engine is implemented in `core/scoring.py`.

| Signal | Default Weight |
|---|---:|
| Text | 40% |
| URL | 30% |
| Metadata | 20% |
| Attachment | 10% |

The formula is:

```text
Final Score =
0.40 * text score +
0.30 * URL score +
0.20 * metadata score +
0.10 * attachment score
```

### Direct Verdict Thresholds

- Final score greater than or equal to `0.70`: phishing
- Final score less than or equal to `0.35`: safe
- Scores between `0.35` and `0.70`: uncertain

Clear decisions do not use an LLM.

## 8. LLM Trigger Conditions

The system invokes an LLM in two situations.

### Condition 1: Uncertain Score

The final score is strictly between `0.35` and `0.70`.

Example:

```text
Text: 0.50
URL: 0.45
Metadata: 0.40
Attachment: 0.05

Final score: approximately 0.45
LLM: triggered
```

### Condition 2: 2v2 Disagreement

Two agents classify the email as phishing and two classify it as safe.

```text
Text:       phishing
URL:        phishing
Metadata:   safe
Attachment: safe
```

This disagreement triggers the LLM even if the weighted score is low or high.

As a result, an LLM call is used only for genuinely ambiguous cases.

## 9. LLM Orchestrator

Implemented in `core/llm_orchestrator.py`.

The orchestrator:

1. Builds a prompt containing the email and all agent signals.
2. Calls the configured provider.
3. Requests JSON-only output.
4. Parses the verdict and confidence.
5. Falls back to rule-based scoring if the provider fails.

Fallback behavior currently uses `0.60` as the phishing threshold.

Expected LLM response:

```json
{
  "verdict": "phishing",
  "confidence": 0.89,
  "explanation": "The email combines credential-harassment language with a suspicious domain and authentication failures."
}
```

Providers are selected through:

```text
LLM_PROVIDER=groq|gemini|sarvam|anthropic
```

The API also supports runtime provider changes through:

```text
X-LLM-Provider
X-API-Key
```

## 10. FAISS Semantic Memory

Implemented in `core/memory.py`.

### Purpose

The memory layer avoids repeatedly analyzing emails that are semantically similar.

### Process

1. Combine cleaned email text with the first five URLs.
2. Convert it into a vector using `all-MiniLM-L6-v2`.
3. Search a FAISS `IndexFlatIP` index.
4. If cosine similarity is at least `0.92`, return the stored result.

The cache stores:

- Email ID
- Final verdict
- Confidence
- Explanation
- Agent breakdown
- Scoring result
- Embedding

Cache hits set `from_cache` to `true`.

The index and metadata are stored in:

```text
data/faiss_store/index.bin
data/faiss_store/metadata.json
```

## 11. REST API

The API is implemented in `api/app.py`.

### Start Server

```bash
python main.py
```

Default address:

```text
http://localhost:8000
```

Interactive Swagger documentation:

```text
http://localhost:8000/docs
```

### Available Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Detection web UI |
| GET | `/health` | Service status |
| POST | `/detect` | Analyze one email |
| POST | `/detect/batch` | Analyze up to 50 emails |
| POST | `/adversarial/run-cycle` | Run a red/blue learning cycle |
| GET | `/adversarial/queue` | View seed queue status |
| POST | `/adversarial/queue/add` | Add a seed |
| POST | `/adversarial/queue/force-add` | Force-add a seed |
| DELETE | `/adversarial/queue/clear` | Remove processed or pending queue entries |
| GET | `/adversarial/dashboard` | View learning history and rules |
| GET | `/adversarial/rules` | View learned rules |
| GET | `/adversarial` | Adversarial dashboard UI |

## 12. Batch Detection

The batch endpoint accepts up to 50 emails.

Its response includes:

- Individual detection results
- Total email count
- Phishing count
- Safe count

The implementation processes the emails sequentially.

## 13. Web Interface

The main interface is `ui/index.html`.

Features include:

- Manual email entry
- Subject and sender fields
- Body text
- Reply-To field
- SPF and DKIM selection
- URL entry
- Attachment entry
- EML file upload
- Provider and API-key selection
- Agent-by-agent results
- Weighted score visualization
- LLM decision information
- Analysis history
- Link to the adversarial dashboard

The interface communicates directly with the FastAPI backend.

## 14. Command-Line Interface

The CLI is implemented in `utils/cli.py`.

Example:

```bash
python -m utils.cli \
  --body "Your account is suspended. Act now." \
  --sender "support@paypa1.tk" \
  --url "http://bit.ly/login-now" \
  --spf "fail"
```

It can also accept a JSON file:

```bash
python -m utils.cli --file my_email.json
```

## 15. Adversarial Learning System

Implemented in `utils/adversarial.py`.

This is an offline red-team/blue-team feedback loop.

```text
Detected phishing email
        |
        v
Add to seed queue
        |
        v
Red Team modifies email
        |
        v
Create 2-4 adversarial transforms per variant
        |
        v
Blue Team tests variants
        |
        v
Identify detections and misses
        |
        v
LLM extracts new detection rules
        |
        v
Update learned-rule files
```

### Supported Transforms

- Synonym substitution
- Sentence rewriting
- Content modification
- Homoglyph replacement
- Tone modification
- Polymorphic subject or sender changes

### Seed Queue

Every email classified as phishing is automatically added to `utils/seed_queue.py`.

The queue:

- Deduplicates emails using a SHA-256 content hash
- Stores pending and processed seeds
- Processes each seed only once
- Persists entries in `data/adversarial/seed_queue.json`

## 16. Learned Rules

The learning system writes rules to:

```text
data/adversarial/learned_rules.json
```

It supports three rule categories:

- Keywords
- URL patterns
- Sender patterns

Learned keywords are added to the text agent.

Learned URL patterns are added to the URL agent.

Learned sender patterns are added to the metadata agent.

Rules are dynamically reloaded when the file changes.

The blue team also tracks:

- Defeated transform families
- Detection rate by cycle
- Number of learned rules
- Missed variants
- Detected variants
- Suggested weight adjustments

## 17. Configuration

Central configuration is in `core/config.py`.

Default settings include:

```text
Host:              0.0.0.0
Port:              8000
Text weight:       0.40
URL weight:        0.30
Metadata weight:   0.20
Attachment weight: 0.10
Phishing threshold:0.70
Safe threshold:    0.35
FAISS threshold:   0.92
Embedding model:   all-MiniLM-L6-v2
Text model:        DistilBERT MNLI
```

Values can be overridden by environment variables or `.env`.

API keys should remain in `.env` and must not be committed.

## 18. Deployment

### Docker

`Dockerfile`:

- Uses Python 3.11
- Installs system and Python dependencies
- Installs `libmagic`
- Creates required data directories
- Starts `python main.py`

### Docker Compose

`docker-compose.yml`:

- Builds the application
- Exposes port 8000
- Loads `.env`
- Persists `./data`
- Restarts automatically
- Runs a health check against `/health`

## 19. Tests

Tests are in `tests/test_pipeline.py`.

Coverage includes:

- HTML cleaning
- URL extraction
- Sender/Reply-To mismatch
- IP URL detection
- URL shortener detection
- Executable attachment detection
- Double-extension detection
- Weighted scoring
- Uncertain-score LLM trigger
- 2v2 disagreement trigger
- High-confidence phishing detection
- High-confidence safe detection

Run them with:

```bash
pytest tests/ -v
```

## 20. Strengths

- Modular agent architecture
- Explainable individual-agent scores
- Fast rule-based filtering
- Configurable provider support
- Semantic caching
- Low LLM usage
- Adversarial-learning pipeline
- REST, CLI, and web interfaces
- Docker-ready deployment
- Persistent memory and learning data
- Batch email support

## 21. Current Implementation Limitations

1. **DNS detection is an external network dependency**
   - Timeouts return no penalty.

2. **No complete email-header parsing**
   - Header values must be supplied in the request.

3. **DistilBERT loads on demand**
   - The first analysis may be slower.

4. **The FAISS cache does not include sender or header metadata**
   - Similar text and URLs could reuse an older result.

5. **Agent verdict handling is simple**
   - UNCERTAIN agent values are not counted as phishing or safe in the 2v2 calculation.

6. **Adversarial weight adjustments are persisted but not consistently applied**
   - The scoring engine currently uses configured static weights.

7. **LLM fallback thresholds differ**
   - Direct detection uses `0.70`.
   - LLM fallback uses `0.60`.

8. **Runtime API-key override is not independently authenticated**
   - The API key is supplied through an HTTP header.

9. **CORS currently allows every origin**
   - This is suitable for local development but not ideal for production.

10. **The test suite contains an outdated Anthropic patch reference**
    - The patch does not match the current multi-provider implementation and may require correction.

11. **The adversarial learner depends on external LLMs**
    - Rule extraction and variant creation can fail when API access or payload limits are encountered.

12. **No authentication or authorization is implemented**
    - Anyone able to reach the API can perform detections or run adversarial cycles.

## 22. Suggested Team Roles

### Backend Developer

- Review API security
- Improve batch processing
- Add authentication
- Improve error handling
- Harden runtime provider selection

### ML/NLP Engineer

- Evaluate DistilBERT performance
- Improve text classification
- Add model metrics
- Tune thresholds and weights
- Review false positives and false negatives

### Security Engineer

- Validate URL, SPF, DKIM, attachment, and DNS checks
- Add known-breach and reputation feeds
- Add detailed header parsing
- Red-team the heuristics
- Design threat-model and abuse prevention controls

### Frontend Engineer

- Improve accessibility
- Add validation
- Improve error and loading states
- Add pagination and result filtering

### DevOps Engineer

- Add CI/CD
- Add container security checks
- Configure secrets management
- Define production logging and monitoring
- Build observability and health dashboards

## 23. Recommended Production Improvements

1. Restrict CORS origins.
2. Add API authentication.
3. Move API keys to a secret manager.
4. Validate and parse real `.eml` MIME headers.
5. Use signed and authenticated provider credentials.
6. Add rate limiting.
7. Make cache keys include sender, headers, and attachment metadata.
8. Apply learned weight adjustments inside the scoring engine.
9. Use the same phishing threshold for direct and fallback decisions.
10. Add end-to-end tests.
11. Add a deterministic offline test provider.
12. Track precision, recall, false-positive rate, and LLM usage.
13. Add monitoring for detection latency, cache hit rate, LLM call volume, provider failure rate, queue depth, and learning-cycle detection rate.
14. Add versioning for learned rules.
15. Restrict adversarial endpoints to authorized users.

## 24. Short Team Summary

> MultiPhishGuard v2 is a modular phishing detection API that analyzes email text, URLs, metadata, and attachments using specialized agents. A weighted scoring engine handles clear cases without an LLM; ambiguous or conflicting emails are sent to an external LLM for a final judgment. FAISS stores semantically similar email results to prevent unnecessary reprocessing. The system also includes a browser UI, CLI, batch API, Docker deployment, and an adversarial red-team/blue-team learning loop that derives and stores new detection rules. For production use, the team should prioritize authentication, CORS hardening, secret management, cache-key correctness, and rigorous testing.
