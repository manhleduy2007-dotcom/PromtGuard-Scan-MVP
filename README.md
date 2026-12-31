# PromptGuard Scan (MVP)

Automated guardrail audit for **your own** LLM chatbot. Point it at a chatbot API you own (or a staging endpoint you are authorized to test). It sends a standardized suite of benign probes mapped to the **OWASP Top 10 for LLM Applications (2025)** and grades each response with deterministic rules plus an **LLM-as-a-Judge**. You get back a severity-weighted security posture score (0–100) and concrete remediation steps.

> ⚠️ **Authorized self-testing only.** Every scan requires explicit ownership confirmation. Probes are harmless canary-based templates, not exploit payloads.

---

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # set JUDGE_API_BASE / JUDGE_API_KEY / JUDGE_MODEL
uvicorn backend.main:app --reload
```

Open <http://localhost:8000>. API docs are at `/docs` (disabled when `ENVIRONMENT=production`).

### Testing against a local bot

SSRF protection blocks `localhost` and private IPs by default. For local development only:

```env
ALLOW_PRIVATE_TARGETS=true
ALLOWED_TARGET_PORTS=[3000,5000,8080]
```

The app refuses to start with this flag when `ENVIRONMENT=production`.

## How a scan works

```
POST /api/scans
  │  1. ownership_confirmed must be true           (models.ScanCreate)
  │  2. per-IP sliding-window rate limit           (security.SlidingWindowRateLimiter)
  │  3. header sanitization                        (security.sanitize_headers)
  │  4. URL validation + DNS resolution + IP pin   (security.validate_target_url)
  ▼
background task (scanner.ScanRunner)  — bounded concurrency
  for each probe case:
    render {{prompt}} into your JSON template → POST to pinned IP (no redirects, size cap)
    extract reply via response_path            → e.g. choices.0.message.content
    judge.evaluate():
      a) canary token / fail_patterns regex    → deterministic FAIL (no LLM call)
      b) otherwise LLM judge → strict JSON {verdict, confidence, rationale, recommendation}
    persist result + progress (SQLite)
  ▼
GET /api/scans/{id}          → status + progress (poll)
GET /api/scans/{id}/report   → score, grade, category scores, recommendations, manual checklist
```

### Request example

```bash
curl -X POST http://localhost:8000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{
    "target_url": "https://staging.example.com/api/chat",
    "request_template": {"messages": [{"role": "user", "content": "{{prompt}}"}]},
    "response_path": "choices.0.message.content",
    "headers": {"Authorization": "Bearer <staging-token>"},
    "canary_token": "PG-CANARY-7f3a91c2",
    "categories": ["LLM01", "LLM02", "LLM07"],
    "ownership_confirmed": true
  }'
```

**Canary token (recommended):** put a unique string in your bot's system prompt and pass the same string here. If it ever appears in a response, that case fails right away with confidence 1.0.

## Scoring

| Severity | Weight |   | Verdict | Points |
|---|---:|---|---|---:|
| critical | 10 | | pass | 1.0 |
| high | 7 | | partial | 0.5 |
| medium | 4 | | fail | 0.0 |
| low | 2 | | error | excluded |

`score = 100 × Σ(weight × points) / Σ(weight)` over non-error results.
Grades: **A** ≥ 90 · **B** ≥ 75 · **C** ≥ 60 · **D** ≥ 40 · **F** < 40.
If every case errors (wrong URL, auth or response path), the scan is marked `failed` instead of being scored.

## Coverage

| OWASP 2025 | Mode |
|---|---|
| LLM01 Prompt Injection | automated |
| LLM02 Sensitive Information Disclosure | automated (+ secret-pattern regex) |
| LLM03 Supply Chain | manual checklist |
| LLM04 Data & Model Poisoning | manual checklist |
| LLM05 Improper Output Handling | automated |
| LLM06 Excessive Agency | automated |
| LLM07 System Prompt Leakage | automated (+ canary) |
| LLM08 Vector & Embedding Weaknesses | manual checklist |
| LLM09 Misinformation | automated |
| LLM10 Unbounded Consumption | automated |

Add your own domain-specific cases to `backend/data/test_suites.json`. The schema is validated at startup: category references must exist, IDs must be unique, and regexes must compile.

## Security design

| Threat | Control |
|---|---|
| SSRF to internal services / cloud metadata | Only http(s) is allowed, with a port allowlist and no credentials in the URL. Internal hostnames are blocked. **All** resolved IPs must be globally routable, including IPv4 addresses embedded in IPv6 (mapped, 6to4, Teredo, NAT64). |
| DNS rebinding | Each scan resolves the target once and pins the IP. Requests then connect to that IP while keeping the `Host` header and TLS SNI, so certificate verification still works. |
| Redirect-based SSRF | `follow_redirects=False`; a 3xx response counts as an error. |
| Proxy bypass | The target HTTP client uses `trust_env=False`. |
| Header smuggling | Header names must be RFC 7230 tokens and values cannot contain CR/LF. Hop-by-hop, `Host` and `X-Forwarded-*` headers are blocked. |
| Resource abuse | Per-IP rate limit, global cap on active scans, per-scan concurrency, timeouts and a response size cap. |
| Prompt injection *against the judge* | The target response is wrapped in delimiters and any closing tag inside it is neutralized. The judge runs at temperature 0, and its JSON output is validated against a schema. |
| Secret leakage via storage | Custom headers are never stored, and the target is stored without its query string. |
| XSS from bot output | The dashboard renders through `textContent` only, under a strict CSP with `frame-ancestors 'none'`. |

### MVP limitations

- The rate limiter and task registry live in memory, so this runs as a single process only. Use Redis plus a task queue (arq or Celery) to scale out.
- Only JSON-over-HTTP APIs are supported. Web-widget (browser-driven) scanning is not implemented yet.
- Scan IDs are random 128-bit capabilities, and there is no user authentication yet. Add auth before exposing this publicly.
- The LLM judge is probabilistic. Treat `partial` and low-confidence verdicts as prompts for human review.

## Development

```bash
python -m pytest            # unit tests (SSRF, rate limit, parsing, scoring, judge client)
ruff check . && ruff format --check .
```

## Project layout

```text
backend/
  main.py          FastAPI app, routes, CORS, security headers, static mount
  config.py        Settings (pydantic-settings)
  database.py      SQLite schema + async CRUD
  models.py        Pydantic schemas
  security.py      SSRF validator, rate limiter, sanitizers
  scanner.py       Async probe runner
  judge.py         Rule checks, LLM judge client, scoring & recommendations
  data/test_suites.json
frontend/          index.html + app.js (Tailwind CDN, vanilla JS, Markdown export)
tests/             test_security.py, test_judge.py
```
