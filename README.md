# PhishGuard XAI: Explainable Email Phishing Link Detector

**PhishGuard XAI** is a full-stack cybersecurity and machine learning web application that inspects suspicious URLs and raw email bodies using a **4-layer hybrid detection engine**. Rather than returning an opaque binary "Safe/Unsafe" verdict, the platform provides **Explainable AI (XAI)** feature attributions, multi-hop redirect tracing, domain age telemetry, and deterministic security rule breakdowns to build user and analyst trust.

---

## System Architecture

```mermaid
flowchart TD
    User["User / Security Analyst"] --> UI["React + Vite + Tailwind UI (Vercel)"]
    UI -->|GET /api/health| Health["Cold-Start Health Check"]
    UI -->|POST /api/extract-email| Extractor["Email URL & Urgency Parser"]
    UI -->|POST /api/scan| API["FastAPI Backend (Render 512MB)"]

    API --> L1["Layer 1: Lexical & Heuristic Rules\n(Levenshtein Typosquatting, @, Punycode)"]
    API --> L2["Layer 2: SSRF-Safe Network Inspector\n(WHOIS Age, TLS Cert, Redirect Hops)"]
    API --> L3["Layer 3: Threat Intelligence Wrapper\n(Google Safe Browsing v4 + Fallback)"]
    API --> L4["Layer 4: Random Forest Classifier\n(17 Lexical Features, <10ms Inference)"]

    L1 --> Fusion["Hybrid Risk Score Aggregator (0-100)"]
    L2 --> Fusion
    L3 --> Fusion
    L4 --> Fusion

    Fusion --> Report["Explainable Evidence & XAI Attribution Report"]
    Report --> UI
```

---

## Key Security & Engineering Highlights

- **Zero Training-Serving Skew:** Both `train_model.py` and the FastAPI inference service import the identical `ml/feature_extractor.py` module.
- **SSRF-Hardened Redirect Tracer:** Resolves DNS records before the initial connection and before every HTTP redirect hop (`301/302/307/308`), blocking private, loopback (`127.0.0.1`, `::1`), link-local (`169.254.169.254`), and IPv4-mapped IPv6 addresses.
- **Memory-Optimized ML Footprint (<160MB RAM):** Excludes heavy dataframe libraries (`pandas`) at runtime and constrains the Random Forest (`n_estimators=100, max_depth=12`) with single-threaded inference (`n_jobs=1`) so the serialized `.joblib` artifact stays under 2MB and executes inference in under 10ms.
- **Local Feature Attribution (XAI):** Combines global Gini feature importances with standardized deviations from benign URL baselines to surface the top 5 lexical drivers for every scan.
- **Rate Limiting & Security Headers:** Protects `/api/scan` and `/api/extract-email` with SlowAPI per-IP rate limits (`429` + `Retry-After`) and hardened HTTP response headers (`CSP`, `X-Frame-Options`, `HSTS`, `nosniff`).
- **Stateless Privacy-by-Design:** Submitted URLs and email bodies are inspected strictly in memory with zero database persistence.

---

## Local Development Setup

### 1. Backend Setup (FastAPI + ML)

```bash
cd backend
python -m venv .venv

# Windows (Command Prompt):
.venv\Scripts\activate.bat
copy .env.example .env

# Windows (PowerShell):
# .venv\Scripts\Activate.ps1
# Copy-Item .env.example .env

# macOS / Linux:
# source .venv/bin/activate
# cp .env.example .env

pip install -r requirements.txt -r requirements-dev.txt

# Train and serialize the Random Forest model artifact
python -m ml.train_model

# Run automated pytest security and ML test suite
pytest -v

# Start the FastAPI server
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend Setup (React + Vite + Tailwind)

Open a second terminal:

```bash
cd frontend
npm install

# Windows (Command Prompt):
copy .env.example .env

# macOS / Linux:
# cp .env.example .env

npm test
npm run dev
```

Open `http://localhost:5173` in your browser.
"# Email-phishing-detector" 
