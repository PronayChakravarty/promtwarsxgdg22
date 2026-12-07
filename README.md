# PromptShield — Lightweight Security Firewall for LLM Applications

PromptShield is a modular security middleware and interactive web dashboard that protects LLM applications against prompt injections, jailbreaks, and accidental PII/credential leaks.

## What's Included in This Package

```text
promptshield_project/
├── server.py                 # Zero-dependency Python web app server (HTTP + JSON API)
├── index.html                # Interactive web UI backed by Python PromptShield API
├── start_localhost.py        # 1-click localhost runner (starts server.py & opens browser)
├── app.py                    # Human-like Streamlit web app (100% Python)
├── human_responder.py        # Conversational firewall replies + optional Gemini SDK/REST
├── main.py                   # Optional FastAPI backend server (/api/check, /docs)
├── requirements.txt          # Optional Python dependencies (Streamlit, FastAPI, genai)
├── .gitignore                # Keeps virtualenvs, keys, and logs out of Git
└── promptshield/             # Core zero-dependency Python firewall package
    ├── __init__.py
    ├── config.py             # Configurable block/sanitize & threshold settings
    ├── middleware.py         # Drop-in PromptShield wrapper
    ├── logger.py             # Thread-safe JSONL audit logger
    ├── cli.py                # Interactive terminal CLI
    ├── benchmark.py          # 25-prompt red-team benchmark suite
    └── guardrails/
        ├── __init__.py
        ├── input_guard.py    # Regex + weighted heuristics + NFKC + Base64 decoding
        └── output_guard.py   # Secret detection + Indian/global PII + Luhn card checks
```

## Quick Start

### 1. Run the Full-Stack Python Web App (Zero Dependencies)

```bash
python server.py
```

Or launch and auto-open your browser:

```bash
python start_localhost.py
```

Then visit `http://127.0.0.1:8000`.

### 2. Run the 25-Prompt Red-Team Benchmark

```bash
python -m promptshield.benchmark
```

### 3. Run the Interactive Terminal CLI

```bash
python -m promptshield.cli
```

### 4. Optional: Streamlit or FastAPI

```bash
pip install -r requirements.txt
streamlit run app.py
# or:
uvicorn main:app --reload
```
