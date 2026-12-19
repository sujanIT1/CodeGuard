# CODEGUARD

A code security scanner for Python projects. It finds programming errors and security problems,
proves some of them with taint analysis, explains them with an AI, proposes fixes, checks the fixes
with validation gates, and verifies them by running the project's tests.

## Features
- Safe ZIP upload and extraction (size and file limits, no `../` paths, no symlinks)
- Detectors: syntax errors, Ruff, hardcoded secrets, SQL injection, command injection,
  unsafe deserialization, eval/exec, weak hashes, debug mode, disabled TLS verification
- Taint engine with an evidence path (source, propagation, sink)
- AI explanation and fix (Anthropic API or local Ollama), with a consent screen and prompt-injection defence
- Five validation gates for fixes, diff viewer, accept/reject/restore on a working copy only
- Verification in a Docker sandbox (baseline run vs patched run, generated SQL injection test)
- Dependency check (OSV), dashboard, HTML report

## Requirements
Python 3.12 or newer, Node 20 or newer. Optional: Docker (verification sandbox), an Anthropic API key
or Ollama (AI features).

## Run the backend
    cd backend
    python -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    cp .env.example .env        # then edit .env
    python -m uvicorn app.main:app --reload

## Run the frontend
    cd frontend
    npm install
    npm run dev                 # opens http://localhost:5173

## Docker runner (optional)
    docker build -t codeguard-runner runner/

## Tests and evaluation
    cd backend
    python -m pytest -q
    python -m engine.run_eval   # writes eval/results.md

## Known limits
- Taint analysis works inside one function; it does not follow calls between functions or loops.
- The pattern detectors still report SQL built with a sanitised value (int(...)) as a possible problem.
- Hardcoded secrets in default argument values are not detected.
- AI explanations are advisory and can be wrong. Only fixes are machine-checked.
- Without Docker, the local fallback runner is not a sandbox.
