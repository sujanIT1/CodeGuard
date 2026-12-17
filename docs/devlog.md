# CODEGUARD Development Log

## Step 1: Setup and schema
Date: 17 Dec 2026
Built: FastAPI backend, SQLite database with SQLAlchemy (projects, scans, findings), Pydantic Finding schema, React + TypeScript frontend connected over CORS.
Problem: the global uvicorn was used instead of the venv one (ModuleNotFoundError: sqlalchemy). Fixed by running python -m uvicorn.
Test: frontend shows "backend: ok", pytest passes.
