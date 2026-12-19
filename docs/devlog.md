# CODEGUARD Development Log

## Step 1: Setup and schema
Date: 17 Dec 2026
Built: FastAPI backend, SQLite database with SQLAlchemy (projects, scans, findings), Pydantic Finding schema, React + TypeScript frontend connected over CORS.
Problem: the global uvicorn was used instead of the venv one (ModuleNotFoundError: sqlalchemy). Fixed by running python -m uvicorn.
Test: frontend shows "backend: ok", pytest passes.
## Step 3.6: Test project with 10 known errors
Date: 18 Dec 2026
Built: eval/project_errors/ (6 files, 10 planted errors and one clean file), ground truth in eval/ground_truth/project_errors.json, evaluation helper (engine/evaluation.py) that counts true positives, false positives and false negatives, and test_project_errors.py.
Test: 10 true positives, 0 false positives, 0 false negatives (precision, recall and F1 all 1.0 on this controlled project). 32 pytest tests pass.
Note: this is a regression test on a small project written by me, not a general accuracy measure.
## Step 5: Taint engine
Date: 19 Dec 2026
Built: source, sink and sanitiser tables (engine/taint/rules.py), variable tracking through assignment, concatenation, f-strings and .format inside one function, evidence path (source, propagation, sink), merge into SQL and command injection findings (confidence "confirmed", method "taint"), and an expandable evidence panel in the UI.
Problem: eval/project_vuln has no known sources (its code uses function parameters), so no findings were upgraded. Added eval/flask_demo with request.args to demonstrate a confirmed path.
Test: 18 taint samples (10 vulnerable show the full path, 8 sanitised show nothing); 107 tests pass.
Limits: no loops, no calls between functions, parameters are not sources.