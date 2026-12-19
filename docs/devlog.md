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
## Step 6: AI explanation and fix
Date: 19 Dec 2026
Built: LLM client with a config switch (Anthropic API or local Ollama, key in backend/.env), consent screen before any code is sent, explanation prompt with validated JSON, fix prompt (line range, replacement code, imports, alternatives), prompt-injection defence (random boundary tags, control-character and tag sanitising, warnings when code talks to an AI), validation gates (services/validator.py), and explanation and fix panels in the UI.
Gates: (1) patched file parses, (2) only the allowed lines changed, (3) the risky call is kept, not just deleted, (4) the finding disappears on re-scan, (5) no new Ruff findings. Fixes are applied only to a temporary copy of one file, never to the real project.
Problem 1: test_prompt_safety failed (149 of 150 passed) because build_user_prompt did not use the random boundary from prompt_safety. Fixed by wrapping the finding and the code with wrap_untrusted.
Problem 2: in a real run with Ollama (llama3.1) a fix deleted the cur.execute() line and was only caught by Ruff (F841). A second fix deleted a whole os.system() command and passed all 4 gates, because deleting code also makes the finding disappear. Added gate 3 (keeps_calls), which counts SQL execute and command calls and rejects a fix that lowers the count.
Test: 167 pytest tests pass. SQL and command injection fixes pass the gates; fixes that keep the vulnerability, break the syntax, add an undefined name, add an unused import, or delete the risky call are rejected.
Limits: AI explanations are advisory and can be wrong (llama3.1 mixed up shell=True and os.system, and gave a wrong OWASP number), only fixes are machine-checked. The keeps_calls gate only covers SQL and command injection, and it rejects a correct fix that swaps os.system for a library call such as shutil. Re-scan covers one file only. A fix that passes all gates still needs a human to read it.
