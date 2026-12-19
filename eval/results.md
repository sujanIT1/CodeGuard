# Evaluation results

| Project | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| project_errors | 10 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| project_vuln | 11 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| project_web | 8 | 2 | 0 | 0.80 | 1.00 | 0.89 |
| project_cli | 6 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| project_secrets | 4 | 0 | 1 | 1.00 | 0.80 | 0.89 |
| project_clean | 0 | 0 | 0 | n/a | n/a | n/a |
| **Total** | 39 | 2 | 1 | 0.95 | 0.97 | 0.96 |

Mistakes (false positives = reported but not planted, false negatives = planted but missed):

- FP project_web: app.py line 28 (sql-injection)
- FP project_web: tools.py line 25 (command-injection)
- FN project_secrets: settings.py line 17 (hardcoded-secret)
