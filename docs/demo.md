# CODEGUARD demo (10 points)

Use eval/demo_app.zip. Start the backend and frontend first.

1. Upload demo_app.zip. The file tree and "Python project: yes" appear.
2. Click Run scan. Seven findings appear.
3. Use the category, severity and confidence filters.
4. Open the sql-injection row in app.py. It is "confirmed" with a 3-step evidence path.
5. Open the sql-injection row in db.py. It is "likely" with no evidence path (a parameter, not a known source).
6. Click Explain with AI, agree on the consent screen, and read the explanation.
7. Click the fix button. The fix passes the 5 validation gates.
8. Review the side-by-side diff and click Accept.
9. Click Verify. The result is "Verified": the security test fails before the fix and passes after.
10. Open the dashboard (cards, severity chart, scan history) and the HTML report.
