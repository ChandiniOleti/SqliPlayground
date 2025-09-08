# SQL Injection Playground with Real-Time Detection

An educational project demonstrating SQL Injection (SQLi), real-time detection, logging, and defenses using Flask (Python) and SQLite.

## Features
- Vulnerable endpoints (login and search) with intentional SQL flaws.
- Detector script to attempt injections and detect behavior (errors, timeouts, response patterns).
- Logging of attempts and results.
- Secure, parameterized versions of the endpoints for comparison.
- Simple HTML UI to explore vulnerabilities and defenses.

## Structure
```
/ vulnerable_app
  - app.py
  - database.py
  - schema.sql
  - templates/
    - base.html
    - index.html
    - login.html
    - search.html
    - logs.html

/ detector
  - sqli_detector.py

/ logs
  - detector.log
  - app.log

README.md
requirements.txt
```

## Quick Start
1. Create virtual environment and install dependencies:
   ```bash
   python -m venv .venv
   .venv\\Scripts\\activate
   pip install -r requirements.txt
   ```
2. Initialize DB and run app:
   ```bash
   python vulnerable_app/app.py --init-db
   python vulnerable_app/app.py
   ```
3. Visit http://127.0.0.1:5000
   - Try vulnerable login and search pages
   - Compare with secure versions
4. Run detector:
   ```bash
   python detector/sqli_detector.py --target http://127.0.0.1:5000
   ```

## Educational Flow
- Explore vulnerable endpoints and see how injections work.
- Run detector to see automated probing, error detection, and timeouts.
- Review logs in /logs.
- Compare with secure (parameterized) endpoints to see mitigations.

## Notes
- This is for educational/local use only. Do not deploy publicly.