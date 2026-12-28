# Secure Campus Helpdesk Web System

A Flask and SQLite campus helpdesk with student tickets, administrator workflows, email verification, and a security-event dashboard.

## Start from an empty database

This submission contains source code, static assets, tests, and documentation only. The application creates `instance/secure_campus_helpdesk.sqlite3` with an empty schema on first startup. No accounts, tickets, attachments, logs, or mail credentials are included.

From the extracted project folder, open PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:APP_ENV = 'development'
$env:SMTP_HOST = ''
.\.venv\Scripts\python.exe run.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). With SMTP disabled in local development, the application displays development verification codes and a reset link instead of sending mail. Use a fresh terminal for this walkthrough, separate from any terminal configured with real mail credentials.

### Optional local demo accounts

To exercise both roles without school email, stop the running server, run `.\.venv\Scripts\python.exe seed_db.py`, and start it again. The script creates synthetic `student` and `admin` accounts, both with password `Password123!`. These are deliberately public, development-only demo credentials. Never use them in production. Skip the seed command to keep the database empty.

## Run the tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p 'test_*.py'
```

The unittest suite does not require the web server to be running or a real SMTP mailbox. The browser smoke test is optional and uses separate dependencies.

- [User Manual](docs/user_manual.md)
- [Deployment Guide](docs/deployment_guide.md)
