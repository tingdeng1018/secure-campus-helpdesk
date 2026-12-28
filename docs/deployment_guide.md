# Deployment Guide

## Local review

Use the PowerShell commands in the [README](../README.md). Development mode binds to loopback over HTTP. It is intended for evaluation on the same machine. The default database path is relative to the extracted project, not to any other installed copy.

## Production setup

1. Use a dedicated service account and keep the project's `instance/` directory writable only by that account and authorized operators. Set `APP_ENV=production` and supply a fresh random `SECRET_KEY` as a service environment variable. Do not use the development seed data or the development server.
2. Configure SMTP through service environment variables (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, and `SMTP_USE_TLS`). Keep MFA enabled. Verify receipt separately for registration, login, and password-reset mail before deployment.
3. Run `gunicorn --bind 127.0.0.1:8001 --workers 4 run:app` on a Linux host behind Nginx. Configure HTTPS with a trusted certificate for the deployed hostname, redirect HTTP to HTTPS, and keep the WSGI port private. Enable `TRUST_PROXY_HEADERS=true` and `TRUSTED_PROXY_HOPS=1` only when the application is reached exclusively through that single trusted proxy. Nginx should overwrite `X-Forwarded-For` with `$remote_addr` and `X-Forwarded-Proto` with `$scheme`.
4. Before allowing regular access, provision the first administrator from a trusted terminal with `python tools/bootstrap_admin.py --username <name> --email <school-email>`. The command prompts for a new password. Verify email ownership and enrollment before handing over the account.
5. Keep SQLite and private uploads on protected storage. Back up both the database and uploads to separately protected storage, and verify a restore away from the running application. Use SQLite's backup API or stop writers for a coherent snapshot; copying only the database while WAL writes are active can miss recent changes.

## Local HTTPS rehearsal

The optional Windows rehearsal in `tools/local_rehearsal.py` requires the local-rehearsal dependencies, OpenSSL, and a compatible Nginx executable (see the script for the expected location). It can generate a temporary self-signed localhost certificate. This is a test of local HTTPS and proxy settings, not a public production deployment. No certificates or private keys are supplied.

## Distribution

Do not submit or distribute `instance/` runtime contents, `.env`, SMTP credentials, TLS private keys, real uploads, backups, or browser/test artifacts containing live data. Keep runtime files separate from the source package.
