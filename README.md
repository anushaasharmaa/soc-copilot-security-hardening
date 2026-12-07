# SOC Copilot AI

SOC Copilot AI is a Security Operations Center (SOC) assistant that helps security analysts parse, triage and
report on security logs with the help of a large language model (Gemini, or a local model through Ollama).

This branch (`security-hardening`) adds authentication, role-based access, rate limiting, audit logging,
safe file handling, prompt-injection guardrails, a trimmed dependency set and a CI security pipeline.
The before/after security assessment is in [`evidence/`](evidence/).

## Project Structure

```
soc-copilot-ai/
├── backend/
│   ├── app.py              # application factory, CORS, security headers, error handling
│   ├── wsgi.py             # production entry point (gunicorn)
│   ├── config.py           # all settings, read from environment variables
│   ├── manage_users.py     # create / list / remove users (passwords typed interactively)
│   ├── security/           # auth.py, rate_limit.py, audit.py, llm_guard.py
│   ├── routes/             # auth, upload, parse, ioc, analyze, report
│   ├── services/           # parser, LLM client, IOC / threat / report services
│   ├── prompts/            # LLM prompt templates
│   ├── utils/              # upload validation
│   ├── tests/              # pytest security tests
│   ├── requirements.in     # direct dependencies
│   ├── requirements.txt    # pinned lock file
│   └── requirements-dev.txt
├── frontend/               # React + Vite
├── data/                   # uploads, users.json, audit.log (all git-ignored)
├── evidence/               # baseline and after scans, probes, ZAP reports
├── .github/workflows/security.yml
└── .env.example
```

## Getting Started

### Backend

```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Create `.env` in the project root from `.env.example`, and set at least a random `SECRET_KEY`:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Choose a model provider in `.env`: `LLM_PROVIDER=gemini` with a `GEMINI_API_KEY`, or `LLM_PROVIDER=ollama`
to use a free local model (log data then never leaves your machine).

Create a user (you will be asked for the password; minimum 12 characters):

```bash
python manage_users.py add alice --role analyst
python manage_users.py add bob --role admin
```

Run for development (binds to 127.0.0.1, debugger off unless `DEBUG=true`):

```bash
python app.py
```

Run in production with gunicorn instead of the Flask development server:

```bash
gunicorn --bind 127.0.0.1:5001 --workers 1 wsgi:app
```

Use one worker: the rate limiter keeps its counters in memory, so each extra worker would get its own allowance.

### Deploying the backend (Render)

`render.yaml` describes the service. Render generates `SECRET_KEY`; the values marked `sync: false` are entered in
the Render dashboard and never committed:

* `USERS_JSON`: hosts like Render have no shell or persistent disk for `data/users.json`, so users can be supplied
  as JSON instead. Generate an entry locally (the password is prompted for and only its scrypt hash is printed):

  ```bash
  python manage_users.py hash alice --role admin
  ```

  Merge several entries into one JSON object if you need more than one user.
* `GEMINI_API_KEY` (or set `LLM_PROVIDER=ollama` and `OLLAMA_URL` for a self-hosted model).

`ALLOWED_ORIGINS` must list the exact front-end origin, and `TRUST_PROXY_HOPS=1` makes the rate limiter see the
client IP behind Render's proxy. The audit log is written to the container's disk, which Render does not keep
between deploys.

### Frontend

```bash
cd frontend
npm ci
npm run dev
```

The Vite dev server proxies `/api/*` to the backend on `127.0.0.1:5001`.

### Tests and security checks

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest
bandit -r . -x ./tests
pip-audit -r requirements.txt
```

The same checks (plus Semgrep, Trivy, npm audit and Gitleaks) run in GitHub Actions on every push.

## Roles

| Role | Can do |
|---|---|
| analyst | upload, parse, extract IOCs, analyse threats, generate reports |
| admin | everything an analyst can, plus read the audit log (`GET /audit`) |
