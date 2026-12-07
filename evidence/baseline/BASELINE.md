# SOC Copilot: Baseline Security Assessment (before hardening)

**Date:** 7 December 2026
**Target:** `soc-copilot-ai` at commit `main` (last commit 11 July 2026), cloned to `pbl-soc-copilot/`
**Environment:** macOS, Python 3.12.1, backend run locally on `127.0.0.1:5001` with the repository's default
configuration (only `HOST` was changed from `0.0.0.0` to `127.0.0.1` so the debug server was not exposed to the network).
No Gemini API key was set, so no data left the machine.

## 1. Tools used

| Tool | Purpose | Output file |
|---|---|---|
| Gitleaks 8 | Secrets in all 18 commits of git history | `gitleaks.json` |
| Semgrep (rulesets `p/python`, `p/flask`, `p/react`, `p/secrets`) | Static analysis, backend and frontend | `semgrep.json`, `semgrep.txt` |
| Bandit | Python static analysis | `bandit.txt` |
| Trivy (`fs` mode) | Known vulnerabilities in `requirements.txt` and `package-lock.json` | `trivy.json`, `trivy.txt` |
| curl (manual probes P1 to P12) | Live behaviour of the running API | `probe-*.txt` |
| OWASP ZAP (`zaproxy/zap-stable`, `zap-api-scan.py`, passive + active) | Dynamic scan of every endpoint, driven by a hand-written OpenAPI spec | `../zap/zap-report.html`, `.json`, `.md`, `zap-console.txt`, `openapi.yaml` |
| Manual code review | Logic and design flaws tools cannot see | this file |

## 2. Summary of results

| Scanner | Result |
|---|---|
| Gitleaks | 0 secrets in history. `.env` was correctly git-ignored. |
| Semgrep | 0 findings. It did **not** detect the debug-mode or CORS issues, because both come from configuration values rather than code patterns. |
| Bandit | 4 findings, 1 real (bind to all interfaces), 1 false positive, 2 low |
| Trivy (Python) | **180 known vulnerabilities in 22 packages**: 7 critical, 74 high, 60 medium, 39 low |
| Trivy (npm) | 0 vulnerabilities |
| OWASP ZAP | 115 rules passed, 0 failed, 7 warnings: 1 medium (cross-domain misconfiguration), 4 low (error disclosure, server error codes, version banner, missing `X-Content-Type-Options`) |
| Live probes | 9 weaknesses confirmed, 2 controls confirmed working |

## 3. Findings

Severity uses a simple likelihood × impact rating for a tool that processes security logs.

| ID | Finding | Severity | STRIDE | Evidence |
|---|---|---|---|---|
| F1 | No authentication anywhere. The login page is a front-end mock that accepts any non-empty username and password; the backend has no auth on any route. | Critical | Spoofing, Elevation of privilege | `Login.jsx` lines 15-22; `probe-p3-p6.txt` (P3: `/parse` returns 200 with no credentials) |
| F2 | Werkzeug interactive debugger enabled by default (`DEBUG` defaults to `True`). `/console` is reachable with `EVALEX = true`; only a PIN stands between an attacker and running code on the server. | Critical | Elevation of privilege | `config.py` line 16; `probe-p1-p4.txt` (P4) |
| F3 | Server binds to all interfaces by default (`HOST=0.0.0.0`). Combined with F2, the debugger is exposed to the network. | High | Elevation of privilege | `config.py` line 10; Bandit B104 |
| F4 | Wildcard CORS. `CORS(app)` reflects any origin and allows every method, so any website a logged-in analyst visits can call the API. | High | Spoofing, Information disclosure | `app.py` line 13; `probe-p1-p4.txt` (P2: `Access-Control-Allow-Origin: https://evil.example`) |
| F5 | Prompt injection. Raw log text is inserted into the Gemini prompt with `str.replace`, with no separation of data and instructions. An attacker who can write a log line (for example a crafted user-agent or username) can tell the model to rate the incident as benign. | High | Tampering | `gemini_service.py` line 41, `threat_analysis_service.py` lines 44-48. **Code review only; live test needs an LLM (free Gemini key or local Ollama).** |
| F6 | 180 known CVEs from an over-broad `requirements.txt`. It pins 154 packages (it looks like a `pip freeze` of a whole environment), but the backend imports only 5 third-party packages (Flask, flask-cors, python-dotenv, google-generativeai, Werkzeug). Unused packages such as `torch`, `yt-dlp`, `pillow`, `stanza` and `datasets` carry most of the critical and high CVEs. | High | Elevation of privilege, DoS | `trivy.json`; `requirements.txt` |
| F7 | No upload size limit (`MAX_CONTENT_LENGTH` unset). A 25 MB file was accepted; JSON bodies sent to the LLM endpoints are also unbounded, which costs tokens. | Medium | Denial of service | `probe-p7.txt` |
| F8 | No rate limiting. 100 rapid requests all returned 200. On the LLM endpoints this also burns API quota. | Medium | Denial of service | `probe-p12.txt` |
| F9 | Uploads with the same name silently overwrite earlier files. A file containing "ORIGINAL EVIDENCE" was replaced by "TAMPERED" with no warning, which is serious for a tool that stores incident evidence. | Medium | Tampering, Repudiation | `probe-p9.txt` |
| F10 | File type is checked by extension only. A PNG image renamed `image.txt` was accepted. | Medium | Tampering | `probe-p8.txt`; `file_validator.py` |
| F11 | Internal error details are returned to the client (`str(e)`). Sending `null` as JSON to `/analyze` returns HTTP 500 with a Python exception message. | Low | Information disclosure | `probe-p3-p6.txt` (P5, P6) |
| F12 | No security headers (no `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`), and a version banner `Server: Werkzeug/3.1.8 Python/3.12.1`. | Low | Information disclosure | `probe-p1-p4.txt` (P1) |
| F13 | No audit logging of who uploaded or analysed what. Combined with F1, there is no way to attribute any action. | Low | Repudiation | Code review |
| F14 | Incident report IDs use `random.randint(1000, 9999)`: only 9,000 values per day, predictable and can collide. | Low | Tampering | `report_service.py` line 24; Bandit B311 |
| F15 | Dead code: `services/parser.py` is never imported and contains a silent `try/except/pass`. | Info | n/a | Bandit B110 |
| F16 | 4 high-severity CVEs in frontend build tools (vite dev server, postcss, nanoid, source-map-js). Found later with `npm audit`; Trivy missed them because it skips npm dev dependencies by default. | Medium (build/dev time only) | Elevation of privilege, Information disclosure | `npm-audit-before.json` |

### Controls that already work (keep these)

| Control | Test | Result |
|---|---|---|
| Filename sanitising (`secure_filename`) | P10: upload with filename `../../../tmp/pbl-probe.txt` | Stored as `tmp_pbl-probe.txt` inside `data/uploads`; nothing written outside |
| Extension allow-list | P11: upload `probe.py` | Rejected with HTTP 400 |
| Secrets kept out of git | Gitleaks over all 18 commits | No leaks |
| Front-end dependencies | Trivy on `package-lock.json` | 0 known vulnerabilities |

## 4. OWASP ZAP results and what ZAP missed

ZAP ran from Docker against the local backend (`host.docker.internal:5001`) with an OpenAPI description of the six
endpoints (`../zap/openapi.yaml`), so it could reach JSON and multipart routes that a crawler would not find.

| ZAP alert | Risk | Count | Maps to |
|---|---|---|---|
| Cross-Domain Misconfiguration (10098) | Medium | 5 | F4 wildcard CORS |
| Application Error Disclosure (90022) | Low | 1 | F11 |
| Information Disclosure: Debug Error Messages (10023) | Low | 1 | F11 |
| A Server Error response code was returned (100000) | Low | 3 | F11, new detail below |
| Server Leaks Version Information (10036) | Low | 5 | F12 |
| X-Content-Type-Options Header Missing (10021) | Low | 1 | F12 |
| Unexpected Content-Type was returned (100001) | Low | 14 | 404 pages are HTML on a JSON API; minor |

**New detail from ZAP (F11a):** malformed JSON sent to `/report` returns **HTTP 500** instead of 400. Flask's
`request.get_json()` raises a `BadRequest`, but the route's catch-all `except Exception` turns it into a 500 and puts
the exception text in the response body. Seen in `../zap/server.log`.

**What ZAP did not find**, although manual testing confirmed it:

| Missed issue | Why ZAP missed it |
|---|---|
| F1 no authentication | ZAP has no way to know the API should require a login; every request "succeeded". |
| F2 debugger console at `/console` | `/console` is not in the API description, and API scans don't guess paths. |
| F5 prompt injection | No LLM was configured, and ZAP has no prompt-injection rules. |
| F6 vulnerable dependencies | Out of scope for a dynamic scanner. |
| F7 to F10 upload size, rate limit, overwrite, content type | These are business-logic issues; ZAP's generated file upload used an extension the app rejects (400), so the upload path was barely exercised. |

Takeaway for the report: one tool type is not enough. Static scanners (Semgrep, Bandit), dependency scanning (Trivy),
dynamic scanning (ZAP) and manual testing each found issues the others did not.

## 5. Bandit triage

| Bandit ID | Location | Verdict |
|---|---|---|
| B104 bind all interfaces | `config.py:10` | **Real** (F3) |
| B104 bind all interfaces | `parser_service.py:107` | False positive: the code filters the string "0.0.0.0" out of extracted IPs |
| B311 weak random | `report_service.py:24` | Real but low (F14) |
| B110 try/except/pass | `services/parser.py:27` | Real, in dead code (F15) |

## 6. Suggested fix order for the "after" phase

1. F2, F3: `DEBUG` off by default, bind to `127.0.0.1`, run behind gunicorn.
2. F6: replace `requirements.txt` with the 5 real dependencies at patched versions; re-run Trivy.
3. F1, F13: real backend authentication (hashed passwords, signed sessions or JWT), roles such as analyst and admin, and an audit log.
4. F4: CORS restricted to the front-end origin.
5. F5: wrap log data in delimiters, add a system instruction that log content is data, validate the model output against a schema, and build a prompt-injection test set.
6. F7 to F10: `MAX_CONTENT_LENGTH`, Flask-Limiter, unique stored filenames (UUID plus SHA-256 hash), content sniffing.
7. F11, F12: generic error messages, security headers (Flask-Talisman), hide the server banner.
8. Add a GitHub Actions pipeline running Semgrep, Bandit, Trivy and Gitleaks so these checks repeat on every push.

## 7. How to reproduce

```bash
cd pbl-soc-copilot
gitleaks detect --source . --report-path evidence/baseline/gitleaks.json
semgrep scan --config p/python --config p/flask --config p/react --config p/secrets --metrics=off .
bandit -r backend
trivy fs --scanners vuln,secret,misconfig .
# live probes: start backend with HOST=127.0.0.1 PORT=5001, then run the curl commands recorded in probe-*.txt
# ZAP API scan (backend running on 127.0.0.1:5001):
cd evidence/zap
docker run --rm -v "$PWD":/zap/wrk:rw zaproxy/zap-stable zap-api-scan.py \
  -t /zap/wrk/openapi.yaml -f openapi -r zap-report.html -J zap-report.json -w zap-report.md -I
```
