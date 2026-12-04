# demo-target — SecureFlow remediation edition

This repository is a deliberately small Flask application used as a **security-testing target** for SecureFlow. The original `main` branch is the vulnerable baseline. This remediation edition keeps the same four demonstration routes while fixing the unsafe implementation patterns.

> This is a teaching and scanner-validation application, not a production-ready business service. Do not expose it publicly without a proper threat model, authentication, authorization, rate limiting, monitoring, and deployment review.

## What the application does

| Route | Purpose |
|---|---|
| `GET /health` | Simple health check for the container |
| `GET /user?name=...` | Looks up a user in a local SQLite database |
| `GET /ping?host=...` | Checks reachability of a validated IP address or DNS hostname |
| `POST /load` | Parses a YAML request body safely |
| `POST /hash` | Produces a salted password hash from the request body |

The routes are intentionally small so security scanners can assess the code and the remediation can be demonstrated clearly.

## What changed compared with the vulnerable baseline

| Area | Original baseline | Remediation edition |
|---|---|---|
| SQL query | User input concatenated into SQL | Parameterized SQLite query |
| OS command | `shell=True` and concatenated input | Argument list, `shell=False`, host validation, timeout |
| YAML parsing | `yaml.load(..., Loader=yaml.Loader)` | `yaml.safe_load()` and parsing error handling |
| Password hashing | MD5 | Werkzeug salted password-hashing helper (scrypt by default) |
| Hardcoded secrets | Fake API key and database password in source | Removed; no application secrets are required |
| Flask runtime | Debug mode enabled and bound to all interfaces | Debug disabled; local development fallback binds to loopback |
| Container runtime | Old Python 3.9 Buster image; root process | Python 3.12 slim Bookworm; non-root user; Gunicorn |
| HTTP handling | No body-size limit or security headers | 16 KiB body limit and baseline security headers |
| Operational checks | No health endpoint | `/health` endpoint and Docker health check |
| Dependencies | Old pinned packages | Supported version ranges, resolved by the package installer |

### Important notes about the comparison

- The original repository history contains fake credential strings. Removing them from the current source does **not** erase them from Git history. Gitleaks may still report historical matches if it scans all commits.
- Do not add real secrets to this repository. If real credentials were ever committed, rotate them and remove them from history using an approved history-rewrite process.
- The password-hashing endpoint is a demonstration. A real authentication system must use per-user salts, account controls, safe password verification, and secure session management.
- The `/ping` endpoint still performs outbound network probes. In a real service, apply destination allowlists and network egress controls to prevent abuse and SSRF-like behavior.
- Dependency ranges are intentional. Resolve and review exact versions in CI; do not assume a version range alone proves that dependencies are vulnerability-free.

## Run locally

Python 3.12 is recommended.

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt
python -m app.main
```

The development server listens on `http://127.0.0.1:5000`.

## Run with Docker

```bash
docker build -t demo-target-secure .
docker run --rm -p 5000:5000 demo-target-secure
```

Then open `http://localhost:5000/health`.

## Example requests

```bash
curl "http://localhost:5000/user?name=alice"
curl "http://localhost:5000/ping?host=127.0.0.1"
curl -X POST "http://localhost:5000/load" \
  -H "Content-Type: application/yaml" \
  --data-binary $'service:\n  name: demo\n'
curl -X POST "http://localhost:5000/hash" --data "example-password"
```

## SecureFlow before-and-after demonstration

1. Keep the original vulnerable `main` branch and its first scan as the baseline.
2. Create a separate remediation branch from a clean starting point (instructions below).
3. Apply this remediation edition and push it.
4. Run the same SecureFlow scanners and policy against the new branch.
5. Compare findings by scanner, severity, resolved/new status, and decision.

Do not suppress scanner findings merely to obtain a PASS. Investigate any remaining finding and record whether it is a real issue, a historical secret, or a justified false positive.

## Create a clean-history remediation branch

The baseline contains intentionally fake secrets in its Git history. For a demonstration where Gitleaks should assess only the remediated snapshot, create an **orphan branch**. This preserves `main` unchanged while making the remediation branch start with a fresh root commit.

In a fresh local clone:

```powershell
git clone https://github.com/wiiam8/demo-target.git
cd demo-target
git switch --orphan secure-remediation
```

Copy the remediation files over the working tree, then:

```powershell
git add -A
git commit -m "feat: add hardened SecureFlow remediation target"
git push -u origin secure-remediation
```

An orphan branch has no parent commit. This is deliberate for this demo: it avoids carrying the baseline's fake-secret commit history into the new branch's Gitleaks history scan. It also means the branch is not a normal descendant of `main`; compare the two scans in SecureFlow as separate snapshots, not as a Git ancestry-based diff.

If you prefer a normal branch with shared history, create it from `main` instead—but expect Gitleaks to potentially report the old historical fake secrets.

## CI integration

The existing `.github/workflows/secureflow.yml` and `scripts/secureflow_ci.py` can remain in place. Configure `SECUREFLOW_URL` and `SECUREFLOW_TOKEN` as GitHub Actions repository secrets. Never put either value in a tracked file or command history.
