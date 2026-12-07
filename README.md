# AD Security Analyzer

Finds risky configurations in an Active Directory domain, scores the overall
risk, and uses a **local** AI model to explain each problem and plan verified
fixes. No data leaves your network.

![tests](../../actions/workflows/tests.yml/badge.svg)

## What it does

- **Detects** 13 misconfiguration types: privileged accounts with passwords
  that never expire, disabled accounts still in Domain Admins, stale
  computers, empty groups, disabled firewalls, outdated updates and more.
- **Scores** the domain from 0 to 100, counting each finding type once, so
  every fix raises the score; the Reports page shows what each fix is worth.
- **Explains** with a local LLM (Ollama, e.g. `qwen2.5:7b`): an investigation
  report and an "Ask AI" chat about your own directory.
- **Checks the AI.** Guardrails remove invented finding IDs, reject
  relationships and attack paths the data doesn't support, and make sure
  every finding has a fix. Every command shown comes from reviewed code,
  never from the model.
- **Fixes** with verify / fix / rollback PowerShell playbooks, mapped to
  MITRE ATT&CK.
- **Reads a real domain** over LDAP (read-only, NTLM), or uses bundled sample
  data.

## Screenshots

| Overview | AI investigation |
|---|---|
| ![Overview: security score, findings by severity, top risky objects](docs/images/overview.png) | ![AI investigation report checked by guardrails](docs/images/ai-investigation.png) |

| Ask AI | Remediation playbook |
|---|---|
| ![Ask AI chat with verified finding citations](docs/images/ask-ai.png) | ![Finding with verify / fix / rollback playbook and AI explanation](docs/images/findings-playbook.png) |

## Architecture

```
Domain controller ─LDAP─┐
Sample data (JSON) ─────┼─► FastAPI backend ─► PostgreSQL
This machine ───────────┘   collectors → analyzers → risk engine
                            AI service + guardrails ◄─► Ollama (local)
                            remediation playbooks
                                   ▲
                          REST + bearer token
                                   │
                         Streamlit dashboard ◄── HTTPS (Caddy) ◄── browser
```

| Folder | Contents |
|---|---|
| `backend/` | FastAPI app, auth, models, collectors, analyzers, AI and LDAP services |
| `frontend/` | Streamlit dashboard and sign-in screens |
| `data/` | Sample Active Directory data |
| `tests/` | 118 pytest tests (Ollama and LDAP are mocked) |
| `deploy/` | Caddy (HTTPS) config |
| `docs/` | Deployment, AI design, AD lab setup |

## Quick start (local)

Requires Python 3.13, PostgreSQL (or SQLite) and [Ollama](https://ollama.com).

```bash
python -m venv venv
venv\Scripts\activate            # Windows  (Linux/macOS: source venv/bin/activate)
pip install -r requirements.txt
ollama pull qwen2.5:7b           # or llama3.2:3b on 8 GB RAM

cp .env.example .env             # set DATABASE_URL (sqlite:///./adlab.db works too)
python -m backend.create_admin   # first admin account (hidden password)

uvicorn backend.main:app --reload
streamlit run frontend/app.py    # second terminal → http://localhost:8501
```

Click **Run security analysis** for the sample data, or set the `LDAP_*`
values in `.env` and click **Sync from Active Directory**.

## Deploy (Docker Compose)

```bash
cp .env.example .env             # set POSTGRES_PASSWORD, AUTH_SECRET_KEY, SITE_ADDRESS
docker compose up -d --build
docker compose exec backend python -m backend.create_admin
```

Open `https://localhost`. Full guide: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
Run it only inside your lab network, never on the internet.

## Security of the app itself

- Every API endpoint except the home page and sign-in needs a signed bearer
  token (HMAC-SHA256, 8-hour expiry), re-checked against the database on each
  call.
- AD sync and data import need the Admin role; self-signup is off by default.
- Five failed sign-ins lock a username for 5 minutes; passwords need 12+
  characters.
- LDAP access is read-only with a normal, non-admin account.

## Tests

```bash
pytest -q
```

## Documentation

- [Deployment](docs/DEPLOYMENT.md)
- [AI integration and guardrails](docs/AI_INTEGRATION.md)
- [Building the Active Directory lab](docs/AD_LAB_SETUP.md)
