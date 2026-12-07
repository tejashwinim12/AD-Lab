# AI integration (Ollama)

## How it works

```
Analyzers (code)  ──►  Findings  ──►  Ollama (JSON schema)  ──►  Guardrails  ──►  Playbooks  ──►  Saved report
  detect problems                     explains & prioritises      check vs data     exact commands
```

The split of responsibilities is the main design decision:

| Job | Done by | Why |
|---|---|---|
| Detect problems | Analyzers (code) | Deterministic, testable |
| Risk score | `risk_engine.py` | The model never invents a score |
| Explain, prioritise, connect findings | Llama via Ollama | What LLMs are good at |
| Check the AI answer | `validate_report()` | Small models hallucinate |
| PowerShell / bash commands | `remediation_catalog.py` | Commands must be correct, so the AI never writes them |

### Guardrails applied to every AI answer

1. **Schema**: Ollama's `format` option forces JSON matching `AIReportOutput`.
2. **Invented IDs**: finding IDs that don't exist are removed. Items left with no real evidence are dropped.
3. **Relationships and attack paths** must cite 2 or more findings whose objects are linked in the data, either the same object or a user→group membership. Anything else is rejected.
4. **Remediation plan is built by code**: one group per finding type (R1, R2, …), sorted by severity, so every finding always has a fix.
5. **Second, focused model call** writes a "why it matters" note per group. Its schema makes every group key *required*, so the model can't skip groups. Small models (3B) left the notes empty when they were part of the main report. Unknown group keys are dropped.
6. The raw answers of both calls are saved with the report ("Raw model output" in the UI).

The Guardrails panel in the UI shows how much was corrected in each report.

## Ask AI (chat)

Every question gets a fresh snapshot of the findings, users, groups,
memberships, computers, risk score and the verified fix commands as its
system prompt (objects with findings first, other lists capped at 60).
The model may only quote commands from that list. Every `#id` it cites is
checked: real ones become chips with their playbook, invented ones are
flagged as "Unverified reference".

## Setup on a laptop

```bash
# 1. Install Ollama from https://ollama.com, then:
ollama pull llama3.2:3b          # ~2 GB, fine on 8 GB RAM
# optional, if you have 16 GB RAM:
ollama pull qwen2.5:7b

# 2. Configure
cp .env.example .env              # set DATABASE_URL and OLLAMA_MODEL

# 3. Run
uvicorn backend.main:app --reload
streamlit run frontend/app.py
```

In the dashboard: **Run security analysis**, then go to **AI Investigation** and click **Generate new AI report**.
On a laptop CPU a report takes about 1–5 minutes. It is saved, so later visits are instant.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/ai/health` | Is Ollama running, is the model pulled |
| POST | `/ai/reports` | Generate and save a new report (slow) |
| GET | `/ai/reports` | Report history |
| GET | `/ai/reports/latest`, `/ai/reports/{id}` | Read a saved report |
| POST | `/ai/findings/{id}/explain` | AI explanation of one finding |
| GET | `/remediation` | Verified playbook for every finding |
| POST | `/ai/chat/stream` | "Ask AI" chat, streamed as plain text |
| POST | `/ai/chat` | Same, full answer + `cited_ids` / `invented_ids` |
| GET | `/risk-score` | Environment score + what each fix is worth |
| GET | `/ai/investigate` | Latest report (kept for compatibility) |

If Ollama is offline, `POST /ai/reports` still saves a report built without AI (status `fallback`).

## Tests

`pytest` uses a temporary SQLite database (see `tests/conftest.py`), never your PostgreSQL one.
AI tests mock Ollama, so they run without a model.
