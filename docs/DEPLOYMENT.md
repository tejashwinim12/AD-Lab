# Deployment (Docker Compose)

The app runs as five containers on one machine inside your lab network.
Only Caddy is published (HTTPS on 443, redirect on 80); the backend, the
database and the dashboard are reachable only inside the compose network.

```
browser ──HTTPS──► caddy ──► frontend (Streamlit) ──► backend (FastAPI) ──► db (PostgreSQL)
                                                          │        └──────► Ollama (host, or --profile ollama)
                                                          └──LDAP──► domain controller
```

It must run where it can reach the domain controller (e.g. the host-only
network 192.168.56.0/24). Do not expose it to the internet: it holds a map of
your domain's weak spots.

## 1. Requirements

- Docker Desktop (Windows/macOS) or Docker Engine + Compose plugin (Linux)
- Ollama on the same machine (recommended: keeps GPU access), or the bundled
  Ollama container (CPU only on most laptops)

## 2. Configure

```bash
cp .env.example .env
```

Fill in at least:

| Setting | Value |
|---|---|
| `POSTGRES_PASSWORD` | a long random password |
| `AUTH_SECRET_KEY` | `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `SITE_ADDRESS` | `localhost`, or the name users type, e.g. `adlab.lab.local` |
| `LDAP_SERVER`, `LDAP_USER`, `LDAP_PASSWORD` | optional, for a real domain |

**Ollama on the host (Windows):** containers reach it at
`host.docker.internal:11434`, which needs Ollama to listen on all interfaces:

```powershell
[Environment]::SetEnvironmentVariable("OLLAMA_HOST", "0.0.0.0", "User")
```

Then quit and restart Ollama. Allow it through Windows Firewall for private
networks only.

**Ollama in a container instead:** set `DOCKER_OLLAMA_URL=http://ollama:11434`
in `.env` and add `--profile ollama` to the commands below, then
`docker compose exec ollama ollama pull qwen2.5:7b`.

## 3. Start

```bash
docker compose up -d --build
docker compose exec backend python -m backend.create_admin   # first admin, hidden password
docker compose ps                                           # all "healthy" / "running"
```

Open `https://localhost` (or `https://<SITE_ADDRESS>`).

## 4. HTTPS certificate

Caddy issues certificates from its own local authority (`tls internal`), so
browsers warn until you trust its root once:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
```

Windows: double-click `caddy-root.crt` → Install Certificate → Local Machine →
"Trusted Root Certification Authorities". For a name other than `localhost`,
add it to DNS on the DC (or to the hosts file) pointing at this machine.

## 5. Day to day

| Task | Command |
|---|---|
| Logs | `docker compose logs -f backend` |
| Update after code changes | `docker compose up -d --build` |
| Add an analyst | `docker compose exec backend python -m backend.create_admin --username NAME --role Analyst` |
| Reset a password | `docker compose exec backend python -m backend.create_admin --reset-password NAME` |
| Back up the database | `docker compose exec db pg_dump -U adlab adlab > backup.sql` |
| Restore | `docker compose exec -T db psql -U adlab adlab < backup.sql` |
| Stop | `docker compose down` (data stays in volumes) |

## Notes

- The backend runs one worker: the sign-in lockout counter is kept in memory.
- `docker compose down -v` deletes the volumes, including the database.
- Rotating `AUTH_SECRET_KEY` signs everyone out.
