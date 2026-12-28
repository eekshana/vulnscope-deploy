# VulnScope — Deployable ASPM MVP

Full-stack first release based on the original `index.html` design and project brief. React + TypeScript frontend, FastAPI API, PostgreSQL, Alembic migrations and Docker Compose.

## Features included
- JWT login and registration, bcrypt password hashes, backend role checks
- First registered user becomes Administrator; later users become Analysts
- Dashboard metrics and severity/remediation charts based on PostgreSQL data
- Application create/list, metadata and criticality/exposure fields
- Finding create/list, contextual risk score and status workflow
- Trivy JSON and SARIF 2.1 JSON file imports (10 MB cap, duplicate CVE skip)
- CSV findings report download
- Audit records for application creation/update/delete, finding create/status change and imports
- Responsive dark-navy/purple UI inspired by supplied `index.html`
- Swagger API docs at `/docs`

## Quick deploy with Docker
1. Install Docker Desktop / Docker Engine with Compose.
2. Copy `.env.example` to `.env`.
3. Set strong unique values for `POSTGRES_PASSWORD` and `SECRET_KEY`.
4. Run:
   ```bash
   docker compose up --build -d
   ```
5. Open **http://localhost:8080** and register the first administrator account.
6. API docs: **http://localhost:8000/docs**
7. Stop: `docker compose down`. Persisted PostgreSQL data remains in volume. To erase it: `docker compose down -v`.

## Deploy to a server
- Use Docker Compose on a Linux host with inbound 80/443 allowed.
- Put a TLS reverse proxy (Caddy, Traefik, or Nginx) in front of port 8080.
- Change default secrets and configure `CORS_ORIGINS` to the real frontend origin.
- Do not expose PostgreSQL port publicly.
- Use HTTPS in production and a secure token/session strategy appropriate to your threat model.

## Local development
Backend:
```bash
cd backend
python -m venv .venv
# activate venv
pip install -r requirements.txt
export DATABASE_URL='postgresql+psycopg://vulnscope:change-me@localhost:5432/vulnscope'
export SECRET_KEY='replace-me'
alembic upgrade head
uvicorn app.main:app --reload
```
Frontend:
```bash
cd frontend
npm install
npm run dev
```
Vite dev server uses `/api` as a same-origin path; for local development configure a proxy in `vite.config.ts` to `http://localhost:8000`, or run frontend through Docker/nginx and use the API directly with a proxy. Docker deployment is the ready-to-run path.

## Import formats
- Trivy JSON: report JSON with `Results[]` and nested `Vulnerabilities[]`.
- SARIF: JSON containing `runs[].results[]`.
Imports currently attach to the first registered application. Choose/create your target app before import; application selection in import UI and parser coverage are planned improvements. Import only authorized scanner output.

## MVP scope / known limitations
- No live scanner connectors; file-based import only.
- NVD, CISA KEV and EPSS external feeds not wired in this release.
- SBOM, PDF reporting, AI assistant, assets/dependencies module, advanced organization tenancy and account administration are not included yet.
- JWT stored in browser localStorage; production hardening should consider secure HttpOnly cookies, refresh/revocation, rate limits, email verification and password reset.
- This MVP is a functional starting release, not a certified production security product. Demo data is not automatically inserted; users add apps/findings or import a file.
