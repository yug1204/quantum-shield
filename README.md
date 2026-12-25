# Quantum Shield

**AI-Powered Quantum Risk Assessment & Post-Quantum Cryptography Migration Platform (`QS-PQC-ME-102`)**

Identify classical cryptography vulnerabilities across multi-language codebases, certificates, and dependencies, score Quantum Readiness with the 5-factor model, generate and apply NIST PQC refactorings/wrappers, validate syntax and test suites, and export PDF audit reports.

---

## Architecture & Completed Phases

| Phase | Capabilities | Key Modules |
|-------|-------------|-------------|
| **Phase 1 — Ingestion** | GitHub clone, ZIP upload, local path ingestion, file classification, X.509/CSR/key/keystore inspection, 10-ecosystem dependency parsing, Alembic schema, Celery/Redis async jobs | `backend/app/routers/ingest.py`, `backend/app/worker.py`, `alembic/` |
| **Phase 2 — AST & Graph** | Python `ast`, Java, C/C++, JS/TS parsers, Call Graph, multi-language CFG & DFG, relational Graph DB (`ASTRecord`, `GraphNode`, `GraphEdge`), Neo4j Cypher export & HTTP sync | `parsers/`, `backend/app/routers/parse.py`, `backend/app/services/graph_sync.py` |
| **Phase 3 — Hybrid AI/Rule Scan** | Evidence-first rules (`QS001`–`QS010`), AST call-graph semantic detector, optional Hugging Face/OpenAI LLM enrichment | `backend/app/ai/detector.py`, `backend/app/routers/scan.py`, `backend/app/routers/analyze.py` |
| **Phase 4 — Quantum Risk Scoring** | 5-factor formula (`0.30*Severity + 0.20*Exposure + 0.20*Quantum + 0.15*Criticality + 0.15*Cost`), Readiness Score (`0–100`), per-file heatmap, `RiskScore` history | `backend/app/risk/risk_engine.py`, `backend/app/routers/risk.py` |
| **Phase 5 — Automated PQC Refactoring** | Migration impact analysis, unified diffs, automated modernization (`SHA-3`, `AES-GCM`, `secrets`), `pqc_shield_wrappers.py` (`liboqs`/Kyber/Dilithium), `MigrationHistory`, Git branch & GitHub PR automation | `backend/app/refactor/`, `backend/app/migration/`, `backend/app/routers/refactor.py` |
| **Phase 6 — Validation, Dashboard & Reports** | Syntax/AST validation, `pytest` runner, static re-scan delta, latency/memory benchmark, pure-Python PDF 1.4 audit report generator, React + Vite dashboard, `Users` | `backend/app/validation/`, `backend/app/services/pdf_report.py`, `backend/app/routers/validate.py`, `backend/app/routers/reports.py`, `frontend/` |

---

## Quick Start

### Backend
```bash
python -m venv .venv
.venv\Scripts\activate          # or: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
pytest -v
uvicorn backend.app.main:app --reload   # http://localhost:8000/docs
```

### Frontend
```bash
cd frontend
npm install
npm run dev                     # http://localhost:5173
```

### Docker Compose (FastAPI + PostgreSQL + Redis + React/Nginx)
```bash
docker compose up --build
```

### Deployment (Vercel + Render)
See [DEPLOY.md](DEPLOY.md) for step-by-step instructions to deploy the frontend on Vercel and the FastAPI backend + PostgreSQL database on Render using `render.yaml`.

---

## Core API Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/github`, `/upload`, `/local` | Ingest repository, inspect certs & dependencies |
| `POST` | `/website/scan` | Passive defensive website vulnerability & PQC scan (TLS/PQC, headers, cookies, mixed content, SRI, inline/same-origin JS crypto) |
| `GET` | `/website/scans` | List saved website scans and scores |
| `POST` | `/projects/{id}/ai-shield` | Run all 6 AI Web Dev Shield tools on a saved repo/website project and persist findings |
| `POST` | `/ai-shield/quick-scan` | Instant browser paste-and-scan across `.env`, auth/API code, Supabase/Firebase rules, and manifests |
| `POST` | `/ai-shield/fix-prompt` | Generate a structured 1-click "Fix-With-AI" repair prompt for Cursor, Claude, ChatGPT, Bolt, or Antigravity |
| `GET` | `/projects`, `/projects/{id}`, `/projects/{id}/files`, `/projects/{id}/certificates`, `/projects/{id}/dependencies` | Query ingested metadata |
| `POST` | `/projects/{id}/parse` | Parse ASTs (Python, Java, C, C++, JS, TS), CFG/DFG, and persist Call Graph |
| `GET` | `/projects/{id}/graph?format=json\|cypher` | Query Graph DB or export Neo4j Cypher |
| `POST` | `/projects/{id}/graph/sync` | Sync graph nodes & edges to Neo4j HTTP Cypher API |
| `POST` | `/jobs/analyze/{id}`, `GET /jobs/{job_id}` | Enqueue & poll async background analysis job |
| `POST` | `/scan`, `/projects/{id}/analyze` | Run rule + AST (+ optional LLM) vulnerability detection & risk scoring |
| `GET` | `/projects/{id}/risk`, `/risk`, `/history` | 5-factor quantum risk breakdown, heatmap, and audit timeline |
| `POST` | `/projects/{id}/migration-impact`, `/refactor/`, `/projects/{id}/migrate`, `/migrate` | Migration roadmap, advisory guidance, unified diffs, PQC wrappers, & PR automation |
| `POST` | `/projects/{id}/validate`, `/validate` | Syntax check, test execution, static re-scan, latency & memory benchmark |
| `GET` | `/projects/{id}/report?format=pdf\|json`, `/report`, `/dashboard` | PDF/JSON audit reports and aggregate dashboard metrics |
| `GET`/`POST` | `/users` | Team user/role registration |
| `GET` | `/health` | Health check |
