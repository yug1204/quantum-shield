# Deploying Quantum Shield (Vercel + Render)

This guide deploys the **React/Vite frontend on Vercel** and the **FastAPI backend + PostgreSQL database on Render** using the included `render.yaml` blueprint.

## A. Backend & Database on Render

1. Open [render.com](https://render.com) → **New** → **Blueprint**.
2. Select the GitHub repository **`yug1204/quantum-shield`** and click **Apply**.
   - Render creates two resources from `render.yaml`:
     - `quantum-shield-db` (free PostgreSQL database)
     - `quantum-shield-api` (free Docker web service)
3. Wait for the first deploy to finish, then open `<your-render-url>/health` (e.g. `https://quantum-shield-api.onrender.com/health`).
   - It should return `{"status":"ok"}`.
4. Copy that Render base URL (without a trailing slash).

## B. Frontend on Vercel

1. Open [vercel.com](https://vercel.com) → **Add New** → **Project**.
2. Import **`yug1204/quantum-shield`**.
3. Configure the project:
   - **Root Directory**: `frontend`
   - **Framework Preset**: Vite
   - **Build Command**: `npm run build`
   - **Output Directory**: `dist`
4. Add an **Environment Variable**:
   - `VITE_API_URL` = your Render backend URL (no trailing slash, e.g. `https://quantum-shield-api.onrender.com`)
5. Click **Deploy**.
6. Open your Vercel URL — the sidebar status indicator should show **API online**.

## Environment Variables

### Backend (Render)

| Variable | Value / Purpose |
|---|---|
| `DATABASE_URL` | Injected from `quantum-shield-db` (`postgres://` / `postgresql://` is automatically rewritten to `postgresql+psycopg2://`) |
| `CORS_ORIGINS` | Comma-separated allowed origins (defaults to localhost dev origins) |
| `CORS_ORIGIN_REGEX` | Set to `https://.*\.vercel\.app` in `render.yaml`; you can replace with your exact Vercel domain in `CORS_ORIGINS` to tighten it later |
| `ALLOW_LOCAL_INGESTION` | Set to `false` in production so public users cannot read server filesystem paths via `POST /local` |
| `REPOS_DIR` | `/tmp/qs/repos` (ephemeral storage for cloned/uploaded repos) |
| `REPORTS_DIR` | `/tmp/qs/reports` (ephemeral storage for generated audit PDFs/JSON) |
| `GITHUB_TOKEN` | *(Optional)* GitHub PAT for default PR automation |
| `LLM_ENDPOINT` / `LLM_API_KEY` / `LLM_MODEL` | *(Optional)* External OpenAI/HF-compatible endpoint for LLM enrichment |
| `NEO4J_URL` / `NEO4J_USER` / `NEO4J_PASSWORD` | *(Optional)* External Neo4j instance for graph sync |

### Frontend (Vercel)

| Variable | Value / Purpose |
|---|---|
| `VITE_API_URL` | Base URL of your deployed Render backend (no trailing slash) |

## Free-Tier Notes

- **Render web service sleep**: Free services spin down after ~15 minutes of inactivity; the first request after idle takes ~50 seconds.
- **Render free PostgreSQL expiry**: Free Render Postgres databases expire after 30 days.
- **Ephemeral files**: Cloned/uploaded repositories and generated report files live in `/tmp/qs/...` and are cleared when the Render instance restarts.
- **Tightening CORS**: Once you have your final Vercel domain (e.g. `https://quantum-shield.vercel.app`), you can set `CORS_ORIGINS` to that exact URL and clear `CORS_ORIGIN_REGEX`.
