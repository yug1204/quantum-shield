from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import models  # noqa: F401 - register all SQLAlchemy tables
from .config import settings
from .db import Base, engine
from .routers import ai_shield, analyze, ingest, jobs, migration, parse, refactor, reports, risk, scan, tools, validate, website


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.repos_dir.mkdir(parents=True, exist_ok=True)
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title="Quantum Shield API", version="1.0.0", lifespan=lifespan)

_origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_origin_regex=settings.cors_origin_regex or None,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(ingest.router)
app.include_router(parse.router)
app.include_router(scan.router)
app.include_router(analyze.router)
app.include_router(migration.router)
app.include_router(refactor.router)
app.include_router(risk.router)
app.include_router(validate.router)
app.include_router(reports.router)
app.include_router(jobs.router)
app.include_router(tools.router)
app.include_router(website.router)
app.include_router(ai_shield.router)
