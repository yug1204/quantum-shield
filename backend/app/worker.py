"""Async background task runner: Celery + Redis when enabled/installed, ThreadPool fallback otherwise."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Callable
import uuid

from .config import settings
from .db import SessionLocal

try:
    from celery import Celery  # type: ignore[import-not-found]
except ImportError:
    Celery = None

celery_app = (
    Celery("quantum_shield", broker=settings.redis_url, backend=settings.redis_url)
    if Celery is not None
    else None
)

_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="qs-worker")
_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = Lock()


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_project_analysis_task(project_id: int, session_factory: Callable = SessionLocal) -> dict[str, Any]:
    """Execute full project analysis (parse + AST/rule scan + 5-factor risk)."""
    from .routers.analyze import analyze_project

    db = session_factory()
    try:
        result = analyze_project(project_id=project_id, db=db)
        return {
            "project_id": project_id,
            "total_findings": result["total_findings"],
            "project_risk_score": result["project_risk_score"],
            "project_risk_tier": result["project_risk_tier"],
            "readiness_score": result["quantum_risk"]["readiness_score"],
        }
    finally:
        db.close()


if celery_app is not None:
    @celery_app.task(name="quantum_shield.analyze_project")
    def celery_analyze_project(project_id: int) -> dict[str, Any]:
        return run_project_analysis_task(project_id)


def submit_analysis_job(project_id: int, session_factory: Callable = SessionLocal) -> dict[str, Any]:
    """Queue an async project analysis job and return job metadata."""
    if settings.use_celery and celery_app is not None:
        task = celery_analyze_project.delay(project_id)
        job = {
            "job_id": str(task.id),
            "backend": "celery",
            "project_id": project_id,
            "status": "queued",
            "created_at": _utc_iso(),
            "finished_at": None,
            "result": None,
            "error": None,
        }
        with _JOBS_LOCK:
            _JOBS[job["job_id"]] = job
        return dict(job)

    job_id = str(uuid.uuid4())
    job = {
        "job_id": job_id,
        "backend": "threadpool",
        "project_id": project_id,
        "status": "queued",
        "created_at": _utc_iso(),
        "finished_at": None,
        "result": None,
        "error": None,
    }
    with _JOBS_LOCK:
        _JOBS[job_id] = job

    def _runner() -> None:
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = "running"
        try:
            res = run_project_analysis_task(project_id, session_factory=session_factory)
            with _JOBS_LOCK:
                _JOBS[job_id]["status"] = "completed"
                _JOBS[job_id]["result"] = res
                _JOBS[job_id]["finished_at"] = _utc_iso()
        except Exception as exc:
            with _JOBS_LOCK:
                _JOBS[job_id]["status"] = "failed"
                _JOBS[job_id]["error"] = str(exc)
                _JOBS[job_id]["finished_at"] = _utc_iso()

    _EXECUTOR.submit(_runner)
    return dict(job)


def get_job_status(job_id: str) -> dict[str, Any] | None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return None
        snapshot = dict(job)

    if snapshot["backend"] == "celery" and celery_app is not None:
        res = celery_app.AsyncResult(job_id)
        snapshot["status"] = res.status.lower()
        if res.ready():
            if res.successful():
                snapshot["result"] = res.result
            else:
                snapshot["error"] = str(res.result)
    return snapshot


def list_jobs() -> list[dict[str, Any]]:
    with _JOBS_LOCK:
        return [dict(v) for v in reversed(list(_JOBS.values()))][:50]
