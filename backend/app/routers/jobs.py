"""Async background job endpoints: POST /jobs/analyze/{project_id}, GET /jobs, GET /jobs/{job_id}."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session, sessionmaker

from ..db import get_db
from ..models import Project
from ..worker import get_job_status, list_jobs, submit_analysis_job

router = APIRouter(prefix="/jobs", tags=["Async Jobs"])


@router.post("/analyze/{project_id}", status_code=202)
def enqueue_project_analysis(project_id: int, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    bind = db.get_bind()
    session_factory = sessionmaker(bind=bind, autoflush=False, expire_on_commit=False)
    return submit_analysis_job(project_id, session_factory=session_factory)


@router.get("")
def get_all_jobs():
    return list_jobs()


@router.get("/{job_id}")
def get_job(job_id: str):
    job = get_job_status(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")
    return job
