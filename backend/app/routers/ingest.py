"""Phase 1 endpoints: POST /github, POST /upload, POST /local, GET/DELETE /projects, files, certs, deps."""
from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File as FormFile, HTTPException, Query, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import Certificate, Dependency, File, Project, Repository
from ..schemas import (
    CertificateOut,
    DependencyOut,
    FileOut,
    GithubIngestRequest,
    LocalIngestRequest,
    ProjectOut,
    RepositoryOut,
)
from ..services.certificates import analyze_crypto_file
from ..services.dependencies import parse_manifest
from ..services.file_filter import is_dependency_manifest
from ..services.git_service import IngestionError, parse_github_url
from ..services.ingestion import ingest_github, ingest_local, ingest_zip

router = APIRouter()


def _extract_certs_and_deps(repo: Repository, result: dict) -> None:
    root = Path(result["local_path"]).resolve()
    for f in result["files"]:
        rel_path = f["path"]
        full = (root / rel_path).resolve()
        if root not in full.parents or not full.is_file():
            continue

        if f["kind"] in ("certificate", "key"):
            try:
                raw = full.read_bytes()
            except OSError:
                continue
            for art in analyze_crypto_file(rel_path, raw):
                repo.certificates.append(
                    Certificate(
                        file_path=rel_path,
                        kind=art.kind,
                        key_algorithm=art.key_algorithm,
                        key_size=art.key_size,
                        curve=art.curve,
                        subject=art.subject,
                        issuer=art.issuer,
                        signature_algorithm=art.signature_algorithm,
                        signature_hash=art.signature_hash,
                        not_before=art.not_before,
                        not_after=art.not_after,
                        is_self_signed=art.is_self_signed,
                        fingerprint_sha256=art.fingerprint_sha256,
                        quantum_vulnerable=art.quantum_vulnerable,
                        notes=art.notes,
                    )
                )

        if f["kind"] == "manifest" or is_dependency_manifest(rel_path):
            try:
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for dep in parse_manifest(rel_path, text):
                repo.dependencies.append(
                    Dependency(
                        ecosystem=dep.ecosystem,
                        name=dep.name,
                        version_spec=dep.version_spec,
                        scope=dep.scope,
                        manifest_path=rel_path,
                        is_crypto_library=dep.is_crypto_library,
                    )
                )


def _save(db: Session, project_name: str, result: dict, branch: str | None) -> Repository:
    project = Project(name=project_name)
    repo = Repository(
        project=project,
        source=result["source"],
        branch=branch,
        commit_sha=result["commit"],
        local_path=result["local_path"],
        summary=result["summary"],
    )
    repo.files = [File(**f) for f in result["files"]]
    _extract_certs_and_deps(repo, result)
    summary = dict(repo.summary or {})
    summary["certificates_found"] = len(repo.certificates)
    summary["dependencies_found"] = len(repo.dependencies)
    summary["crypto_dependencies"] = sum(1 for d in repo.dependencies if d.is_crypto_library)
    repo.summary = summary
    db.add(project)
    db.commit()
    db.refresh(repo)
    return repo


@router.post("/github", response_model=RepositoryOut, status_code=201)
def ingest_from_github(body: GithubIngestRequest, db: Session = Depends(get_db)):
    try:
        owner, name = parse_github_url(body.repo_url)
        result = ingest_github(
            body.repo_url,
            settings.repos_dir,
            body.branch,
            github_token=body.github_token,
        )
    except IngestionError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return _save(db, body.project_name or f"{owner}/{name}", result, body.branch)


@router.post("/upload", response_model=RepositoryOut, status_code=201)
async def ingest_from_zip(
    file: UploadFile = FormFile(...),
    project_name: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Please upload a .zip file.")
    limit = settings.max_upload_mb * 1024 * 1024
    with tempfile.TemporaryDirectory() as tmp:
        zpath = Path(tmp) / "upload.zip"
        size = 0
        with zpath.open("wb") as out:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(status_code=413, detail="Upload too large.")
                out.write(chunk)
        try:
            result = ingest_zip(zpath, settings.repos_dir, Path(file.filename).stem)
        except IngestionError as e:
            raise HTTPException(status_code=400, detail=str(e))
    return _save(db, project_name or Path(file.filename).stem, result, None)


@router.post("/local", response_model=RepositoryOut, status_code=201)
def ingest_from_local(body: LocalIngestRequest, db: Session = Depends(get_db)):
    if not settings.allow_local_ingestion:
        raise HTTPException(status_code=403, detail="Local path ingestion is disabled.")
    try:
        result = ingest_local(body.local_path)
    except IngestionError as e:
        raise HTTPException(status_code=400, detail=str(e))
    name = body.project_name or Path(body.local_path).name or "local-project"
    return _save(db, name, result, None)


@router.get("/projects", response_model=list[ProjectOut])
def list_projects(db: Session = Depends(get_db)):
    return db.scalars(select(Project).order_by(Project.id.desc())).all()


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: int, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    return project


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: int, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    db.delete(project)
    db.commit()
    return None


@router.get("/projects/{project_id}/files", response_model=list[FileOut])
def list_files(
    project_id: int,
    language: str | None = None,
    crypto_only: bool = False,
    db: Session = Depends(get_db),
):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    q = select(File).join(Repository).where(Repository.project_id == project_id)
    if language:
        q = q.where(File.language == language)
    files = db.scalars(q.order_by(File.path)).all()
    if crypto_only:
        files = [f for f in files if f.crypto_hints]
    return files


@router.get("/projects/{project_id}/certificates", response_model=list[CertificateOut])
def list_certificates(project_id: int, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    q = select(Certificate).join(Repository).where(Repository.project_id == project_id)
    return db.scalars(q.order_by(Certificate.file_path)).all()


@router.get("/projects/{project_id}/dependencies", response_model=list[DependencyOut])
def list_dependencies(
    project_id: int,
    crypto_only: bool = False,
    db: Session = Depends(get_db),
):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    q = select(Dependency).join(Repository).where(Repository.project_id == project_id)
    if crypto_only:
        q = q.where(Dependency.is_crypto_library.is_(True))
    return db.scalars(q.order_by(Dependency.ecosystem, Dependency.name)).all()
