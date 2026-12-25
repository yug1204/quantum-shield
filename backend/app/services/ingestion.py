"""Phase 1 pipeline: clone/extract/local -> scan -> JSON in the shared parser schema."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from .file_filter import ScannedFile, scan_directory, summarize
from .git_service import IngestionError, clone_repo, extract_zip

SCHEMA_VERSION = "1.0"


def build_ingestion_result(source: str, local_path: Path, commit: str | None, files: list[ScannedFile]) -> dict:
    """Shared JSON contract that Phase 2 reads. See schemas/ingestion_output.schema.json."""
    return {
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "local_path": str(local_path),
        "commit": commit,
        "summary": summarize(files),
        "files": [asdict(f) for f in files],
    }


def ingest_github(
    url: str,
    base_dir: Path,
    branch: str | None = None,
    *,
    allow_local: bool = False,
    github_token: str | None = None,
) -> dict:
    path, sha = clone_repo(url, base_dir, branch, allow_local=allow_local, github_token=github_token)
    files = scan_directory(path)
    return build_ingestion_result(url, path, sha, files)


def ingest_zip(zip_path: Path, base_dir: Path, label: str = "upload") -> dict:
    path = extract_zip(zip_path, base_dir, label)
    files = scan_directory(path)
    return build_ingestion_result(f"upload:{label}", path, None, files)


def ingest_local(local_path: str | Path) -> dict:
    path = Path(local_path).resolve()
    if not path.is_dir():
        raise IngestionError(f"Local directory does not exist: {local_path}")
    files = scan_directory(path)
    return build_ingestion_result(f"local:{path}", path, None, files)
