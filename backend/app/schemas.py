from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class GithubIngestRequest(BaseModel):
    repo_url: str = Field(examples=["https://github.com/pallets/flask"])
    branch: str | None = None
    project_name: str | None = None
    github_token: str | None = None


class LocalIngestRequest(BaseModel):
    local_path: str
    project_name: str | None = None


class FileOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    path: str
    language: str
    kind: str
    size_bytes: int
    sha256: str
    line_count: int
    crypto_hints: list[str]


class DependencyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    repo_id: int
    ecosystem: str
    name: str
    version_spec: str | None
    scope: str | None
    manifest_path: str
    is_crypto_library: bool


class CertificateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    repo_id: int
    file_path: str
    kind: str
    key_algorithm: str | None
    key_size: int | None
    curve: str | None
    subject: str | None
    issuer: str | None
    signature_algorithm: str | None
    signature_hash: str | None
    not_before: datetime | None
    not_after: datetime | None
    is_self_signed: bool | None
    fingerprint_sha256: str | None
    quantum_vulnerable: bool
    notes: list[str]


class RepositoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    source: str
    branch: str | None
    commit_sha: str | None
    summary: dict
    created_at: datetime


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None = None
    created_at: datetime
    repositories: list[RepositoryOut] = []
