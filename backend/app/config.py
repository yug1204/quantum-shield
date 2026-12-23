from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # SQLite for quick local dev; docker-compose / Render overrides this with PostgreSQL.
    database_url: str = "sqlite:///./quantum_shield.db"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://localhost"
    cors_origin_regex: str | None = None
    repos_dir: Path = Path("data/repos")
    reports_dir: Path = Path("data/reports")
    max_upload_mb: int = 50
    allow_local_ingestion: bool = True
    github_token: str | None = None
    # Optional Phase 3 LLM / HuggingFace inference endpoint
    llm_endpoint: str | None = None
    llm_api_key: str | None = None
    llm_model: str = "codellama/CodeLlama-7b-Instruct-hf"
    # Optional Phase 1-2 async worker & Neo4j Graph DB sync
    redis_url: str = "redis://localhost:6379/0"
    use_celery: bool = False
    neo4j_url: str | None = None
    neo4j_user: str = "neo4j"
    neo4j_password: str = "neo4j"

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_database_url(cls, value: str) -> str:
        if isinstance(value, str):
            if value.startswith("postgres://"):
                return "postgresql+psycopg2://" + value[len("postgres://") :]
            if value.startswith("postgresql://"):
                return "postgresql+psycopg2://" + value[len("postgresql://") :]
        return value


settings = Settings()
