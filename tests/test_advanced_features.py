"""Tests for multi-language CFG/DFG, Java/C/JS PQC wrappers, async jobs, Neo4j sync, and Alembic."""
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app import db as dbmod  # noqa: E402
from backend.app.config import settings  # noqa: E402
from backend.app.main import app  # noqa: E402
from backend.app.refactor.refactor_engine import plan_and_apply_migrations  # noqa: E402
from parsers import parse_project  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    dbmod.Base.metadata.create_all(bind=engine)

    def override():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[dbmod.get_db] = override
    settings.repos_dir = tmp_path / "repos"
    settings.reports_dir = tmp_path / "reports"
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_multilang_cfg_dfg_and_wrappers(tmp_path):
    (tmp_path / "Signer.java").write_text(
        'import java.security.KeyPairGenerator;\n'
        'class Signer {\n'
        '    void make(int bits) {\n'
        '        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
        '        if (bits > 0) { kpg.initialize(bits); }\n'
        '    }\n'
        '}\n'
    )
    (tmp_path / "auth.js").write_text(
        'const crypto = require("crypto");\n'
        'function digest(pw) {\n'
        '    const h = crypto.createHash("sha1");\n'
        '    return h.update(pw);\n'
        '}\n'
    )
    (tmp_path / "key.c").write_text(
        '#include <openssl/rsa.h>\n'
        'int make_key(void) {\n'
        '    RSA *r = RSA_new();\n'
        '    return r != 0;\n'
        '}\n'
    )

    parsed = parse_project(
        tmp_path,
        [
            {"path": "Signer.java", "language": "java", "kind": "source"},
            {"path": "auth.js", "language": "javascript", "kind": "source"},
            {"path": "key.c", "language": "c", "kind": "source"},
        ],
    )
    assert parsed["summary"]["files_with_flow_graphs"] == 3
    assert len(parsed["flow_graphs"]["Signer.java"]["cfg"]["graphs"]) == 1
    assert len(parsed["flow_graphs"]["auth.js"]["dfg"]["graphs"][0]["definitions"]) >= 1
    assert len(parsed["flow_graphs"]["key.c"]["cfg"]["graphs"][0]["nodes"]) >= 3

    mig = plan_and_apply_migrations(
        repo_root=tmp_path,
        findings=[
            {"file_path": "Signer.java", "line_number": 4, "rule_id": "QS001", "algorithm": "RSA"},
            {"file_path": "key.c", "line_number": 3, "rule_id": "QS001", "algorithm": "RSA"},
            {"file_path": "auth.js", "line_number": 3, "rule_id": "QS002", "algorithm": "ECDSA"},
        ],
        apply=True,
    )
    assert set(mig["wrapper_files_created"]) >= {
        "PqcShieldWrappers.java",
        "pqc_shield_wrappers.h",
        "pqc_shield_wrappers.js",
    }
    assert (tmp_path / "PqcShieldWrappers.java").is_file()
    assert (tmp_path / "pqc_shield_wrappers.h").is_file()
    assert (tmp_path / "pqc_shield_wrappers.js").is_file()


def test_async_job_and_neo4j_sync(client, tmp_path):
    proj = tmp_path / "repo"
    proj.mkdir()
    (proj / "app.py").write_text(
        "import hashlib\ndef hash_it(v):\n    return hashlib.md5(v).hexdigest()\n"
    )
    ing = client.post("/local", json={"local_path": str(proj), "project_name": "JobDemo"})
    pid = ing.json()["project_id"]

    # Enqueue background analysis job and poll until completed
    enq = client.post(f"/jobs/analyze/{pid}")
    assert enq.status_code == 202, enq.text
    job_id = enq.json()["job_id"]

    status_data = None
    for _ in range(40):
        r = client.get(f"/jobs/{job_id}")
        assert r.status_code == 200
        status_data = r.json()
        if status_data["status"] in ("completed", "failed"):
            break
        time.sleep(0.05)

    assert status_data is not None
    assert status_data["status"] == "completed", status_data
    assert status_data["result"]["total_findings"] >= 1
    assert any(j["job_id"] == job_id for j in client.get("/jobs").json())

    # Neo4j sync batch preparation
    sync = client.post(f"/projects/{pid}/graph/sync")
    assert sync.status_code == 200
    assert sync.json()["node_count"] >= 1
    assert sync.json()["statement_count"] >= 1


def test_alembic_files_present():
    assert (ROOT / "alembic.ini").is_file()
    assert (ROOT / "alembic" / "env.py").is_file()
    assert (ROOT / "alembic" / "versions" / "0001_initial_schema.py").is_file()
