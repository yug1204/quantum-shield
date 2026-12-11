"""Targeted tests for /scan, /refactor/, /local, DELETE /projects/{id}, and migration impact."""
import sys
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
from backend.app.migration.impact_engine import analyze_migration_impact  # noqa: E402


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


def test_local_ingest_scan_impact_refactor_and_delete(client, tmp_path):
    proj_dir = tmp_path / "local_proj"
    proj_dir.mkdir()
    (proj_dir / "crypto.py").write_text(
        "import hashlib\ndef hash_pw(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n"
    )

    ing = client.post("/local", json={"local_path": str(proj_dir), "project_name": "LocalDemo"})
    assert ing.status_code == 201, ing.text
    pid = ing.json()["project_id"]

    scan = client.post(
        "/scan",
        json={
            "project_id": pid,
            "files": [
                {
                    "path": "crypto.py",
                    "language": "python",
                    "content": (proj_dir / "crypto.py").read_text(),
                }
            ],
        },
    )
    assert scan.status_code == 200, scan.text
    assert scan.json()["total_findings"] >= 1

    impact = client.post(f"/projects/{pid}/migration-impact")
    assert impact.status_code == 200, impact.text
    assert impact.json()["summary"]["total_findings"] >= 1

    advice = client.post("/refactor/", json={"rule_ids": ["QS001", "QS005", "UNKNOWN"]})
    assert advice.status_code == 200
    assert advice.json()["total_recommendations"] == 3

    all_risks = client.get("/risk")
    assert all_risks.status_code == 200
    assert len(all_risks.json()) == 1

    deleted = client.delete(f"/projects/{pid}")
    assert deleted.status_code == 204
    assert client.get(f"/projects/{pid}").status_code == 404


def test_impact_engine_unit():
    res = analyze_migration_impact(
        findings=[{"rule_id": "QS001", "severity": "high", "file_path": "auth.py", "line_number": 5}],
        parsed_files=[{
            "path": "auth.py",
            "functions": [{"id": "sign", "qualname": "sign", "line": 3, "end_line": 8}],
        }],
        call_graph={
            "nodes": [{"id": "auth.py::sign"}, {"id": "api.py::login"}],
            "edges": [{"from": "api.py::login", "to_node": "auth.py::sign"}],
        },
    )
    assert res["summary"]["total_findings"] == 1
    assert res["files"][0]["migration_priority"] in ("high", "medium", "low", "critical")
