"""Tests for /refactor/fix-code, corrected_files output, and /projects/{id}/github/send."""
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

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


def test_fix_code_snippet_returns_corrected_code():
    # Direct unit + API call
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    dbmod.Base.metadata.create_all(bind=engine)
    c = TestClient(app)

    res = c.post(
        "/refactor/fix-code",
        json={
            "path": "auth.py",
            "language": "python",
            "content": (
                "import hashlib\n"
                "from Crypto.PublicKey import RSA\n\n"
                "def make_key():\n"
                "    return RSA.generate(2048)\n\n"
                "def hash_pw(pw):\n"
                "    return hashlib.md5(pw.encode()).hexdigest()\n"
            ),
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["total_findings"] == 2
    assert "hashlib.sha3_256" in data["corrected_code"]
    assert "pqc_kyber_generate_keypair()" in data["corrected_code"]
    assert any(w["file_path"] == "pqc_shield_wrappers.py" for w in data["wrapper_files"])


def test_github_send_issue_and_pr_mocked(client, tmp_path):
    proj_dir = tmp_path / "demo_repo"
    proj_dir.mkdir()
    (proj_dir / "hasher.py").write_text(
        "import hashlib\ndef digest(x):\n    return hashlib.md5(x).hexdigest()\n"
    )
    ing = client.post("/local", json={"local_path": str(proj_dir), "project_name": "DemoGH"})
    pid = ing.json()["project_id"]
    client.post(f"/projects/{pid}/analyze")

    mig = client.post(f"/projects/{pid}/migrate", json={"apply": False})
    assert mig.status_code == 200
    assert "hashlib.sha3_256" in mig.json()["corrected_files"][0]["corrected_code"]

    # 1. Mock GitHub Issue creation
    issue_resp = MagicMock(status_code=201, json=lambda: {"number": 42, "html_url": "https://github.com/acme/demo/issues/42"})
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.post.return_value = issue_resp

    with patch("backend.app.services.github_publish.httpx.Client", return_value=mock_client):
        res = client.post(
            f"/projects/{pid}/github/send",
            json={
                "action": "issue",
                "repo_url": "https://github.com/acme/demo",
                "github_token": "ghp_test_token",
            },
        )
    assert res.status_code == 200, res.text
    assert res.json()["url"] == "https://github.com/acme/demo/issues/42"
    posted_body = mock_client.post.call_args.kwargs["json"]["body"]
    assert "hashlib.sha3_256" in posted_body

    # 2. Mock GitHub PR creation (push to owned repo)
    pr_client = MagicMock()
    pr_client.__enter__.return_value = pr_client
    pr_client.get.side_effect = [
        MagicMock(status_code=200, json=lambda: {"default_branch": "main", "permissions": {"push": True}}),
        MagicMock(status_code=200, json=lambda: {"object": {"sha": "abc123"}}),
        MagicMock(status_code=200, json=lambda: {"sha": "file_sha_1"}),
    ]
    pr_client.post.side_effect = [
        MagicMock(status_code=201, json=lambda: {}),
        MagicMock(status_code=201, json=lambda: {"number": 7, "html_url": "https://github.com/acme/demo/pull/7"}),
    ]
    pr_client.put.return_value = MagicMock(status_code=200, json=lambda: {})

    with patch("backend.app.services.github_publish.httpx.Client", return_value=pr_client):
        pr_res = client.post(
            f"/projects/{pid}/github/send",
            json={
                "action": "pr",
                "repo_url": "https://github.com/acme/demo",
                "github_token": "ghp_test_token",
                "base_branch": "main",
            },
        )
    assert pr_res.status_code == 200, pr_res.text
    assert pr_res.json()["url"] == "https://github.com/acme/demo/pull/7"
    assert pr_res.json()["files_pushed"] == 1
