"""Offline unit & API tests for all 6 AI Web Dev Shield tools."""
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app import db as dbmod  # noqa: E402
from backend.app.config import settings  # noqa: E402
from backend.app.main import app  # noqa: E402
from backend.app.models import Vulnerability  # noqa: E402
from backend.app.services.ai_dev_shield import (  # noqa: E402
    audit_ai_dependencies,
    evaluate_ship_it_checklist,
    scan_baas_configs,
    scan_env_and_secrets,
    scan_vibe_auth_and_api,
)


@pytest.fixture()
def client_and_session(tmp_path):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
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
    yield TestClient(app), Session
    app.dependency_overrides.clear()


def test_env_and_secret_leak_detector_redacts_secrets_and_builds_safe_example():
    raw_openai_key = "sk-proj-TestSecretKey9876543210abcdef"
    files = [
        {
            "path": ".env",
            "content": (
                f"VITE_OPENAI_API_KEY={raw_openai_key}\n"
                "NEXT_PUBLIC_STRIPE_SK_LIVE=sk_live_1234567890abcdef1234\n"
                "DATABASE_URL=postgresql://user:pass@host:5432/db\n"
            ),
        },
        {
            "path": "src/slack.js",
            "content": 'const token = "xoxb-123456789012-abcdef123456";\n',
        },
    ]
    findings, safe_env = scan_env_and_secrets(files)
    rule_ids = {f["rule_id"] for f in findings}
    assert {"AIDEV001", "AIDEV002", "AIDEV003"}.issubset(rule_ids)

    # Raw secret values must NEVER appear verbatim in stored evidence
    for f in findings:
        assert raw_openai_key not in f["evidence"]
        assert "sk_live_1234567890abcdef1234" not in f["evidence"]
        assert "xoxb-123456789012-abcdef123456" not in f["evidence"]
        assert "what_it_means" in f["plain_english"]
        assert "what_can_go_wrong" in f["plain_english"]
        assert "two_minute_fix" in f["plain_english"]

    # Safe .env.example strips VITE_ / NEXT_PUBLIC_ prefixes and secret values
    assert "OPENAI_API_KEY=" in safe_env
    assert "VITE_OPENAI_API_KEY" not in safe_env
    assert raw_openai_key not in safe_env


def test_vibe_code_auth_jwt_cors_and_sink_scanner():
    files = [
        {
            "path": "backend/auth.py",
            "content": (
                'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n'
                'JWT_SECRET = "secret"\n'
                'data = jwt.decode(tok, options={"verify_signature": False})\n'
                "pw_hash = hashlib.sha256(password.encode()).hexdigest()\n"
            ),
        },
        {
            "path": "frontend/login.jsx",
            "content": (
                'localStorage.setItem("access_token", res.token);\n'
                'const html = <div dangerouslySetInnerHTML={{ __html: userInput }} />;\n'
            ),
        },
    ]
    findings = scan_vibe_auth_and_api(files)
    rule_ids = {f["rule_id"] for f in findings}
    assert {"AIDEV010", "AIDEV011", "AIDEV012", "AIDEV013", "AIDEV014", "AIDEV015"} == rule_ids


def test_supabase_and_firebase_baas_auditor():
    files = [
        {
            "path": "supabase/001_schema.sql",
            "content": (
                "CREATE TABLE public.profiles (id uuid PRIMARY KEY);\n"
                "CREATE TABLE public.audit_logs (id uuid PRIMARY KEY);\n"
                "ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;\n"
                'CREATE POLICY "open write" ON public.audit_logs FOR UPDATE USING (true);\n'
            ),
        },
        {
            "path": "firestore.rules",
            "content": "match /{document=**} { allow read, write: if true; }\n",
        },
        {
            "path": "src/supabaseClient.ts",
            "content": "const sb = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY);\n",
        },
    ]
    findings = scan_baas_configs(files)
    rule_ids = {f["rule_id"] for f in findings}
    assert {"AIDEV020", "AIDEV021", "AIDEV022", "AIDEV023"} == rule_ids

    # Table WITH ENABLE ROW LEVEL SECURITY should NOT trigger AIDEV020
    rls_missing = [f for f in findings if f["rule_id"] == "AIDEV020"]
    assert len(rls_missing) == 1
    assert "profiles" in rls_missing[0]["title"]


def test_ai_dependency_and_slopsquatting_checker_with_mocked_registry():
    deps = [
        {"ecosystem": "pypi", "name": "pycrypto", "version_spec": "==2.6.1", "manifest_path": "requirements.txt"},
        {"ecosystem": "npm", "name": "request", "version_spec": "^2.88.2", "manifest_path": "package.json"},
        {"ecosystem": "npm", "name": "axois", "version_spec": "^1.0.0", "manifest_path": "package.json"},
        {"ecosystem": "npm", "name": "totally-hallucinated-pkg-xyz", "version_spec": "^1.0.0", "manifest_path": "package.json"},
        {"ecosystem": "npm", "name": "react", "version_spec": "^19.0.0", "manifest_path": "package.json"},
    ]

    def fake_get(url, timeout=3.5):
        resp = MagicMock()
        if "totally-hallucinated-pkg-xyz" in url:
            resp.status_code = 404
        else:
            resp.status_code = 200
        return resp

    with patch("backend.app.services.ai_dev_shield.httpx.get", side_effect=fake_get):
        findings = audit_ai_dependencies(deps, verify_registry=True)

    deprecated = [f for f in findings if f["rule_id"] == "AIDEV030"]
    slopsquat = [f for f in findings if f["rule_id"] == "AIDEV031"]
    assert len(deprecated) == 2
    assert len(slopsquat) == 2
    assert any("totally-hallucinated-pkg-xyz" in f["title"] and f["severity"] == "critical" for f in slopsquat)


def test_quick_scan_ship_it_gate_and_fix_prompt_api(client_and_session):
    client, _ = client_and_session

    # 1. Vulnerable quick scan -> FIX BLOCKERS BEFORE DEPLOY
    vuln_res = client.post(
        "/ai-shield/quick-scan",
        json={
            "project_name": "Vibe Demo App",
            "files": [
                {"path": ".env", "content": "VITE_OPENAI_API_KEY=sk-proj-DemoKey1234567890abcdef1234\n"},
                {"path": "supabase/init.sql", "content": "CREATE TABLE public.users (id uuid);\n"},
                {"path": "package.json", "content": '{"dependencies": {"crypto": "^1.0.1", "axois": "^1.0.0"}}'},
            ],
        },
    )
    assert vuln_res.status_code == 200
    body = vuln_res.json()
    assert body["ai_shield_findings_count"] >= 4
    assert body["ship_it_checklist"]["launch_ready"] is False
    assert body["ship_it_checklist"]["verdict"] == "FIX BLOCKERS BEFORE DEPLOY"
    assert len(body["ship_it_checklist"]["items"]) == 10
    assert "Vibe Demo App" in body["master_ai_fix_prompt"]

    # 2. Clean quick scan -> READY TO SHIP
    clean_res = client.post(
        "/ai-shield/quick-scan",
        json={
            "project_name": "Clean App",
            "files": [
                {"path": "supabase/init.sql", "content": "CREATE TABLE public.items (id uuid);\nALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\n"},
                {"path": "package.json", "content": '{"dependencies": {"react": "^19.0.0"}}'},
            ],
        },
    )
    assert clean_res.status_code == 200
    clean_body = clean_res.json()
    assert clean_body["ship_it_checklist"]["launch_ready"] is True
    assert clean_body["ship_it_checklist"]["readiness_percent"] == 100

    # 3. 1-Click Fix-With-AI Prompt endpoint
    prompt_res = client.post(
        "/ai-shield/fix-prompt",
        json={
            "project_name": "Vibe Demo App",
            "target_tool": "Cursor / Antigravity",
            "findings": [
                {
                    "rule_id": "AIDEV020",
                    "severity": "critical",
                    "title": "Table users missing RLS",
                    "file_path": "supabase/init.sql",
                    "line_number": 1,
                    "evidence": "CREATE TABLE public.users (id uuid);",
                    "recommendation": "ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;",
                }
            ],
        },
    )
    assert prompt_res.status_code == 200
    p_data = prompt_res.json()
    assert p_data["issues_included"] == 1
    assert "Cursor / Antigravity" in p_data["prompt"]
    assert "AIDEV020" in p_data["prompt"]


def test_project_ai_shield_endpoint_persists_findings_and_updates_risk(client_and_session, tmp_path):
    client, Session = client_and_session

    repo_dir = tmp_path / "demo_ai_repo"
    repo_dir.mkdir()
    (repo_dir / ".env").write_text("VITE_OPENAI_API_KEY=sk-proj-PersistTestKey1234567890abcd\n", encoding="utf-8")
    (repo_dir / "schema.sql").write_text("CREATE TABLE public.notes (id uuid PRIMARY KEY);\n", encoding="utf-8")
    (repo_dir / "package.json").write_text('{"dependencies": {"request": "^2.88.2"}}', encoding="utf-8")

    ingest_res = client.post(
        "/local",
        json={"local_path": str(repo_dir), "project_name": "Persisted AI App"},
    )
    assert ingest_res.status_code in (200, 201), ingest_res.text
    project_id = ingest_res.json()["project_id"]

    shield_res = client.post(f"/projects/{project_id}/ai-shield", json={"verify_registry": False})
    assert shield_res.status_code == 200, shield_res.text
    payload = shield_res.json()
    assert payload["project_id"] == project_id
    rule_ids = {f["rule_id"] for f in payload["findings"]}
    assert {"AIDEV001", "AIDEV002", "AIDEV003", "AIDEV020", "AIDEV030"}.issubset(rule_ids)
    assert payload["ship_it_checklist"]["launch_ready"] is False

    # Verify DB persistence of AIDEV* findings
    with Session() as db:
        saved = db.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id)).all()
        saved_rules = {v.rule_id for v in saved}
        assert {"AIDEV001", "AIDEV020", "AIDEV030"}.issubset(saved_rules)
        assert all(v.source == "ai_shield" for v in saved if v.rule_id.startswith("AIDEV"))

    # Verify Ship-It helper directly on empty findings
    clean_gate = evaluate_ship_it_checklist([])
    assert clean_gate["launch_ready"] is True
    assert clean_gate["passed_checks"] == 10


def test_friendly_git_error_and_refactor_regex_safety():
    from backend.app.refactor.refactor_engine import _transform_line
    from backend.app.services.git_service import _friendly_git_error, _scrub_secret

    # Private/missing repo error produces friendly actionable message
    msg = _friendly_git_error(
        "fatal: could not read Username for 'https://github.com': terminal prompts disabled",
        "https://github.com/yug1204/evidence.git",
        has_token=False,
    )
    assert "Personal Access Token" in msg
    assert "terminal prompts disabled" not in msg
    assert "ghp_secret123" not in _scrub_secret("error with ghp_secret123", "ghp_secret123")

    # Refactor regex must modernize Java AES/ECB without corrupting regex pattern literals
    java_line = 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
    new_java, _, _, _ = _transform_line(java_line, "QS007", "AES-ECB", "Demo.java")
    assert '"AES/GCM/NoPadding"' in new_java

    regex_line = '    ("QS007", re.compile(r\'"AES/ECB/[^"]+"\'), \'"AES/GCM/NoPadding"\', "AES-ECB", "AES-GCM"),\n'
    new_regex, _, _, _ = _transform_line(regex_line, "QS007", "AES-ECB", "refactor_engine.py")
    assert 'r\'"AES/ECB/[^"]+"\'' in new_regex


def test_ast_detector_ignores_non_crypto_substrings_like_conversation():
    from backend.app.ai.detector import CryptoDetector

    parsed = [
        {
            "path": "bot/telegram_bot.py",
            "module_calls": [
                {"name": "get", "resolved": "os.environ.get", "args": ["MAX_CONVERSATION_AGE_MINUTES", 180], "line": 39},
                {"name": "get_conversation_stats", "resolved": "self.openai.get_conversation_stats", "args": [None], "line": 107},
                {"name": "set_width", "resolved": "ui.set_width", "args": [512], "line": 120},
            ],
            "functions": [
                {
                    "name": "real_crypto",
                    "calls": [
                        {"name": "generate", "resolved": "Crypto.PublicKey.RSA.generate", "args": [1024], "line": 200},
                    ],
                }
            ],
        }
    ]
    findings = CryptoDetector().scan_parsed_files(parsed)
    lines = {f.line_number for f in findings}
    assert 39 not in lines
    assert 107 not in lines
    assert 120 not in lines
    assert 200 in lines
    rule_ids = {f.rule_id for f in findings}
    assert {"QS001", "QS010"}.issubset(rule_ids)


