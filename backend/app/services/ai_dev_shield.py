"""AI Web Dev Shield — 6 security & PQC tools built for AI-assisted web developers.

1. "Fix-With-AI" 1-Click Repair Prompt Generator (`build_ai_fix_prompt`)
2. Frontend Env & Secret Leak Detector (`VITE_` / `NEXT_PUBLIC_` / hardcoded API keys / `.env` hygiene)
3. "Vibe-Code" Auth, JWT & API Misconfiguration Scanner (disabled JWT verify, weak secrets, MD5/SHA256 passwords, wildcard CORS+credentials, localStorage JWTs, eval/XSS/SQLi sinks)
4. Supabase & Firebase BaaS Config Auditor (missing `ENABLE ROW LEVEL SECURITY`, wide-open RLS/Firestore rules, client-side `service_role` keys)
5. AI Package & "Slopsquatting" Dependency Checker (deprecated crypto/auth libraries, typosquats, LLM-hallucinated package patterns, optional live npm/PyPI registry check)
6. Beginner Plain-English Explainer & 10-Point "Ship-It" Pre-Deploy Launch Gate
"""
from __future__ import annotations

from collections import Counter
from hashlib import sha256
from pathlib import PurePosixPath
import re
from typing import Iterable, Mapping

import httpx

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# ── Plain-English dictionary for AI/Crypto/Web findings ───────────────────
PLAIN_ENGLISH_CATALOG: dict[str, dict[str, str]] = {
    "AIDEV001": {
        "what_it_means": "A private secret key is prefixed with VITE_, NEXT_PUBLIC_, or REACT_APP_, which bundles it straight into public browser code.",
        "what_can_go_wrong": "Anyone visiting your site can open browser DevTools, copy your API or admin key in seconds, and drain your credits or database.",
        "two_minute_fix": "Remove the public prefix, move the key to a backend-only env var, and call the external API from a server route instead of React.",
    },
    "AIDEV002": {
        "what_it_means": "A real-looking API key or secret token is written directly inside your source code.",
        "what_can_go_wrong": "Once pushed to GitHub (even briefly), bots scrape leaked keys within minutes to abuse your OpenAI, Stripe, AWS, or cloud account.",
        "two_minute_fix": "Revoke/rotate the key in your provider dashboard immediately, load it via environment variables, and add `.env` to `.gitignore`.",
    },
    "AIDEV003": {
        "what_it_means": "A `.env` file containing live configuration values is inside your project repository.",
        "what_can_go_wrong": "Committing `.env` exposes database passwords and API secrets to anyone who can view or clone the repo.",
        "two_minute_fix": "Delete `.env` from git tracking (`git rm --cached .env`), add `.env*` to `.gitignore`, and commit `.env.example` with blank placeholders.",
    },
    "AIDEV010": {
        "what_it_means": "Your app reads login tokens (JWTs) without verifying their cryptographic signature.",
        "what_can_go_wrong": "An attacker can forge a fake token claiming to be `admin` and log into any user's account without knowing a password.",
        "two_minute_fix": "Always use `jwt.verify()` (Node) or `jwt.decode(..., options={'verify_signature': True})` with a strong server secret and explicit `algorithms=['HS256']`.",
    },
    "AIDEV011": {
        "what_it_means": "Your login token signing secret is hardcoded or uses a guessable placeholder like 'secret' or 'changeme'.",
        "what_can_go_wrong": "Attackers crack weak JWT secrets offline in milliseconds and mint valid login tokens for any user.",
        "two_minute_fix": "Generate a 32-byte random secret (`openssl rand -hex 32`) and read it from `process.env.JWT_SECRET` or `os.environ['JWT_SECRET']`.",
    },
    "AIDEV012": {
        "what_it_means": "User passwords are being hashed with a fast hash like MD5 or SHA-256 instead of a dedicated password hasher.",
        "what_can_go_wrong": "Modern GPUs test billions of SHA-256/MD5 guesses per second, cracking leaked user passwords almost instantly.",
        "two_minute_fix": "Switch password hashing to `Argon2id` (`argon2-cffi` / `argon2`) or `bcrypt` with automatic per-user salts.",
    },
    "AIDEV013": {
        "what_it_means": "Your backend allows any website (`*`) to make credentialed API requests.",
        "what_can_go_wrong": "A malicious website visited by your logged-in user could silently call your API using their session.",
        "two_minute_fix": "Replace wildcard `*` in CORS `allow_origins` with your exact frontend URL (e.g., `https://your-app.vercel.app`).",
    },
    "AIDEV014": {
        "what_it_means": "Sensitive login tokens are saved in `localStorage` where any script on the page can read them.",
        "what_can_go_wrong": "If a single XSS bug or rogue third-party script runs on your page, it can steal every logged-in user's session token.",
        "two_minute_fix": "Prefer server-set `HttpOnly; Secure; SameSite=Lax` cookies for session tokens, paired with a strict Content-Security-Policy.",
    },
    "AIDEV015": {
        "what_it_means": "Untrusted input reaches raw code execution (`eval`), raw HTML (`dangerouslySetInnerHTML`), or string-concatenated SQL.",
        "what_can_go_wrong": "Attackers can inject malicious JavaScript (XSS) or SQL commands to steal or wipe your database.",
        "two_minute_fix": "Use parameterized SQL queries, sanitize HTML with `DOMPurify`, and replace `eval()` with `JSON.parse()`.",
    },
    "AIDEV020": {
        "what_it_means": "A Supabase Postgres table was created without turning on Row-Level Security (RLS).",
        "what_can_go_wrong": "With Supabase's public `anon` key in the browser, anyone can read, edit, or delete every row in an unprotected `public` table!",
        "two_minute_fix": "Add `ALTER TABLE public.<table_name> ENABLE ROW LEVEL SECURITY;` and write explicit `CREATE POLICY` rules checking `auth.uid()`.",
    },
    "AIDEV021": {
        "what_it_means": "A Supabase RLS policy uses `USING (true)` on write/all operations, allowing unrestricted access.",
        "what_can_go_wrong": "Any anonymous visitor can modify or delete other users' rows despite RLS being enabled.",
        "two_minute_fix": "Restrict write policies to the row owner, e.g. `USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id)`.",
    },
    "AIDEV022": {
        "what_it_means": "Firebase / Firestore rules allow unrestricted public reads and writes (`allow read, write: if true`).",
        "what_can_go_wrong": "Anyone on the internet can dump your entire database or overwrite/delete every document.",
        "two_minute_fix": "Require authentication and ownership in `firestore.rules`, e.g. `allow read, write: if request.auth != null && request.auth.uid == userId;`.",
    },
    "AIDEV023": {
        "what_it_means": "Supabase's master `service_role` key is referenced inside frontend/client code.",
        "what_can_go_wrong": "The `service_role` key bypasses ALL Row-Level Security — exposing it in frontend code gives attackers full admin control of your database.",
        "two_minute_fix": "Use ONLY the `anon` public key in React/Next.js client code; keep `SUPABASE_SERVICE_ROLE_KEY` strictly on backend servers.",
    },
    "AIDEV030": {
        "what_it_means": "Your project uses an outdated, unmaintained, or broken library often suggested by older AI training data.",
        "what_can_go_wrong": "Unmaintained crypto/auth packages contain unpatched security vulnerabilities or silently fail on modern Node/Python versions.",
        "two_minute_fix": "Swap the deprecated package for the actively maintained drop-in replacement recommended in this finding.",
    },
    "AIDEV031": {
        "what_it_means": "A dependency name looks misspelled or matches common AI-hallucinated package names ('slopsquatting').",
        "what_can_go_wrong": "Attackers register fake package names that AI assistants frequently invent so `npm install` or `pip install` runs malware.",
        "two_minute_fix": "Verify the exact package name, download count, and official repository on npmjs.com or pypi.org before installing.",
    },
    "QS001": {
        "what_it_means": "Your code uses classical RSA public-key cryptography, which future quantum computers can break.",
        "what_can_go_wrong": "Encrypted data captured today ('Harvest Now, Decrypt Later') can be decrypted once large quantum computers come online.",
        "two_minute_fix": "Plan migration to NIST ML-KEM (Kyber / FIPS 203) for key exchange or ML-DSA (Dilithium / FIPS 204) for digital signatures.",
    },
    "QS002": {
        "what_it_means": "Your code uses classical elliptic-curve signatures (ECDSA), which are not quantum-resistant.",
        "what_can_go_wrong": "Quantum computers running Shor's algorithm will be able to forge classical ECDSA signatures.",
        "two_minute_fix": "Inventory signing workflows and migrate toward NIST ML-DSA (FIPS 204) or hybrid classical+PQC signatures.",
    },
    "QS005": {
        "what_it_means": "Your code uses MD5 or SHA-1, which are mathematically broken hash algorithms.",
        "what_can_go_wrong": "Attackers can craft two different inputs with the exact same hash (collision) or crack hashed secrets rapidly.",
        "two_minute_fix": "Replace MD5/SHA-1 with `SHA-256` or `SHA-3-256` for data integrity (or `Argon2id` if hashing passwords).",
    },
    "QS007": {
        "what_it_means": "AES encryption is running in ECB mode, which encrypts identical blocks into identical ciphertext.",
        "what_can_go_wrong": "Patterns in your data remain visible even when encrypted, and attackers can tamper with blocks undetected.",
        "two_minute_fix": "Switch from `AES-ECB` to authenticated encryption (`AES-256-GCM`) with a unique random 12-byte nonce per message.",
    },
    "QS008": {
        "what_it_means": "A predictable non-security random generator (`Math.random()` or `random.randint()`) is used near security tokens or keys.",
        "what_can_go_wrong": "Attackers can predict future reset codes, session IDs, or keys after observing a few outputs.",
        "two_minute_fix": "Use `crypto.randomUUID()` / `crypto.getRandomValues()` in JS or `secrets.token_urlsafe()` in Python.",
    },
    "WEB001": {
        "what_it_means": "Your website is served over unencrypted `http://` instead of `https://`.",
        "what_can_go_wrong": "Anyone on the same Wi-Fi or network path can read and modify passwords, tokens, and pages in plain text.",
        "two_minute_fix": "Enable HTTPS (automatic on Vercel/Render/Cloudflare) and redirect all `http://` requests to `https://`.",
    },
    "WEB003": {
        "what_it_means": "Your HTTPS server uses classical TLS key exchange without post-quantum hybrid protection.",
        "what_can_go_wrong": "Recorded HTTPS traffic could be decrypted later by a cryptographically relevant quantum computer (HNDL).",
        "two_minute_fix": "Put Cloudflare (free PQC TLS enabled by default) or OpenSSL 3.5+ (`X25519MLKEM768`) in front of your domain.",
    },
    "WEB010": {
        "what_it_means": "Your site is missing the HSTS header that forces browsers to always connect via HTTPS.",
        "what_can_go_wrong": "First-time visitors on public Wi-Fi can be tricked into loading a fake `http://` version of your site.",
        "two_minute_fix": "Add header `Strict-Transport-Security: max-age=31536000; includeSubDomains` in `vercel.json` or server middleware.",
    },
    "WEB011": {
        "what_it_means": "Your site has no Content-Security-Policy (CSP) telling browsers which scripts are allowed to run.",
        "what_can_go_wrong": "If an attacker sneaks a `<script>` tag into user content, the browser will execute it and expose user data.",
        "two_minute_fix": "Add a `Content-Security-Policy` header in `vercel.json` or backend middleware restricting `script-src` and `frame-ancestors`.",
    },
    "QS003": {
        "what_it_means": "Your code uses classical Diffie-Hellman / ECDH key exchange without post-quantum protection.",
        "what_can_go_wrong": "Attackers recording encrypted sessions today can derive the shared secret once quantum computers arrive.",
        "two_minute_fix": "Migrate key exchange to NIST ML-KEM (FIPS 203 / Kyber-768) or hybrid `X25519MLKEM768`.",
    },
    "QS004": {
        "what_it_means": "Your code uses classical DSA digital signatures, which are deprecated and quantum-vulnerable.",
        "what_can_go_wrong": "DSA keys are vulnerable to both tight nonce weaknesses and quantum forgery via Shor's algorithm.",
        "two_minute_fix": "Migrate signing keys toward NIST ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
    },
    "QS006": {
        "what_it_means": "Your code uses legacy DES / 3DES / RC4 symmetric encryption with tiny key or block sizes.",
        "what_can_go_wrong": "Legacy 56-bit/64-bit block ciphers can be broken by classical brute-force and Sweet32 attacks today.",
        "two_minute_fix": "Replace DES/3DES/RC4 with `AES-256-GCM` or `ChaCha20-Poly1305`.",
    },
    "QS009": {
        "what_it_means": "TLS certificate verification is disabled or pinned to an outdated SSL/TLS version.",
        "what_can_go_wrong": "Disabling TLS verification allows man-in-the-middle attackers to impersonate any HTTPS API.",
        "two_minute_fix": "Keep certificate verification enabled (`verify=True`) and enforce TLS 1.3.",
    },
    "WEB004": {
        "what_it_means": "Your website's HTTPS certificate uses classical RSA or ECDSA public keys.",
        "what_can_go_wrong": "Future quantum computers can break classical certificate signatures; expired or <2048-bit keys are unsafe now.",
        "two_minute_fix": "Keep certificates auto-renewed (>=2048-bit RSA or P-256 today) and enable hybrid PQC TLS key exchange.",
    },
    "WEB013": {
        "what_it_means": "Your site can be embedded inside invisible `<iframe>` tags on other websites (clickjacking).",
        "what_can_go_wrong": "A scam site could overlay invisible buttons over your app so logged-in users click actions unknowingly.",
        "two_minute_fix": "Add `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'` headers.",
    },
    "WEB020": {
        "what_it_means": "A cookie was set without the `Secure` flag, allowing browsers to send it over plain `http://`.",
        "what_can_go_wrong": "Attackers on public Wi-Fi can intercept session cookies if the user visits any plain HTTP link.",
        "two_minute_fix": "Set `Secure; HttpOnly; SameSite=Lax` when issuing session cookies.",
    },
    "WEB031": {
        "what_it_means": "A third-party CDN script or stylesheet is loaded without an `integrity` hash check.",
        "what_can_go_wrong": "If that external CDN gets hacked, malicious code will automatically run inside every visitor's browser.",
        "two_minute_fix": "Self-host the asset or add `integrity=\"sha384-...\" crossorigin=\"anonymous\"` to the tag.",
    },
}


def get_plain_english(rule_id: str, title: str = "", recommendation: str = "") -> dict[str, str]:
    """Return beginner-friendly Plain-English explanation for any finding rule."""
    if rule_id in PLAIN_ENGLISH_CATALOG:
        return PLAIN_ENGLISH_CATALOG[rule_id]
    return {
        "what_it_means": title or "A security or cryptographic configuration weakness was detected.",
        "what_can_go_wrong": "Leaving this unaddressed increases exposure to data leaks, session hijacking, or quantum decryption.",
        "two_minute_fix": recommendation or "Apply the recommended configuration or modern cryptographic replacement.",
    }


def _redact_secret(line: str) -> str:
    """Mask long token-like strings so leaked secrets are never stored verbatim."""
    def _mask_match(m: re.Match[str]) -> str:
        val = m.group(0)
        if len(val) <= 10:
            return "***REDACTED***"
        return f"{val[:5]}...{val[-3:]}[REDACTED]"

    masked = re.sub(
        r"(?:sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{16,}|"
        r"AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,}|"
        r"eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,})",
        _mask_match,
        line.strip(),
    )
    return masked[:280]


def _make_finding(
    *,
    rule_id: str,
    category: str,
    title: str,
    algorithm: str,
    severity: str,
    confidence: str,
    file_path: str,
    line_number: int,
    evidence: str,
    explanation: str,
    recommendation: str,
    suggested_pqc: str = "Application / AI Web Security Guardrail",
) -> dict:
    clean_ev = _redact_secret(evidence)
    fp = sha256(f"{file_path}\0{line_number}\0{rule_id}\0{clean_ev}".encode("utf-8", "replace")).hexdigest()
    return {
        "rule_id": rule_id,
        "category": category,
        "title": title,
        "algorithm": algorithm,
        "severity": severity,
        "confidence": confidence,
        "file_path": file_path,
        "line_number": line_number,
        "evidence": clean_ev,
        "explanation": explanation,
        "recommendation": recommendation,
        "suggested_pqc": suggested_pqc,
        "fingerprint": fp,
        "plain_english": get_plain_english(rule_id, title, recommendation),
    }


# ── Tool #2: Frontend Env & Secret Leak Detector ──────────────────────────
_PUBLIC_ENV_SECRET_RE = re.compile(
    r"\b((?:VITE|NEXT_PUBLIC|REACT_APP|PUBLIC)_[A-Z0-9_]*?"
    r"(?:SECRET|PRIVATE|SERVICE_ROLE|OPENAI|ANTHROPIC|GEMINI|STRIPE_SK|DATABASE_URL|JWT_SECRET|PASSWORD|ADMIN_KEY)"
    r"[A-Z0-9_]*)\b"
)

_HARDCODED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI / LLM API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{24,}\b")),
    ("Google / Firebase API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b")),
)

_PLACEHOLDER_VALS = {"", "your_key_here", "changeme", "xxx", "todo", "none", "null", "replace_me"}


def scan_env_and_secrets(files: Iterable[Mapping[str, str]]) -> tuple[list[dict], str]:
    """Scan project files for public-prefixed secrets, hardcoded API keys, and committed .env files."""
    findings: list[dict] = []
    discovered_env_keys: list[str] = []

    for f in files:
        path = str(f.get("path", "")).replace("\\", "/")
        content = str(f.get("content", ""))
        base_name = PurePosixPath(path).name.lower()
        is_env_file = base_name == ".env" or (
            base_name.startswith(".env.") and not base_name.endswith((".example", ".sample", ".template"))
        )

        non_empty_env_values = 0
        for idx, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue

            if is_env_file and "=" in stripped:
                k, v = stripped.split("=", 1)
                key_clean = k.strip()
                val_clean = v.strip().strip("\"'")
                if key_clean and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key_clean):
                    if key_clean not in discovered_env_keys:
                        discovered_env_keys.append(key_clean)
                    if val_clean and val_clean.lower() not in _PLACEHOLDER_VALS and not val_clean.startswith("sqlite:"):
                        non_empty_env_values += 1

            pub_match = _PUBLIC_ENV_SECRET_RE.search(stripped)
            if pub_match:
                var_name = pub_match.group(1)
                findings.append(_make_finding(
                    rule_id="AIDEV001",
                    category="secret_exposure",
                    title=f"Secret exposed via public frontend env prefix ({var_name})",
                    algorithm="Frontend Env Leak",
                    severity="critical",
                    confidence="high",
                    file_path=path,
                    line_number=idx,
                    evidence=stripped,
                    explanation=f"`{var_name}` uses a public frontend prefix (`VITE_`/`NEXT_PUBLIC_`/`REACT_APP_`), embedding it in client JS bundles.",
                    recommendation=f"Rename `{var_name}` without the public prefix and access it only inside server/API routes.",
                ))

            for label, pat in _HARDCODED_SECRET_PATTERNS:
                if pat.search(stripped):
                    findings.append(_make_finding(
                        rule_id="AIDEV002",
                        category="secret_exposure",
                        title=f"Hardcoded {label} detected in source",
                        algorithm="Hardcoded Secret",
                        severity="critical",
                        confidence="high",
                        file_path=path,
                        line_number=idx,
                        evidence=stripped,
                        explanation=f"A literal {label} pattern appears directly in `{path}`.",
                        recommendation="Rotate this credential immediately, move it to server environment variables, and purge it from git history.",
                    ))

        if is_env_file and non_empty_env_values > 0:
            findings.append(_make_finding(
                rule_id="AIDEV003",
                category="secret_exposure",
                title=f"Live environment file `{base_name}` committed with {non_empty_env_values} populated value(s)",
                algorithm="Dotenv Hygiene",
                severity="high",
                confidence="high",
                file_path=path,
                line_number=1,
                evidence=f"{path} ({non_empty_env_values} populated env entries)",
                explanation="Tracking `.env` files in version control leaks credentials to collaborators or public forks.",
                recommendation="Remove `.env` from git (`git rm --cached .env`), add `.env*` to `.gitignore`, and keep only `.env.example`.",
            ))

    safe_env_template = "\n".join(
        f"{re.sub(r'^(?:VITE|NEXT_PUBLIC|REACT_APP)_', '', k)}="
        for k in (discovered_env_keys or ["DATABASE_URL", "JWT_SECRET", "OPENAI_API_KEY"])
    )
    return findings, safe_env_template


# ── Tool #3: "Vibe-Code" Auth, JWT & API Misconfiguration Scanner ─────────
_JWT_NO_VERIFY_RE = re.compile(
    r"(?:verify_signature['\"]?\s*:\s*False|options\s*=\s*\{\s*['\"]verify['\"]\s*:\s*False|"
    r"algorithms\s*[:=]\s*\[[^\]]*['\"]none['\"])",
    re.IGNORECASE,
)
_WEAK_JWT_SECRET_RE = re.compile(
    r"(?:jwt[_.]?secret|secret_key)\s*[:=]\s*['\"]([^'\"]{1,15}|secret|secret123|changeme|your-secret-key|mysecret|supersecret)['\"]",
    re.IGNORECASE,
)
_FAST_PW_HASH_RE = re.compile(
    r"(?:hashlib\.(?:md5|sha1|sha256|sha512)\s*\([^)]*(?:passw|pwd)|"
    r"createHash\s*\(\s*['\"](?:md5|sha1|sha256)['\"]\s*\)\s*\.update\s*\([^)]*(?:passw|pwd))",
    re.IGNORECASE,
)
_LOCALSTORAGE_TOKEN_RE = re.compile(
    r"localStorage\.setItem\s*\(\s*['\"](?:token|jwt|access_token|auth_token|id_token|refresh_token)['\"]",
    re.IGNORECASE,
)
_DANGEROUS_SINK_RE = re.compile(
    r"(?:\bdangerouslySetInnerHTML\b|\beval\s*\(|f['\"]SELECT\s+.+\{.+FROM\b|['\"]SELECT\s+\*\s+FROM\s+\w+\s+WHERE\s+.+\+\s*(?:req\.|request\.))",
    re.IGNORECASE,
)


def scan_vibe_auth_and_api(files: Iterable[Mapping[str, str]]) -> list[dict]:
    """Detect common AI-generated auth, JWT, password hashing, CORS, and injection bugs."""
    findings: list[dict] = []

    for f in files:
        path = str(f.get("path", "")).replace("\\", "/")
        content = str(f.get("content", ""))
        if not content:
            continue

        # File-level check: Wildcard CORS + credentials
        has_wildcard_origin = bool(re.search(r'(?:allow_origins\s*=\s*\[\s*["\']\*["\']\s*\]|origin\s*:\s*["\']\*["\'])', content))
        has_creds_true = bool(re.search(r'(?:allow_credentials\s*=\s*True|credentials\s*:\s*true)', content))
        if has_wildcard_origin and has_creds_true:
            line_no = 1
            for idx, ln in enumerate(content.splitlines(), start=1):
                if "allow_origins" in ln or "origin" in ln:
                    line_no = idx
                    break
            findings.append(_make_finding(
                rule_id="AIDEV013",
                category="api_security",
                title="Wildcard CORS (`*`) combined with credentials enabled",
                algorithm="CORS Policy",
                severity="high",
                confidence="high",
                file_path=path,
                line_number=line_no,
                evidence="allow_origins=['*'] + allow_credentials=True",
                explanation="Combining wildcard CORS origins with credentials exposes authenticated endpoints to cross-origin abuse.",
                recommendation="Restrict `allow_origins` to an explicit list of trusted frontend domains.",
            ))

        for idx, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue

            if _JWT_NO_VERIFY_RE.search(stripped):
                findings.append(_make_finding(
                    rule_id="AIDEV010",
                    category="authentication",
                    title="JWT signature verification disabled or `alg: none` allowed",
                    algorithm="JWT Verification",
                    severity="critical",
                    confidence="high",
                    file_path=path,
                    line_number=idx,
                    evidence=stripped,
                    explanation="Accepting unverified JWTs allows attackers to forge arbitrary user identities and roles.",
                    recommendation="Enforce signature verification with a strong secret/public key and an explicit algorithm allowlist.",
                    suggested_pqc="Use strong HMAC-SHA256 or plan migration toward ML-DSA (FIPS 204) token signing.",
                ))

            if _WEAK_JWT_SECRET_RE.search(stripped):
                findings.append(_make_finding(
                    rule_id="AIDEV011",
                    category="authentication",
                    title="Hardcoded or weak JWT signing secret",
                    algorithm="JWT Secret",
                    severity="critical",
                    confidence="high",
                    file_path=path,
                    line_number=idx,
                    evidence=stripped,
                    explanation="Short or default JWT secrets generated by AI examples are trivially brute-forced offline.",
                    recommendation="Load a >=256-bit cryptographically random secret from environment variables.",
                ))

            if _FAST_PW_HASH_RE.search(stripped):
                findings.append(_make_finding(
                    rule_id="AIDEV012",
                    category="weak_cryptography",
                    title="Fast raw hash (MD5 / SHA-256) used directly on password",
                    algorithm="Password Hashing",
                    severity="high",
                    confidence="high",
                    file_path=path,
                    line_number=idx,
                    evidence=stripped,
                    explanation="Fast general-purpose hashes lack work factors and per-user salts required for password storage.",
                    recommendation="Use `Argon2id` (`argon2-cffi` / `argon2`) or `bcrypt` for password hashing.",
                    suggested_pqc="Argon2id with 256-bit output resists both GPU brute-force and Grover's quantum speedup.",
                ))

            if _LOCALSTORAGE_TOKEN_RE.search(stripped):
                findings.append(_make_finding(
                    rule_id="AIDEV014",
                    category="session_security",
                    title="Authentication token stored in browser `localStorage`",
                    algorithm="Browser Token Storage",
                    severity="medium",
                    confidence="high",
                    file_path=path,
                    line_number=idx,
                    evidence=stripped,
                    explanation="Tokens in `localStorage` are accessible to any script running on the origin if an XSS flaw occurs.",
                    recommendation="Store session tokens in `HttpOnly; Secure; SameSite=Lax` cookies and enforce a strict CSP.",
                ))

            if _DANGEROUS_SINK_RE.search(stripped):
                findings.append(_make_finding(
                    rule_id="AIDEV015",
                    category="injection_risk",
                    title="Unsafe code/HTML/SQL execution sink detected",
                    algorithm="Input Sanitization",
                    severity="medium",
                    confidence="medium",
                    file_path=path,
                    line_number=idx,
                    evidence=stripped,
                    explanation="AI-generated shortcuts like `eval()`, unescaped `dangerouslySetInnerHTML`, or interpolated SQL invite injection bugs.",
                    recommendation="Use parameterized SQL queries, sanitize HTML with DOMPurify, and eliminate `eval()`.",
                ))

    return findings


# ── Tool #4: Supabase & Firebase BaaS Config Auditor ──────────────────────
_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?",
    re.IGNORECASE,
)
_ENABLE_RLS_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
    re.IGNORECASE,
)
_PERMISSIVE_POLICY_RE = re.compile(
    r"CREATE\s+POLICY\s+.+?ON\s+.+?(?:FOR\s+(?:ALL|INSERT|UPDATE|DELETE))?.+?USING\s*\(\s*true\s*\)",
    re.IGNORECASE | re.DOTALL,
)
_FIRESTORE_OPEN_RE = re.compile(
    r"allow\s+read\s*,\s*write\s*:\s*if\s+true\b|['\"]\.write['\"]\s*:\s*true\b",
    re.IGNORECASE,
)
_SUPABASE_CLIENT_SERVICE_ROLE_RE = re.compile(
    r"createClient\s*\([^)]*SERVICE_ROLE",
    re.IGNORECASE,
)


def scan_baas_configs(files: Iterable[Mapping[str, str]]) -> list[dict]:
    """Audit Supabase SQL migrations, Firebase rules, and frontend BaaS clients."""
    file_list = list(files)
    findings: list[dict] = []

    # Collect all tables that have ENABLE ROW LEVEL SECURITY anywhere in the project's SQL files
    rls_enabled_tables: set[str] = set()
    for f in file_list:
        path = str(f.get("path", "")).replace("\\", "/")
        if path.lower().endswith(".sql"):
            for m in _ENABLE_RLS_RE.finditer(str(f.get("content", ""))):
                rls_enabled_tables.add(m.group(1).lower())

    for f in file_list:
        path = str(f.get("path", "")).replace("\\", "/")
        content = str(f.get("content", ""))
        lower_path = path.lower()

        if lower_path.endswith(".sql"):
            for idx, line in enumerate(content.splitlines(), start=1):
                m_tbl = _CREATE_TABLE_RE.search(line)
                if m_tbl:
                    tbl_name = m_tbl.group(1)
                    if tbl_name.lower() not in rls_enabled_tables:
                        findings.append(_make_finding(
                            rule_id="AIDEV020",
                            category="baas_security",
                            title=f"Supabase/Postgres table `{tbl_name}` missing `ENABLE ROW LEVEL SECURITY`",
                            algorithm="Supabase RLS",
                            severity="critical",
                            confidence="high",
                            file_path=path,
                            line_number=idx,
                            evidence=line.strip(),
                            explanation=f"Table `{tbl_name}` is created without enabling Row-Level Security in SQL migrations.",
                            recommendation=f"Add `ALTER TABLE public.{tbl_name} ENABLE ROW LEVEL SECURITY;` and define `auth.uid()` policies.",
                        ))

            for m_pol in _PERMISSIVE_POLICY_RE.finditer(content):
                snippet = " ".join(m_pol.group(0).split())
                if "for select" not in snippet.lower():
                    line_no = content[: m_pol.start()].count("\n") + 1
                    findings.append(_make_finding(
                        rule_id="AIDEV021",
                        category="baas_security",
                        title="Overly permissive Supabase RLS write policy (`USING (true)`)",
                        algorithm="Supabase RLS Policy",
                        severity="critical",
                        confidence="medium",
                        file_path=path,
                        line_number=line_no,
                        evidence=snippet,
                        explanation="An RLS policy with `USING (true)` on ALL/UPDATE/DELETE grants unrestricted write access.",
                        recommendation="Scope write policies to authenticated owners: `USING (auth.uid() = user_id)`.",
                    ))

        if lower_path.endswith((".rules", ".json")) or "firestore" in lower_path or "firebase" in lower_path:
            for idx, line in enumerate(content.splitlines(), start=1):
                if _FIRESTORE_OPEN_RE.search(line):
                    findings.append(_make_finding(
                        rule_id="AIDEV022",
                        category="baas_security",
                        title="Wide-open Firebase / Firestore security rule (`if true`)",
                        algorithm="Firebase Security Rules",
                        severity="critical",
                        confidence="high",
                        file_path=path,
                        line_number=idx,
                        evidence=line.strip(),
                        explanation="Allowing public `read, write: if true` exposes the entire Firebase database to anyone.",
                        recommendation="Require `request.auth != null` and verify document ownership (`request.auth.uid`).",
                    ))

        if lower_path.endswith((".js", ".jsx", ".ts", ".tsx")):
            for idx, line in enumerate(content.splitlines(), start=1):
                if _SUPABASE_CLIENT_SERVICE_ROLE_RE.search(line):
                    findings.append(_make_finding(
                        rule_id="AIDEV023",
                        category="baas_security",
                        title="Supabase `service_role` key passed to client SDK",
                        algorithm="Supabase Auth",
                        severity="critical",
                        confidence="high",
                        file_path=path,
                        line_number=idx,
                        evidence=line.strip(),
                        explanation="Using `service_role` in browser/client code bypasses Row-Level Security completely.",
                        recommendation="Use the `anon` public key in frontend components and move admin queries to backend routes.",
                    ))

    return findings


# ── Tool #5: AI Package & "Slopsquatting" Dependency Checker ──────────────
DEPRECATED_AI_PACKAGES: dict[tuple[str, str], tuple[str, str]] = {
    ("pypi", "pycrypto"): ("pycryptodome or cryptography", "Unmaintained since 2013 with known CVEs (CVE-2013-7459)."),
    ("pypi", "python-jose"): ("pyjwt", "Unmaintained JWT package with algorithm-confusion CVE history."),
    ("pypi", "passlib"): ("argon2-cffi or bcrypt", "Unmaintained; breaks with modern bcrypt 4.1+ on Python 3.12/3.13."),
    ("npm", "crypto"): ("Built-in node:crypto or WebCrypto API", "Deprecated npm placeholder package; Node's crypto is built in."),
    ("npm", "request"): ("Built-in fetch or undici", "Deprecated HTTP client with unpatched transitive dependencies."),
    ("npm", "node-uuid"): ("crypto.randomUUID() or uuid", "Deprecated UUID package superseded by built-in `crypto.randomUUID()`."),
    ("npm", "ursa"): ("node:crypto or @noble/post-quantum", "Abandoned native RSA binding that fails on modern Node versions."),
    ("npm", "crypto-js"): ("WebCrypto SubtleCrypto or @noble/hashes", "Discontinued legacy JS crypto library."),
}

KNOWN_SLOPSQUAT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:axois|expresss|reqeusts|cryptograhpy|supabse|firbase|fastpai|pydantc|reacct)$", re.I),
    re.compile(r"^(?:nextjs-supabase-ai-auth|openai-chatgpt-sdk-official|fastapi-jwt-auth-pro|react-auto-jwt-login)$", re.I),
    # 4+ hyphenated generic AI buzzword chains often invented by LLMs
    re.compile(r"^(?:react|next|fastapi|python|node)-(?:ai|auto|easy|simple|secure)-(?:auth|jwt|crypto|supabase|login)-[a-z0-9-]+$", re.I),
)


def _check_registry_exists(ecosystem: str, name: str, timeout: float = 3.5) -> bool | None:
    """Return True if package exists on npm/PyPI, False if 404 (hallucinated!), None on network error."""
    try:
        if ecosystem == "npm":
            r = httpx.get(f"https://registry.npmjs.org/{name}", timeout=timeout)
            return False if r.status_code == 404 else (True if r.status_code == 200 else None)
        if ecosystem == "pypi":
            r = httpx.get(f"https://pypi.org/pypi/{name}/json", timeout=timeout)
            return False if r.status_code == 404 else (True if r.status_code == 200 else None)
    except Exception:
        return None
    return None


def audit_ai_dependencies(
    dependencies: Iterable[Mapping[str, object]],
    *,
    verify_registry: bool = False,
) -> list[dict]:
    """Check parsed dependencies for deprecated AI-suggested packages and slopsquatting risks."""
    findings: list[dict] = []

    for dep in dependencies:
        eco = str(dep.get("ecosystem", "")).lower()
        name = str(dep.get("name", "")).strip()
        manifest = str(dep.get("manifest_path", "dependencies"))
        norm_name = name.lower().replace("_", "-")
        if not name:
            continue

        key = (eco, norm_name)
        alt_key = (eco, name.lower())
        dep_info = DEPRECATED_AI_PACKAGES.get(key) or DEPRECATED_AI_PACKAGES.get(alt_key)
        if dep_info:
            replacement, reason = dep_info
            findings.append(_make_finding(
                rule_id="AIDEV030",
                category="ai_dependencies",
                title=f"Deprecated AI-suggested package `{name}` ({eco})",
                algorithm="Supply Chain Hygiene",
                severity="high",
                confidence="high",
                file_path=manifest,
                line_number=1,
                evidence=f"{eco}:{name} {dep.get('version_spec') or ''}".strip(),
                explanation=reason,
                recommendation=f"Replace `{name}` with `{replacement}`.",
            ))
            continue

        matched_slop = any(p.match(name) for p in KNOWN_SLOPSQUAT_PATTERNS)
        registry_missing = False
        if verify_registry and eco in {"npm", "pypi"}:
            exists = _check_registry_exists(eco, name)
            if exists is False:
                registry_missing = True

        if matched_slop or registry_missing:
            findings.append(_make_finding(
                rule_id="AIDEV031",
                category="ai_dependencies",
                title=(
                    f"Non-existent / hallucinated package `{name}` on {eco.upper()} (404)"
                    if registry_missing
                    else f"Suspicious / typosquatted package name `{name}` ({eco})"
                ),
                algorithm="Slopsquatting Guard",
                severity="critical" if registry_missing else "high",
                confidence="high" if registry_missing else "medium",
                file_path=manifest,
                line_number=1,
                evidence=f"{eco}:{name}",
                explanation="AI coding assistants occasionally hallucinate or misspell package names, exposing projects to slopsquatting supply-chain attacks.",
                recommendation=f"Remove `{name}` and verify the official package name on {'npmjs.com' if eco == 'npm' else 'pypi.org'}.",
            ))

    return findings


# ── Tool #6: 10-Point "Ship-It" Pre-Deploy Launch Gate ────────────────────
def evaluate_ship_it_checklist(all_findings: Iterable[Mapping[str, object]]) -> dict:
    """Evaluate a 10-point Pre-Deploy Launch Checklist for AI-built web applications."""
    by_rules: set[str] = {str(f.get("rule_id", "")) for f in all_findings}

    checks_spec: tuple[tuple[str, str, set[str], str], ...] = (
        ("secrets_clean", "No hardcoded API keys or VITE_/NEXT_PUBLIC_ secret leaks", {"AIDEV001", "AIDEV002"}, "Move all secret keys to server-only environment variables."),
        ("dotenv_hygiene", ".env files excluded from repository tracking", {"AIDEV003"}, "Keep `.env` in `.gitignore` and commit only `.env.example`."),
        ("jwt_and_passwords", "Verified JWT signatures, strong secrets, and Argon2id/bcrypt passwords", {"AIDEV010", "AIDEV011", "AIDEV012"}, "Enforce `jwt.verify()`, 256-bit secrets, and Argon2id/bcrypt."),
        ("cors_and_sessions", "Explicit CORS origins and XSS-safe session storage", {"AIDEV013", "AIDEV014", "WEB020", "WEB021"}, "Avoid wildcard CORS with credentials and use HttpOnly+Secure cookies."),
        ("injection_guard", "No unsafe eval(), unescaped HTML, or raw SQL string concatenation", {"AIDEV015"}, "Use parameterized queries and sanitize dynamic HTML."),
        ("baas_rls_rules", "Supabase Row-Level Security (RLS) & Firebase rules locked down", {"AIDEV020", "AIDEV021", "AIDEV022", "AIDEV023"}, "Enable RLS on every public table and never expose `service_role` in clients."),
        ("packages_vetted", "No deprecated crypto packages or hallucinated AI dependencies", {"AIDEV030", "AIDEV031"}, "Replace deprecated libraries and verify package names on npm/PyPI."),
        ("modern_crypto", "No broken classical hashes/modes (MD5, SHA-1, DES, AES-ECB, Non-CSPRNG)", {"QS005", "QS006", "QS007", "QS008", "QS010"}, "Use SHA-256/SHA-3, AES-256-GCM, and platform CSPRNG (`secrets` / `crypto`)."),
        ("pqc_posture", "Post-Quantum Cryptography migration plan for RSA / ECC / TLS", {"QS001", "QS002", "QS003", "QS004", "WEB003", "WEB004"}, "Adopt hybrid TLS (`X25519MLKEM768`) and plan NIST FIPS 203/204 migration."),
        ("transport_headers", "HTTPS / TLS 1.3 + HSTS, CSP & clickjacking headers configured", {"QS009", "WEB001", "WEB002", "WEB006", "WEB010", "WEB011", "WEB013"}, "Enforce HTTPS, HSTS, Content-Security-Policy, and X-Frame-Options."),
    )

    items: list[dict] = []
    passed = 0
    for check_id, label, fail_rules, tip in checks_spec:
        hit = sorted(by_rules & fail_rules)
        if not hit:
            status = "pass"
            passed += 1
        elif check_id in {"pqc_posture", "cors_and_sessions", "injection_guard"} and not (
            set(hit) & {"AIDEV013", "WEB020"}
        ):
            status = "warn"
        else:
            status = "fail"
        items.append({
            "id": check_id,
            "label": label,
            "status": status,
            "triggered_rules": hit,
            "how_to_pass": tip,
        })

    has_blocker = any(i["status"] == "fail" for i in items)
    readiness_percent = round((passed / len(checks_spec)) * 100)
    return {
        "launch_ready": not has_blocker,
        "passed_checks": passed,
        "total_checks": len(checks_spec),
        "readiness_percent": readiness_percent,
        "verdict": "READY TO SHIP" if not has_blocker else "FIX BLOCKERS BEFORE DEPLOY",
        "items": items,
    }


# ── Tool #1: "Fix-With-AI" 1-Click Repair Prompt Generator ────────────────
def build_ai_fix_prompt(
    *,
    project_name: str,
    findings: Iterable[Mapping[str, object]],
    target_tool: str = "Cursor / Claude / ChatGPT",
) -> str:
    """Build a structured, copy-pasteable AI coding assistant prompt to fix findings safely."""
    f_list = list(findings)
    if not f_list:
        return (
            f"Review project `{project_name}` and confirm all environment variables, authentication, "
            "Supabase/Firebase rules, security headers, and cryptographic calls follow OWASP and NIST PQC best practices."
        )

    lines = [
        f"You are a senior application security engineer fixing security & cryptography issues in `{project_name}`.",
        f"(Prompt generated by Quantum Shield for {target_tool})",
        "",
        "### Security Guardrails (MUST FOLLOW)",
        "1. Preserve all existing user-facing features and API contracts — do not break imports or routes.",
        "2. NEVER place secret keys in `VITE_*`, `NEXT_PUBLIC_*`, or `REACT_APP_*` client environment variables.",
        "3. Use modern vetted primitives (`Argon2id`/`bcrypt` for passwords, `AES-256-GCM` for encryption, `SHA-256`/`SHA-3` for digests, `crypto.randomUUID()`/`secrets` for randomness, and NIST FIPS 203/204 wrappers where PQC applies).",
        "4. Show the exact updated code for each affected file and explain how to verify the fix.",
        "",
        f"### Issues to Fix ({len(f_list)})",
    ]

    for idx, f in enumerate(f_list[:15], start=1):
        rule_id = f.get("rule_id", "ISSUE")
        sev = str(f.get("severity", "high")).upper()
        title = f.get("title", "")
        fp = f.get("file_path", "unknown")
        ln = f.get("line_number", 1)
        ev = f.get("evidence", "")
        rec = f.get("recommendation", "")
        lines.extend([
            f"{idx}. **[{sev}] {rule_id} — {title}**",
            f"   - Location: `{fp}` (line {ln})",
            f"   - Evidence: `{ev}`",
            f"   - Required Fix: {rec}",
            "",
        ])

    lines.append("Please apply these fixes cleanly across the listed files now and summarize any environment variables I need to rotate or set in Vercel/Render.")
    return "\n".join(lines)


def run_full_ai_dev_shield_scan(
    *,
    project_name: str,
    files: Iterable[Mapping[str, str]],
    dependencies: Iterable[Mapping[str, object]] = (),
    existing_findings: Iterable[Mapping[str, object]] = (),
    verify_registry: bool = False,
) -> dict:
    """Run all 6 AI Web Dev Shield tools on a project or pasted files."""
    file_list = list(files)

    env_findings, safe_env_example = scan_env_and_secrets(file_list)
    auth_findings = scan_vibe_auth_and_api(file_list)
    baas_findings = scan_baas_configs(file_list)
    dep_findings = audit_ai_dependencies(dependencies, verify_registry=verify_registry)

    combined_new = env_findings + auth_findings + baas_findings + dep_findings
    unique_map: dict[str, dict] = {}
    for item in combined_new:
        unique_map.setdefault(item["fingerprint"], item)

    # Include existing crypto/website findings (enriched with Plain-English) for the Ship-It gate
    enriched_existing: list[dict] = []
    for ef in existing_findings:
        rule_id = str(ef.get("rule_id", ""))
        d = dict(ef)
        d.setdefault(
            "plain_english",
            get_plain_english(rule_id, str(ef.get("title", "")), str(ef.get("recommendation", ""))),
        )
        enriched_existing.append(d)

    new_findings = sorted(
        unique_map.values(),
        key=lambda x: (_SEVERITY_ORDER.get(x["severity"], 5), x["file_path"], x["line_number"]),
    )

    all_for_gate = new_findings + [
        ef for ef in enriched_existing if ef.get("fingerprint") not in unique_map
    ]
    all_for_gate.sort(key=lambda x: (_SEVERITY_ORDER.get(str(x.get("severity", "low")), 5), str(x.get("file_path", ""))))

    checklist = evaluate_ship_it_checklist(all_for_gate)
    master_prompt = build_ai_fix_prompt(project_name=project_name, findings=all_for_gate)
    sev_counts = dict(Counter(str(f.get("severity", "low")) for f in all_for_gate))

    return {
        "project_name": project_name,
        "files_scanned": len(file_list),
        "ai_shield_findings_count": len(new_findings),
        "total_combined_findings": len(all_for_gate),
        "severity_counts": sev_counts,
        "findings": all_for_gate,
        "safe_env_example": safe_env_example,
        "ship_it_checklist": checklist,
        "master_ai_fix_prompt": master_prompt,
    }
