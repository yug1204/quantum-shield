"""Evidence-first, rule-based cryptography detector.

This module intentionally uses the Python standard library only. Its findings are
triage signals, not proof that a complete application is vulnerable. Every rule
returns the source location and a short evidence excerpt for human review.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import PurePosixPath
import re
from typing import Iterable, Mapping, Sequence


@dataclass(frozen=True)
class SourceFile:
    path: str
    content: str
    language: str = "unknown"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    title: str
    algorithm: str
    severity: str
    confidence: str
    file_path: str
    line_number: int
    evidence: str
    explanation: str
    recommendation: str
    suggested_pqc: str
    fingerprint: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    pattern: re.Pattern[str]
    category: str
    title: str
    algorithm: str
    severity: str
    confidence: str
    explanation: str
    recommendation: str
    suggested_pqc: str


_FLAGS = re.IGNORECASE
_RULES: tuple[_Rule, ...] = (
    _Rule(
        "QS001", re.compile(
            r"\b(?:rsa\s*\.|rsa_generate_key|rsa_generate_private_key|"
            r"keypairgenerator\s*\.\s*getinstance\s*\(\s*['\"]rsa['\"]|"
            r"evp_pkey_rsa|openssl\s+genrsa|rsapublickey|rsaprivatekey)\b", _FLAGS
        ),
        "quantum_vulnerable", "RSA cryptography detected", "RSA", "high", "high",
        "RSA is a public-key algorithm that is not considered resistant to a sufficiently capable cryptographically relevant quantum computer.",
        "Identify whether this call performs key establishment/encryption or signing before selecting a replacement. Do not replace every RSA call with the same algorithm.",
        "ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) for digital signatures. Confirm the operation first.",
    ),
    _Rule(
        "QS002", re.compile(
            r"\b(?:ecdsa|ec\.generate_private_key|ellipticcurveprivatekey|"
            r"secp(?:192|224|256|384|521)[a-z0-9_]*|prime256v1)\b", _FLAGS
        ),
        "quantum_vulnerable", "ECDSA / elliptic-curve signature detected", "ECDSA / ECC", "high", "high",
        "ECDSA and other conventional elliptic-curve public-key signatures are vulnerable to a sufficiently capable quantum attack.",
        "Inventory the signature and certificate workflows, then plan a protocol-compatible post-quantum signature migration.",
        "ML-DSA (FIPS 204) for digital signatures; evaluate SLH-DSA (FIPS 205) where its different performance and security characteristics are appropriate.",
    ),
    _Rule(
        "QS003", re.compile(
            r"\b(?:ecdh|ec\.ecdh|keyagreement\s*\.\s*getinstance\s*\(\s*['\"]ecdh['\"]|"
            r"evp_pkey_ecdh)\b", _FLAGS
        ),
        "quantum_vulnerable", "ECDH key agreement detected", "ECDH", "high", "high",
        "ECDH is a conventional elliptic-curve key-agreement mechanism and is not post-quantum secure.",
        "Inventory the key-establishment flow and assess hybrid deployment and protocol interoperability before migration.",
        "ML-KEM (FIPS 203) for key encapsulation / key establishment.",
    ),
    _Rule(
        "QS004", re.compile(
            r"\b(?:diffie[ -]?hellman|\bdh_generate_(?:parameters|key)|"
            r"keypairgenerator\s*\.\s*getinstance\s*\(\s*['\"]dh['\"]|"
            r"evp_pkey_dh)\b", _FLAGS
        ),
        "quantum_vulnerable", "Finite-field Diffie-Hellman detected", "DH", "high", "high",
        "Conventional finite-field Diffie-Hellman key exchange is not post-quantum secure.",
        "Inventory the protocol and peer compatibility, then design a reviewed post-quantum or hybrid key-establishment migration.",
        "ML-KEM (FIPS 203) for key establishment.",
    ),
    _Rule(
        "QS005", re.compile(
            r"\b(?:hashlib\s*\.\s*(?:md5|sha1)|md5\s*\(|sha1\s*\(|"
            r"messageDigest\s*\.\s*getinstance\s*\(\s*['\"](?:md5|sha-?1)['\"]|"
            r"evp_(?:md5|sha1)|sha-?1)\b", _FLAGS
        ),
        "weak_cryptography", "MD5 / SHA-1 usage detected", "MD5 / SHA-1", "medium", "medium",
        "MD5 and SHA-1 are deprecated for collision-resistant security uses. A match may also be used for non-security compatibility or checksums, so review its purpose.",
        "For security-sensitive hashing, migrate to an approved SHA-2 or SHA-3 construction appropriate to the protocol. This is a hash migration, not a direct PQC algorithm swap.",
        "Not a direct PQC replacement. Consider SHA-256 / SHA-384 / SHA-512 or SHA-3 as appropriate.",
    ),
    _Rule(
        "QS006", re.compile(
            r"(?<!a)\b(?:des|3des|tripledes|desede)\b|\bdes\.new\s*\(|"
            r"cipher\s*\.\s*getinstance\s*\(\s*['\"][^'\"]*des[^'\"]*['\"]", _FLAGS
        ),
        "weak_cryptography", "DES / 3DES usage detected", "DES / 3DES", "high", "medium",
        "DES is obsolete and 3DES is deprecated for new protection. Confirm that this is an active cryptographic operation rather than a test fixture or documentation string.",
        "Replace legacy block-cipher use with a vetted authenticated-encryption design such as AES-GCM, with suitable key management and nonce handling.",
        "Not a direct PQC replacement. Use a modern symmetric authenticated-encryption design; assess AES-256 for additional quantum security margin.",
    ),
    _Rule(
        "QS007", re.compile(
            r"\b(?:aes\.mode_ecb|aes\s*/\s*ecb|aes[_ -]?ecb|"
            r"mode\s*=\s*['\"]?ecb|ecb\s*mode)\b", _FLAGS
        ),
        "weak_cryptography", "AES used in ECB mode", "AES-ECB", "high", "high",
        "ECB mode does not provide semantic security for repeated plaintext blocks and is generally unsuitable for protecting structured data.",
        "Use an authenticated-encryption mode such as AES-GCM with unique nonces, or another vetted AEAD construction.",
        "Not a direct PQC replacement. Review AEAD mode and key size; AES-256 is commonly selected for a larger quantum security margin.",
    ),
    _Rule(
        "QS009", re.compile(
            r"\b(?:sslv2|sslv3|tlsv1(?:\.0)?|tlsv1_0|tlsv1_1|tls\s*1\.[01]|"
            r"protocol_tlsv1(?:_1)?|tls_1_[01])\b", _FLAGS
        ),
        "transport_security", "Obsolete TLS / SSL protocol version detected", "TLS / SSL", "high", "high",
        "The referenced protocol version is obsolete and should not be enabled for production transport security.",
        "Disable SSL and TLS 1.0/1.1, prefer TLS 1.3 where supported, and separately inventory handshake key exchange and certificate signature algorithms for PQC readiness.",
        "Review hybrid ML-KEM key establishment and ML-DSA certificate/signature support in the actual TLS stack; a TLS version upgrade alone is not a PQC migration.",
    ),
)

_RNG_PATTERN = re.compile(
    r"\b(?:random\s*\.\s*(?:random|randint|randrange|choice|getrandbits)|"
    r"math\s*\.\s*random|new\s+random\s*\(|java\.util\.random|"
    r"\brand\s*\(|\bsrand\s*\()",
    _FLAGS,
)
_RNG_SENSITIVE_CONTEXT = re.compile(
    r"\b(?:key|secret|token|nonce|iv|salt|seed|password|private|credential|session)\b",
    _FLAGS,
)
_KEY_SIZE_PATTERN = re.compile(
    r"\b(?:key[_ ]?size|keySize|modulus[_ ]?length|modulusLength|dh[_ ]?length)\s*[:=]\s*(\d{3,5})\b",
    _FLAGS,
)


def _is_comment_only(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("#", "//", "/*", "*", "<!--", "--"))


def _normalise_path(path: str) -> str:
    """Keep a repository-relative display path; never open this path here."""
    cleaned = path.replace("\\", "/").strip()
    pure = PurePosixPath(cleaned)
    if not cleaned or pure.is_absolute() or ".." in pure.parts or re.match(r"^[a-zA-Z]:", cleaned):
        raise ValueError(f"Unsafe or empty source path: {path!r}")
    return str(pure)


def _fingerprint(file_path: str, line_number: int, rule_id: str, evidence: str) -> str:
    material = f"{file_path}\0{line_number}\0{rule_id}\0{evidence.strip()}".encode("utf-8", "replace")
    return sha256(material).hexdigest()


def _make_finding(
    *, file_path: str, line_number: int, line: str, rule_id: str, category: str,
    title: str, algorithm: str, severity: str, confidence: str, explanation: str,
    recommendation: str, suggested_pqc: str,
) -> Finding:
    evidence = line.strip()[:300]
    return Finding(
        rule_id=rule_id,
        category=category,
        title=title,
        algorithm=algorithm,
        severity=severity,
        confidence=confidence,
        file_path=file_path,
        line_number=line_number,
        evidence=evidence,
        explanation=explanation,
        recommendation=recommendation,
        suggested_pqc=suggested_pqc,
        fingerprint=_fingerprint(file_path, line_number, rule_id, evidence),
    )


class CryptoDetector:
    """Scan source text for common cryptographic migration and hygiene signals."""

    def scan_files(self, files: Iterable[SourceFile | Mapping[str, object]]) -> list[Finding]:
        findings: list[Finding] = []
        for raw in files:
            source = self._coerce_source(raw)
            findings.extend(self.scan_source(source))

        unique: dict[str, Finding] = {}
        for finding in findings:
            unique.setdefault(finding.fingerprint, finding)
        return sorted(
            unique.values(),
            key=lambda item: (
                {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(item.severity, 5),
                item.file_path,
                item.line_number,
                item.rule_id,
            ),
        )

    def scan_source(self, source: SourceFile) -> list[Finding]:
        file_path = _normalise_path(source.path)
        lines = source.content.splitlines()
        output: list[Finding] = []

        for index, line in enumerate(lines):
            if _is_comment_only(line) or not line.strip():
                continue

            for rule in _RULES:
                if rule.pattern.search(line):
                    suggested_pqc = rule.suggested_pqc
                    if rule.rule_id == "QS001":
                        lowered = line.lower()
                        if any(word in lowered for word in ("sign", "signature", "verify")):
                            suggested_pqc = "ML-DSA (FIPS 204) for signatures. Confirm the complete signing workflow."
                        elif any(word in lowered for word in ("encrypt", "decrypt", "exchange", "wrap", "transport")):
                            suggested_pqc = "ML-KEM (FIPS 203) for key establishment where applicable. Confirm whether this is actually key transport or encryption."
                    output.append(_make_finding(
                        file_path=file_path,
                        line_number=index + 1,
                        line=line,
                        rule_id=rule.rule_id,
                        category=rule.category,
                        title=rule.title,
                        algorithm=rule.algorithm,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        explanation=rule.explanation,
                        recommendation=rule.recommendation,
                        suggested_pqc=suggested_pqc,
                    ))

            if _RNG_PATTERN.search(line):
                start, end = max(0, index - 2), min(len(lines), index + 3)
                context = " ".join(lines[start:end])
                if _RNG_SENSITIVE_CONTEXT.search(context):
                    output.append(_make_finding(
                        file_path=file_path,
                        line_number=index + 1,
                        line=line,
                        rule_id="QS008",
                        category="randomness",
                        title="Non-cryptographic random generator may be used for security material",
                        algorithm="Non-CSPRNG",
                        severity="high",
                        confidence="medium",
                        explanation="A non-cryptographic random generator appears near a key, secret, token, nonce, IV, salt or credential reference. The nearby context is heuristic and needs human confirmation.",
                        recommendation="Use the platform cryptographic random API (for example Python secrets/os.urandom or Java SecureRandom) for security-sensitive values. Check nonce uniqueness requirements separately.",
                        suggested_pqc="No direct PQC replacement. Use a cryptographically secure random-number generator from the platform or vetted cryptographic library.",
                    ))

            size_match = _KEY_SIZE_PATTERN.search(line)
            if size_match:
                context_start, context_end = max(0, index - 3), min(len(lines), index + 4)
                context = " ".join(lines[context_start:context_end])
                if re.search(r"\b(?:rsa|dh|dsa|diffie[ -]?hellman)\b", context, _FLAGS):
                    size = int(size_match.group(1))
                    if size <= 1024:
                        output.append(_make_finding(
                            file_path=file_path,
                            line_number=index + 1,
                            line=line,
                            rule_id="QS010",
                            category="weak_cryptography",
                            title=f"Very small public-key size detected ({size} bits)",
                            algorithm="RSA / DH / DSA",
                            severity="critical",
                            confidence="medium",
                            explanation="A public-key parameter of 1024 bits or less appears near RSA, DH or DSA code. This is weak by contemporary classical security expectations as well as not post-quantum secure.",
                            recommendation="Do not treat increasing the classical key size as a post-quantum migration. Review the protocol and move to an approved post-quantum design where appropriate.",
                            suggested_pqc="ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) for signatures. Select according to the operation.",
                        ))

        return output

    @staticmethod
    def _coerce_source(raw: SourceFile | Mapping[str, object]) -> SourceFile:
        if isinstance(raw, SourceFile):
            return raw
        if not isinstance(raw, Mapping):
            raise TypeError("Each source must be a SourceFile or mapping with path/content")
        path = raw.get("path") or raw.get("file_path")
        content = raw.get("content")
        language = raw.get("language", "unknown")
        if not isinstance(path, str) or not isinstance(content, str):
            raise ValueError("Each source mapping needs string 'path' and 'content' fields")
        return SourceFile(path=path, content=content, language=str(language))

    def scan_parsed_files(self, parsed_files: Iterable[Mapping[str, object]]) -> list[Finding]:
        """AST & call-graph semantic detector using Phase 2 resolved calls and literal args."""
        ast_patterns: tuple[tuple[str, re.Pattern[str], str, str, str, str, str, str], ...] = (
            ("QS001", re.compile(r"(?<![A-Za-z])(?:rsa|rsakey|rsapublickey|rsaprivatekey|genrsa)(?![A-Za-z])", re.I), "quantum_vulnerable",
             "AST-resolved RSA cryptographic call", "RSA", "high",
             "AST call resolution detected an RSA key/signing/encryption API call.",
             "ML-KEM (FIPS 203) for key establishment or ML-DSA (FIPS 204) for signatures."),
            ("QS002", re.compile(r"(?:ecdsa|(?<![A-Za-z])ec_key(?![A-Za-z])|ellipticcurve|secp\d+[a-z0-9]*|prime256v1)", re.I), "quantum_vulnerable",
             "AST-resolved ECC/ECDSA cryptographic call", "ECDSA / ECC", "high",
             "AST call resolution detected an elliptic-curve signature or key generation call.",
             "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."),
            ("QS003", re.compile(r"(?:ecdh|(?<![A-Za-z])keyagreement(?![A-Za-z]))", re.I), "quantum_vulnerable",
             "AST-resolved ECDH key agreement call", "ECDH", "high",
             "AST call resolution detected an ECDH key-agreement API call.",
             "ML-KEM (FIPS 203) for post-quantum key encapsulation."),
            ("QS005", re.compile(r"(?<![A-Za-z])(?:md5|sha-?1)(?![A-Za-z0-9])", re.I), "weak_cryptography",
             "AST-resolved MD5 / SHA-1 call", "MD5 / SHA-1", "medium",
             "AST call resolution detected deprecated MD5 or SHA-1 digest usage.",
             "Migrate to SHA-256 / SHA-3 (FIPS 202) for collision-resistant security."),
        )
        findings: list[Finding] = []
        for pf in parsed_files:
            file_path = _normalise_path(str(pf.get("path", "unknown")))
            all_calls: list[Mapping[str, object]] = list(pf.get("module_calls") or [])  # type: ignore[arg-type]
            for fn in pf.get("functions") or []:  # type: ignore[union-attr]
                all_calls.extend(fn.get("calls") or [])

            for call in all_calls:
                resolved = str(call.get("resolved") or call.get("name") or "")
                args = call.get("args") or []
                arg_text = " ".join(str(a) for a in args if a is not None)
                combined = f"{resolved} {arg_text}"
                line_no = int(call.get("line") or 1)
                evidence = f"{resolved}({', '.join(repr(a) for a in args)})"

                for rule_id, pat, cat, title, alg, sev, expl, pqc in ast_patterns:
                    if pat.search(combined):
                        findings.append(_make_finding(
                            file_path=file_path,
                            line_number=line_no,
                            line=evidence,
                            rule_id=rule_id,
                            category=cat,
                            title=title,
                            algorithm=alg,
                            severity=sev,
                            confidence="high",
                            explanation=expl,
                            recommendation=f"Review call `{resolved}` at line {line_no} and migrate to PQC.",
                            suggested_pqc=pqc,
                        ))
                # Detect weak RSA/DH/DSA key sizes passed as integer literals (e.g., RSA.generate(1024))
                if re.search(r"(?<![A-Za-z])(?:rsa|dh|dsa)(?![A-Za-z])", resolved, re.I):
                    for a in args:
                        if isinstance(a, int) and 128 <= a <= 1024:
                            findings.append(_make_finding(
                                file_path=file_path,
                                line_number=line_no,
                                line=evidence,
                                rule_id="QS010",
                                category="weak_cryptography",
                                title=f"AST-detected small classical key size ({a} bits)",
                                algorithm="RSA / DH / DSA",
                                severity="critical",
                                confidence="high",
                                explanation=f"AST literal argument {a} bits passed to `{resolved}` is classically weak and quantum-vulnerable.",
                                recommendation="Replace classical public-key operation with NIST PQC (ML-KEM / ML-DSA).",
                                suggested_pqc="ML-KEM (FIPS 203) / ML-DSA (FIPS 204).",
                            ))
        return findings


def enrich_finding_with_llm(
    finding: Finding,
    *,
    endpoint: str | None,
    api_key: str | None,
    model: str = "codellama/CodeLlama-7b-Instruct-hf",
    timeout: float = 5.0,
) -> Finding:
    """Optionally enrich a finding's explanation via an OpenAI/HF-compatible endpoint."""
    if not endpoint:
        return finding
    try:
        import httpx

        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": "You are a post-quantum cryptography code reviewer. Be concise."},
                {"role": "user", "content": (
                    f"File: {finding.file_path}:{finding.line_number}\n"
                    f"Code: {finding.evidence}\n"
                    f"Algorithm: {finding.algorithm}\n"
                    "Explain the quantum risk and concrete PQC migration in 2 sentences."
                )},
            ],
            "max_tokens": 120,
        }
        resp = httpx.post(endpoint, json=payload, headers=headers, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        content = (
            data.get("choices", [{}])[0].get("message", {}).get("content")
            or data.get("generated_text")
        )
        if isinstance(content, str) and content.strip():
            return Finding(**{**finding.to_dict(), "explanation": content.strip()})
    except Exception:
        pass
    return finding
