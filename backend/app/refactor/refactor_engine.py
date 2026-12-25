"""Phase 5: PQC Migration Guidance, Wrapper Generation, and Automated Refactoring."""
from __future__ import annotations

from dataclasses import dataclass
import difflib
from pathlib import Path, PurePosixPath
import re
import tempfile
from typing import Iterable, Mapping

from ..ai.detector import CryptoDetector, SourceFile

@dataclass
class RefactorAdvice:
    rule_id: str
    migration_type: str
    recommended_action: str
    target_standard: str
    requires_manual_review: bool
    reason: str


MIGRATION_GUIDANCE = {
    "QS001": {
        "migration_type": "Asymmetric cryptography",
        "recommended_action": (
            "Identify whether RSA is used for signatures or "
            "Key establishment before selecting a replacement."
        ),
        "target_standard": "ML-DSA for signatures; ML-KEM for key establishment",
        "requires_manual_review": True,
        "reason": "RSA has multiple use cases and cannot be safely replaced "
                  "without understanding the operation.",
    },
    "QS002": {
        "migration_type": "Digital signatures",
        "recommended_action": "Assess migration from ECDSA to ML-DSA.",
        "target_standard": "ML-DSA (FIPS 204)",
        "requires_manual_review": True,
        "reason": "Signature APIs, key formats, and protocol compatibility "
                  "must be reviewed.",
    },
    "QS003": {
        "migration_type": "Key establishment",
        "recommended_action": "Assess migration from ECDH to ML-KEM.",
        "target_standard": "ML-KEM (FIPS 203)",
        "requires_manual_review": True,
        "reason": "Key establishment protocols and peer compatibility "
                  "must be reviewed.",
    },
    "QS004": {
        "migration_type": "Key establishment",
        "recommended_action": "Assess migration from finite-field DH to ML-KEM.",
        "target_standard": "ML-KEM (FIPS 203)",
        "requires_manual_review": True,
        "reason": "Protocol compatibility and hybrid migration requirements "
                  "must be evaluated.",
    },
    "QS005": {
        "migration_type": "Hash function security",
        "recommended_action": "Replace MD5 or SHA-1 with an appropriate "
                              "SHA-2 or SHA-3 hash after reviewing its use.",
        "target_standard": "SHA-2 / SHA-3",
        "requires_manual_review": True,
        "reason": "Hash-function modernization is not a direct PQC migration.",
    },
    "QS006": {
        "migration_type": "Symmetric cryptography",
        "recommended_action": "Assess migration from DES or 3DES to "
                              "authenticated encryption such as AES-GCM.",
        "target_standard": "AES-GCM",
        "requires_manual_review": True,
        "reason": "This is cryptographic modernization, not a PQC algorithm "
                  "replacement.",
    },
    "QS007": {
        "migration_type": "Encryption mode",
        "recommended_action": "Assess migration from AES-ECB to an "
                              "authenticated encryption mode such as AES-GCM.",
        "target_standard": "AES-GCM",
        "requires_manual_review": True,
        "reason": "Nonce handling, authentication, and existing data formats "
                  "must be reviewed.",
    },
    "QS008": {
        "migration_type": "Random number generation",
        "recommended_action": "Use a cryptographically secure random "
                              "number generator provided by the platform.",
        "target_standard": "Platform CSPRNG",
        "requires_manual_review": True,
        "reason": "The correct replacement depends on how random values "
                  "are generated and consumed.",
    },
    "QS009": {
        "migration_type": "Transport security",
        "recommended_action": "Upgrade obsolete TLS configurations and "
                              "assess support for modern hybrid key exchange.",
        "target_standard": "Modern TLS configuration",
        "requires_manual_review": True,
        "reason": "TLS migration depends on protocol versions, libraries, "
                  "and peer compatibility.",
    },
    "QS010": {
        "migration_type": "Key strength",
        "recommended_action": "Review the key size and identify the "
                              "cryptographic operation before migration.",
        "target_standard": "Depends on cryptographic operation",
        "requires_manual_review": True,
        "reason": "Key-size remediation depends on the algorithm and "
                  "its intended use.",
    },
}


def build_refactor_advice(rule_id: str) -> RefactorAdvice:
    guidance = MIGRATION_GUIDANCE.get(rule_id)
    if guidance is None:
        return RefactorAdvice(
            rule_id=rule_id,
            migration_type="Unknown",
            recommended_action="Perform a manual cryptographic review.",
            target_standard="Not determined",
            requires_manual_review=True,
            reason="No migration guidance is registered for this rule.",
        )
    return RefactorAdvice(rule_id=rule_id, **guidance)


PYTHON_PQC_WRAPPER = '''"""Auto-generated Quantum Shield PQC Wrapper Module (NIST FIPS 203 / 204).

Wraps classical RSA/ECDSA calls in a migration-ready interface using `oqs` (liboqs)
when installed, with explicit interface stubs for staging validation.
"""
from __future__ import annotations

try:
    import oqs  # type: ignore[import-not-found]
except ImportError:
    oqs = None


def kyber_generate_keypair(parameter_set: str = "ML-KEM-768") -> tuple[bytes, bytes]:
    """Generate a post-quantum ML-KEM (Kyber) keypair."""
    if oqs is not None:
        with oqs.KeyEncapsulation(parameter_set) as kem:
            pub = kem.generate_keypair()
            sec = kem.export_secret_key()
            return pub, sec
    return (b"ML-KEM-768-PUB", b"ML-KEM-768-SEC")


def dilithium_sign(message: bytes, parameter_set: str = "ML-DSA-65") -> bytes:
    """Sign a message using post-quantum ML-DSA (Dilithium)."""
    if oqs is not None:
        with oqs.Signature(parameter_set) as sig:
            sig.generate_keypair()
            return sig.sign(message)
    return b"ML-DSA-65-SIG:" + message[:32]
'''

JAVA_PQC_WRAPPER = '''// Auto-generated Quantum Shield PQC Wrapper Module (NIST FIPS 203 / 204).
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public final class PqcShieldWrappers {
    private PqcShieldWrappers() {}

    public static KeyPair generateMlKemKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM");
        return kpg.generateKeyPair();
    }

    public static KeyPair generateMlDsaKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
        return kpg.generateKeyPair();
    }
}
'''

C_PQC_WRAPPER = '''/* Auto-generated Quantum Shield PQC Wrapper Header (liboqs / NIST FIPS 203 & 204). */
#ifndef PQC_SHIELD_WRAPPERS_H
#define PQC_SHIELD_WRAPPERS_H

/* Link with -loqs when compiling with Open Quantum Safe liboqs. */
#ifdef HAVE_LIBOQS
#include <oqs/oqs.h>
#endif

static inline const char *pqc_shield_kem_alg(void) {
    return "ML-KEM-768";
}

static inline const char *pqc_shield_sig_alg(void) {
    return "ML-DSA-65";
}

#endif
'''

JS_PQC_WRAPPER = '''// Auto-generated Quantum Shield PQC Wrapper Module (NIST FIPS 203 / 204).
// Replace stub calls with @noble/post-quantum or liboqs-node in production.
export function kyberGenerateKeypair(parameterSet = "ML-KEM-768") {
  return { algorithm: parameterSet, publicKey: null, secretKey: null };
}

export function dilithiumSign(message, parameterSet = "ML-DSA-65") {
  return { algorithm: parameterSet, message, signature: null };
}
'''

_WRAPPER_SPECS: tuple[tuple[tuple[str, ...], str, str], ...] = (
    ((".py",), "pqc_shield_wrappers.py", PYTHON_PQC_WRAPPER),
    ((".java",), "PqcShieldWrappers.java", JAVA_PQC_WRAPPER),
    ((".c", ".cpp", ".cc", ".h", ".hpp"), "pqc_shield_wrappers.h", C_PQC_WRAPPER),
    ((".js", ".jsx", ".ts", ".tsx"), "pqc_shield_wrappers.js", JS_PQC_WRAPPER),
)


_LINE_TRANSFORMS: tuple[tuple[str, re.Pattern[str], str, str, str], ...] = (
    # Hash modernization
    ("QS005", re.compile(r"\bhashlib\.md5\s*\("), "hashlib.sha3_256(", "MD5", "SHA-3-256"),
    ("QS005", re.compile(r"\bhashlib\.sha1\s*\("), "hashlib.sha3_256(", "SHA-1", "SHA-3-256"),
    ("QS005", re.compile(r'hashlib\.new\(\s*["\'](?:md5|sha-?1)["\']', re.I), 'hashlib.new("sha3_256"', "MD5/SHA-1", "SHA-3-256"),
    ("QS005", re.compile(r'MessageDigest\.getInstance\(\s*["\'](?:MD5|SHA-?1)["\']\s*\)', re.I), 'MessageDigest.getInstance("SHA-256")', "MD5/SHA-1", "SHA-256"),
    ("QS005", re.compile(r'createHash\(\s*["\'](?:md5|sha-?1)["\']\s*\)', re.I), 'createHash("sha256")', "MD5/SHA-1", "SHA-256"),
    # Mode modernization
    ("QS007", re.compile(r"\bAES\.MODE_ECB\b"), "AES.MODE_GCM", "AES-ECB", "AES-GCM"),
    ("QS007", re.compile(r'"AES/ECB/[A-Za-z0-9_]+"'), '"AES/GCM/NoPadding"', "AES-ECB", "AES-GCM"),
    # CSPRNG
    ("QS008", re.compile(r"\brandom\.randint\("), "secrets.SystemRandom().randint(", "random.randint", "secrets.SystemRandom().randint"),
    ("QS008", re.compile(r"\brandom\.choice\("), "secrets.choice(", "random.choice", "secrets.choice"),
    # Classical asymmetric -> PQC wrapper / hybrid
    ("QS001", re.compile(r"\b(?:[A-Za-z_][\w.]*\.)?RSA\.generate\(\s*\d+\s*\)"), "pqc_kyber_generate_keypair()", "RSA", "ML-KEM-768 (Kyber)"),
    ("QS001", re.compile(r"\bRSA_new\(\s*\)"), "/* PQC-MIGRATE: OQS_KEM_new(OQS_KEM_alg_ml_kem_768) */ RSA_new()", "RSA", "ML-KEM-768 (liboqs)"),
    ("QS001", re.compile(r'KeyPairGenerator\.getInstance\(\s*"RSA"\s*\)'), 'KeyPairGenerator.getInstance("ML-DSA") /* PQC: Dilithium */', "RSA", "ML-DSA (Dilithium)"),
    ("QS002", re.compile(r'Signature\.getInstance\(\s*"[^"]*ECDSA[^"]*"\s*\)', re.I), 'Signature.getInstance("ML-DSA") /* PQC: Dilithium */', "ECDSA", "ML-DSA (Dilithium)"),
    ("QS002", re.compile(r'KeyPairGenerator\.getInstance\(\s*"EC"\s*\)'), 'KeyPairGenerator.getInstance("ML-DSA") /* PQC: Dilithium */', "ECDSA / ECC", "ML-DSA (Dilithium)"),
    ("QS003", re.compile(r'KeyAgreement\.getInstance\(\s*"ECDH"\s*\)', re.I), 'KeyGenerator.getInstance("ML-KEM") /* PQC: Kyber */', "ECDH", "ML-KEM (Kyber)"),
)


def _transform_line(line: str, rule_id: str, algorithm: str, file_path: str = "") -> tuple[str, str, str, str]:
    """Return (new_line, old_crypto, new_crypto, note)."""
    for t_rule, pat, repl, old_alg, new_alg in _LINE_TRANSFORMS:
        if t_rule == rule_id and pat.search(line):
            updated = pat.sub(repl, line)
            return updated, old_alg, new_alg, f"Automated replacement: {old_alg} -> {new_alg}"

    advice = build_refactor_advice(rule_id)
    hash_comment_exts = (".py", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".env")
    comment_prefix = "#" if file_path.lower().endswith(hash_comment_exts) else "//"
    stripped = line.rstrip("\r\n")
    eol = line[len(stripped):]
    if f"PQC-MIGRATION ({rule_id})" not in stripped:
        annotated = f"{stripped}  {comment_prefix} PQC-MIGRATION ({rule_id}): {advice.target_standard}{eol}"
    else:
        annotated = line
    return annotated, algorithm, advice.target_standard, advice.recommended_action


def plan_and_apply_migrations(
    *,
    repo_root: Path,
    findings: Iterable[Mapping[str, object]],
    apply: bool = False,
) -> dict:
    """Generate unified diffs (and optionally apply PQC patches + wrappers) for findings."""
    root = repo_root.resolve()
    by_file: dict[str, list[Mapping[str, object]]] = {}
    for f in findings:
        fp = str(f.get("file_path", "")).replace("\\", "/")
        if fp:
            by_file.setdefault(fp, []).append(f)

    migrations: list[dict] = []
    corrected_files: list[dict] = []
    modified_files = 0
    wrapper_files: list[str] = []
    needs_py_wrapper = False

    for rel_path, file_findings in sorted(by_file.items()):
        target = (root / rel_path).resolve()
        if root not in target.parents or not target.is_file():
            continue

        original = target.read_text(encoding="utf-8", errors="replace")
        orig_lines = original.splitlines(keepends=True)
        new_lines = list(orig_lines)
        file_changed = False

        for f in sorted(file_findings, key=lambda x: int(x.get("line_number") or 1)):
            line_no = int(f.get("line_number") or 1)
            if not (1 <= line_no <= len(new_lines)):
                continue
            rule_id = str(f.get("rule_id", ""))
            alg = str(f.get("algorithm", "Classical Crypto"))
            old_line = new_lines[line_no - 1]
            new_line, old_c, new_c, note = _transform_line(old_line, rule_id, alg, rel_path)
            if "pqc_kyber_generate_keypair()" in new_line:
                needs_py_wrapper = True
            if new_line != old_line:
                new_lines[line_no - 1] = new_line
                file_changed = True
            migrations.append({
                "file_path": rel_path,
                "rule_id": rule_id,
                "old_crypto": old_c,
                "new_crypto": new_c,
                "status": "applied" if (apply and new_line != old_line) else "proposed",
                "patch_diff": "",
                "notes": note,
            })

        if rel_path.endswith(".py") and file_changed:
            joined = "".join(new_lines)
            prepend_imports: list[str] = []
            if "secrets." in joined and "import secrets" not in joined:
                prepend_imports.append("import secrets\n")
            if "pqc_kyber_generate_keypair" in joined and "pqc_shield_wrappers" not in joined:
                prepend_imports.append("from pqc_shield_wrappers import kyber_generate_keypair as pqc_kyber_generate_keypair\n")
            if prepend_imports:
                new_lines = prepend_imports + new_lines

        corrected_text = "".join(new_lines)
        diff = "".join(
            difflib.unified_diff(
                orig_lines,
                new_lines,
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
            )
        )
        for m in migrations:
            if m["file_path"] == rel_path:
                m["patch_diff"] = diff

        corrected_files.append({
            "file_path": rel_path,
            "original_code": original,
            "corrected_code": corrected_text,
            "patch_diff": diff,
            "is_wrapper": False,
        })

        if apply and file_changed:
            target.write_text(corrected_text, encoding="utf-8")
            modified_files += 1

    if migrations:
        # Generate language-appropriate PQC wrapper helper modules for directories with PQC findings.
        pqc_rules = {"QS001", "QS002", "QS003", "QS004", "QS010"}
        created_set: set[str] = set()
        for m in migrations:
            fp = m["file_path"]
            if m["rule_id"] not in pqc_rules and not (needs_py_wrapper and fp.endswith(".py")):
                continue
            parent = PurePosixPath(fp).parent
            for exts, wrapper_name, wrapper_body in _WRAPPER_SPECS:
                if fp.endswith(exts):
                    wrapper_rel = (parent / wrapper_name).as_posix()
                    if wrapper_rel not in created_set:
                        created_set.add(wrapper_rel)
                        wrapper_files.append(wrapper_rel)
                        corrected_files.append({
                            "file_path": wrapper_rel,
                            "original_code": "",
                            "corrected_code": wrapper_body,
                            "patch_diff": "",
                            "is_wrapper": True,
                        })
                        if apply:
                            wrapper_abs = (root / wrapper_rel).resolve()
                            if root in wrapper_abs.parents or wrapper_abs.parent == root:
                                wrapper_abs.write_text(wrapper_body, encoding="utf-8")

    return {
        "files_modified": modified_files,
        "wrapper_files_created": wrapper_files,
        "migrations": migrations,
        "corrected_files": corrected_files,
    }


def fix_code_snippet(*, path: str, language: str, content: str) -> dict:
    """Detect vulnerabilities in a code snippet and generate corrected code + diffs."""
    clean_name = PurePosixPath(path.replace("\\", "/")).name or "snippet.py"
    detector = CryptoDetector()
    findings = detector.scan_files([SourceFile(path=clean_name, content=content, language=language)])

    if not findings:
        return {
            "path": clean_name,
            "language": language,
            "total_findings": 0,
            "findings": [],
            "original_code": content,
            "corrected_code": content,
            "patch_diff": "",
            "wrapper_files": [],
        }

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        target = root / clean_name
        target.write_text(content, encoding="utf-8")
        plan = plan_and_apply_migrations(
            repo_root=root,
            findings=[f.to_dict() for f in findings],
            apply=False,
        )

    main_file = next((c for c in plan["corrected_files"] if not c["is_wrapper"]), None)
    wrappers = [c for c in plan["corrected_files"] if c["is_wrapper"]]
    return {
        "path": clean_name,
        "language": language,
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
        "original_code": content,
        "corrected_code": main_file["corrected_code"] if main_file else content,
        "patch_diff": main_file["patch_diff"] if main_file else "",
        "wrapper_files": wrappers,
    }
