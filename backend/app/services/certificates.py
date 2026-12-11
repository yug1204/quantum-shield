"""Inspect TLS/SSL certificates, CSRs, keys and keystores found in a repository.

Only metadata is extracted - private key material is never persisted.
Every classical public-key algorithm (RSA, ECC, DSA, DH, EdDSA, X25519) is
breakable by Shor's algorithm and is therefore flagged ``quantum_vulnerable``.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import PurePosixPath

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import pkcs12

log = logging.getLogger(__name__)

QUANTUM_VULNERABLE_ALGORITHMS = frozenset({"RSA", "EC", "DSA", "DH", "Ed25519", "Ed448", "X25519", "X448"})
WEAK_HASHES = frozenset({"md5", "sha1", "md2", "md4"})
KEYSTORE_EXTENSIONS = frozenset({".p12", ".pfx", ".jks", ".keystore", ".truststore"})

_PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.+?-----END \1-----", re.S)
_SSH_PUB_RE = re.compile(rb"^(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]+", re.M)


@dataclass
class CryptoArtifact:
    kind: str  # x509_certificate | csr | public_key | private_key | keystore
    key_algorithm: str | None = None
    key_size: int | None = None
    curve: str | None = None
    subject: str | None = None
    issuer: str | None = None
    serial_number: str | None = None
    signature_algorithm: str | None = None
    signature_hash: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    is_self_signed: bool | None = None
    fingerprint_sha256: str | None = None
    quantum_vulnerable: bool = False
    notes: list[str] = field(default_factory=list)


def describe_key(key) -> tuple[str | None, int | None, str | None]:
    """Return ``(algorithm, key_size_bits, curve)`` for a public or private key."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RSA", key.key_size, None
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return "EC", key.curve.key_size, key.curve.name
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "DSA", key.key_size, None
    if isinstance(key, (dh.DHPublicKey, dh.DHPrivateKey)):
        return "DH", key.key_size, None
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "Ed25519", 256, None
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "Ed448", 456, None
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return "X25519", 256, None
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return "X448", 448, None
    return type(key).__name__, None, None


def _key_artifact(kind: str, key) -> CryptoArtifact:
    alg, size, curve = describe_key(key)
    art = CryptoArtifact(kind=kind, key_algorithm=alg, key_size=size, curve=curve)
    _apply_risk_notes(art)
    return art


def _apply_risk_notes(art: CryptoArtifact) -> None:
    art.quantum_vulnerable = art.key_algorithm in QUANTUM_VULNERABLE_ALGORITHMS
    if art.quantum_vulnerable:
        art.notes.append(f"{art.key_algorithm} is vulnerable to Shor's algorithm (harvest-now-decrypt-later risk)")
    if art.key_algorithm in {"RSA", "DSA", "DH"} and art.key_size and art.key_size < 2048:
        art.notes.append(f"{art.key_algorithm}-{art.key_size} is below the classical 2048-bit minimum")
    if art.signature_hash and art.signature_hash.lower() in WEAK_HASHES:
        art.notes.append(f"Signed with weak hash {art.signature_hash.upper()}")
    if art.kind == "private_key":
        art.notes.append("Private key committed to source repository")


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _cert_artifact(cert: x509.Certificate) -> CryptoArtifact:
    alg, size, curve = describe_key(cert.public_key())
    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    except UnsupportedAlgorithm:
        sig_hash = None
    nb = getattr(cert, "not_valid_before_utc", None) or _utc(cert.not_valid_before)
    na = getattr(cert, "not_valid_after_utc", None) or _utc(cert.not_valid_after)
    art = CryptoArtifact(
        kind="x509_certificate",
        key_algorithm=alg, key_size=size, curve=curve,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial_number=format(cert.serial_number, "x"),
        signature_algorithm=getattr(cert.signature_algorithm_oid, "_name", None) or cert.signature_algorithm_oid.dotted_string,
        signature_hash=sig_hash,
        not_before=nb, not_after=na,
        is_self_signed=cert.subject == cert.issuer,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
    )
    _apply_risk_notes(art)
    if na < datetime.now(timezone.utc):
        art.notes.append("Certificate has expired")
    return art


def _csr_artifact(csr: x509.CertificateSigningRequest) -> CryptoArtifact:
    alg, size, curve = describe_key(csr.public_key())
    try:
        sig_hash = csr.signature_hash_algorithm.name if csr.signature_hash_algorithm else None
    except UnsupportedAlgorithm:
        sig_hash = None
    art = CryptoArtifact(kind="csr", key_algorithm=alg, key_size=size, curve=curve,
                         subject=csr.subject.rfc4514_string(), signature_hash=sig_hash)
    _apply_risk_notes(art)
    return art


def _parse_pem_block(label: str, block: bytes) -> CryptoArtifact | None:
    if label in {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"}:
        return _cert_artifact(x509.load_pem_x509_certificate(block))
    if label in {"CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}:
        return _csr_artifact(x509.load_pem_x509_csr(block))
    if label in {"PUBLIC KEY", "RSA PUBLIC KEY"}:
        return _key_artifact("public_key", serialization.load_pem_public_key(block))
    if label == "ENCRYPTED PRIVATE KEY" or b"Proc-Type: 4,ENCRYPTED" in block:
        art = CryptoArtifact(kind="private_key", notes=["Encrypted private key (algorithm not inspected)"])
        _apply_risk_notes(art)
        return art
    if label == "OPENSSH PRIVATE KEY":
        return _key_artifact("private_key", serialization.load_ssh_private_key(block, password=None))
    if label.endswith("PRIVATE KEY"):
        return _key_artifact("private_key", serialization.load_pem_private_key(block, password=None))
    return None


def _parse_der(data: bytes) -> CryptoArtifact | None:
    loaders = (
        lambda d: _cert_artifact(x509.load_der_x509_certificate(d)),
        lambda d: _csr_artifact(x509.load_der_x509_csr(d)),
        lambda d: _key_artifact("public_key", serialization.load_der_public_key(d)),
    )
    for loader in loaders:
        try:
            return loader(data)
        except Exception:  # noqa: BLE001 - try next format
            continue
    return None


def _parse_keystore(data: bytes) -> list[CryptoArtifact]:
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(data, None)
    except Exception:  # noqa: BLE001 - password-protected or JKS
        return [CryptoArtifact(kind="keystore", notes=["Keystore is password-protected or in an unsupported format"])]
    arts: list[CryptoArtifact] = []
    if key is not None:
        arts.append(_key_artifact("private_key", key))
    for c in [cert, *(extra or [])]:
        if c is not None:
            arts.append(_cert_artifact(c))
    return arts or [CryptoArtifact(kind="keystore", notes=["Empty keystore"])]


def analyze_crypto_file(path: str, data: bytes) -> list[CryptoArtifact]:
    """Extract crypto artifacts from file bytes. Never raises."""
    suffix = PurePosixPath(path).suffix.lower()
    artifacts: list[CryptoArtifact] = []
    try:
        if suffix in KEYSTORE_EXTENSIONS:
            return _parse_keystore(data)

        if b"-----BEGIN " in data:
            for m in _PEM_RE.finditer(data):
                label = m.group(1).decode("ascii", errors="replace").strip()
                try:
                    art = _parse_pem_block(label, m.group(0))
                except Exception as exc:  # noqa: BLE001
                    log.debug("Unparseable PEM block %s in %s: %s", label, path, exc)
                    art = None
                if art:
                    artifacts.append(art)
            return artifacts

        for m in _SSH_PUB_RE.finditer(data):
            line = data[m.start():].split(b"\n", 1)[0].strip()
            try:
                artifacts.append(_key_artifact("public_key", serialization.load_ssh_public_key(line)))
            except Exception:  # noqa: BLE001
                continue
        if artifacts:
            return artifacts

        art = _parse_der(data)
        return [art] if art else []
    except Exception as exc:  # noqa: BLE001
        log.warning("Crypto artifact analysis failed for %s: %s", path, exc)
        return artifacts
