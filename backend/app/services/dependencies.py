"""Parse dependency manifests across ecosystems and flag cryptographic libraries."""
from __future__ import annotations

import json
import logging
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath

from .file_filter import is_dependency_manifest

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ParsedDependency:
    ecosystem: str
    name: str
    version_spec: str | None = None
    scope: str | None = None
    is_crypto_library: bool = False


# Known crypto / TLS / signing libraries per ecosystem (lower-case, normalised).
CRYPTO_LIBRARIES: dict[str, frozenset[str]] = {
    "pypi": frozenset({
        "cryptography", "pycryptodome", "pycryptodomex", "pycrypto", "pyopenssl", "rsa", "ecdsa",
        "paramiko", "pynacl", "m2crypto", "pyjwt", "python-jose", "jwcrypto", "passlib", "bcrypt",
        "tlslite-ng", "oscrypto", "asn1crypto", "liboqs-python", "pqcrypto", "fido2", "authlib",
        "itsdangerous", "pyca", "certifi", "truststore", "gnupg", "python-gnupg",
    }),
    "npm": frozenset({
        "crypto-js", "node-forge", "jsencrypt", "jsrsasign", "elliptic", "bcrypt", "bcryptjs",
        "jsonwebtoken", "jose", "tweetnacl", "libsodium-wrappers", "node-rsa", "openpgp", "sjcl",
        "@noble/curves", "@noble/hashes", "@noble/post-quantum", "pem", "selfsigned", "ursa",
        "crypto-browserify", "browserify-sign", "public-encrypt", "secp256k1", "keypair",
    }),
    "maven": frozenset({
        "org.bouncycastle", "bcprov", "bcpkix", "bcpg", "bcutil", "bc-fips", "io.jsonwebtoken", "jjwt",
        "com.nimbusds", "nimbus-jose-jwt", "org.apache.santuario", "xmlsec", "com.google.crypto.tink",
        "tink", "org.conscrypt", "conscrypt-openjdk", "conscrypt-android", "org.jasypt", "jasypt",
        "com.auth0", "java-jwt", "org.openquantumsafe", "liboqs-java",
    }),
    "native": frozenset({
        "openssl", "libssl", "libcrypto", "crypto", "ssl", "libsodium", "sodium", "mbedtls",
        "wolfssl", "botan", "botan-2", "botan-3", "cryptopp", "crypto++", "libgcrypt", "gcrypt",
        "gnutls", "boringssl", "nettle", "liboqs", "oqs", "libtomcrypt", "s2n", "s2n-tls",
    }),
    "go": frozenset({
        "golang.org/x/crypto", "github.com/cloudflare/circl", "github.com/golang-jwt/jwt",
        "github.com/open-quantum-safe/liboqs-go", "filippo.io/edwards25519",
    }),
    "cargo": frozenset({
        "ring", "rustls", "openssl", "rsa", "p256", "p384", "ed25519-dalek", "x25519-dalek",
        "aes-gcm", "sha1", "md5", "sha2", "jsonwebtoken", "pqcrypto", "oqs", "k256", "ecdsa",
    }),
}
_ECOSYSTEM_GROUP = {"cmake": "native", "vcpkg": "native", "conan": "native"}


def _normalise(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def is_crypto_library(ecosystem: str, name: str) -> bool:
    known = CRYPTO_LIBRARIES.get(_ECOSYSTEM_GROUP.get(ecosystem, ecosystem), frozenset())
    n = _normalise(name)
    if n in known:
        return True
    if ecosystem == "go":
        return any(n == k or n.startswith(k + "/") for k in known)
    # maven "group:artifact", npm "@scope/pkg" -> check each part and prefixes such as bcprov-jdk18on
    parts = [p for p in re.split(r"[:]", n) if p]
    for part in parts:
        if part in known:
            return True
        if any(part.startswith(k + "-") or part.startswith(k + ".") for k in known):
            return True
    return False


def _dep(ecosystem: str, name: str, version: str | None = None, scope: str | None = None) -> ParsedDependency:
    version = (version or "").strip() or None
    return ParsedDependency(ecosystem, name.strip(), version, scope, is_crypto_library(ecosystem, name))


# ── Python ──────────────────────────────────────────────────────────────
_PEP508_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def _parse_pep508(spec: str, scope: str | None = None) -> ParsedDependency | None:
    spec = spec.split(";", 1)[0].strip()
    m = _PEP508_RE.match(spec)
    if not m:
        return None
    version = m.group(3).strip().lstrip("(").rstrip(")").strip()
    if version.startswith("@"):
        version = version[1:].strip()
    return _dep("pypi", m.group(1), version, scope)


def parse_requirements(text: str) -> list[ParsedDependency]:
    deps = []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http://", "https://", "file:")):
            continue
        dep = _parse_pep508(line)
        if dep:
            deps.append(dep)
    return deps


def parse_pyproject(text: str) -> list[ParsedDependency]:
    data = tomllib.loads(text)
    deps: list[ParsedDependency] = []
    project = data.get("project", {})
    for spec in project.get("dependencies", []) or []:
        if d := _parse_pep508(spec, "main"):
            deps.append(d)
    for group, specs in (project.get("optional-dependencies") or {}).items():
        for spec in specs:
            if d := _parse_pep508(spec, group):
                deps.append(d)

    poetry = data.get("tool", {}).get("poetry", {})

    def _poetry_section(section: dict, scope: str) -> None:
        for name, value in (section or {}).items():
            if name.lower() == "python":
                continue
            version = value if isinstance(value, str) else (value.get("version") if isinstance(value, dict) else None)
            deps.append(_dep("pypi", name, version, scope))

    _poetry_section(poetry.get("dependencies", {}), "main")
    _poetry_section(poetry.get("dev-dependencies", {}), "dev")
    for group, body in (poetry.get("group") or {}).items():
        _poetry_section(body.get("dependencies", {}), group)
    return deps


def parse_pipfile(text: str) -> list[ParsedDependency]:
    data = tomllib.loads(text)
    deps = []
    for section, scope in (("packages", "main"), ("dev-packages", "dev")):
        for name, value in (data.get(section) or {}).items():
            version = value if isinstance(value, str) else (value.get("version") if isinstance(value, dict) else None)
            deps.append(_dep("pypi", name, None if version == "*" else version, scope))
    return deps


# ── JavaScript ──────────────────────────────────────────────────────────
def parse_package_json(text: str) -> list[ParsedDependency]:
    data = json.loads(text)
    deps = []
    for section, scope in (
        ("dependencies", "main"), ("devDependencies", "dev"),
        ("peerDependencies", "peer"), ("optionalDependencies", "optional"),
    ):
        for name, version in (data.get(section) or {}).items():
            deps.append(_dep("npm", name, str(version), scope))
    return deps


# ── Java ────────────────────────────────────────────────────────────────
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_pom(text: str) -> list[ParsedDependency]:
    root = ET.fromstring(text)
    props = {}
    for el in root.iter():
        if _local(el.tag) == "properties":
            props = {_local(p.tag): (p.text or "").strip() for p in el}
            break

    def _resolve(v: str | None) -> str | None:
        if v and v.startswith("${") and v.endswith("}"):
            return props.get(v[2:-1], v)
        return v

    deps = []
    for el in root.iter():
        if _local(el.tag) != "dependency":
            continue
        fields = {_local(c.tag): (c.text or "").strip() for c in el}
        group, artifact = fields.get("groupId"), fields.get("artifactId")
        if group and artifact:
            deps.append(_dep("maven", f"{group}:{artifact}", _resolve(fields.get("version")), fields.get("scope") or "compile"))
    return deps


_GRADLE_RE = re.compile(
    r"\b(implementation|api|compile|compileOnly|runtimeOnly|testImplementation|testCompile|"
    r"testRuntimeOnly|annotationProcessor|kapt)\s*\(?\s*['\"]([^'\":\s]+):([^'\":\s]+)(?::([^'\"\s]+))?['\"]"
)


def parse_gradle(text: str) -> list[ParsedDependency]:
    return [_dep("maven", f"{g}:{a}", v, conf) for conf, g, a, v in _GRADLE_RE.findall(text)]


# ── C / C++ ─────────────────────────────────────────────────────────────
_FIND_PACKAGE_RE = re.compile(r"find_package\s*\(\s*([A-Za-z0-9_+.-]+)(?:\s+([0-9][0-9.]*))?", re.I)
_PKG_CHECK_RE = re.compile(r"pkg_check_modules\s*\(\s*\w+\s+((?:[^)\s]+\s*)+)\)", re.I)
_PKG_TOKEN_RE = re.compile(r"^([^<>=]+)(?:[<>]?=(.+))?$")
_PKG_KEYWORDS = {"REQUIRED", "QUIET", "IMPORTED_TARGET", "GLOBAL", "NO_CMAKE_PATH", "NO_CMAKE_ENVIRONMENT_PATH"}


def parse_cmake(text: str) -> list[ParsedDependency]:
    deps = [_dep("cmake", name, version or None, "find_package") for name, version in _FIND_PACKAGE_RE.findall(text)]
    for group in _PKG_CHECK_RE.findall(text):
        for token in group.split():
            if token.upper() in _PKG_KEYWORDS:
                continue
            m = _PKG_TOKEN_RE.match(token)
            if m:
                deps.append(_dep("cmake", m.group(1), m.group(2), "pkg-config"))
    return deps


def parse_vcpkg(text: str) -> list[ParsedDependency]:
    data = json.loads(text)
    deps = []
    for item in data.get("dependencies", []) or []:
        if isinstance(item, str):
            deps.append(_dep("vcpkg", item))
        elif isinstance(item, dict) and item.get("name"):
            deps.append(_dep("vcpkg", item["name"], item.get("version>=")))
    return deps


def parse_conanfile(text: str) -> list[ParsedDependency]:
    deps, section = [], None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section in {"requires", "tool_requires", "build_requires"}:
            name, _, rest = line.partition("/")
            deps.append(_dep("conan", name, rest.split("@", 1)[0] or None, section))
    return deps


# ── Go / Rust ───────────────────────────────────────────────────────────
def parse_go_mod(text: str) -> list[ParsedDependency]:
    deps, in_block = [], False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line, in_block_single = line[len("require "):].strip(), True
        else:
            in_block_single = False
        if (in_block or in_block_single) and line:
            parts = line.split()
            deps.append(_dep("go", parts[0], parts[1] if len(parts) > 1 else None))
    return deps


def parse_cargo(text: str) -> list[ParsedDependency]:
    data = tomllib.loads(text)
    deps = []
    for section, scope in (("dependencies", "main"), ("dev-dependencies", "dev"), ("build-dependencies", "build")):
        for name, value in (data.get(section) or {}).items():
            version = value if isinstance(value, str) else (value.get("version") if isinstance(value, dict) else None)
            deps.append(_dep("cargo", name, version, scope))
    return deps


# ── Dispatch ────────────────────────────────────────────────────────────
_PARSERS: dict[str, Callable[[str], list[ParsedDependency]]] = {
    "pyproject.toml": parse_pyproject,
    "pipfile": parse_pipfile,
    "package.json": parse_package_json,
    "pom.xml": parse_pom,
    "build.gradle": parse_gradle,
    "build.gradle.kts": parse_gradle,
    "cmakelists.txt": parse_cmake,
    "vcpkg.json": parse_vcpkg,
    "conanfile.txt": parse_conanfile,
    "go.mod": parse_go_mod,
    "cargo.toml": parse_cargo,
}


def parse_manifest(path: str, text: str) -> list[ParsedDependency]:
    """Parse a manifest by filename. Never raises - malformed files yield ``[]``."""
    if not is_dependency_manifest(path):
        return []
    name = PurePosixPath(path).name.lower()
    parser = _PARSERS.get(name, parse_requirements)
    try:
        return parser(text)
    except Exception as exc:  # malformed manifests must not break ingestion
        log.warning("Failed to parse manifest %s: %s", path, exc)
        return []
