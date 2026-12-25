"""Defensive, passive Website Vulnerability & PQC Scanner.

Strictly read-only (single GET + up to 3 capped same-origin JS GETs, zero active payloads):
- SSRF guard blocking private, loopback, link-local, multicast, reserved, and unspecified IPs
  (checked on the initial target URL AND every HTTP redirect hop).
- Layer A: HTTPS / TLS version, hybrid PQC key exchange, and X.509 certificate inspection.
- Layer B: HTTP security headers audit (HSTS, CSP, X-Frame-Options, XCTO, Referrer, Permissions, COOP, info leaks).
- Layer C: Set-Cookie security flags audit (Secure, HttpOnly, SameSite).
- Layer D: HTML passive audit (mixed content, missing SRI, insecure forms) + client-side JS crypto scan.
- Layer E: Security score/grade, Quantum Readiness score, and tailored remediation snippets (Nginx, Vercel, FastAPI).
"""
from __future__ import annotations

from collections import Counter
from hashlib import sha256
from html.parser import HTMLParser
import ipaddress
from pathlib import PurePosixPath
import re
import socket
from typing import Iterable, Mapping
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from ..ai.detector import CryptoDetector, SourceFile
from ..risk.risk_engine import compute_project_risk
from .advanced_tools import scan_live_tls
from .ai_dev_shield import get_plain_english

MAX_REDIRECTS = 5
MAX_HTML_BYTES = 1_000_000
MAX_INLINE_SCRIPTS = 10
MAX_INLINE_BYTES = 100_000
MAX_EXTERNAL_SCRIPTS = 3
MAX_EXTERNAL_SCRIPT_BYTES = 256_000
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
OBSOLETE_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_SEVERITY_PENALTIES = {"critical": 25, "high": 12, "medium": 6, "low": 3, "info": 1}
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MIN_HSTS_MAX_AGE = 15_768_000  # 180 days


class WebsiteScanError(Exception):
    """Raised when a website URL is invalid, blocked by SSRF policy, or cannot be safely scanned."""


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def validate_public_url(raw_url: str) -> tuple[str, str, int]:
    """Validate that a URL uses http/https, has no embedded credentials, and resolves only to public IPs."""
    candidate = (raw_url or "").strip()
    if not candidate:
        raise WebsiteScanError("Website URL is required.")
    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise WebsiteScanError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")
    if parsed.username or parsed.password:
        raise WebsiteScanError("URLs with embedded credentials are not allowed.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise WebsiteScanError("URL must include a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise WebsiteScanError(f"Invalid port in URL: {exc}") from exc

    if port is None:
        port = 443 if scheme == "https" else 80
    if not (1 <= port <= 65535):
        raise WebsiteScanError("Port must be between 1 and 65535.")

    # Resolve hostname and verify every resolved IP is strictly public
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise WebsiteScanError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    if not addr_infos:
        raise WebsiteScanError(f"Hostname '{hostname}' did not resolve to any IP address.")

    for info in addr_infos:
        ip_str = info[4][0]
        if not _is_public_ip(ip_str):
            raise WebsiteScanError("Target resolves to a non-public or restricted IP address.")

    host_netloc = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    netloc = host_netloc if port == default_port else f"{host_netloc}:{port}"
    normalized = urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))
    return normalized, hostname, port


def _read_capped_text(response: httpx.Response, max_bytes: int) -> str:
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        remaining = max_bytes - total
        if remaining <= 0:
            break
        chunks.append(chunk[:remaining])
        total += min(len(chunk), remaining)
        if total >= max_bytes:
            break
    raw = b"".join(chunks)
    encoding = response.encoding or "utf-8"
    try:
        return raw.decode(encoding, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _fetch_with_ssrf_redirects(
    url: str,
    timeout: float,
    max_bytes: int = MAX_HTML_BYTES,
) -> tuple[str, int, httpx.Headers, str, bool]:
    """Fetch a URL following up to MAX_REDIRECTS redirects, re-validating every hop against SSRF."""
    initial_scheme = urlsplit(url).scheme.lower()
    current_url = url
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (compatible; QuantumShield-PassiveAudit/1.0; "
            "+https://quantum-shield-olive.vercel.app)"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    # Prefer IPv4 transport so dual-stack/Cloudflare hosts work on IPv4-only cloud containers (e.g. Render)
    transport = httpx.HTTPTransport(local_address="0.0.0.0")
    with httpx.Client(follow_redirects=False, timeout=timeout, headers=headers, transport=transport) as client:
        for _ in range(MAX_REDIRECTS + 1):
            current_url, _, _ = validate_public_url(current_url)
            with client.stream("GET", current_url) as response:
                status_code = response.status_code
                resp_headers = response.headers
                if status_code in REDIRECT_STATUSES and resp_headers.get("location"):
                    location = resp_headers["location"].strip()
                    next_url = urljoin(current_url, location)
                    current_url = next_url
                    continue
                body_text = _read_capped_text(response, max_bytes)
                final_scheme = urlsplit(current_url).scheme.lower()
                upgraded = initial_scheme == "http" and final_scheme == "https"
                return current_url, status_code, resp_headers, body_text, upgraded

    raise WebsiteScanError(f"Exceeded maximum redirect limit ({MAX_REDIRECTS}).")


def _get_header_list(headers: Mapping[str, str], name: str) -> list[str]:
    if hasattr(headers, "get_list"):
        return list(headers.get_list(name))  # type: ignore[attr-defined]
    lower_name = name.lower()
    for k, v in headers.items():
        if k.lower() == lower_name:
            return [v] if isinstance(v, str) else list(v)
    return []


def _get_header(headers: Mapping[str, str], name: str) -> str | None:
    vals = _get_header_list(headers, name)
    return vals[0] if vals else None


class _PassiveHTMLInspector(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        parsed = urlsplit(base_url)
        self.is_https = parsed.scheme.lower() == "https"
        self.origin = f"{parsed.scheme.lower()}://{(parsed.hostname or '').lower()}:{parsed.port or (443 if self.is_https else 80)}"

        self.inline_scripts: list[str] = []
        self._inline_bytes = 0
        self._in_inline_script = False
        self._current_script_parts: list[str] = []

        self.same_origin_script_urls: list[str] = []
        self._seen_script_urls: set[str] = set()
        self.mixed_content: list[dict[str, str]] = []
        self.missing_sri: list[str] = []
        self.insecure_forms: list[str] = []

    def _same_origin(self, abs_url: str) -> bool:
        p = urlsplit(abs_url)
        if p.scheme.lower() not in {"http", "https"} or not p.hostname:
            return True
        port = p.port or (443 if p.scheme.lower() == "https" else 80)
        return f"{p.scheme.lower()}://{p.hostname.lower()}:{port}" == self.origin

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_l == "script":
            src = attr_map.get("src", "").strip()
            if not src:
                if len(self.inline_scripts) < MAX_INLINE_SCRIPTS and self._inline_bytes < MAX_INLINE_BYTES:
                    self._in_inline_script = True
                    self._current_script_parts = []
                return

            abs_src = urljoin(self.base_url, src)
            parsed_src = urlsplit(abs_src)
            if self.is_https and parsed_src.scheme.lower() == "http":
                self.mixed_content.append({"tag": "script", "url": abs_src})
            if not self._same_origin(abs_src) and parsed_src.scheme.lower() == "https":
                if not attr_map.get("integrity", "").strip():
                    self.missing_sri.append(abs_src)
            elif self._same_origin(abs_src) and parsed_src.scheme.lower() in {"http", "https"}:
                if abs_src not in self._seen_script_urls and len(self.same_origin_script_urls) < MAX_EXTERNAL_SCRIPTS:
                    self._seen_script_urls.add(abs_src)
                    self.same_origin_script_urls.append(abs_src)

        elif tag_l == "link":
            href = attr_map.get("href", "").strip()
            rel = attr_map.get("rel", "").lower()
            if not href:
                return
            abs_href = urljoin(self.base_url, href)
            parsed_href = urlsplit(abs_href)
            if self.is_https and parsed_href.scheme.lower() == "http":
                self.mixed_content.append({"tag": "link", "url": abs_href})
            if "stylesheet" in rel and not self._same_origin(abs_href) and parsed_href.scheme.lower() == "https":
                if not attr_map.get("integrity", "").strip():
                    self.missing_sri.append(abs_href)

        elif tag_l in {"img", "iframe"}:
            src = attr_map.get("src", "").strip()
            if src:
                abs_src = urljoin(self.base_url, src)
                if self.is_https and urlsplit(abs_src).scheme.lower() == "http":
                    self.mixed_content.append({"tag": tag_l, "url": abs_src})

        elif tag_l == "form":
            action = attr_map.get("action", "").strip()
            if action:
                abs_action = urljoin(self.base_url, action)
                if urlsplit(abs_action).scheme.lower() == "http":
                    self.insecure_forms.append(abs_action)
                    if self.is_https:
                        self.mixed_content.append({"tag": "form", "url": abs_action})

    def handle_data(self, data: str) -> None:
        if self._in_inline_script:
            self._current_script_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_inline_script:
            self._in_inline_script = False
            script_text = "".join(self._current_script_parts).strip()
            self._current_script_parts = []
            if script_text:
                encoded_len = len(script_text.encode("utf-8", errors="replace"))
                if self._inline_bytes + encoded_len <= MAX_INLINE_BYTES:
                    self.inline_scripts.append(script_text)
                    self._inline_bytes += encoded_len


def _make_web_finding(
    *,
    rule_id: str,
    category: str,
    title: str,
    algorithm: str,
    severity: str,
    confidence: str,
    file_path: str,
    line_number: int = 1,
    evidence: str,
    explanation: str,
    recommendation: str,
    suggested_pqc: str,
) -> dict:
    trimmed_evidence = evidence.strip()[:300]
    fp_material = f"{file_path}\0{line_number}\0{rule_id}\0{trimmed_evidence}".encode("utf-8", "replace")
    return {
        "rule_id": rule_id,
        "category": category,
        "title": title,
        "algorithm": algorithm,
        "severity": severity,
        "confidence": confidence,
        "file_path": file_path,
        "line_number": line_number,
        "evidence": trimmed_evidence,
        "explanation": explanation,
        "recommendation": recommendation,
        "suggested_pqc": suggested_pqc,
        "fingerprint": sha256(fp_material).hexdigest(),
        "plain_english": get_plain_english(rule_id, title, recommendation),
    }


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def _audit_security_headers(
    final_url: str,
    headers: Mapping[str, str],
    is_https: bool,
) -> tuple[list[dict], list[dict]]:
    audit: list[dict] = []
    findings: list[dict] = []

    # 1. Strict-Transport-Security
    hsts = _get_header(headers, "strict-transport-security")
    if is_https:
        if not hsts:
            audit.append({"header": "Strict-Transport-Security", "status": "fail", "value": "", "note": "Missing HSTS header on HTTPS site."})
            findings.append(_make_web_finding(
                rule_id="WEB010",
                category="security_headers",
                title="Missing Strict-Transport-Security (HSTS) header",
                algorithm="HTTP / TLS Policy",
                severity="high",
                confidence="high",
                file_path=final_url,
                evidence="Strict-Transport-Security: <missing>",
                explanation="Without HSTS, browsers may allow protocol downgrade attacks from HTTPS to plaintext HTTP.",
                recommendation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
                suggested_pqc="Enforce TLS 1.3 with HSTS and enable hybrid X25519MLKEM768 key exchange.",
            ))
        else:
            m = _HSTS_MAX_AGE_RE.search(hsts)
            max_age = int(m.group(1)) if m else 0
            if max_age < _MIN_HSTS_MAX_AGE:
                audit.append({"header": "Strict-Transport-Security", "status": "warn", "value": hsts, "note": f"max-age={max_age} is below 180 days ({_MIN_HSTS_MAX_AGE})."})
                findings.append(_make_web_finding(
                    rule_id="WEB010",
                    category="security_headers",
                    title="Weak HSTS max-age value",
                    algorithm="HTTP / TLS Policy",
                    severity="medium",
                    confidence="high",
                    file_path=final_url,
                    evidence=f"Strict-Transport-Security: {hsts}",
                    explanation="Short HSTS max-age durations weaken downgrade protection between visits.",
                    recommendation="Increase HSTS `max-age` to at least `31536000` (1 year) and consider `includeSubDomains`.",
                    suggested_pqc="Pair long-lived HSTS with TLS 1.3 hybrid PQC key exchange.",
                ))
            else:
                audit.append({"header": "Strict-Transport-Security", "status": "pass", "value": hsts, "note": "Strong HSTS policy configured."})
    else:
        audit.append({"header": "Strict-Transport-Security", "status": "fail", "value": hsts or "", "note": "Site served over HTTP; HSTS requires HTTPS."})

    # 2. Content-Security-Policy
    csp = _get_header(headers, "content-security-policy")
    if not csp:
        audit.append({"header": "Content-Security-Policy", "status": "fail", "value": "", "note": "Missing CSP header increases XSS and script injection exposure."})
        findings.append(_make_web_finding(
            rule_id="WEB011",
            category="security_headers",
            title="Missing Content-Security-Policy (CSP) header",
            algorithm="Browser Security Policy",
            severity="high",
            confidence="high",
            file_path=final_url,
            evidence="Content-Security-Policy: <missing>",
            explanation="A missing CSP allows injected scripts and unauthorized origins to execute in the user's browser.",
            recommendation="Configure a strict CSP restricting `default-src`, `script-src`, and `frame-ancestors`.",
            suggested_pqc="Not a PQC algorithm swap; pair with SRI and TLS 1.3 hybrid PQC.",
        ))
    else:
        csp_lower = csp.lower()
        if "unsafe-inline" in csp_lower or "unsafe-eval" in csp_lower:
            audit.append({"header": "Content-Security-Policy", "status": "warn", "value": csp[:180], "note": "CSP allows unsafe-inline or unsafe-eval."})
            findings.append(_make_web_finding(
                rule_id="WEB012",
                category="security_headers",
                title="Permissive Content-Security-Policy directive",
                algorithm="Browser Security Policy",
                severity="medium",
                confidence="high",
                file_path=final_url,
                evidence=f"Content-Security-Policy: {csp[:220]}",
                explanation="Allowing `'unsafe-inline'` or `'unsafe-eval'` weakens XSS protections.",
                recommendation="Replace unsafe directives with cryptographic nonces or SHA-256/384 hashes.",
                suggested_pqc="Use SHA-256/SHA-384 script hashes (Grover-resistant integrity).",
            ))
        else:
            audit.append({"header": "Content-Security-Policy", "status": "pass", "value": csp[:180], "note": "CSP header is configured without unsafe-inline/unsafe-eval."})

    # 3. X-Frame-Options (or frame-ancestors in CSP)
    xfo = _get_header(headers, "x-frame-options")
    has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo and not has_frame_ancestors:
        audit.append({"header": "X-Frame-Options", "status": "fail", "value": "", "note": "Missing clickjacking protection."})
        findings.append(_make_web_finding(
            rule_id="WEB013",
            category="security_headers",
            title="Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
            algorithm="Browser Security Policy",
            severity="medium",
            confidence="high",
            file_path=final_url,
            evidence="X-Frame-Options: <missing>; CSP frame-ancestors: <missing>",
            explanation="Without X-Frame-Options or CSP frame-ancestors, the site may be embedded in hostile iframes.",
            recommendation="Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) and CSP `frame-ancestors 'none'`.",
            suggested_pqc="Browser defense-in-depth control (not a PQC swap).",
        ))
    else:
        audit.append({"header": "X-Frame-Options", "status": "pass", "value": xfo or "CSP frame-ancestors", "note": "Clickjacking protection present."})

    # 4. X-Content-Type-Options
    xcto = _get_header(headers, "x-content-type-options")
    if not xcto or xcto.strip().lower() != "nosniff":
        audit.append({"header": "X-Content-Type-Options", "status": "fail", "value": xcto or "", "note": "Expected 'nosniff'."})
        findings.append(_make_web_finding(
            rule_id="WEB014",
            category="security_headers",
            title="Missing or invalid X-Content-Type-Options header",
            algorithm="Browser Security Policy",
            severity="low",
            confidence="high",
            file_path=final_url,
            evidence=f"X-Content-Type-Options: {xcto or '<missing>'}",
            explanation="Browsers may MIME-sniff responses and execute untrusted content as scripts or styles.",
            recommendation="Set `X-Content-Type-Options: nosniff`.",
            suggested_pqc="Browser defense-in-depth control (not a PQC swap).",
        ))
    else:
        audit.append({"header": "X-Content-Type-Options", "status": "pass", "value": xcto, "note": "MIME-sniffing protection enabled."})

    # 5. Referrer-Policy
    ref_pol = _get_header(headers, "referrer-policy")
    if not ref_pol:
        audit.append({"header": "Referrer-Policy", "status": "fail", "value": "", "note": "Missing Referrer-Policy header."})
        findings.append(_make_web_finding(
            rule_id="WEB015",
            category="security_headers",
            title="Missing Referrer-Policy header",
            algorithm="Privacy Header",
            severity="low",
            confidence="high",
            file_path=final_url,
            evidence="Referrer-Policy: <missing>",
            explanation="Full URLs (possibly containing tokens or identifiers) may leak in Referer headers.",
            recommendation="Set `Referrer-Policy: strict-origin-when-cross-origin`.",
            suggested_pqc="Privacy hardening header (not a PQC swap).",
        ))
    else:
        audit.append({"header": "Referrer-Policy", "status": "pass", "value": ref_pol, "note": "Referrer policy configured."})

    # 6. Permissions-Policy
    perm_pol = _get_header(headers, "permissions-policy")
    if not perm_pol:
        audit.append({"header": "Permissions-Policy", "status": "warn", "value": "", "note": "Consider restricting powerful browser APIs."})
        findings.append(_make_web_finding(
            rule_id="WEB016",
            category="security_headers",
            title="Missing Permissions-Policy header",
            algorithm="Browser Security Policy",
            severity="info",
            confidence="high",
            file_path=final_url,
            evidence="Permissions-Policy: <missing>",
            explanation="Restricting camera, microphone, and geolocation reduces the blast radius of embedded scripts.",
            recommendation="Set `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
            suggested_pqc="Browser defense-in-depth control (not a PQC swap).",
        ))
    else:
        audit.append({"header": "Permissions-Policy", "status": "pass", "value": perm_pol[:120], "note": "Permissions policy configured."})

    # 7. Cross-Origin-Opener-Policy
    coop = _get_header(headers, "cross-origin-opener-policy")
    if not coop:
        audit.append({"header": "Cross-Origin-Opener-Policy", "status": "warn", "value": "", "note": "Missing COOP cross-origin isolation header."})
        findings.append(_make_web_finding(
            rule_id="WEB017",
            category="security_headers",
            title="Missing Cross-Origin-Opener-Policy (COOP) header",
            algorithm="Browser Security Policy",
            severity="info",
            confidence="high",
            file_path=final_url,
            evidence="Cross-Origin-Opener-Policy: <missing>",
            explanation="COOP isolates top-level browsing contexts from cross-origin popups.",
            recommendation="Set `Cross-Origin-Opener-Policy: same-origin`.",
            suggested_pqc="Browser defense-in-depth control (not a PQC swap).",
        ))
    else:
        audit.append({"header": "Cross-Origin-Opener-Policy", "status": "pass", "value": coop, "note": "COOP isolation enabled."})

    # 8. Information disclosure headers
    server = _get_header(headers, "server")
    powered = _get_header(headers, "x-powered-by")
    aspnet = _get_header(headers, "x-aspnet-version")
    disclosed: list[str] = []
    if server and re.search(r"\d", server):
        disclosed.append(f"Server: {server}")
    if powered:
        disclosed.append(f"X-Powered-By: {powered}")
    if aspnet:
        disclosed.append(f"X-AspNet-Version: {aspnet}")

    if disclosed:
        audit.append({"header": "Server / Technology Fingerprinting", "status": "warn", "value": "; ".join(disclosed), "note": "Versioned server headers reveal stack details."})
        findings.append(_make_web_finding(
            rule_id="WEB018",
            category="information_disclosure",
            title="Server version or technology header exposed",
            algorithm="HTTP Metadata",
            severity="low",
            confidence="high",
            file_path=final_url,
            evidence="; ".join(disclosed),
            explanation="Exposing exact software versions helps attackers target known CVEs for that release.",
            recommendation="Disable `server_tokens` in Nginx, unset `X-Powered-By`, and suppress framework version headers.",
            suggested_pqc="Operational hardening (not a PQC swap).",
        ))
    else:
        audit.append({"header": "Server / Technology Fingerprinting", "status": "pass", "value": server or "(hidden)", "note": "No versioned server/framework headers exposed."})

    return audit, findings


def _audit_cookies(
    final_url: str,
    headers: Mapping[str, str],
    is_https: bool,
) -> tuple[list[dict], list[dict]]:
    raw_cookies = _get_header_list(headers, "set-cookie")
    audit: list[dict] = []
    findings: list[dict] = []

    for raw in raw_cookies:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0].strip() if parts else "cookie"
        flags_lower = [p.lower() for p in parts[1:]]
        has_secure = "secure" in flags_lower
        has_httponly = "httponly" in flags_lower
        samesite_val = next((p.split("=", 1)[1].strip() for p in parts[1:] if p.lower().startswith("samesite=")), None)

        issues: list[str] = []
        if is_https and not has_secure:
            issues.append("missing Secure")
            findings.append(_make_web_finding(
                rule_id="WEB020",
                category="cookies",
                title=f"Cookie '{name}' missing Secure flag",
                algorithm="Session Transport",
                severity="high",
                confidence="high",
                file_path=final_url,
                evidence=f"Set-Cookie: {name}=<redacted>; {'; '.join(parts[1:]) or '<no flags>'}",
                explanation="Cookies without the Secure attribute can be transmitted over plaintext HTTP connections.",
                recommendation="Add the `Secure` attribute to every cookie set over HTTPS.",
                suggested_pqc="Protect session cookies with TLS 1.3 + Secure flag + hybrid PQC key exchange.",
            ))
        if not has_httponly:
            issues.append("missing HttpOnly")
            findings.append(_make_web_finding(
                rule_id="WEB021",
                category="cookies",
                title=f"Cookie '{name}' missing HttpOnly flag",
                algorithm="Session Security",
                severity="medium",
                confidence="medium",
                file_path=final_url,
                evidence=f"Set-Cookie: {name}=<redacted>; {'; '.join(parts[1:]) or '<no flags>'}",
                explanation="Cookies lacking HttpOnly are readable via `document.cookie`, increasing XSS session theft risk.",
                recommendation="Set `HttpOnly` on session and authentication cookies.",
                suggested_pqc="Session hardening control (not a PQC swap).",
            ))
        if not samesite_val:
            issues.append("missing SameSite")
            findings.append(_make_web_finding(
                rule_id="WEB022",
                category="cookies",
                title=f"Cookie '{name}' missing SameSite flag",
                algorithm="Session Security",
                severity="low",
                confidence="high",
                file_path=final_url,
                evidence=f"Set-Cookie: {name}=<redacted>; {'; '.join(parts[1:]) or '<no flags>'}",
                explanation="Missing SameSite increases Cross-Site Request Forgery (CSRF) exposure.",
                recommendation="Set `SameSite=Lax` or `SameSite=Strict` on cookies.",
                suggested_pqc="CSRF hardening control (not a PQC swap).",
            ))

        audit.append({
            "name": name,
            "secure": has_secure,
            "httponly": has_httponly,
            "samesite": samesite_val or "",
            "status": "pass" if not issues else ("fail" if (is_https and not has_secure) else "warn"),
            "note": "All recommended flags present." if not issues else ", ".join(issues),
        })

    return audit, findings


def _build_remediation_snippets(findings: Iterable[Mapping[str, object]]) -> dict[str, str]:
    rule_ids = {str(f.get("rule_id", "")) for f in findings}
    needs_pqc = bool(rule_ids & {"WEB001", "WEB002", "WEB003", "WEB004", "WEB005", "WEB006"})
    tls_comment = (
        "    # Enforce TLS 1.3 + hybrid PQC group (requires OpenSSL 3.5+ / oqs-provider)\n"
        "    ssl_protocols TLSv1.3;\n"
        "    ssl_conf_command Groups X25519MLKEM768:X25519;\n"
        if needs_pqc
        else "    ssl_protocols TLSv1.3;\n"
    )

    nginx_snippet = (
        "server {\n"
        "    listen 443 ssl http2;\n"
        "    server_tokens off;\n"
        f"{tls_comment}\n"
        "    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n"
        "    add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'\" always;\n"
        "    add_header X-Frame-Options \"DENY\" always;\n"
        "    add_header X-Content-Type-Options \"nosniff\" always;\n"
        "    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
        "    add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;\n"
        "    add_header Cross-Origin-Opener-Policy \"same-origin\" always;\n"
        "}\n"
    )

    vercel_snippet = (
        "{\n"
        "  \"headers\": [\n"
        "    {\n"
        "      \"source\": \"/(.*)\",\n"
        "      \"headers\": [\n"
        "        { \"key\": \"Strict-Transport-Security\", \"value\": \"max-age=31536000; includeSubDomains; preload\" },\n"
        "        { \"key\": \"Content-Security-Policy\", \"value\": \"default-src 'self'; script-src 'self'; frame-ancestors 'none'\" },\n"
        "        { \"key\": \"X-Frame-Options\", \"value\": \"DENY\" },\n"
        "        { \"key\": \"X-Content-Type-Options\", \"value\": \"nosniff\" },\n"
        "        { \"key\": \"Referrer-Policy\", \"value\": \"strict-origin-when-cross-origin\" },\n"
        "        { \"key\": \"Permissions-Policy\", \"value\": \"camera=(), microphone=(), geolocation=()\" },\n"
        "        { \"key\": \"Cross-Origin-Opener-Policy\", \"value\": \"same-origin\" }\n"
        "      ]\n"
        "    }\n"
        "  ]\n"
        "}\n"
    )

    fastapi_snippet = (
        "from fastapi import FastAPI, Request\n\n"
        "app = FastAPI()\n\n"
        "@app.middleware(\"http\")\n"
        "async def security_headers_middleware(request: Request, call_next):\n"
        "    response = await call_next(request)\n"
        "    response.headers[\"Strict-Transport-Security\"] = \"max-age=31536000; includeSubDomains; preload\"\n"
        "    response.headers[\"Content-Security-Policy\"] = \"default-src 'self'; script-src 'self'; frame-ancestors 'none'\"\n"
        "    response.headers[\"X-Frame-Options\"] = \"DENY\"\n"
        "    response.headers[\"X-Content-Type-Options\"] = \"nosniff\"\n"
        "    response.headers[\"Referrer-Policy\"] = \"strict-origin-when-cross-origin\"\n"
        "    response.headers[\"Permissions-Policy\"] = \"camera=(), microphone=(), geolocation=()\"\n"
        "    response.headers[\"Cross-Origin-Opener-Policy\"] = \"same-origin\"\n"
        "    return response\n"
    )

    return {
        "nginx": nginx_snippet,
        "vercel_json": vercel_snippet,
        "fastapi": fastapi_snippet,
    }


def scan_website(
    url: str,
    *,
    scan_scripts: bool = True,
    timeout: float = 8.0,
) -> dict:
    """Run a passive defensive security & PQC readiness scan against a public website URL."""
    normalized_url, _, _ = validate_public_url(url)
    final_url, http_status, headers, body_text, upgraded_to_https = _fetch_with_ssrf_redirects(
        normalized_url,
        timeout=timeout,
    )

    final_parsed = urlsplit(final_url)
    final_scheme = final_parsed.scheme.lower()
    final_host = (final_parsed.hostname or "").lower()
    is_https = final_scheme == "https"
    final_port = final_parsed.port or (443 if is_https else 80)

    findings: list[dict] = []
    tls_info: dict | None = None

    # ── Layer A: HTTPS / TLS & Post-Quantum Cryptography ──────────────────
    if not is_https:
        findings.append(_make_web_finding(
            rule_id="WEB001",
            category="transport_security",
            title="Website served over unencrypted HTTP",
            algorithm="HTTP (Unencrypted)",
            severity="critical",
            confidence="high",
            file_path=final_url,
            evidence=f"Final URL scheme is http:// ({final_url})",
            explanation="Traffic over plaintext HTTP can be intercepted, modified, or harvested in transit.",
            recommendation="Redirect all HTTP traffic to HTTPS using TLS 1.3 and enable HSTS.",
            suggested_pqc="Enable TLS 1.3 with hybrid X25519MLKEM768 key exchange (FIPS 203).",
        ))
    else:
        try:
            tls_info = scan_live_tls(final_host, final_port, timeout=timeout)
            tls_version = str(tls_info.get("tls_version", "unknown"))
            cert = tls_info.get("certificate") or {}
            key_alg = cert.get("key_algorithm") or "Unknown"
            key_size = cert.get("key_size")
            sig_hash = cert.get("signature_hash")
            expires_in = cert.get("expires_in_days")

            if tls_version in OBSOLETE_TLS_VERSIONS:
                findings.append(_make_web_finding(
                    rule_id="WEB002",
                    category="transport_security",
                    title=f"Obsolete TLS protocol version ({tls_version})",
                    algorithm=tls_version,
                    severity="critical",
                    confidence="high",
                    file_path=f"tls://{final_host}:{final_port}",
                    evidence=f"Negotiated protocol: {tls_version} ({tls_info.get('cipher_suite')})",
                    explanation="Legacy SSL/TLS versions suffer from known cryptographic attacks and lack modern AEAD ciphers.",
                    recommendation="Disable SSLv3 and TLS 1.0/1.1 immediately and enable TLS 1.3.",
                    suggested_pqc="TLS 1.3 with hybrid X25519MLKEM768 (FIPS 203).",
                ))

            if not tls_info.get("hybrid_pqc_kex"):
                findings.append(_make_web_finding(
                    rule_id="WEB003",
                    category="quantum_vulnerable",
                    title="TLS lacks hybrid post-quantum key exchange",
                    algorithm="Classical TLS KEX",
                    severity="high",
                    confidence="high",
                    file_path=f"tls://{final_host}:{final_port}",
                    evidence=f"{tls_version} / {tls_info.get('cipher_suite', 'unknown')}",
                    explanation="Classical TLS key exchange is vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.",
                    recommendation="Enable hybrid post-quantum key exchange (X25519MLKEM768) in your CDN, proxy, or TLS terminator.",
                    suggested_pqc="Hybrid X25519MLKEM768 (FIPS 203)",
                ))

            if cert.get("quantum_vulnerable"):
                weak_classical = (
                    (key_alg in {"RSA", "DSA", "DH"} and isinstance(key_size, int) and key_size < 2048)
                    or (isinstance(expires_in, int) and expires_in < 0)
                )
                cert_alg_label = f"{key_alg}-{key_size}" if key_size else str(key_alg)
                findings.append(_make_web_finding(
                    rule_id="WEB004",
                    category="quantum_vulnerable",
                    title=(
                        f"Expired or weak classical TLS certificate ({cert_alg_label})"
                        if weak_classical
                        else f"Quantum-vulnerable TLS certificate ({cert_alg_label})"
                    ),
                    algorithm=cert_alg_label,
                    severity="critical" if weak_classical else "high",
                    confidence="high",
                    file_path=f"tls://{final_host}:{final_port}",
                    evidence=f"Subject: {cert.get('subject', '')} | Alg: {cert_alg_label} | Expires in {expires_in}d",
                    explanation="RSA, ECDSA, and DSA certificates are breakable by Shor's algorithm on a cryptographically relevant quantum computer.",
                    recommendation="Plan PKI rotation toward NIST post-quantum certificate signatures once supported by your CA and clients.",
                    suggested_pqc="ML-DSA (FIPS 204)",
                ))

            if sig_hash and str(sig_hash).lower() in {"md5", "sha1"}:
                findings.append(_make_web_finding(
                    rule_id="WEB005",
                    category="weak_cryptography",
                    title=f"TLS certificate signed with weak hash ({str(sig_hash).upper()})",
                    algorithm=str(sig_hash).upper(),
                    severity="high",
                    confidence="high",
                    file_path=f"tls://{final_host}:{final_port}",
                    evidence=f"Signature hash algorithm: {sig_hash}",
                    explanation="MD5 and SHA-1 certificate signatures are deprecated due to collision attacks.",
                    recommendation="Reissue the TLS certificate signed with SHA-256 or SHA-384.",
                    suggested_pqc="SHA-384 / ML-DSA (FIPS 204)",
                ))
        except Exception as exc:
            tls_info = None
            findings.append(_make_web_finding(
                rule_id="WEB006",
                category="transport_security",
                title="TLS handshake or certificate verification failed",
                algorithm="TLS Handshake",
                severity="high",
                confidence="medium",
                file_path=f"tls://{final_host}:{final_port}",
                evidence=str(exc)[:280],
                explanation="Could not complete a verified TLS handshake with the endpoint.",
                recommendation="Verify certificate chain completeness, hostname match, and expiration on the server.",
                suggested_pqc="TLS 1.3 with valid chain and hybrid X25519MLKEM768.",
            ))

    # ── Layer B: Security Headers Audit ───────────────────────────────────
    headers_audit, header_findings = _audit_security_headers(final_url, headers, is_https)
    findings.extend(header_findings)

    # ── Layer C: Cookies Audit ────────────────────────────────────────────
    cookies_audit, cookie_findings = _audit_cookies(final_url, headers, is_https)
    findings.extend(cookie_findings)

    # ── Layer D: HTML & Client-Side JavaScript Crypto Audit ───────────────
    inspector = _PassiveHTMLInspector(final_url)
    content_type = (_get_header(headers, "content-type") or "").lower()
    if "html" in content_type or "<html" in body_text[:1024].lower() or "<script" in body_text.lower():
        try:
            inspector.feed(body_text)
        except Exception:
            pass

    for mc in inspector.mixed_content[:10]:
        tag_name = mc["tag"]
        sev = "high" if tag_name in {"script", "form", "iframe"} else "medium"
        findings.append(_make_web_finding(
            rule_id="WEB030",
            category="mixed_content",
            title=f"Mixed content detected (<{tag_name}> over HTTP)",
            algorithm="HTTP Subresource",
            severity=sev,
            confidence="high",
            file_path=final_url,
            evidence=f"<{tag_name}> loads insecure URL: {mc['url']}",
            explanation="Loading HTTP subresources inside an HTTPS page weakens transport confidentiality and integrity.",
            recommendation=f"Change `{mc['url']}` to `https://`.",
            suggested_pqc="Serve all subresources over TLS 1.3.",
        ))

    for sri_url in inspector.missing_sri[:5]:
        findings.append(_make_web_finding(
            rule_id="WEB031",
            category="supply_chain",
            title="External asset missing Subresource Integrity (SRI)",
            algorithm="SRI Integrity",
            severity="medium",
            confidence="high",
            file_path=final_url,
            evidence=f"Missing integrity attribute on: {sri_url}",
            explanation="Without an `integrity` hash, a compromised third-party CDN could serve malicious scripts or styles.",
            recommendation="Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` to cross-origin script/style tags.",
            suggested_pqc="Use SHA-384 (Grover-resistant) integrity hashes.",
        ))

    for form_action in inspector.insecure_forms[:5]:
        findings.append(_make_web_finding(
            rule_id="WEB032",
            category="transport_security",
            title="Form submits data over plaintext HTTP",
            algorithm="HTTP Form Action",
            severity="high",
            confidence="high",
            file_path=final_url,
            evidence=f"<form action=\"{form_action}\">",
            explanation="Submitting user input or credentials to an HTTP endpoint exposes the payload in transit.",
            recommendation="Update the form `action` URL to use HTTPS.",
            suggested_pqc="Protect form submissions with TLS 1.3 + hybrid X25519MLKEM768.",
        ))

    external_scripts_scanned = 0
    if scan_scripts:
        detector = CryptoDetector()
        js_sources: list[SourceFile] = []
        source_url_map: dict[str, str] = {}

        for idx, script_body in enumerate(inspector.inline_scripts, start=1):
            label = f"inline-script-{idx}.js"
            js_sources.append(SourceFile(path=label, content=script_body, language="javascript"))
            source_url_map[label] = f"{final_url}#inline-script-{idx}"

        if inspector.same_origin_script_urls:
            script_transport = httpx.HTTPTransport(local_address="0.0.0.0")
            with httpx.Client(
                follow_redirects=False,
                timeout=min(timeout, 5.0),
                headers={"User-Agent": "QuantumShield-PassiveAudit/1.0"},
                transport=script_transport,
            ) as script_client:
                for idx, s_url in enumerate(inspector.same_origin_script_urls, start=1):
                    try:
                        safe_s_url, _, _ = validate_public_url(s_url)
                        with script_client.stream("GET", safe_s_url) as s_resp:
                            if s_resp.status_code == 200:
                                s_text = _read_capped_text(s_resp, MAX_EXTERNAL_SCRIPT_BYTES)
                                name_part = PurePosixPath(urlsplit(safe_s_url).path).name or f"external-{idx}.js"
                                label = f"external-{idx}-{re.sub(r'[^A-Za-z0-9._-]', '_', name_part)}"
                                js_sources.append(SourceFile(path=label, content=s_text, language="javascript"))
                                source_url_map[label] = safe_s_url
                                external_scripts_scanned += 1
                    except Exception:
                        continue

        if js_sources:
            js_findings = detector.scan_files(js_sources)
            for jf in js_findings:
                display_path = source_url_map.get(jf.file_path, jf.file_path)
                findings.append(_make_web_finding(
                    rule_id=jf.rule_id,
                    category=jf.category,
                    title=jf.title,
                    algorithm=jf.algorithm,
                    severity=jf.severity,
                    confidence=jf.confidence,
                    file_path=display_path,
                    line_number=jf.line_number,
                    evidence=jf.evidence,
                    explanation=jf.explanation,
                    recommendation=jf.recommendation,
                    suggested_pqc=jf.suggested_pqc,
                ))

    # ── Layer E: Sorting, Scoring, Risk & Remediation ─────────────────────
    findings.sort(key=lambda item: (_SEVERITY_ORDER.get(item["severity"], 5), item["rule_id"], item["file_path"]))
    severity_counts = dict(Counter(f["severity"] for f in findings))

    deduction = sum(_SEVERITY_PENALTIES.get(f["severity"], 1) for f in findings)
    security_score = max(0, min(100, 100 - deduction))
    grade = _score_to_grade(security_score)

    cert_inputs: list[dict] = []
    if tls_info and tls_info.get("certificate"):
        c_meta = tls_info["certificate"]
        c_notes: list[str] = []
        if c_meta.get("quantum_vulnerable"):
            c_notes.append(f"{c_meta.get('key_algorithm')} is vulnerable to Shor's algorithm")
        cert_inputs.append({
            "file_path": f"tls://{final_host}:{final_port}",
            "quantum_vulnerable": bool(c_meta.get("quantum_vulnerable")),
            "notes": c_notes,
        })

    risk_assessment = compute_project_risk(
        vulnerabilities=findings,
        certificates=cert_inputs,
        dependencies=(),
        total_files=max(1, 1 + len(inspector.inline_scripts) + external_scripts_scanned),
    )

    return {
        "url": normalized_url,
        "final_url": final_url,
        "host": final_host,
        "port": final_port,
        "http_status": http_status,
        "upgraded_to_https": upgraded_to_https,
        "security_score": security_score,
        "grade": grade,
        "quantum_readiness_score": risk_assessment.readiness_score,
        "risk_score": risk_assessment.risk_score,
        "risk_tier": risk_assessment.risk_tier,
        "readiness_band": risk_assessment.readiness_band,
        "tls": tls_info,
        "headers_audit": headers_audit,
        "cookies_audit": cookies_audit,
        "html_audit": {
            "inline_scripts_scanned": len(inspector.inline_scripts),
            "external_scripts_scanned": external_scripts_scanned,
            "mixed_content_count": len(inspector.mixed_content),
            "missing_sri_count": len(inspector.missing_sri),
            "insecure_forms_count": len(inspector.insecure_forms),
        },
        "severity_counts": severity_counts,
        "total_findings": len(findings),
        "findings": findings,
        "remediation_snippets": _build_remediation_snippets(findings),
    }
