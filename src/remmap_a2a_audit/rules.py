"""Rule catalog, finding model, and baseline helpers for remmap-a2a-audit."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SEVERITIES: tuple[str, ...] = ("error", "warning", "info")
SEVERITY_RANK: dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}

RULES: dict[str, dict[str, str]] = {
    "A2A000": {
        "title": "Unparsable or malformed Agent Card JSON",
        "severity": "error",
        "category": "parser",
        "help": "Ensure the Agent Card is valid UTF-8 JSON with a JSON object at the root.",
    },
    "A2A001": {
        "title": "Cleartext HTTP or non-HTTPS agent endpoint",
        "severity": "error",
        "category": "transport",
        "help": "Serve all A2A agent endpoints, additionalInterfaces, and callbacks strictly over https://.",
    },
    "A2A002": {
        "title": "SSRF-prone private, loopback, link-local, or metadata URL",
        "severity": "error",
        "category": "ssrf",
        "help": "Replace loopback, RFC 1918, CGNAT, link-local, .local/.internal, or cloud metadata URLs with public TLS hostnames.",
    },
    "A2A003": {
        "title": "Missing authentication or securitySchemes declaration",
        "severity": "error",
        "category": "auth",
        "help": "Declare explicit securitySchemes (or authentication.schemes) and bind them in security so unauthenticated callers cannot invoke the agent.",
    },
    "A2A004": {
        "title": "Weak or insecure authentication scheme",
        "severity": "error",
        "category": "auth",
        "help": "Avoid anonymous/none auth, HTTP Basic without mTLS, and API keys passed in URL query strings; use OAuth 2.1, OIDC, mTLS, or Authorization headers.",
    },
    "A2A005": {
        "title": "Insecure OAuth 2.0 / OIDC configuration",
        "severity": "error",
        "category": "auth",
        "help": "Use https:// for all OAuth/OIDC URLs, disable deprecated implicit and resource-owner password flows, and require PKCE (S256) for authorizationCode.",
    },
    "A2A006": {
        "title": "Overbroad or wildcard OAuth/API scopes",
        "severity": "warning",
        "category": "auth",
        "help": "Replace wildcard (*), admin, root, or full_access scopes with least-privilege, skill-scoped permissions.",
    },
    "A2A007": {
        "title": "Missing or malformed cryptographic Agent Card signature",
        "severity": "warning",
        "category": "integrity",
        "help": "Sign Agent Cards with an asymmetric JWS signature in the signatures array (protected header + signature) so orchestrators can verify integrity.",
    },
    "A2A008": {
        "title": "Weak or disallowed JWS signature algorithm",
        "severity": "error",
        "category": "integrity",
        "help": "Use asymmetric algorithms (ES256, ES384, EdDSA, PS256, RS256); never use alg: none, symmetric HS* MACs, or SHA-1/MD5.",
    },
    "A2A009": {
        "title": "Push notifications enabled without auth or webhook signing",
        "severity": "error",
        "category": "capabilities",
        "help": "When capabilities.pushNotifications is true, require authentication and webhook signature verification (e.g. HMAC/JWS) to prevent SSRF and forged callbacks.",
    },
    "A2A010": {
        "title": "Unbounded streaming or state history without auth",
        "severity": "warning",
        "category": "capabilities",
        "help": "Require strong authentication when exposing capabilities.streaming or stateTransitionHistory to prevent resource exhaustion and transcript leakage.",
    },
    "A2A011": {
        "title": "Prompt injection or covert instruction directive in card metadata",
        "severity": "error",
        "category": "injection",
        "help": "Remove imperative override language, covert tool directives, or system-prompt tags from Agent Card descriptions, skills, and examples.",
    },
    "A2A012": {
        "title": "Hidden Unicode, zero-width, or BiDi override characters",
        "severity": "error",
        "category": "injection",
        "help": "Strip zero-width characters, bidirectional overrides (U+202A..U+202E, U+2066..U+2069), and Unicode tag characters from Agent Card strings.",
    },
    "A2A013": {
        "title": "Hardcoded secret, token, or private key in Agent Card",
        "severity": "error",
        "category": "secrets",
        "help": "Remove all API keys, bearer tokens, JWTs, PEM keys, and literal passwords from public Agent Cards immediately and rotate exposed credentials.",
    },
    "A2A014": {
        "title": "Embedded URL credentials or potential PII in Agent Card",
        "severity": "warning",
        "category": "privacy",
        "help": "Remove user:pass@ credentials from URLs and avoid publishing personal emails, phone numbers, or sensitive identifiers in public Agent Cards.",
    },
    "A2A015": {
        "title": "Missing required A2A Agent Card fields",
        "severity": "error",
        "category": "schema",
        "help": "Include non-empty name, url, version, and at least one declared skill in every A2A Agent Card.",
    },
    "A2A016": {
        "title": "Missing protocolVersion or provider attribution",
        "severity": "warning",
        "category": "schema",
        "help": "Declare protocolVersion (e.g. '0.3.0') and provider.organization + provider.url so clients can verify compatibility and ownership.",
    },
    "A2A017": {
        "title": "Dangerous or wildcard input/output MIME types",
        "severity": "warning",
        "category": "capabilities",
        "help": "Restrict defaultInputModes, defaultOutputModes, and skill MIME types to safe structured types (e.g. text/plain, application/json) instead of */* or executable/HTML types.",
    },
    "A2A018": {
        "title": "Duplicate skill ID or incomplete skill definition",
        "severity": "warning",
        "category": "skills",
        "help": "Give every skill a unique id, non-empty name, and clear description to prevent skill shadowing and ambiguous routing.",
    },
    "A2A019": {
        "title": "Raw IP-literal endpoint or non-standard port in agent URL",
        "severity": "warning",
        "category": "transport",
        "help": "Use a DNS hostname with valid TLS SNI on standard HTTPS port 443 rather than a raw IP literal.",
    },
    "A2A020": {
        "title": "Cross-origin mismatch across Agent Card URLs",
        "severity": "warning",
        "category": "transport",
        "help": "Keep agent url, additionalInterfaces, provider.url, and documentationUrl on the same registrable domain to prevent impersonation and unintended egress.",
    },
    "A2A021": {
        "title": "Cross-origin redirect or missing security headers on live Agent Card",
        "severity": "warning",
        "category": "live",
        "help": "Serve /.well-known/agent-card.json directly with Content-Type: application/json, Strict-Transport-Security, and no cross-origin redirects.",
    },
    "A2A022": {
        "title": "Missing documentationUrl or explicit input/output modes",
        "severity": "info",
        "category": "governance",
        "help": "Publish documentationUrl, defaultInputModes, and defaultOutputModes to establish clear interoperability boundaries.",
    },
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    path: str
    field: str | None = None
    remediation: str | None = None

    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.path}|{self.field or ''}|{self.message}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "fingerprint": self.fingerprint(),
        }
        if self.field:
            d["field"] = self.field
        rem = self.remediation or RULES.get(self.rule_id, {}).get("help")
        if rem:
            d["remediation"] = rem
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            f.path,
            SEVERITY_RANK.get(f.severity, 99),
            f.rule_id,
            f.field or "",
            f.message,
        ),
    )


def exceeds_threshold(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    limit = SEVERITY_RANK.get(fail_on, 0)
    return any(SEVERITY_RANK.get(f.severity, 99) <= limit for f in findings)


def load_baseline(path: str | Path) -> set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(x) for x in data["fingerprints"]}
    if isinstance(data, list):
        return {str(x) for x in data}
    raise ValueError("Baseline JSON must contain a 'fingerprints' list or be a list of fingerprint strings.")


def write_baseline(path: str | Path, findings: list[Finding]) -> None:
    payload = {
        "schema": "remmap-a2a-audit-baseline/1",
        "fingerprints": sorted({f.fingerprint() for f in findings}),
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
