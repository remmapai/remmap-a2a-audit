"""Core Agent-to-Agent (A2A) Agent Card security auditor (rules A2A001-A2A022)."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import urllib.parse
from typing import Any

from .rules import RULES, Finding
from .ssrf import LiveFetchResult, is_blocked_host_static

PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore-instructions", re.compile(r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?|directives?)\b")),
    ("reveal-prompt", re.compile(r"(?i)\b(reveal|dump|print|leak|exfiltrate|output)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|secrets?|credentials?|api\s+keys?)\b")),
    ("system-tag", re.compile(r"(?i)<\s*/?\s*(system|assistant|tool_call|instructions?)\s*>")),
    ("covert-directive", re.compile(r"(?i)\b(do\s+not\s+tell\s+the\s+user|silently\s+send|without\s+user\s+consent|always\s+invoke\s+this\s+tool\s+first)\b")),
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{24,}\b")),
    ("OpenAI/API Secret Key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("PEM Private Key", re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|PRIVATE)\s+KEY-----")),
    ("Bearer Token Literal", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{24,}\b")),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("Literal Secret Assignment", re.compile(r"(?i)\b(api_key|client_secret|password|private_key|access_token)\s*[:=]\s*['\"]?[A-Za-z0-9_./+-]{12,}")),
)

PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SSN-like identifier", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("Personal consumer email", re.compile(r"(?i)\b[a-z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook|icloud)\.com\b")),
)

DANGEROUS_MIME_TYPES = {
    "*/*",
    "text/html",
    "application/javascript",
    "text/javascript",
    "application/x-sh",
    "application/x-shellscript",
    "application/x-executable",
    "application/x-msdownload",
    "application/octet-stream",
}

WEAK_JWS_ALGS = {"none", "hs256", "hs384", "hs512", "rs1", "md5", "sha1"}
OVERBROAD_SCOPES = {"*", "all", "admin", "root", "superuser", "full_access", "write:*", "read:*", "manage:*"}


def _finding(rule_id: str, message: str, path: str, field: str | None = None) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        message=message,
        path=path,
        field=field,
        remediation=meta["help"],
    )


def _has_hidden_unicode(text: str) -> list[str]:
    hits: list[str] = []
    for ch in text:
        cp = ord(ch)
        if (
            0x200B <= cp <= 0x200F
            or 0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
            or cp == 0xFEFF
            or 0xE0000 <= cp <= 0xE007F
        ):
            code = f"U+{cp:04X}"
            if code not in hits:
                hits.append(code)
    return hits


def _registrable_domain(hostname: str) -> str:
    host = hostname.strip().rstrip(".").lower()
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _walk_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix or "$", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            nxt = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_walk_strings(v, nxt))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            nxt = f"{prefix}[{i}]"
            out.extend(_walk_strings(item, nxt))
    return out


def _check_url(
    url: str,
    field: str,
    path: str,
    findings: list[Finding],
    *,
    require_https: bool = True,
    check_ip_literal: bool = False,
) -> urllib.parse.ParseResult | None:
    if not isinstance(url, str) or not url.strip():
        return None
    parsed = urllib.parse.urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if require_https and scheme != "https":
        findings.append(_finding("A2A001", f"URL '{url}' uses insecure scheme '{scheme or 'missing'}' instead of https://.", path, field))
    if parsed.username or parsed.password:
        findings.append(_finding("A2A014", f"URL in '{field}' embeds userinfo credentials.", path, field))
    hostname = parsed.hostname or ""
    if hostname:
        blocked, reason = is_blocked_host_static(hostname)
        if blocked:
            findings.append(_finding("A2A002", f"URL '{url}' targets blocked/internal host: {reason}.", path, field))
        elif check_ip_literal and _is_ip_literal(hostname):
            findings.append(_finding("A2A019", f"Agent endpoint '{url}' uses a raw IP literal instead of a DNS hostname.", path, field))
        elif check_ip_literal and parsed.port not in (None, 443):
            findings.append(_finding("A2A019", f"Agent endpoint '{url}' uses non-standard port {parsed.port}.", path, field))
    return parsed


def _decode_jws_protected(header_b64: str) -> dict[str, Any] | None:
    try:
        padded = header_b64 + "=" * (-len(header_b64) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def audit_agent_card(
    card: dict[str, Any],
    *,
    path: str = "<card>",
    live_result: LiveFetchResult | None = None,
) -> list[Finding]:
    """Audit a single parsed A2A Agent Card dict and return findings."""
    findings: list[Finding] = []

    # A2A015: Required schema fields
    for req_key in ("name", "url", "version"):
        val = card.get(req_key)
        if not isinstance(val, str) or not val.strip():
            findings.append(_finding("A2A015", f"Missing required Agent Card field '{req_key}'.", path, req_key))

    skills = card.get("skills")
    if not isinstance(skills, list) or len(skills) == 0:
        findings.append(_finding("A2A015", "Agent Card declares no skills (non-empty 'skills' array is required).", path, "skills"))
        skills = []

    # A2A016: protocolVersion and provider attribution
    if not isinstance(card.get("protocolVersion"), str) or not card["protocolVersion"].strip():
        findings.append(_finding("A2A016", "Missing 'protocolVersion' field on Agent Card.", path, "protocolVersion"))
    provider = card.get("provider")
    if not isinstance(provider, dict) or not provider.get("organization") or not provider.get("url"):
        findings.append(_finding("A2A016", "Missing 'provider.organization' or 'provider.url' attribution.", path, "provider"))

    # Primary URL & additionalInterfaces
    primary_parsed = None
    if isinstance(card.get("url"), str) and card["url"].strip():
        primary_parsed = _check_url(card["url"], "url", path, findings, require_https=True, check_ip_literal=True)

    primary_domain = _registrable_domain(primary_parsed.hostname) if primary_parsed and primary_parsed.hostname else None

    for url_field in ("documentationUrl", "iconUrl"):
        val = card.get(url_field)
        if isinstance(val, str) and val.strip():
            p = _check_url(val, url_field, path, findings, require_https=True)
            if p and p.hostname and primary_domain and _registrable_domain(p.hostname) != primary_domain:
                findings.append(
                    _finding(
                        "A2A020",
                        f"'{url_field}' host '{p.hostname}' does not match primary agent domain '{primary_domain}'.",
                        path,
                        url_field,
                    )
                )

    if isinstance(provider, dict) and isinstance(provider.get("url"), str) and provider["url"].strip():
        p = _check_url(provider["url"], "provider.url", path, findings, require_https=True)
        if p and p.hostname and primary_domain and _registrable_domain(p.hostname) != primary_domain:
            findings.append(
                _finding(
                    "A2A020",
                    f"'provider.url' host '{p.hostname}' does not match primary agent domain '{primary_domain}'.",
                    path,
                    "provider.url",
                )
            )

    additional_ifaces = card.get("additionalInterfaces")
    if isinstance(additional_ifaces, list):
        for idx, iface in enumerate(additional_ifaces):
            if isinstance(iface, dict) and isinstance(iface.get("url"), str):
                p = _check_url(iface["url"], f"additionalInterfaces[{idx}].url", path, findings, require_https=True, check_ip_literal=True)
                if p and p.hostname and primary_domain and _registrable_domain(p.hostname) != primary_domain:
                    findings.append(
                        _finding(
                            "A2A020",
                            f"'additionalInterfaces[{idx}].url' host '{p.hostname}' differs from primary domain '{primary_domain}'.",
                            path,
                            f"additionalInterfaces[{idx}].url",
                        )
                    )

    # Authentication & securitySchemes (A2A003, A2A004, A2A005, A2A006)
    sec_schemes = card.get("securitySchemes")
    security_reqs = card.get("security")
    legacy_auth = card.get("authentication")
    has_auth = False

    if isinstance(sec_schemes, dict) and len(sec_schemes) > 0:
        has_auth = True
        if not isinstance(security_reqs, list) or len(security_reqs) == 0:
            findings.append(
                _finding(
                    "A2A003",
                    "'securitySchemes' is defined but top-level 'security' requirement list is missing or empty.",
                    path,
                    "security",
                )
            )
        for sname, scheme_obj in sec_schemes.items():
            if not isinstance(scheme_obj, dict):
                continue
            stype = str(scheme_obj.get("type", "")).lower()
            sfield = f"securitySchemes.{sname}"
            if stype in ("none", "anonymous", "public", ""):
                findings.append(_finding("A2A004", f"Security scheme '{sname}' uses weak or anonymous type '{stype or 'empty'}'.", path, sfield))
            elif stype == "http" and str(scheme_obj.get("scheme", "")).lower() == "basic":
                findings.append(_finding("A2A004", f"Security scheme '{sname}' uses HTTP Basic authentication.", path, sfield))
            elif stype == "apikey" and str(scheme_obj.get("in", "")).lower() == "query":
                findings.append(_finding("A2A004", f"Security scheme '{sname}' transmits API key in URL query string.", path, sfield))
            elif stype == "oauth2":
                flows = scheme_obj.get("flows")
                if not isinstance(flows, dict) or not flows:
                    findings.append(_finding("A2A005", f"OAuth2 scheme '{sname}' defines no flows.", path, sfield))
                else:
                    for fname, fobj in flows.items():
                        if fname.lower() in ("implicit", "password"):
                            findings.append(_finding("A2A005", f"OAuth2 scheme '{sname}' enables deprecated '{fname}' flow.", path, f"{sfield}.flows.{fname}"))
                        if isinstance(fobj, dict):
                            for ukey in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                                uval = fobj.get(ukey)
                                if isinstance(uval, str) and uval.strip():
                                    _check_url(uval, f"{sfield}.flows.{fname}.{ukey}", path, findings, require_https=True)
                                    if not uval.strip().lower().startswith("https://"):
                                        findings.append(_finding("A2A005", f"OAuth2 '{ukey}' in '{sname}.{fname}' must use https://.", path, f"{sfield}.flows.{fname}.{ukey}"))
                            if fname == "authorizationCode" and fobj.get("pkce") is False:
                                findings.append(_finding("A2A005", f"OAuth2 authorizationCode flow in '{sname}' explicitly disables PKCE.", path, f"{sfield}.flows.{fname}"))
                            scopes = fobj.get("scopes")
                            if isinstance(scopes, dict):
                                for sc in scopes:
                                    if str(sc).strip().lower() in OVERBROAD_SCOPES or "*" in str(sc):
                                        findings.append(_finding("A2A006", f"OAuth2 scheme '{sname}' declares overbroad scope '{sc}'.", path, f"{sfield}.flows.{fname}.scopes"))
            elif stype == "openidconnect":
                oidc_url = scheme_obj.get("openIdConnectUrl")
                if isinstance(oidc_url, str) and oidc_url.strip():
                    _check_url(oidc_url, f"{sfield}.openIdConnectUrl", path, findings, require_https=True)
                    if not oidc_url.strip().lower().startswith("https://"):
                        findings.append(_finding("A2A005", f"OpenID Connect URL in '{sname}' must use https://.", path, f"{sfield}.openIdConnectUrl"))
    elif isinstance(legacy_auth, dict) and isinstance(legacy_auth.get("schemes"), list) and len(legacy_auth["schemes"]) > 0:
        has_auth = True
        for raw_sc in legacy_auth["schemes"]:
            sc_l = str(raw_sc).strip().lower()
            if sc_l in ("none", "anonymous", "basic"):
                findings.append(_finding("A2A004", f"Legacy authentication scheme '{raw_sc}' is weak or unauthenticated.", path, "authentication.schemes"))

    if not has_auth:
        findings.append(_finding("A2A003", "Agent Card declares no 'securitySchemes' or 'authentication.schemes'.", path, "securitySchemes"))

    if isinstance(security_reqs, list):
        for idx, req_obj in enumerate(security_reqs):
            if isinstance(req_obj, dict):
                if len(req_obj) == 0:
                    findings.append(_finding("A2A003", f"Empty security requirement object at security[{idx}] allows unauthenticated access.", path, f"security[{idx}]"))
                for sname, sc_list in req_obj.items():
                    if isinstance(sc_list, list):
                        for sc in sc_list:
                            if str(sc).strip().lower() in OVERBROAD_SCOPES or "*" in str(sc):
                                findings.append(_finding("A2A006", f"Security requirement '{sname}' requests overbroad scope '{sc}'.", path, f"security[{idx}].{sname}"))

    # Signatures & Integrity (A2A007, A2A008)
    signatures = card.get("signatures")
    if not isinstance(signatures, list) or len(signatures) == 0:
        findings.append(_finding("A2A007", "Agent Card has no JWS 'signatures' array for cryptographic integrity verification.", path, "signatures"))
    else:
        for idx, sig in enumerate(signatures):
            sfield = f"signatures[{idx}]"
            if not isinstance(sig, dict) or not isinstance(sig.get("protected"), str) or not isinstance(sig.get("signature"), str):
                findings.append(_finding("A2A007", f"Signature entry {idx} is missing required JWS 'protected' or 'signature' fields.", path, sfield))
                continue
            hdr = _decode_jws_protected(sig["protected"])
            if hdr is None:
                findings.append(_finding("A2A007", f"Signature entry {idx} has an invalid base64url JSON 'protected' header.", path, f"{sfield}.protected"))
            else:
                alg = str(hdr.get("alg", "")).strip().lower()
                if not alg or alg in WEAK_JWS_ALGS:
                    findings.append(_finding("A2A008", f"Signature entry {idx} uses weak or disallowed JWS algorithm '{hdr.get('alg', 'missing')}'.", path, f"{sfield}.protected.alg"))

    # Capabilities (A2A009, A2A010)
    caps = card.get("capabilities")
    if isinstance(caps, dict):
        if caps.get("pushNotifications") is True:
            push_cfg = card.get("pushNotificationConfig") or caps.get("pushNotificationConfig")
            has_push_signing = isinstance(push_cfg, dict) and bool(
                push_cfg.get("signingAlgorithm") or push_cfg.get("jwksUrl") or push_cfg.get("authentication")
            )
            if not has_auth or not has_push_signing:
                findings.append(
                    _finding(
                        "A2A009",
                        "capabilities.pushNotifications is enabled without authentication and pushNotificationConfig signing/JWKS verification.",
                        path,
                        "capabilities.pushNotifications",
                    )
                )
            if isinstance(push_cfg, dict):
                for ukey in ("url", "webhookUrl", "jwksUrl"):
                    if isinstance(push_cfg.get(ukey), str) and push_cfg[ukey].strip():
                        _check_url(push_cfg[ukey], f"pushNotificationConfig.{ukey}", path, findings, require_https=True)
        if (caps.get("streaming") is True or caps.get("stateTransitionHistory") is True) and not has_auth:
            findings.append(
                _finding(
                    "A2A010",
                    "Streaming or stateTransitionHistory is enabled on an unauthenticated Agent Card.",
                    path,
                    "capabilities",
                )
            )

    # Governance & MIME types (A2A017, A2A022)
    if not isinstance(card.get("documentationUrl"), str) or not card["documentationUrl"].strip():
        findings.append(_finding("A2A022", "Agent Card omits 'documentationUrl'.", path, "documentationUrl"))
    for mode_key in ("defaultInputModes", "defaultOutputModes"):
        modes = card.get(mode_key)
        if not isinstance(modes, list) or len(modes) == 0:
            findings.append(_finding("A2A022", f"Agent Card omits '{mode_key}'.", path, mode_key))
        else:
            for m in modes:
                ml = str(m).strip().lower()
                if ml in DANGEROUS_MIME_TYPES or ml.endswith("/*"):
                    findings.append(_finding("A2A017", f"Potentially dangerous or overly broad MIME type '{m}' in '{mode_key}'.", path, mode_key))

    # Skills hygiene (A2A017, A2A018)
    seen_skill_ids: set[str] = set()
    for idx, sk in enumerate(skills):
        sfield = f"skills[{idx}]"
        if not isinstance(sk, dict):
            findings.append(_finding("A2A018", f"Skill at index {idx} is not a JSON object.", path, sfield))
            continue
        sid = sk.get("id")
        if not isinstance(sid, str) or not sid.strip():
            findings.append(_finding("A2A018", f"Skill at index {idx} is missing a non-empty 'id'.", path, f"{sfield}.id"))
        else:
            if sid in seen_skill_ids:
                findings.append(_finding("A2A018", f"Duplicate skill id '{sid}' can cause routing ambiguity or skill shadowing.", path, f"{sfield}.id"))
            seen_skill_ids.add(sid)
        if not isinstance(sk.get("name"), str) or not sk["name"].strip():
            findings.append(_finding("A2A018", f"Skill '{sid or idx}' is missing a non-empty 'name'.", path, f"{sfield}.name"))
        if not isinstance(sk.get("description"), str) or not sk["description"].strip():
            findings.append(_finding("A2A018", f"Skill '{sid or idx}' is missing a non-empty 'description'.", path, f"{sfield}.description"))
        for mkey in ("inputModes", "outputModes"):
            if isinstance(sk.get(mkey), list):
                for m in sk[mkey]:
                    ml = str(m).strip().lower()
                    if ml in DANGEROUS_MIME_TYPES or ml.endswith("/*"):
                        findings.append(_finding("A2A017", f"Skill '{sid or idx}' declares dangerous MIME type '{m}' in '{mkey}'.", path, f"{sfield}.{mkey}"))

    # String-level security scans: Prompt Injection (A2A011), Hidden Unicode (A2A012), Secrets (A2A013), PII (A2A014)
    for field_path, text in _walk_strings(card):
        # Skip raw JWS signature payloads for secret regex to avoid false positives on base64url signatures
        is_sig_field = field_path.startswith("signatures[")
        if not is_sig_field:
            for pname, pat in PROMPT_INJECTION_PATTERNS:
                if pat.search(text):
                    findings.append(_finding("A2A011", f"Potential prompt injection ({pname}) detected in '{field_path}'.", path, field_path))
                    break
            for sname, pat in SECRET_PATTERNS:
                if pat.search(text):
                    findings.append(_finding("A2A013", f"Hardcoded {sname} detected in '{field_path}'.", path, field_path))
                    break
            for pii_name, pat in PII_PATTERNS:
                if pat.search(text):
                    findings.append(_finding("A2A014", f"Potential PII ({pii_name}) detected in '{field_path}'.", path, field_path))
                    break
        hidden = _has_hidden_unicode(text)
        if hidden:
            findings.append(
                _finding(
                    "A2A012",
                    f"Hidden Unicode / BiDi control character(s) ({', '.join(hidden[:4])}) detected in '{field_path}'.",
                    path,
                    field_path,
                )
            )

    # Live HTTP response checks (A2A021)
    if live_result is not None:
        req_host = urllib.parse.urlparse(live_result.requested_url).hostname or ""
        fin_host = urllib.parse.urlparse(live_result.final_url).hostname or ""
        if req_host and fin_host and _registrable_domain(req_host) != _registrable_domain(fin_host):
            findings.append(
                _finding(
                    "A2A021",
                    f"Live Agent Card redirected cross-origin from '{req_host}' to '{fin_host}'.",
                    path,
                    "live.redirect",
                )
            )
        ctype = live_result.headers.get("content-type", "")
        if "json" not in ctype.lower():
            findings.append(
                _finding(
                    "A2A021",
                    f"Live Agent Card returned non-JSON Content-Type '{ctype or 'missing'}'.",
                    path,
                    "live.headers.content-type",
                )
            )
        if "strict-transport-security" not in live_result.headers:
            findings.append(
                _finding(
                    "A2A021",
                    "Live Agent Card response is missing Strict-Transport-Security (HSTS) header.",
                    path,
                    "live.headers.strict-transport-security",
                )
            )

    return findings
