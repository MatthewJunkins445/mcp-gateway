"""Deterministic pins, bounded schema validation, and response redaction."""

import base64
import hashlib
import json
import re
from typing import Any
from urllib.parse import quote, quote_plus

from jsonschema import Draft202012Validator


class GuardError(Exception):
    """A fail-closed gateway decision; messages contain no upstream payloads."""


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def validate_schema(schema):
    Draft202012Validator.check_schema(schema)

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"$ref", "$dynamicRef", "$recursiveRef"} and (
                    not isinstance(item, str) or not item.startswith("#")
                ):
                    raise GuardError("External schema references are unsupported")
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(schema)


SECRET_KEY = re.compile(
    r"(?:password|passwd|passphrase|secret|token|api[_-]?key|authorization|"
    r"private[_-]?key|set-cookie|cookie|session[_-]?id|credential|dsn|jwt)",
    re.IGNORECASE,
)
_SECRET_NAME = (
    r"(?:[A-Za-z0-9]+[_-])*"
    r"(?:password|passwd|passphrase|secret|token|api[_-]?key|authorization|"
    r"private[_-]?key|set-cookie|cookie|session[_-]?id|credential|dsn|jwt)"
    r"(?:[_-][A-Za-z0-9]+)*"
)
_DQ_VALUE = r'"(?:\\.|[^"\\\r\n])*"'
_SQ_VALUE = r"'(?:\\.|[^'\\\r\n])*'"
_QUOTED_VALUE = rf"(?:{_DQ_VALUE}|{_SQ_VALUE})"
PATTERNS = [
    re.compile(
        r"-----BEGIN PGP PRIVATE KEY BLOCK-----.*?"
        r"(?:-----END PGP PRIVATE KEY BLOCK-----|\Z)",
        re.DOTALL,
    ),
    re.compile(
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?"
        r"(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\Z)",
        re.DOTALL,
    ),
    re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
        r"sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16})\b"
    ),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bxox[bp]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9._-]{16,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    re.compile(
        r"(?i)\bauthorization\b[\"']?\s*[:=]\s*"
        rf"(?:{_QUOTED_VALUE}|"
        r"(?:basic|token|apikey|bearer|digest)\s+[^\s,;]+|"
        r"[^\s,;}]+)"
    ),
    re.compile(
        r"(?i)\b(?:set-cookie|cookie)\b[\"']?\s*[:=]\s*"
        rf"(?:{_QUOTED_VALUE}|[^\r\n]+)"
    ),
    re.compile(
        rf"(?i)(?<![A-Za-z0-9_-])[_-]*[\"']?{_SECRET_NAME}[\"']?\s*[:=]\s*"
        rf"(?:{_QUOTED_VALUE}|[^\s,;}}]+)"
    ),
    re.compile(
        r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://"
        r"[^\s/?#:@]{0,256}:[^\s/?#@]{0,256}@[^\s]{1,2048}"
    ),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE),
    re.compile(
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}"
        r"@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}(?![A-Za-z0-9-])"
    ),
]


def _literal_variants(secret: str) -> set[str]:
    variants = {secret}
    variants.add(json.dumps(secret, ensure_ascii=True)[1:-1])
    variants.add(json.dumps(secret, ensure_ascii=False)[1:-1])
    for encoder in (quote, quote_plus):
        variants.add(encoder(secret))
        variants.add(encoder(secret, safe=""))
    raw = secret.encode("utf-8")
    for encoded in (
        base64.b64encode(raw).decode("ascii"),
        base64.urlsafe_b64encode(raw).decode("ascii"),
    ):
        variants.add(encoded)
        variants.add(encoded.rstrip("="))
    variants.discard("")
    return variants


def redact_text(text, literals=()) -> str:
    variants: list[str] = []
    seen: set[str] = set()
    for secret in literals:
        if not isinstance(secret, str) or not secret:
            continue
        for variant in _literal_variants(secret):
            if variant not in seen:
                seen.add(variant)
                variants.append(variant)
    for secret in sorted(variants, key=len, reverse=True):
        text = text.replace(secret, "[REDACTED]")
    for pattern in PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def redact(value, literals=()) -> Any:
    if isinstance(value, str):
        return redact_text(value, literals)
    if isinstance(value, list):
        return [redact(item, literals) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if redact_text(key, literals) != key:
                raise GuardError("Response contains sensitive object keys")
            result[key] = (
                "[REDACTED]" if SECRET_KEY.search(key) else redact(item, literals)
            )
        return result
    return value


def permitted(key, policy):
    return key in policy["allow"] and key not in policy["deny"]


def check_pin(key, definition, server_digest, pins, policy):
    if not permitted(key, policy):
        raise GuardError("Tool denied by policy")
    pin = pins.get(key)
    if not pin:
        raise GuardError("Tool has no approved pin")
    if pin["server_digest"] != server_digest or digest(pin["definition"]) != digest(
        definition
    ):
        raise GuardError("Tool definition or server configuration changed")
