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


_MAX_JSON_DEPTH = 8
_SECRET_WORDS = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "authorization",
    "privatekey",
    "private_key",
    "cookie",
    "setcookie",
    "set-cookie",
    "sessionid",
    "session_id",
    "credential",
    "dsn",
    "jwt",
)
_HARMLESS_COUNT_KEYS = frozenset(
    {
        "tokencount",
        "maxtokens",
        "mintokens",
        "prompttokens",
        "completiontokens",
        "totaltokens",
        "inputtokens",
        "outputtokens",
        "tokenlimit",
    }
)
_NUMERIC_LITERAL = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?\Z")
_DQ_VALUE = r'"(?:\\.|[^"\\\r\n])*"'
_SQ_VALUE = r"'(?:\\.|[^'\\\r\n])*'"
_QUOTED_VALUE = rf"(?:{_DQ_VALUE}|{_SQ_VALUE})"
_ASSIGNMENT_VALUE = rf"(?:{_QUOTED_VALUE}|[^\s,;}}{{\]]+)"
TOKEN_PATTERNS = [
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
    re.compile(r"\b(?:xox[a-z]|xapp)-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9._-]{16,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
]
VALUE_PATTERNS = [
    re.compile(
        r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://"
        r"[^\s/?#:@]*:[^\s/?#@]*@[^\s\"',;<>\]})]+"
    ),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE),
    re.compile(
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}"
        r"@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}(?![A-Za-z0-9-])"
    ),
]
_AUTH_ASSIGNMENT = re.compile(
    r'(?<![A-Za-z0-9_-])(?P<key_quote>["\']?)(?P<key>authorization)(?P=key_quote)'
    r"(?P<sep>\s*[:=]\s*)"
    rf"(?P<value>{_QUOTED_VALUE}|[^\r\n]+)",
    re.IGNORECASE,
)
_COOKIE_ASSIGNMENT = re.compile(
    r'(?<![A-Za-z0-9_-])(?P<key_quote>["\']?)(?P<key>set-cookie|cookie)(?P=key_quote)'
    r"(?P<sep>\s*[:=]\s*)"
    rf"(?P<value>{_QUOTED_VALUE}|[^\r\n]+)",
    re.IGNORECASE,
)
_KEY_ASSIGNMENT = re.compile(
    r'(?<![A-Za-z0-9_-])(?P<key_quote>["\']?)(?P<key>[A-Za-z_][A-Za-z0-9_-]{0,127})'
    r"(?P=key_quote)(?P<sep>\s*[:=]\s*)"
    rf"(?P<value>{_ASSIGNMENT_VALUE})"
)


def _compact_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", key.casefold())


def is_harmless_count_key(key: str) -> bool:
    return _compact_key(key) in _HARMLESS_COUNT_KEYS


def key_contains_secret_word(key: str) -> bool:
    folded = key.casefold()
    compact = _compact_key(key)
    return any(
        word in folded or _compact_key(word) in compact for word in _SECRET_WORDS
    )


def _is_numeric_value(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_numeric_literal(value: str) -> bool:
    return _NUMERIC_LITERAL.fullmatch(value.strip()) is not None


def is_secret_key(key: str, value: Any = None, *, check_value: bool = False) -> bool:
    if is_harmless_count_key(key):
        if not check_value:
            return False
        if isinstance(value, str):
            return not _is_numeric_literal(value)
        return not _is_numeric_value(value)
    return key_contains_secret_word(key)


def _json_container(text: str) -> Any:
    candidate = text.strip()
    if not candidate or candidate[0] not in "{[":
        return None
    try:
        value = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    return value if isinstance(value, (dict, list)) else None


def _redact_assignment(match: re.Match[str]) -> str:
    key = match.group("key")
    value = match.group("value")
    raw_value = value[1:-1] if value[:1] in "\"'" and len(value) >= 2 else value
    if not is_secret_key(key, raw_value, check_value=True):
        return match.group(0)
    key_quote = match.group("key_quote")
    if key_quote:
        if value[:1] in "\"'":
            quote_char = value[0]
            redacted_value = f"{quote_char}[REDACTED]{quote_char}"
        elif key_quote == '"':
            redacted_value = '"[REDACTED]"'
        else:
            redacted_value = "[REDACTED]"
        return f"{key_quote}{key}{key_quote}{match.group('sep')}{redacted_value}"
    return "[REDACTED]"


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


def _redact_plain_text(text: str, literals=()) -> str:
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
    for pattern in TOKEN_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    text = _AUTH_ASSIGNMENT.sub(_redact_assignment, text)
    text = _COOKIE_ASSIGNMENT.sub(_redact_assignment, text)
    text = _KEY_ASSIGNMENT.sub(_redact_assignment, text)
    for pattern in VALUE_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def redact_text(text, literals=(), depth=0) -> str:
    if depth < _MAX_JSON_DEPTH:
        parsed = _json_container(text)
        if parsed is not None:
            return json.dumps(redact(parsed, literals, depth + 1))
    return _redact_plain_text(text, literals)


def redact(value, literals=(), depth=0) -> Any:
    if isinstance(value, str):
        if depth < _MAX_JSON_DEPTH:
            parsed = _json_container(value)
            if parsed is not None:
                return json.dumps(redact(parsed, literals, depth + 1))
        return _redact_plain_text(value, literals)
    if isinstance(value, list):
        return [redact(item, literals, depth) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if redact_text(key, literals, depth) != key:
                raise GuardError("Response contains sensitive object keys")
            if is_secret_key(key, item, check_value=True):
                result[key] = "[REDACTED]"
            else:
                result[key] = redact(item, literals, depth)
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
