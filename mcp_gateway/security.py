"""Deterministic pins, bounded schema validation, and response redaction."""

import base64
import bisect
import functools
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
# Exact copies of main (5cf8111) text patterns. Pass 1 must match these secrets.
_MAIN_PEM = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----",
    re.DOTALL,
)
_MAIN_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b"
)
_MAIN_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE)
_MAIN_ASSIGNMENT = re.compile(
    r"""(?i)\b(?:password|passwd|secret|token|api[_-]?key|authorization)\b["']?\s*[:=]\s*(?P<value>"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}]+)"""
)
_MAIN_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9._%+-])"
)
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
    "jwt",
)
_COMPACT_SECRET_WORDS = tuple(
    re.sub(r"[^a-z0-9]+", "", word.casefold()) for word in _SECRET_WORDS
)
_DSN_TOKEN = re.compile(r"(?:^|[^a-z0-9])dsn(?:[^a-z0-9]|$)")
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
        "cachedtokens",
        "reasoningtokens",
    }
)
_NUMERIC_LITERAL = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?\Z")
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
    re.compile(r"\bASIA[A-Z0-9]{16}\b"),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\."
        r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
    ),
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
        r"[^\s/?#:@]*:[^\s/?#@]*@(?:[^\s\"',;<>\]})\\]|\\(?!\\{0,16}\"))+"
    ),
    re.compile(
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}"
        r"@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}(?![A-Za-z0-9-])"
    ),
]
_AUTH_LINE = re.compile(
    r'(?<![A-Za-z0-9_-])(?P<key_quote>["\']?)(?P<key>authorization)(?P=key_quote)'
    r"(?P<sep>\s*[:=]\s*)(?P<value>\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|[^\r\n]+)",
    re.IGNORECASE,
)
_AUTH_HEAD = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<q>[\"']?)authorization(?P=q)\s*[:=]\s*(?=[^\r\n])",
    re.IGNORECASE,
)
_COOKIE_LINE = re.compile(
    r'(?<![A-Za-z0-9_-])(?P<key_quote>["\']?)(?P<key>set-cookie|cookie)(?P=key_quote)'
    r"(?P<sep>\s*[:=]\s*)(?P<value>\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|[^\r\n]+)",
    re.IGNORECASE,
)
_ESCAPED_ASSIGNMENT = re.compile(
    r'\\"(?P<key>(?:\\\\.|[^"\\]){1,256})\\"\s*:\s*\\"(?P<value>(?:\\\\.|[^"\\])*)\\"'
)
_PEM_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_KEY_BEGIN = re.compile(
    r"-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)
_KEY_END = re.compile(
    r"-----END (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)
_EMAIL_LOCAL = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-"
)
_EMAIL_DOMAIN = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-"
)


@functools.lru_cache(maxsize=4096)
def _compact_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", key.casefold())


@functools.lru_cache(maxsize=4096)
def is_harmless_count_key(key: str) -> bool:
    return _compact_key(key) in _HARMLESS_COUNT_KEYS


@functools.lru_cache(maxsize=4096)
def key_contains_secret_word(key: str) -> bool:
    folded = key.casefold()
    compact = _compact_key(key)
    if _DSN_TOKEN.search(folded) is not None:
        return True
    return any(
        word in folded or compact_word in compact
        for word, compact_word in zip(_SECRET_WORDS, _COMPACT_SECRET_WORDS, strict=True)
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


def _literal_strings(secret: Any) -> list[str]:
    if secret is None or isinstance(secret, bool):
        return []
    if isinstance(secret, str):
        return [secret] if secret else []
    if isinstance(secret, (int, float)):
        return [str(secret)]
    if isinstance(secret, (dict, list)):
        variants = {
            json.dumps(secret, ensure_ascii=False, separators=(",", ":")),
            json.dumps(secret, ensure_ascii=True, separators=(",", ":")),
            json.dumps(secret, ensure_ascii=False),
            json.dumps(secret, ensure_ascii=True),
        }
        return [item for item in variants if item]
    text = str(secret)
    return [text] if text else []


@functools.lru_cache(maxsize=256)
def _literal_variants(secret: str) -> frozenset[str]:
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
    return frozenset(variants)


def _apply_literals(text: str, literals=()) -> str:
    variants: list[str] = []
    seen: set[str] = set()
    for secret in literals:
        for item in _literal_strings(secret):
            for variant in _literal_variants(item):
                if variant not in seen:
                    seen.add(variant)
                    variants.append(variant)
    for secret in sorted(variants, key=len, reverse=True):
        text = text.replace(secret, "[REDACTED]")
    return text


def _json_safe_document(text: str) -> bool:
    try:
        json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return False
    return True


def _scan_json_key_and_value_spans(
    text: str,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    keys: list[tuple[int, int]] = []
    values: list[tuple[int, int]] = []
    i = 0
    n = len(text)
    stack: list[str] = []
    expect_key = False
    while i < n:
        char = text[i]
        if char in " \t\r\n":
            i += 1
            continue
        if char in "{}[]:,":
            if char == "{":
                stack.append("{")
                expect_key = True
            elif char == "[":
                stack.append("[")
                expect_key = False
            elif char == "}":
                if stack and stack[-1] == "{":
                    stack.pop()
                expect_key = bool(stack) and stack[-1] == "{"
            elif char == "]":
                if stack and stack[-1] == "[":
                    stack.pop()
                expect_key = bool(stack) and stack[-1] == "{"
            elif char == ":":
                expect_key = False
            else:
                expect_key = bool(stack) and stack[-1] == "{"
            i += 1
            continue
        if char == '"':
            end = _json_string_end(text, i)
            if end is None:
                i += 1
                continue
            if expect_key and stack and stack[-1] == "{":
                keys.append((i, end))
            else:
                values.append((i, end))
            i = end
            continue
        i += 1
        while i < n and text[i] not in ' \t\r\n"{}[]:,':
            i += 1
    return keys, values


def _json_string_end(text: str, start: int) -> int | None:
    i = start + 1
    while True:
        quote_at = text.find('"', i)
        if quote_at < 0:
            return None
        slashes = 0
        cursor = quote_at - 1
        while cursor > start and text[cursor] == "\\":
            slashes += 1
            cursor -= 1
        if slashes % 2 == 0:
            return quote_at + 1
        i = quote_at + 1


def _span_containing(
    spans: list[tuple[int, int]], index: int
) -> tuple[int, int] | None:
    position = bisect.bisect_right(spans, (index, float("inf")))
    if position == 0:
        return None
    start, end = spans[position - 1]
    if start <= index < end:
        return start, end
    return None


def _redact_main_pem(text: str) -> str:
    parts: list[str] = []
    pos = 0
    while True:
        begin = _PEM_BEGIN.search(text, pos)
        if begin is None:
            parts.append(text[pos:])
            break
        end = _PEM_END.search(text, begin.end())
        if end is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos : begin.start()])
        parts.append("[REDACTED]")
        pos = end.end()
    return "".join(parts)


def _redact_main_emails(text: str) -> str:
    parts: list[str] = []
    pos = 0
    n = len(text)
    while True:
        at = text.find("@", pos)
        if at < 0:
            parts.append(text[pos:])
            break
        left = at
        while left > 0 and text[left - 1] in _EMAIL_LOCAL:
            left -= 1
        right = at + 1
        while right < n and text[right] in _EMAIL_DOMAIN:
            right += 1
        # Back up to the last dot whose letters end at a word boundary, as main does.
        end = right
        dot = text.rfind(".", at + 1, right)
        while dot > at + 1:
            end = dot + 1
            while end < right and text[end].isalpha():
                end += 1
            if end - dot > 2 and (
                end == n or not (text[end].isalnum() or text[end] == "_")
            ):
                break
            dot = text.rfind(".", at + 1, dot)
        if left == at or dot <= at + 1:
            parts.append(text[pos : at + 1])
            pos = at + 1
            continue
        parts.append(text[pos:left])
        parts.append("[REDACTED]")
        pos = end
    return "".join(parts)


def _apply_main_pass(text: str) -> str:
    text = _redact_main_pem(text)
    text = _MAIN_TOKEN.sub("[REDACTED]", text)
    text = _MAIN_BEARER.sub("[REDACTED]", text)
    return _redact_main_emails(text)


def _apply_main_assignments(text: str) -> str:
    json_safe = _json_safe_document(text)
    key_spans: list[tuple[int, int]] = []
    value_spans: list[tuple[int, int]] = []
    if json_safe:
        key_spans, value_spans = _scan_json_key_and_value_spans(text)
    parts: list[str] = []
    pos = 0
    while True:
        match = _MAIN_ASSIGNMENT.search(text, pos)
        if match is None:
            parts.append(text[pos:])
            break
        real_json_key = (
            json_safe and _span_containing(key_spans, match.start()) is not None
        )
        value_span = _span_containing(value_spans, match.start()) if json_safe else None
        if json_safe and not real_json_key and value_span is not None:
            start, end = value_span
            if start < pos:
                start = match.start()
                replacement, end = "[REDACTED]", match.end()
            else:
                replacement = '"[REDACTED]"'
            parts.append(text[pos:start])
            parts.append(replacement)
            pos = end
            continue
        replacement, end = _main_assignment_span(match, text, json_safe, real_json_key)
        start = match.start()
        if (
            json_safe
            and start > 0
            and text[start - 1] in "\"'"
            and replacement[:1] == text[start - 1]
        ):
            cursor = start - 2
            while cursor >= 0 and text[cursor] in " \t":
                cursor -= 1
            if cursor >= 0 and text[cursor] in ":,[":
                start -= 1
        if start < pos:
            start = match.start()
        parts.append(text[pos:start])
        parts.append(replacement)
        pos = end
    return "".join(parts)


def _auth_line_covers(text: str, start: int) -> bool:
    if start > 0 and text[start - 1] in "\"'":
        return _AUTH_HEAD.match(text, start - 1) is not None
    return _AUTH_HEAD.match(text, start) is not None


def _main_assignment_span(
    match: re.Match[str], text: str, json_safe: bool, real_json_key: bool = False
) -> tuple[str, int]:
    value = match.group("value")
    matched = match.group(0)
    if "authorization" in matched.casefold() and (
        real_json_key or (not json_safe and _auth_line_covers(text, match.start()))
    ):
        return matched, match.end()
    if not json_safe:
        if value[:1] in "\"'":
            parsed = _parse_quoted(text, match.start("value"), value[0])
            if parsed is not None:
                return "[REDACTED]", parsed[0]
        return "[REDACTED]", match.end()
    if value[:1] in "{[" and real_json_key:
        return matched, match.end()
    prefix = matched[: match.start("value") - match.start()]
    if value[:1] in "\"'":
        parsed = _parse_quoted(text, match.start("value"), value[0])
        if parsed is not None:
            return prefix + f"{value[0]}[REDACTED]{value[0]}", parsed[0]
    start = match.start()
    if start > 0 and text[start - 1] in "\"'":
        cursor = start - 2
        while cursor >= 0 and text[cursor] in " \t":
            cursor -= 1
        if cursor >= 0 and text[cursor] in ":,[":
            parsed = _parse_quoted(text, start - 1, text[start - 1])
            if parsed is not None:
                quote = text[start - 1]
                return f"{quote}[REDACTED]{quote}", parsed[0]
    if value[-1:] in "\"'":
        quote = value[-1]
        return prefix + f"{quote}[REDACTED]{quote}", match.end()
    return prefix + '"[REDACTED]"', match.end()


def _parse_quoted(text: str, start: int, quote: str) -> tuple[int, str] | None:
    if start >= len(text) or text[start] != quote:
        return None
    i = start + 1
    while True:
        quote_at = text.find(quote, i)
        if quote_at == -1:
            return None
        segment = text[i:quote_at]
        if "\n" in segment or "\r" in segment:
            return None
        slashes = 0
        cursor = quote_at - 1
        while cursor >= start + 1 and text[cursor] == "\\":
            slashes += 1
            cursor -= 1
        if slashes % 2 == 1:
            i = quote_at + 1
            continue
        raw = text[start + 1 : quote_at]
        return quote_at + 1, _unescape_quoted(raw) if "\\" in raw else raw


def _unescape_quoted(raw: str) -> str:
    chars: list[str] = []
    i = 0
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            chars.append(raw[i + 1])
            i += 2
            continue
        chars.append(raw[i])
        i += 1
    return "".join(chars)


def _skip_ws(text: str, index: int) -> int:
    while index < len(text) and text[index] in " \t\r\n":
        index += 1
    return index


def _matching_closer(text: str, start: int, opener: str, closer: str) -> int | None:
    depth = 0
    i = start
    while i < len(text):
        char = text[i]
        if char in "\"'":
            parsed = _parse_quoted(text, i, char)
            if parsed is None:
                return None
            i = parsed[0]
            continue
        if char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _json_value_end(text: str, start: int) -> int | None:
    if start >= len(text):
        return None
    char = text[start]
    if char in "\"'":
        parsed = _parse_quoted(text, start, char)
        return None if parsed is None else parsed[0]
    if char == "{":
        return _matching_closer(text, start, "{", "}")
    if char == "[":
        return _matching_closer(text, start, "[", "]")
    i = start
    while i < len(text) and text[i] not in ",]} \t\r\n":
        i += 1
    return i if i > start else None


def _redact_json_spans(text: str, depth: int = 0) -> str:
    if "{" not in text and "[" not in text:
        return text
    if ":" not in text and not text.lstrip().startswith("["):
        return text
    spans: list[tuple[int, int, str]] = []
    i = 0
    n = len(text)
    stack: list[str] = []
    expect_key = False
    current_key: str | None = None
    array_strings: list[tuple[int, int, str]] = []

    def flush_pem_list() -> None:
        begin = None
        for index, (start, end, value) in enumerate(array_strings):
            if begin is None and _PEM_BEGIN.search(value):
                begin = index
            if begin is not None and _PEM_END.search(value):
                for item_start, item_end, _item in array_strings[begin : index + 1]:
                    spans.append((item_start, item_end, '"[REDACTED]"'))
                begin = None
        array_strings.clear()

    while i < n:
        char = text[i]
        if char in " \t\r\n":
            i += 1
            continue
        secret_value = (
            current_key is not None and not expect_key and stack and stack[-1] == "{"
        )
        if char in "{[" and secret_value and is_secret_key(current_key or ""):
            closer = "}" if char == "{" else "]"
            end = _matching_closer(text, i, char, closer)
            if end is None:
                end = n
            spans.append((i, end, '"[REDACTED]"'))
            i = end
            current_key = None
            continue
        if char == "{":
            if stack and stack[-1] == "[" and array_strings:
                flush_pem_list()
            stack.append("{")
            expect_key = True
            current_key = None
            i += 1
            continue
        if char == "[":
            stack.append("[")
            expect_key = False
            current_key = None
            array_strings = []
            i += 1
            continue
        if char == "}":
            if stack and stack[-1] == "{":
                stack.pop()
            expect_key = bool(stack) and stack[-1] == "{"
            current_key = None
            i += 1
            continue
        if char == "]":
            if stack and stack[-1] == "[":
                flush_pem_list()
                stack.pop()
            expect_key = bool(stack) and stack[-1] == "{"
            current_key = None
            i += 1
            continue
        if char == ":":
            expect_key = False
            i += 1
            continue
        if char == ",":
            expect_key = bool(stack) and stack[-1] == "{"
            if not expect_key:
                current_key = None
            i += 1
            continue
        if char in "\"'":
            parsed = _parse_quoted(text, i, char)
            if parsed is None:
                newline = text.find("\n", i + 1)
                i = n if newline < 0 else newline + 1
                continue
            end, value = parsed
            if expect_key:
                current_key = value
            else:
                if stack and stack[-1] == "[" and char == '"':
                    array_strings.append((i, end, value))
                secret_here = current_key is not None and is_secret_key(
                    current_key, value, check_value=True
                )
                if secret_here:
                    spans.append((i, end, f"{char}[REDACTED]{char}"))
                elif depth < _MAX_JSON_DEPTH and value[:1] in "{[":
                    nested = _redact_json_spans(value, depth + 1)
                    if nested != value:
                        encoded = json.dumps(nested, ensure_ascii=False)
                        spans.append((i, end, encoded))
            i = end
            continue
        value_end = _json_value_end(text, i)
        if value_end is None:
            i += 1
            continue
        raw = text[i:value_end]
        if secret_value and is_secret_key(current_key or "", raw, check_value=True):
            spans.append((i, value_end, '"[REDACTED]"'))
        i = value_end

    if not spans:
        return text
    spans.sort()
    parts: list[str] = []
    pos = 0
    for start, end, replacement in spans:
        if start < pos:
            continue
        parts.append(text[pos:start])
        parts.append(replacement)
        pos = end
    parts.append(text[pos:])
    return "".join(parts)


def _parse_bare_key(text: str, start: int) -> tuple[int, str] | None:
    if start >= len(text) or not (text[start].isalpha() or text[start] == "_"):
        return None
    if start > 0 and (text[start - 1].isalnum() or text[start - 1] in "._"):
        return None
    i = start + 1
    while i < len(text) and (text[i].isalnum() or text[i] in "_.-"):
        i += 1
    return i, text[start:i]


def _parse_assignment_value_unquoted(text: str, start: int) -> tuple[int, str] | None:
    i = start
    while i < len(text) and text[i] not in " \t\r\n,;}":
        i += 1
    if i == start:
        return None
    return i, text[start:i]


def _parse_assignment_value(text: str, start: int) -> tuple[int, str] | None:
    if start >= len(text):
        return None
    if text[start] in "\"'":
        parsed = _parse_quoted(text, start, text[start])
        if parsed is None:
            return None
        return parsed[0], text[start : parsed[0]]
    if text[start] == "{":
        closer = text.find("}", start + 1)
        newline = text.find("\n", start + 1)
        if closer != -1 and (newline == -1 or closer < newline):
            return closer + 1, text[start : closer + 1]
    i = start
    while i < len(text) and text[i] not in " \t\r\n,;}":
        i += 1
    if i == start:
        return None
    return i, text[start:i]


def _raw_assignment_value(value: str) -> str:
    raw_value = value[1:-1] if value[:1] in "\"'" and len(value) >= 2 else value
    if raw_value.startswith("{") and raw_value.endswith("}") and len(raw_value) >= 2:
        return raw_value[1:-1]
    return raw_value


def _format_redacted_assignment(key: str, key_quote: str, sep: str, value: str) -> str:
    if key_quote:
        if value[:1] in "\"'":
            quote_char = value[0]
            redacted_value = f"{quote_char}[REDACTED]{quote_char}"
        elif key_quote == '"':
            redacted_value = '"[REDACTED]"'
        else:
            redacted_value = "[REDACTED]"
        return f"{key_quote}{key}{key_quote}{sep}{redacted_value}"
    return "[REDACTED]"


def _apply_line_assignment(pattern: re.Pattern[str], text: str) -> str:
    parts: list[str] = []
    pos = 0
    while pos < len(text):
        match = pattern.search(text, pos)
        if match is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos : match.start()])
        key = match.group("key")
        key_quote = match.group("key_quote") or ""
        value = match.group("value")
        if is_secret_key(key, _raw_assignment_value(value), check_value=True):
            parts.append(
                _format_redacted_assignment(key, key_quote, match.group("sep"), value)
            )
            pos = match.end()
        else:
            parts.append(text[match.start() : match.start("value")])
            pos = match.start("value")
    return "".join(parts)


def _apply_new_assignments(text: str) -> str:
    parts: list[str] = []
    last = 0
    i = 0
    n = len(text)
    missing_brace_from = n
    while i < n:
        key_quote = ""
        key = ""
        key_end = i
        if text[i] in "\"'":
            parsed = _parse_quoted(text, i, text[i])
            if parsed is None:
                newline = text.find("\n", i + 1)
                i = n if newline < 0 else newline + 1
                continue
            key_end, key = parsed
            key_quote = text[i]
        else:
            parsed_key = _parse_bare_key(text, i)
            if parsed_key is None:
                i += 1
                continue
            key_end, key = parsed_key
        sep_start = key_end
        j = _skip_ws(text, key_end)
        if j >= n or text[j] not in ":=":
            i = key_end if key_end > i else i + 1
            continue
        j += 1
        j = _skip_ws(text, j)
        if not key_contains_secret_word(key):
            i = key_end if key_end > i else i + 1
            continue
        if j < n and text[j] == "{" and j >= missing_brace_from:
            parsed_value = _parse_assignment_value_unquoted(text, j)
        else:
            parsed_value = _parse_assignment_value(text, j)
            if (
                j < n
                and text[j] == "{"
                and (parsed_value is None or not parsed_value[1].endswith("}"))
            ):
                missing_brace_from = j
        if parsed_value is None:
            i = key_end if key_end > i else i + 1
            continue
        value_end, value = parsed_value
        raw_value = _raw_assignment_value(value)
        if is_secret_key(key, raw_value, check_value=True):
            parts.append(text[last:i])
            sep = text[sep_start:j]
            parts.append(_format_redacted_assignment(key, key_quote, sep, value))
            last = value_end
            i = value_end
            continue
        i = key_end if key_end > i else i + 1
    parts.append(text[last:])
    return "".join(parts)


def _redact_escaped_assignment(match: re.Match[str]) -> str:
    key = match.group("key")
    value = match.group("value")
    if not is_secret_key(key, value, check_value=True):
        return match.group(0)
    return f'\\"{key}\\": \\"[REDACTED]\\"'


def _apply_new_rules(text: str) -> str:
    for pattern in TOKEN_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    text = _apply_line_assignment(_AUTH_LINE, text)
    text = _apply_line_assignment(_COOKIE_LINE, text)
    text = _ESCAPED_ASSIGNMENT.sub(_redact_escaped_assignment, text)
    text = _apply_new_assignments(text)
    for pattern in VALUE_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def _keep_json_valid(before: str, after: str) -> str:
    """Redact string by string where a whole-text pass ate JSON structure."""
    if after == before or not _json_safe_document(before) or _json_safe_document(after):
        return after
    keys, values = _scan_json_key_and_value_spans(before)
    value_set = set(values)
    parts: list[str] = []
    pos = 0
    open_pem = False
    for start, end in sorted(keys + values):
        inner = before[start + 1 : end - 1]
        is_value = (start, end) in value_set
        parts.append(before[pos : start + 1])
        parts.append("[REDACTED]" if open_pem and is_value else _apply_new_rules(inner))
        parts.append('"')
        pos = end
        if is_value and _KEY_END.search(inner):
            open_pem = False
        if is_value and _KEY_BEGIN.search(inner):
            open_pem = True
    parts.append(before[pos:])
    rebuilt = "".join(parts)
    return rebuilt if _json_safe_document(rebuilt) else after


def _redact_assignments_in_json_strings(text: str) -> str:
    """Catch NAME=value inside a JSON string, such as docker inspect's Env list."""
    if not _json_safe_document(text):
        return text
    _keys, values = _scan_json_key_and_value_spans(text)
    parts: list[str] = []
    pos = 0
    for start, end in sorted(values):
        inner = text[start + 1 : end - 1]
        if ("=" in inner or ":" in inner) and key_contains_secret_word(inner):
            parts.append(text[pos : start + 1])
            parts.append(_apply_new_assignments(inner))
            pos = end - 1
    parts.append(text[pos:])
    redacted = "".join(parts)
    return redacted if _json_safe_document(redacted) else text


def _redact_pem_list(items: list[Any]) -> list[Any]:
    redacted = list(items)
    begin = None
    for index, item in enumerate(redacted):
        if isinstance(item, str) and _PEM_BEGIN.search(item):
            begin = index
        if begin is not None and isinstance(item, str) and _PEM_END.search(item):
            for cursor in range(begin, index + 1):
                redacted[cursor] = "[REDACTED]"
            begin = None
    return redacted


def _serialize_json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        return json.dumps(value, ensure_ascii=False, default=str)


def _redact_json(value: Any, literals=(), depth=0) -> Any:
    if isinstance(value, str):
        return redact_text(value, literals, depth)
    if isinstance(value, list):
        items = _redact_pem_list(value)
        return [_redact_json(item, literals, depth) for item in items]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if redact_text(str(key), literals, depth) != str(key):
                raise GuardError("Response contains sensitive object keys")
            if is_secret_key(key, item, check_value=True):
                result[key] = "[REDACTED]"
            else:
                result[key] = _redact_json(item, literals, depth)
        return result
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        for secret in literals:
            if secret == value or (isinstance(secret, str) and secret == str(value)):
                return "[REDACTED]"
    return value


def redact_text(text, literals=(), depth=0) -> str:
    if not isinstance(text, str):
        text = str(text)
    original = text
    text = _apply_literals(text, literals)
    text = _apply_main_pass(text)
    text = _apply_main_assignments(text)
    text = _redact_json_spans(text, depth)
    text = _keep_json_valid(text, _apply_new_rules(text))
    text = _redact_assignments_in_json_strings(text)
    if text == original:
        return original
    return text


def redact(value, literals=(), depth=0) -> Any:
    return _redact_json(value, literals, depth)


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
