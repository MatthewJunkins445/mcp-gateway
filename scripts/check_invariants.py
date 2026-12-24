"""Disable one security safeguard at a time and require named tests to fail.

Each invariant is applied to a fresh temporary copy of the repository. The
script first runs the unmodified unittest suite, then applies every removal in
parallel. A removal is caught only when every named test reports FAIL. Edit
failures, compile errors, timeouts, ERROR results, surviving tests, and empty
test lists all cause a non-zero exit.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_TIMEOUT_SECONDS = 60
BASELINE_TIMEOUT_SECONDS = 180
COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    ".venv",
    ".hypothesis",
    "__pycache__",
    "*.pyc",
    "*.egg-info",
    ".ruff_cache",
    ".gateway",
    "build",
    "dist",
)
STATUS_LINE = re.compile(
    r"^(?P<method>\S+) \((?P<id>[^)]+)\) \.\.\.(?: (?P<status>ok|FAIL|ERROR|skipped.*))?$"
)
SUBTEST_LINE = re.compile(
    r"^  (?P<method>\S+) \((?P<id>[^)]+)\) \([^)]*\) \.\.\. (?P<status>ok|FAIL|ERROR)$"
)
RESULT_HEADER = re.compile(
    r"^(?P<kind>FAIL|ERROR): (?P<method>\S+) \((?P<id>[^)]+)\)(?: \([^)]*\))?$"
)
RAN_LINE = re.compile(r"^Ran (?P<count>\d+) tests? in ", re.MULTILINE)
SUMMARY_LINE = re.compile(
    r"^(?:OK(?: \(.*\))?|FAILED \((?P<details>.*)\))$", re.MULTILINE
)
TERMINAL_STATUS = re.compile(r"^(?:ok|FAIL|ERROR|skipped.*)$")


@dataclass(frozen=True)
class Edit:
    path: str
    old: str
    new: str


@dataclass(frozen=True)
class Invariant:
    name: str
    summary: str
    edits: tuple[Edit, ...]
    tests: tuple[str, ...]
    required: bool = True


@dataclass
class Result:
    invariant: Invariant
    status: str
    detail: str
    caught_by: tuple[str, ...] = ()


def _digest_ignoring(field: str) -> Edit:
    kept = [name for name in ("command", "args", "cwd") if name != field]
    kept_literal = ", ".join(f'"{name}": value["{name}"]' for name in kept)
    return Edit(
        "mcp_gateway/security.py",
        "def digest(value):\n"
        '    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()\n',
        "def digest(value):\n"
        '    if isinstance(value, dict) and set(value) == {"command", "args", "cwd"}:\n'
        f"        value = {{{kept_literal}}}\n"
        '    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()\n',
    )


INVARIANTS: tuple[Invariant, ...] = (
    Invariant(
        "deny_list",
        "Deny overrides allow",
        (
            Edit(
                "mcp_gateway/security.py",
                '    return key in policy["allow"] and key not in policy["deny"]\n',
                '    return key in policy["allow"]\n',
            ),
        ),
        (
            "test_security.SecurityTests.test_deny_overrides_allow",
            "test_gateway.GatewayTests.test_direct_unknown_and_denied_calls",
        ),
    ),
    Invariant(
        "server_change",
        "Pins bind the server command, arguments, and working directory",
        (
            Edit(
                "mcp_gateway/security.py",
                '    if pin["server_digest"] != server_digest or digest(pin["definition"]) != digest(\n'
                "        definition\n"
                "    ):\n",
                '    if digest(pin["definition"]) != digest(definition):\n',
            ),
        ),
        ("test_security.SecurityTests.test_server_change_blocks",),
    ),
    Invariant(
        "server_command_pin",
        "A live server command change invalidates the pin",
        (_digest_ignoring("command"),),
        ("test_gateway.GatewayTests.test_live_command_change_blocks",),
        required=False,
    ),
    Invariant(
        "server_args_pin",
        "A live server args change invalidates the pin",
        (_digest_ignoring("args"),),
        ("test_gateway.GatewayTests.test_live_args_change_blocks",),
        required=False,
    ),
    Invariant(
        "server_cwd_pin",
        "A live server cwd change invalidates the pin",
        (_digest_ignoring("cwd"),),
        ("test_gateway.GatewayTests.test_live_cwd_change_blocks",),
        required=False,
    ),
    Invariant(
        "unpinned_tool",
        "A tool is unusable without an approved pin",
        (
            Edit(
                "mcp_gateway/security.py",
                "    pin = pins.get(key)\n"
                "    if not pin:\n"
                '        raise GuardError("Tool has no approved pin")\n',
                "    pin = pins.get(key)\n"
                "    if not pin:\n"
                '        pin = {"definition": definition, "server_digest": server_digest}\n',
            ),
        ),
        ("test_security.SecurityTests.test_no_automatic_first_use",),
    ),
    Invariant(
        "external_ref",
        "External $ref schema references fail closed",
        (
            Edit(
                "mcp_gateway/security.py",
                '                if key in {"$ref", "$dynamicRef", "$recursiveRef"} and (\n',
                '                if key in {"$dynamicRef", "$recursiveRef"} and (\n',
            ),
        ),
        ("test_security.SecurityTests.test_external_ref_blocks",),
    ),
    Invariant(
        "external_dynamic_ref",
        "External $dynamicRef schema references fail closed",
        (
            Edit(
                "mcp_gateway/security.py",
                '                if key in {"$ref", "$dynamicRef", "$recursiveRef"} and (\n',
                '                if key in {"$ref", "$recursiveRef"} and (\n',
            ),
        ),
        ("test_security.SecurityTests.test_external_dynamic_ref_blocks",),
    ),
    Invariant(
        "external_recursive_ref",
        "External $recursiveRef schema references fail closed",
        (
            Edit(
                "mcp_gateway/security.py",
                '                if key in {"$ref", "$dynamicRef", "$recursiveRef"} and (\n',
                '                if key in {"$ref", "$dynamicRef"} and (\n',
            ),
        ),
        ("test_security.SecurityTests.test_external_recursive_ref_blocks",),
    ),
    Invariant(
        "catalog_input_schema_refs",
        "catalog() rejects external references in inputSchema",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                validate_schema(tool.inputSchema)\n",
                "                _ = tool.inputSchema\n",
            ),
        ),
        ("test_gateway.GatewayTests.test_catalog_rejects_external_input_schema_ref",),
        required=False,
    ),
    Invariant(
        "catalog_output_schema_refs",
        "catalog() rejects external references in outputSchema",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                    validate_schema(tool.outputSchema)\n",
                "                    _ = tool.outputSchema\n",
            ),
        ),
        ("test_gateway.GatewayTests.test_catalog_rejects_external_output_schema_ref",),
        required=False,
    ),
    Invariant(
        "call_time_check",
        "Calls refresh the catalog and re-check the pin",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                definitions = await catalog(session)\n"
                "                definition = definitions[name]\n"
                "                self.check(alias, name, definition)\n",
                "                definitions = await catalog(session)\n"
                "                definition = definitions[name]\n",
            ),
        ),
        ("test_gateway.GatewayTests.test_mutation_between_list_and_call",),
    ),
    Invariant(
        "argument_validation",
        "Arguments are validated against the pinned schema",
        (
            Edit(
                "mcp_gateway/gateway.py",
                '                Draft202012Validator(definition["inputSchema"]).validate(arguments)\n',
                "                _ = arguments\n",
            ),
        ),
        ("test_gateway.GatewayTests.test_invalid_arguments_do_not_leak",),
    ),
    Invariant(
        "text_redaction",
        "Text responses redact secrets, tokens, and email addresses",
        (
            Edit(
                "mcp_gateway/security.py",
                "    if text == original:\n        return original\n    return text\n",
                "    return original\n",
            ),
        ),
        (
            "test_security.SecurityTests.test_secret_patterns_and_literals",
            "test_gateway.GatewayTests.test_list_and_redacted_call",
        ),
    ),
    Invariant(
        "structured_redaction",
        "Structured JSON is redacted recursively, including sensitive field names",
        (
            Edit(
                "mcp_gateway/security.py",
                "    return _redact_json(value, literals, depth)\n",
                "    return value\n",
            ),
        ),
        (
            "test_security.SecurityTests.test_redaction_nested_values_and_preserved_numbers",
            "test_gateway.GatewayTests.test_metadata_removed_and_structured_secrets_redacted",
        ),
    ),
    Invariant(
        "definition_size_limit",
        "Serialized tool definitions are limited to 256 KB",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                if len(canonical(definition).encode()) > MAX_DEFINITION_BYTES:\n"
                '                    raise GuardError("Tool definition exceeds the size limit")\n',
                "                if False:\n"
                '                    raise GuardError("Tool definition exceeds the size limit")\n',
            ),
        ),
        ("test_gateway.GatewayTests.test_oversized_tool_definition_rejected",),
    ),
    Invariant(
        "argument_size_limit",
        "Arguments are limited to 1 MB",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                if len(canonical(arguments).encode()) > MAX_RESULT_BYTES:\n"
                '                    raise GuardError("Arguments exceed the size limit")\n',
                "                if False:\n"
                '                    raise GuardError("Arguments exceed the size limit")\n',
            ),
        ),
        (
            "test_gateway.GatewayTests.test_oversized_arguments_blocked_without_forwarding",
        ),
    ),
    Invariant(
        "response_size_limit",
        "Results are limited to 1 MB",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                if len(result.model_dump_json().encode()) > MAX_RESULT_BYTES:\n"
                '                    raise GuardError("Response exceeds the size limit")\n',
                "                if False:\n"
                '                    raise GuardError("Response exceeds the size limit")\n',
            ),
        ),
        ("test_gateway.GatewayTests.test_oversized_upstream_response_blocked",),
    ),
    Invariant(
        "tool_count_limit",
        "Catalogs are limited to 1,000 tools",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                if len(found) > MAX_TOOLS:\n"
                '                    raise GuardError("Tool catalog exceeds the size limit")\n',
                "                if False:\n"
                '                    raise GuardError("Tool catalog exceeds the size limit")\n',
            ),
        ),
        ("test_gateway.GatewayTests.test_catalog_rejects_too_many_tools",),
    ),
    Invariant(
        "pagination_limit",
        "Catalog pagination is limited to 1,000 transitions",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "            if cursor in cursors or len(cursors) >= MAX_TOOLS:\n"
                '                raise GuardError("Invalid catalog pagination")\n',
                "            if cursor in cursors:\n"
                '                raise GuardError("Invalid catalog pagination")\n',
            ),
        ),
        ("test_gateway.GatewayTests.test_catalog_rejects_excessive_pagination",),
    ),
    Invariant(
        "call_timeout",
        "Tool execution is bounded by the catalog/call timeout",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                async with asyncio.timeout(TIMEOUT):\n"
                "                    result = await session.call_tool(name, arguments)\n",
                "                result = await session.call_tool(name, arguments)\n",
            ),
        ),
        ("test_gateway.GatewayTests.test_slow_upstream_call_times_out",),
    ),
    Invariant(
        "absolute_command",
        "Server executable paths must be absolute",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "        if (\n"
                '            not isinstance(spec["command"], str)\n'
                '            or not Path(spec["command"]).is_absolute()\n'
                "        ):\n"
                '            raise GuardError("Server command must be an absolute executable path")\n',
                '        if not isinstance(spec["command"], str):\n'
                '            raise GuardError("Server command must be an absolute executable path")\n',
            ),
        ),
        ("test_gateway.ConfigTests.test_relative_command_and_cwd_rejected",),
    ),
    Invariant(
        "missing_secret_env",
        "Configured secret_env values must be present and non-empty at startup",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "    if any(not os.environ.get(name) for name in names):\n"
                '        raise GuardError("A configured secret environment variable is missing or empty")\n',
                "    if False:\n"
                '        raise GuardError("A configured secret environment variable is missing or empty")\n',
            ),
        ),
        ("test_gateway.ConfigTests.test_missing_or_empty_secret_env_rejected",),
    ),
    Invariant(
        "stale_approval",
        "Approval is bound to the reviewed candidate digest",
        (
            Edit(
                "mcp_gateway/cli.py",
                "                if digest(candidate) != args.digest:\n"
                '                    raise GuardError("Candidate changed; review its diff again")\n',
                "                if False:\n"
                '                    raise GuardError("Candidate changed; review its diff again")\n',
            ),
        ),
        (
            "test_cli.ApprovalErrorTests.test_digest_mismatch_explains_recovery_without_exposing_candidate",
        ),
    ),
    Invariant(
        "approval_server_args",
        "Approval binds the candidate pin to the current server configuration",
        (
            Edit(
                "mcp_gateway/cli.py",
                '                if pin["definition"]["name"] != name or pin["server_digest"] != digest(\n'
                '                    config["servers"][alias]\n'
                "                ):\n",
                '                if pin["definition"]["name"] != name:\n',
            ),
        ),
        ("test_cli.ApprovalBindingTests.test_approve_rejects_changed_server_args",),
        required=False,
    ),
    Invariant(
        "approval_tool_name",
        "Approval binds the candidate pin to the requested tool name",
        (
            Edit(
                "mcp_gateway/cli.py",
                '                if pin["definition"]["name"] != name or pin["server_digest"] != digest(\n'
                '                    config["servers"][alias]\n'
                "                ):\n",
                '                if pin["server_digest"] != digest(\n'
                '                    config["servers"][alias]\n'
                "                ):\n",
            ),
        ),
        ("test_cli.ApprovalBindingTests.test_approve_rejects_mismatched_tool_name",),
        required=False,
    ),
    Invariant(
        "audit_failure_latch",
        "Audit write failure stops further successful forwarding",
        (
            Edit(
                "mcp_gateway/state.py",
                "        if self.failed:\n"
                '            raise GuardError("Audit unavailable")\n',
                "        if False:\n"
                '            raise GuardError("Audit unavailable")\n',
            ),
        ),
        (
            "test_gateway.GatewayTests.test_audit_failure_prevents_upstream_execution",
            "test_security.StateTests.test_failed_audit_remains_unavailable",
        ),
    ),
    Invariant(
        "audit_hash",
        "Audit verification checks each record hash",
        (
            Edit(
                "mcp_gateway/state.py",
                '                        record["sequence"] != sequence + 1\n'
                '                        or record["previous"] != head\n'
                "                        or digest(record) != actual\n",
                '                        record["sequence"] != sequence + 1\n'
                '                        or record["previous"] != head\n',
            ),
        ),
        ("test_security.StateTests.test_audit_edit_detected",),
    ),
    Invariant(
        "audit_sequence",
        "Audit verification checks each record sequence even if the hash is recomputed",
        (
            Edit(
                "mcp_gateway/state.py",
                '                        record["sequence"] != sequence + 1\n'
                '                        or record["previous"] != head\n'
                "                        or digest(record) != actual\n",
                '                        record["previous"] != head\n'
                "                        or digest(record) != actual\n",
            ),
        ),
        (
            "test_security.StateTests.test_forged_audit_sequence_with_valid_hash_detected",
        ),
        required=False,
    ),
    Invariant(
        "audit_previous",
        "Audit verification checks each previous hash even if the record hash is recomputed",
        (
            Edit(
                "mcp_gateway/state.py",
                '                        record["sequence"] != sequence + 1\n'
                '                        or record["previous"] != head\n'
                "                        or digest(record) != actual\n",
                '                        record["sequence"] != sequence + 1\n'
                "                        or digest(record) != actual\n",
            ),
        ),
        (
            "test_security.StateTests.test_forged_audit_previous_with_valid_hash_detected",
        ),
        required=False,
    ),
    Invariant(
        "default_deny",
        "A tool is usable only with an explicit allow entry",
        (
            Edit(
                "mcp_gateway/security.py",
                '    return key in policy["allow"] and key not in policy["deny"]\n',
                '    return key not in policy["deny"]\n',
            ),
        ),
        ("test_security.SecurityTests.test_default_deny",),
        required=False,
    ),
    Invariant(
        "definition_pin",
        "Pins cover the complete tool definition",
        (
            Edit(
                "mcp_gateway/security.py",
                '    if pin["server_digest"] != server_digest or digest(pin["definition"]) != digest(\n'
                "        definition\n"
                "    ):\n",
                '    if pin["server_digest"] != server_digest:\n',
            ),
        ),
        ("test_security.SecurityTests.test_all_metadata_changes_block",),
        required=False,
    ),
    Invariant(
        "canonical_bool_number",
        "Canonical hashes keep booleans distinct from numbers",
        (
            Edit(
                "mcp_gateway/security.py",
                '    if pin["server_digest"] != server_digest or digest(pin["definition"]) != digest(\n'
                "        definition\n"
                "    ):\n",
                '    if pin["server_digest"] != server_digest or pin["definition"] != definition:\n',
            ),
        ),
        ("test_security.SecurityTests.test_boolean_number_change_is_not_equal",),
        required=False,
    ),
    Invariant(
        "duplicate_json_keys",
        "Duplicate JSON keys fail closed",
        (
            Edit(
                "mcp_gateway/state.py",
                "        if key in result:\n"
                '            raise GuardError("Duplicate JSON key")\n',
                "        if False:\n"
                '            raise GuardError("Duplicate JSON key")\n',
            ),
        ),
        ("test_security.StateTests.test_duplicate_keys_and_nan_rejected",),
        required=False,
    ),
    Invariant(
        "duplicate_tool_names",
        "Duplicate tool names fail closed",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                if not NAME.fullmatch(tool.name) or tool.name in found:\n"
                '                    raise GuardError("Invalid or duplicate tool name")\n',
                "                if not NAME.fullmatch(tool.name):\n"
                '                    raise GuardError("Invalid or duplicate tool name")\n',
            ),
        ),
        ("test_gateway.GatewayTests.test_duplicate_tool_names_rejected",),
        required=False,
    ),
    Invariant(
        "absolute_cwd",
        "Server working directories must be absolute",
        (
            Edit(
                "mcp_gateway/gateway.py",
                '        if not isinstance(spec["cwd"], str) or not Path(spec["cwd"]).is_absolute():\n'
                '            raise GuardError("Server cwd must be absolute")\n',
                '        if not isinstance(spec["cwd"], str):\n'
                '            raise GuardError("Server cwd must be absolute")\n',
            ),
        ),
        ("test_gateway.ConfigTests.test_relative_command_and_cwd_rejected",),
        required=False,
    ),
    Invariant(
        "catalog_timeout",
        "Catalog collection is bounded by the timeout",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "    async with asyncio.timeout(TIMEOUT):\n        while True:\n",
                "    if True:\n        while True:\n",
            ),
        ),
        ("test_gateway.GatewayTests.test_slow_upstream_list_tools_times_out",),
        required=False,
    ),
    Invariant(
        "repeating_cursor",
        "Repeated catalog pagination cursors fail closed",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "            if cursor in cursors or len(cursors) >= MAX_TOOLS:\n"
                '                raise GuardError("Invalid catalog pagination")\n',
                "            if len(cursors) >= MAX_TOOLS:\n"
                '                raise GuardError("Invalid catalog pagination")\n',
            ),
        ),
        ("test_gateway.GatewayTests.test_repeating_cursor_rejected",),
        required=False,
    ),
    Invariant(
        "metadata_removed",
        "Upstream result metadata is removed",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                sanitized = types.CallToolResult(\n"
                "                    content=content,\n"
                "                    structuredContent=structured,\n"
                "                    isError=result.isError,\n"
                "                )\n",
                "                sanitized = types.CallToolResult(\n"
                "                    content=content,\n"
                "                    structuredContent=structured,\n"
                "                    isError=result.isError,\n"
                "                    meta=result.meta,\n"
                "                )\n",
            ),
        ),
        (
            "test_gateway.GatewayTests.test_metadata_removed_and_structured_secrets_redacted",
        ),
        required=False,
    ),
    Invariant(
        "sensitive_object_keys",
        "Sensitive object keys withhold the response",
        (
            Edit(
                "mcp_gateway/security.py",
                "            if redact_text(str(key), literals, depth) != str(key):\n"
                '                raise GuardError("Response contains sensitive object keys")\n',
                "            if False:\n"
                '                raise GuardError("Response contains sensitive object keys")\n',
            ),
        ),
        ("test_security.SecurityTests.test_sensitive_dictionary_key_blocks",),
        required=False,
    ),
    Invariant(
        "output_schema_after_redaction",
        "If redaction would violate a declared output schema, withhold the response",
        (
            Edit(
                "mcp_gateway/gateway.py",
                '                if definition.get("outputSchema") is not None and not result.isError:\n'
                '                    Draft202012Validator(definition["outputSchema"]).validate(\n'
                "                        structured\n"
                "                    )\n",
                "                if False:\n"
                '                    Draft202012Validator(definition["outputSchema"]).validate(\n'
                "                        structured\n"
                "                    )\n",
            ),
        ),
        ("test_gateway.GatewayTests.test_redaction_schema_conflict_blocks",),
        required=False,
    ),
    Invariant(
        "audit_expected_head",
        "Audit verification can require an externally saved checkpoint",
        (
            Edit(
                "mcp_gateway/state.py",
                "        if expected_head is not None and expected_head != head:\n"
                '            raise GuardError("Audit head differs from the externally saved checkpoint")\n',
                "        if False:\n"
                '            raise GuardError("Audit head differs from the externally saved checkpoint")\n',
            ),
        ),
        ("test_security.StateTests.test_tail_deletion_needs_external_checkpoint",),
        required=False,
    ),
    Invariant(
        "exclusive_state_lock",
        "Only one process may use a state directory at a time",
        (
            Edit(
                "mcp_gateway/state.py",
                "                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)\n",
                "                pass\n",
            ),
            Edit(
                "mcp_gateway/state.py",
                "                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)\n",
                "                pass\n",
            ),
            Edit(
                "mcp_gateway/state.py",
                "                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)\n",
                "                pass\n",
            ),
        ),
        ("test_security.StateTests.test_exclusive_state",),
        required=False,
    ),
    Invariant(
        "listing_hides_unapproved",
        "Listing hides unapproved, denied, or changed tools",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "                    try:\n"
                "                        self.check(alias, name, definition)\n"
                "                    except GuardError:\n"
                '                        self.audit.append("tool_hidden", tool=f"{alias}/{name}")\n'
                "                        continue\n",
                "                    try:\n"
                "                        pass\n"
                "                    except GuardError:\n"
                '                        self.audit.append("tool_hidden", tool=f"{alias}/{name}")\n'
                "                        continue\n",
            ),
        ),
        ("test_gateway.GatewayTests.test_mutation_between_list_and_call",),
        required=False,
    ),
    Invariant(
        "secret_env_literals",
        "Configured secret_env values are loaded as redaction literals",
        (
            Edit(
                "mcp_gateway/gateway.py",
                '        self.literals = tuple(os.environ[name] for name in config.get("secret_env", []))\n',
                "        self.literals = ()\n",
            ),
        ),
        (
            "test_gateway.GatewayTests.test_secret_env_opaque_literal_redacted_in_text",
            "test_gateway.GatewayTests.test_secret_env_opaque_literal_redacted_in_structured",
        ),
        required=False,
    ),
    Invariant(
        "sdk_validate_input",
        "serve() disables SDK input validation so secret arguments stay inside the gateway",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "        @server.call_tool(validate_input=False)\n",
                "        @server.call_tool(validate_input=True)\n",
            ),
        ),
        ("test_gateway.ConfigTests.test_serve_disables_sdk_input_validation",),
        required=False,
    ),
    Invariant(
        "lock_schema_validation",
        "load_pins rejects pins whose schemas contain external references",
        (
            Edit(
                "mcp_gateway/gateway.py",
                "        validate_schema(tool.inputSchema)\n"
                "        if tool.outputSchema is not None:\n"
                "            validate_schema(tool.outputSchema)\n",
                "        if False:\n"
                "            validate_schema(tool.inputSchema)\n"
                "        if False and tool.outputSchema is not None:\n"
                "            validate_schema(tool.outputSchema)\n",
            ),
        ),
        ("test_gateway.ConfigTests.test_load_pins_rejects_external_schema_refs",),
        required=False,
    ),
)

# These AGENTS.md boundaries currently have no test that fails when the
# safeguard is removed. They are reported on every run and listed in AGENTS.md.
DOCUMENTED_GAPS: tuple[tuple[str, str], ...] = (
    (
        "binary_content",
        (
            "tests/test_gateway.py::GatewayTests.test_nontext_content_blocks asserts only "
            "isError; disabling the explicit binary/resource rejection still fail-closes later"
        ),
    ),
    (
        "alias_double_underscore",
        "No test rejects a server alias containing '__'",
    ),
    (
        "diff_ascii_escape",
        "No test asserts that diff output escapes control or non-ASCII characters",
    ),
    (
        "stderr_discarded",
        "No test asserts that upstream stderr is discarded",
    ),
    (
        "secret_env_not_forwarded",
        "No test asserts that secret_env values are withheld from upstream processes",
    ),
    (
        "no_wildcards",
        "No test passes a wildcard policy entry such as demo/*",
    ),
    (
        "no_shell",
        "No test asserts that server commands run without a shell",
    ),
    (
        "approval_not_mcp_tool",
        "No test asserts that approve/revoke/discover are absent from the MCP tool list",
    ),
    (
        "unsupported_capabilities",
        (
            "No test asserts that prompts, resources, sampling, elicitation, or upstream "
            "initialization instructions are not proxied"
        ),
    ),
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--required-only",
        action="store_true",
        help="Check only the required size, policy, redaction, timeout, and audit invariants",
    )
    parser.add_argument(
        "--invariant",
        action="append",
        default=[],
        help="Run only the named invariant; may be repeated",
    )
    return parser.parse_args(argv)


def selected_invariants(args: argparse.Namespace) -> tuple[Invariant, ...]:
    chosen = INVARIANTS
    if args.required_only:
        chosen = tuple(item for item in chosen if item.required)
    if args.invariant:
        wanted = set(args.invariant)
        chosen = tuple(item for item in chosen if item.name in wanted)
        missing = wanted - {item.name for item in chosen}
        if missing:
            names = ", ".join(sorted(missing))
            raise SystemExit(f"Unknown invariant(s): {names}")
    return chosen


def copy_repo(destination: Path) -> None:
    shutil.copytree(ROOT, destination, ignore=COPY_IGNORE, dirs_exist_ok=False)


def apply_edits(workdir: Path, edits: tuple[Edit, ...]) -> None:
    if not edits:
        raise RuntimeError("Mutation has no edits")
    touched: set[Path] = set()
    for edit in edits:
        path = workdir / edit.path
        original = path.read_text(encoding="utf-8")
        count = original.count(edit.old)
        if count != 1:
            raise RuntimeError(
                f"{edit.path}: expected exactly one match for mutation target, found {count}"
            )
        if edit.old == edit.new:
            raise RuntimeError(f"{edit.path}: mutation is a no-op")
        updated = original.replace(edit.old, edit.new, 1)
        if updated == original:
            raise RuntimeError(f"{edit.path}: replacement left the file unchanged")
        path.write_text(updated, encoding="utf-8")
        written = path.read_text(encoding="utf-8")
        if written == original:
            raise RuntimeError(f"{edit.path}: file content did not change")
        if edit.new not in written:
            raise RuntimeError(f"{edit.path}: replacement text is missing after write")
        if edit.old in written:
            raise RuntimeError(f"{edit.path}: original safeguard text is still present")
        touched.add(path)
    for path in sorted(touched):
        source = path.read_text(encoding="utf-8")
        compile(source, str(path), "exec")
        py_compile.compile(str(path), doraise=True)


def _test_env(workdir: Path, tmpdir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join((str(workdir), str(workdir / "tests")))
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    env["TMPDIR"] = str(tmpdir)
    env["TEMP"] = str(tmpdir)
    env["TMP"] = str(tmpdir)
    return env


def run_unittests(
    workdir: Path,
    tmpdir: Path,
    tests: tuple[str, ...] | None,
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "unittest"]
    if tests is None:
        command.extend(["discover", "-s", "tests", "-v"])
    else:
        command.extend([*tests, "-v"])
    return subprocess.run(
        command,
        cwd=workdir,
        env=_test_env(workdir, tmpdir),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _timeout_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def parse_statuses(output: str) -> dict[str, str]:
    found: dict[str, str] = {}
    lines = output.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        status_match = STATUS_LINE.match(line)
        if status_match:
            test_id = status_match.group("id")
            status = status_match.group("status")
            if status is None and index + 1 < len(lines):
                nxt = lines[index + 1]
                if TERMINAL_STATUS.match(nxt):
                    status = nxt
                    index += 1
            if status is not None:
                found[test_id] = status.split()[0]
            else:
                found.setdefault(test_id, "STARTED")
            index += 1
            continue
        sub_match = SUBTEST_LINE.match(line)
        if sub_match:
            test_id = sub_match.group("id")
            status = sub_match.group("status")
            previous = found.get(test_id)
            if previous != "ERROR":
                if status == "ERROR" or previous in {None, "STARTED", "ok"}:
                    found[test_id] = status
                elif status == "FAIL":
                    found[test_id] = "FAIL"
            index += 1
            continue
        header = RESULT_HEADER.match(line)
        if header:
            test_id = header.group("id")
            kind = header.group("kind")
            if kind == "ERROR" or found.get(test_id) != "ERROR":
                found[test_id] = kind
            index += 1
            continue
        index += 1
    return found


def named_tests_caught(invariant: Invariant, output: str) -> tuple[bool, str]:
    if not invariant.tests:
        return False, "invariant has an empty tests tuple"
    statuses = parse_statuses(output)
    missing = [name for name in invariant.tests if name not in statuses]
    if missing:
        return False, "named tests did not run: " + ", ".join(missing)
    not_failed = [
        f"{name}={statuses[name]}"
        for name in invariant.tests
        if statuses[name] != "FAIL"
    ]
    if not_failed:
        return False, "named tests did not all FAIL: " + ", ".join(not_failed)
    ran = RAN_LINE.search(output)
    if ran is None or int(ran.group("count")) != len(invariant.tests):
        observed = ran.group("count") if ran is not None else "none"
        return False, (
            f"expected {len(invariant.tests)} named tests to run, observed {observed}"
        )
    if any(statuses[name] == "ERROR" for name in invariant.tests):
        return False, "unittest reported ERROR"
    if any(statuses[name] == "ok" for name in invariant.tests):
        return False, "unittest reported a passing named test"
    if re.search(r"^ERROR:", output, re.MULTILINE):
        return False, "unittest reported ERROR"
    summary = None
    for match in SUMMARY_LINE.finditer(output):
        summary = match
    if summary is None or summary.group(0).startswith("OK"):
        return False, "unittest summary was not a failure"
    details = summary.group("details") or ""
    if "errors=" in details:
        return False, f"unittest reported errors: {details}"
    if "failures=" not in details:
        return False, f"unittest summary did not report failures: {details}"
    return True, "every named test failed"


def check_invariant(invariant: Invariant) -> Result:
    with tempfile.TemporaryDirectory(prefix=f"invariant-{invariant.name}-") as raw:
        workdir = Path(raw) / "repo"
        tmpdir = Path(raw) / "tmp"
        tmpdir.mkdir()
        copy_repo(workdir)
        if not invariant.tests:
            return Result(invariant, "NOT_CAUGHT", "invariant has an empty tests tuple")
        try:
            apply_edits(workdir, invariant.edits)
        except Exception as error:  # noqa: BLE001  # Report mutation setup failures as table rows.
            return Result(invariant, "NOT_CAUGHT", str(error))
        try:
            completed = run_unittests(
                workdir, tmpdir, invariant.tests, TEST_TIMEOUT_SECONDS
            )
        except subprocess.TimeoutExpired:
            return Result(
                invariant,
                "NOT_CAUGHT",
                f"named tests timed out after {TEST_TIMEOUT_SECONDS}s",
            )
        output = f"{completed.stdout}\n{completed.stderr}"
        caught, detail = named_tests_caught(invariant, output)
        if not caught:
            snippet = output[-1500:].strip()
            return Result(
                invariant,
                "NOT_CAUGHT",
                detail if not snippet else f"{detail}; {snippet}",
            )
        return Result(invariant, "CAUGHT", detail, invariant.tests)


def baseline_passes() -> Result | None:
    with tempfile.TemporaryDirectory(prefix="invariant-baseline-") as raw:
        workdir = Path(raw) / "repo"
        tmpdir = Path(raw) / "tmp"
        tmpdir.mkdir()
        copy_repo(workdir)
        try:
            completed = run_unittests(workdir, tmpdir, None, BASELINE_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as error:
            output = _timeout_text(error.stdout) + _timeout_text(error.stderr)
            return Result(
                Invariant("baseline", "Unmutated suite must pass", (), ()),
                "BASELINE_FAILED",
                "unmutated suite timed out\n" + output[-4000:],
            )
        if completed.returncode == 0:
            return None
        output = f"{completed.stdout}\n{completed.stderr}"
        return Result(
            Invariant("baseline", "Unmutated suite must pass", (), ()),
            "BASELINE_FAILED",
            output[-4000:],
        )


def format_table(results: list[Result]) -> str:
    headers = ("INVARIANT", "REQUIRED", "STATUS", "CAUGHT BY / DETAIL")
    rows: list[tuple[str, str, str, str]] = [headers]
    for result in results:
        required = "yes" if result.invariant.required else "extra"
        if result.caught_by:
            detail = ", ".join(result.caught_by)
        else:
            detail = result.detail
        rows.append((result.invariant.name, required, result.status, detail))
    widths = [max(len(row[index]) for row in rows) for index in range(3)]
    lines = []
    for row in rows:
        lines.append(
            f"{row[0]:<{widths[0]}}  {row[1]:<{widths[1]}}  {row[2]:<{widths[2]}}  {row[3]}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    started = time.perf_counter()
    args = parse_args(argv)
    invariants = selected_invariants(args)
    print("Running unmutated baseline suite...", flush=True)
    baseline = baseline_passes()
    if baseline is not None:
        print(format_table([baseline]))
        print(baseline.detail)
        return 1

    print(
        f"Running {len(invariants)} removals in parallel...",
        flush=True,
    )
    results_by_name: dict[str, Result] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count()) as pool:
        futures = {
            pool.submit(check_invariant, invariant): invariant
            for invariant in invariants
        }
        for future in concurrent.futures.as_completed(futures):
            invariant = futures[future]
            try:
                result = future.result()
            except Exception as error:  # noqa: BLE001  # Worker crashes are not catches.
                result = Result(invariant, "NOT_CAUGHT", str(error))
            results_by_name[invariant.name] = result
            print(f"Checked {invariant.name}: {result.status}", flush=True)

    results = [results_by_name[invariant.name] for invariant in invariants]
    print()
    print(format_table(results))
    failed = [result for result in results if result.status != "CAUGHT"]
    caught = len(results) - len(failed)
    elapsed = time.perf_counter() - started
    print()
    print(f"{caught}/{len(results)} safeguard removals were caught by the test suite.")
    print(f"Wall-clock seconds: {elapsed:.3f}")
    print()
    print("Documented gaps (safeguard removal is not currently caught by tests):")
    for name, detail in DOCUMENTED_GAPS:
        print(f"- {name}: {detail}")
    if failed:
        print("Mutation check failed:")
        for result in failed:
            print(f"- {result.invariant.name}: {result.status}: {result.detail}")
        return 1
    print("Every covered invariant mutation was applied and caught.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
