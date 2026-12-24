"""Disable one security safeguard at a time and require the test suite to fail.

Each invariant is applied to a fresh temporary copy of the repository. The
script exits non-zero if a mutation cannot be applied, if the target file is
unchanged, or if the unittest suite still passes after the safeguard is removed.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_TIMEOUT_SECONDS = 45
COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    ".venv",
    "__pycache__",
    "*.pyc",
    "*.egg-info",
    ".ruff_cache",
    ".gateway",
    "build",
    "dist",
)
FAIL_LINE = re.compile(r"^(?:FAIL|ERROR): (\S+) \(([^)]+)\)", re.MULTILINE)
STATUS_LINE = re.compile(r"^(test_\S+) \(([^)]+)\) \.\.\. (?:FAIL|ERROR)", re.MULTILINE)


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
    required: bool = True


@dataclass
class Result:
    invariant: Invariant
    status: str
    detail: str
    caught_by: tuple[str, ...] = ()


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
    ),
    Invariant(
        "external_refs",
        "External schema references fail closed",
        (
            Edit(
                "mcp_gateway/security.py",
                '                if key in {"$ref", "$dynamicRef", "$recursiveRef"} and (\n'
                '                    not isinstance(item, str) or not item.startswith("#")\n'
                "                ):\n"
                '                    raise GuardError("External schema references are unsupported")\n',
                "                if False:\n"
                '                    raise GuardError("External schema references are unsupported")\n',
            ),
        ),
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
    ),
    Invariant(
        "text_redaction",
        "Text responses redact secrets, tokens, and email addresses",
        (
            Edit(
                "mcp_gateway/security.py",
                "def redact_text(text, literals=()) -> str:\n"
                "    for secret in sorted(literals, key=len, reverse=True):\n"
                '        text = text.replace(secret, "[REDACTED]")\n'
                "    for pattern in PATTERNS:\n"
                '        text = pattern.sub("[REDACTED]", text)\n'
                "    return text\n",
                "def redact_text(text, literals=()) -> str:\n    return text\n",
            ),
        ),
    ),
    Invariant(
        "structured_redaction",
        "Structured JSON is redacted recursively, including sensitive field names",
        (
            Edit(
                "mcp_gateway/security.py",
                "def redact(value, literals=()) -> Any:\n"
                "    if isinstance(value, str):\n"
                "        return redact_text(value, literals)\n"
                "    if isinstance(value, list):\n"
                "        return [redact(item, literals) for item in value]\n"
                "    if isinstance(value, dict):\n"
                "        result = {}\n"
                "        for key, item in value.items():\n"
                "            if redact_text(key, literals) != key:\n"
                '                raise GuardError("Response contains sensitive object keys")\n'
                "            result[key] = (\n"
                '                "[REDACTED]" if SECRET_KEY.search(key) else redact(item, literals)\n'
                "            )\n"
                "        return result\n"
                "    return value\n",
                "def redact(value, literals=()) -> Any:\n    return value\n",
            ),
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
        required=False,
    ),
    Invariant(
        "sensitive_object_keys",
        "Sensitive object keys withhold the response",
        (
            Edit(
                "mcp_gateway/security.py",
                "            if redact_text(key, literals) != key:\n"
                '                raise GuardError("Response contains sensitive object keys")\n',
                "            if False:\n"
                '                raise GuardError("Response contains sensitive object keys")\n',
            ),
        ),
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
                "                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)\n",
                "                pass\n",
            ),
        ),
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
    (
        "secret_env_literals",
        "No test asserts that configured secret_env values are loaded as redaction literals",
    ),
    (
        "sdk_validate_input",
        "No test asserts that serve() disables SDK input validation so secret arguments stay inside the gateway",
    ),
    (
        "approval_server_binding",
        "No test asserts that approval binds the candidate pin to the current tool name and server digest",
    ),
    (
        "lock_schema_validation",
        "No test asserts that load_pins rejects pins whose schemas contain external references",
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


def run_unittests(workdir: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(workdir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        timeout=TEST_TIMEOUT_SECONDS,
        check=False,
    )


def _timeout_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def last_started_test(output: str) -> str | None:
    started = re.findall(r"^(test_\S+) \(([^)]+)\) \.\.\.", output, re.MULTILINE)
    if not started:
        return None
    return started[-1][1]


def catching_tests(output: str) -> tuple[str, ...]:
    found: list[str] = []
    seen: set[str] = set()
    for match in FAIL_LINE.finditer(output):
        label = match.group(2)
        if label not in seen:
            seen.add(label)
            found.append(label)
    if not found:
        for match in STATUS_LINE.finditer(output):
            label = match.group(2)
            if label not in seen:
                seen.add(label)
                found.append(label)
    return tuple(found)


def check_invariant(invariant: Invariant) -> Result:
    with tempfile.TemporaryDirectory(prefix=f"invariant-{invariant.name}-") as raw:
        workdir = Path(raw) / "repo"
        copy_repo(workdir)
        try:
            apply_edits(workdir, invariant.edits)
        except Exception as error:  # noqa: BLE001  # Report mutation setup failures as table rows.
            return Result(invariant, "APPLY_FAILED", str(error))
        try:
            completed = run_unittests(workdir)
        except subprocess.TimeoutExpired as error:
            partial = _timeout_text(error.stdout) + _timeout_text(error.stderr)
            caught = catching_tests(partial)
            last = last_started_test(partial)
            detail = "unittest suite timed out after the safeguard was removed" + (
                f"; last started {last}" if last else ""
            )
            return Result(
                invariant,
                "CAUGHT",
                detail,
                caught or ((last,) if last else ("timeout",)),
            )
        output = f"{completed.stdout}\n{completed.stderr}"
        if completed.returncode == 0:
            return Result(
                invariant,
                "SURVIVED",
                "unittest suite still passed after the safeguard was removed",
            )
        caught = catching_tests(output)
        if not caught:
            return Result(
                invariant,
                "CAUGHT",
                f"unittest exited {completed.returncode} without a parsed test name",
            )
        return Result(invariant, "CAUGHT", "removed safeguard was detected", caught)


def baseline_passes() -> Result | None:
    with tempfile.TemporaryDirectory(prefix="invariant-baseline-") as raw:
        workdir = Path(raw) / "repo"
        copy_repo(workdir)
        completed = run_unittests(workdir)
        if completed.returncode == 0:
            return None
        output = f"{completed.stdout}\n{completed.stderr}"
        return Result(
            Invariant("baseline", "Unmutated suite must pass", ()),
            "BASELINE_FAILED",
            output[-4000:],
            catching_tests(output),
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
    args = parse_args(argv)
    invariants = selected_invariants(args)
    print("Running unmutated baseline suite...", flush=True)
    baseline = baseline_passes()
    if baseline is not None:
        print(format_table([baseline]))
        print(baseline.detail)
        return 1

    results: list[Result] = []
    for invariant in invariants:
        print(f"Checking {invariant.name}...", flush=True)
        results.append(check_invariant(invariant))

    print()
    print(format_table(results))
    failed = [result for result in results if result.status != "CAUGHT"]
    caught = len(results) - len(failed)
    print()
    print(f"{caught}/{len(results)} safeguard removals were caught by the test suite.")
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
