"""Drive the 8-step gateway user workflow against the harmless demo server."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
DEMO_SERVER = ROOT / "examples" / "server.py"
FAKE_SECRET_TEXT = "token=demo-only-secret contact=demo@example.com"
BLOCKED_TEXT = (
    "Gateway blocked the call or could not safely return its result. "
    "Check the local audit log."
)
APPROVED_TOOL = "demo/add"
UNAPPROVED_TOOL = "demo/sample_secret"
PUBLIC_APPROVED = "demo__add"
PUBLIC_UNAPPROVED = "demo__sample_secret"


@dataclass
class StepResult:
    number: int
    name: str
    action: str
    observed: str
    passed: bool


@dataclass
class Report:
    started: str
    workdir: str
    steps: list[StepResult] = field(default_factory=list)
    audit_command: str = ""
    audit_observed: str = ""
    audit_passed: bool = False

    @property
    def passed(self) -> bool:
        return (
            bool(self.steps)
            and all(step.passed for step in self.steps)
            and self.audit_passed
            and len(self.steps) == 8
        )


def _open_devnull():
    return open(os.devnull, "w")


def _text_content(result: types.CallToolResult) -> str:
    if not result.content:
        return ""
    block = result.content[0]
    if not isinstance(block, types.TextContent):
        raise TypeError("expected text content")
    return block.text


def _cli_command(config: Path, state: Path, *args: str) -> list[str]:
    return [
        sys.executable,
        "-m",
        "mcp_gateway.cli",
        "--config",
        str(config),
        "--state",
        str(state),
        *args,
    ]


def _format_command(command: list[str]) -> str:
    return " ".join(command)


def run_cli(
    config: Path, state: Path, *args: str, success: bool = True
) -> subprocess.CompletedProcess[str]:
    command = _cli_command(config, state, *args)
    process = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if (process.returncode == 0) != success:
        detail = process.stderr.strip() or process.stdout.strip() or "no output"
        expected = "success" if success else "failure"
        raise RuntimeError(
            f"{_format_command(command)} expected {expected}; "
            f"exit {process.returncode}: {detail}"
        )
    return process


def parse_digest(output: str) -> str:
    prefix = "Candidate digest: "
    for line in output.splitlines():
        if line.startswith(prefix):
            digest = line[len(prefix) :].strip()
            if len(digest) == 64 and all(char in "0123456789abcdef" for char in digest):
                return digest
    raise RuntimeError("CLI output did not include a candidate digest")


def write_config(path: Path) -> None:
    payload = {
        "servers": {
            "demo": {
                "command": sys.executable,
                "args": [str(DEMO_SERVER.resolve())],
                "cwd": str(ROOT.resolve()),
            }
        },
        "policy": {"allow": [APPROVED_TOOL, UNAPPROVED_TOOL], "deny": []},
        "secret_env": [],
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


@asynccontextmanager
async def gateway_client(config: Path, state: Path):
    command = _cli_command(config, state, "serve")
    with _open_devnull() as errors:
        params = StdioServerParameters(
            command=command[0], args=command[1:], cwd=str(ROOT)
        )
        async with (
            stdio_client(params, errlog=errors) as streams,
            ClientSession(
                *streams, read_timeout_seconds=timedelta(seconds=20)
            ) as session,
        ):
            await session.initialize()
            yield session


def audit_events(path: Path) -> list[str]:
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        events.append(record["event"])
    return events


def render_report(report: Report) -> str:
    overall = "PASS" if report.passed else "FAIL"
    lines = [
        "# Gateway verification report",
        "",
        f"- Result: **{overall}**",
        f"- Started: {report.started}",
        f"- Demo server: `{DEMO_SERVER.relative_to(ROOT).as_posix()}`",
        f"- Temporary working directory: `{report.workdir}`",
        "- Secrets: fake demo values only",
        "- Transport: real CLI commands and a real stdio MCP client",
        "",
        "## Steps",
        "",
    ]
    for step in report.steps:
        status = "PASS" if step.passed else "FAIL"
        lines.extend(
            [
                f"### {step.number}. {step.name}",
                "",
                f"- Action: {step.action}",
                f"- Observed: {step.observed}",
                f"- Result: **{status}**",
                "",
            ]
        )
    audit_status = "PASS" if report.audit_passed else "FAIL"
    lines.extend(
        [
            "## Audit-log verification",
            "",
            f"- Action: {report.audit_command}",
            f"- Observed: {report.audit_observed}",
            f"- Result: **{audit_status}**",
            "",
        ]
    )
    return "\n".join(lines)


async def run_workflow(workdir: Path) -> Report:
    report = Report(
        started=datetime.now(UTC).isoformat(),
        workdir=str(workdir),
    )
    config = workdir / "gateway.json"
    state = workdir / "state"
    write_config(config)

    discover = run_cli(config, state, "discover")
    candidate = state / "candidate.json"
    lock_path = state / "tools.lock.json"
    discover_ok = (
        candidate.exists()
        and not lock_path.exists()
        and "Discovery does not approve tools." in discover.stdout
    )
    report.steps.append(
        StepResult(
            1,
            "discover",
            f"`{_format_command(_cli_command(config, state, 'discover'))}`",
            (
                "Candidate catalog written; no lock file created; "
                f"CLI said discovery does not approve tools. stdout: {discover.stdout.strip()!r}"
                if discover_ok
                else f"Unexpected discover result: {discover.stdout!r} {discover.stderr!r}"
            ),
            discover_ok,
        )
    )
    if not discover_ok:
        return report

    diff = run_cli(config, state, "diff")
    digest = parse_digest(diff.stdout)
    diff_ok = (
        "Untrusted tool metadata follows" in diff.stdout
        and "Add two integers." in diff.stdout
        and "demo/add" in diff.stdout
        and "demo/sample_secret" in diff.stdout
    )
    report.steps.append(
        StepResult(
            2,
            "diff",
            f"`{_format_command(_cli_command(config, state, 'diff'))}`",
            (
                f"Candidate digest `{digest}` printed; escaped diff included "
                "demo tool names and the add description."
                if diff_ok
                else f"Diff output missing expected review text: {diff.stdout!r}"
            ),
            diff_ok,
        )
    )
    if not diff_ok:
        return report

    approve = run_cli(
        config, state, "approve", "--tool", APPROVED_TOOL, "--digest", digest
    )
    pins = json.loads(lock_path.read_text(encoding="utf-8"))
    approve_ok = (
        APPROVED_TOOL in pins.get("tools", {})
        and UNAPPROVED_TOOL not in pins.get("tools", {})
        and "Approved pin." in approve.stdout
    )
    report.steps.append(
        StepResult(
            3,
            "approve",
            (
                f"`{_format_command(_cli_command(config, state, 'approve', '--tool', APPROVED_TOOL, '--digest', digest))}`"
            ),
            (
                "Approved `demo/add` from the reviewed candidate digest; "
                "`demo/sample_secret` remained unpinned."
                if approve_ok
                else f"Approval did not pin only demo/add: {approve.stdout!r} {pins!r}"
            ),
            approve_ok,
        )
    )
    if not approve_ok:
        return report

    serve_command = _format_command(_cli_command(config, state, "serve"))
    async with gateway_client(config, state) as client:
        listed = [tool.name for tool in (await client.list_tools()).tools]
        serve_ok = listed == [PUBLIC_APPROVED]
        report.steps.append(
            StepResult(
                4,
                "serve",
                (
                    f"Start `{serve_command}` and initialize a stdio MCP client; "
                    "then `list_tools`."
                ),
                (
                    f"Client initialized; listed tools were {listed}."
                    if serve_ok
                    else f"Expected only {PUBLIC_APPROVED} after approval; listed {listed}."
                ),
                serve_ok,
            )
        )
        if not serve_ok:
            return report

        call = await client.call_tool(PUBLIC_APPROVED, {"a": 2, "b": 3})
        call_text = _text_content(call)
        call_ok = (not call.isError) and call_text.strip() == "5"
        report.steps.append(
            StepResult(
                5,
                "call a tool",
                f"MCP `call_tool({PUBLIC_APPROVED!r}, {{'a': 2, 'b': 3}})`",
                (
                    f"Approved call succeeded with text {call_text!r}."
                    if call_ok
                    else f"Approved call failed: isError={call.isError} text={call_text!r}"
                ),
                call_ok,
            )
        )
        if not call_ok:
            return report

        hidden = [tool.name for tool in (await client.list_tools()).tools]
        blocked = await client.call_tool(PUBLIC_UNAPPROVED, {})
        blocked_text = _text_content(blocked)
        blocked_ok = (
            PUBLIC_UNAPPROVED not in hidden
            and blocked.isError
            and blocked_text == BLOCKED_TEXT
            and FAKE_SECRET_TEXT not in blocked_text
        )
        report.steps.append(
            StepResult(
                6,
                "get blocked",
                (
                    f"MCP `list_tools` plus guessed `call_tool({PUBLIC_UNAPPROVED!r})` "
                    "for the allowed but unapproved demo tool."
                ),
                (
                    "Unapproved tool stayed hidden and the guessed call failed closed "
                    f"with {blocked_text!r}."
                    if blocked_ok
                    else (
                        f"Block check failed: listed={hidden} isError={blocked.isError} "
                        f"text={blocked_text!r}"
                    )
                ),
                blocked_ok,
            )
        )
        if not blocked_ok:
            return report

    revoke = run_cli(config, state, "revoke", "--tool", APPROVED_TOOL)
    remaining = json.loads(lock_path.read_text(encoding="utf-8")).get("tools", {})
    async with gateway_client(config, state) as client:
        listed_after = [tool.name for tool in (await client.list_tools()).tools]
        revoked_call = await client.call_tool(PUBLIC_APPROVED, {"a": 2, "b": 3})
        revoked_text = _text_content(revoked_call)
    revoke_ok = (
        "Pin revoked." in revoke.stdout
        and APPROVED_TOOL not in remaining
        and listed_after == []
        and revoked_call.isError
        and revoked_text == BLOCKED_TEXT
    )
    report.steps.append(
        StepResult(
            7,
            "revoke",
            (
                f"`{_format_command(_cli_command(config, state, 'revoke', '--tool', APPROVED_TOOL))}`"
                "; then serve again, list tools, and call `demo__add`."
            ),
            (
                "Pin removed; later listing was empty and `demo__add` failed closed."
                if revoke_ok
                else (
                    f"Revoke check failed: stdout={revoke.stdout!r} remaining={remaining!r} "
                    f"listed={listed_after} call_error={revoked_call.isError} text={revoked_text!r}"
                )
            ),
            revoke_ok,
        )
    )
    if not revoke_ok:
        return report

    verify = run_cli(config, state, "verify-audit")
    verification = json.loads(verify.stdout)
    head = verification["head"]
    checkpoint = run_cli(config, state, "verify-audit", "--head", head)
    mismatch = run_cli(config, state, "verify-audit", "--head", "0" * 64, success=False)
    audit_path = state / "audit.jsonl"
    audit_text = audit_path.read_text(encoding="utf-8")
    events = audit_events(audit_path)
    required_events = {
        "discovery",
        "approval_requested",
        "approval_saved",
        "gateway_started",
        "call_forwarded",
        "call_completed",
        "call_blocked",
        "revocation_requested",
        "revocation_saved",
    }
    payload_leak = any(
        needle in audit_text
        for needle in (
            FAKE_SECRET_TEXT,
            "demo-only-secret",
            "demo@example.com",
            '"a": 2',
        )
    )
    audit_ok = (
        verification["records"] == len(events)
        and verification["records"] > 0
        and json.loads(checkpoint.stdout)["head"] == head
        and mismatch.returncode != 0
        and required_events.issubset(events)
        and not payload_leak
    )
    report.audit_command = (
        f"`{_format_command(_cli_command(config, state, 'verify-audit'))}` and "
        f"`verify-audit --head {head}`"
    )
    report.audit_observed = (
        f"Chain verified with {verification['records']} records; head `{head}` matched "
        "the saved checkpoint; a wrong head was rejected; required decision events were "
        "present; raw arguments and demo secret text were absent from the audit log."
        if audit_ok
        else (
            f"Audit verification failed: stdout={verify.stdout!r} events={events!r} "
            f"payload_leak={payload_leak} mismatch_exit={mismatch.returncode}"
        )
    )
    report.audit_passed = audit_ok
    report.steps.append(
        StepResult(
            8,
            "verify the audit log",
            report.audit_command,
            report.audit_observed,
            audit_ok,
        )
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify the 8-step mcp-gateway user workflow against the demo server"
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write the Markdown report to this path as well as stdout",
    )
    args = parser.parse_args()
    if not DEMO_SERVER.is_file():
        print(f"Demo server not found: {DEMO_SERVER}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="mcp-gateway-verify-") as temporary:
        workdir = Path(temporary)
        try:
            report = asyncio.run(run_workflow(workdir))
        except Exception as error:  # noqa: BLE001  # Report the failure; do not hide the step.
            report = Report(
                started=datetime.now(UTC).isoformat(),
                workdir=str(workdir),
                steps=[
                    StepResult(
                        0,
                        "workflow",
                        "Run the 8-step verification script",
                        f"{type(error).__name__}: {error}",
                        False,
                    )
                ],
                audit_command="verify-audit",
                audit_observed="Audit verification did not run because the workflow failed.",
                audit_passed=False,
            )
        markdown = render_report(report)
        print(markdown, end="")
        if args.output is not None:
            args.output.write_text(markdown, encoding="utf-8")
        return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
