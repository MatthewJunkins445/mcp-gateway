---
name: verify-gateway
description: >-
  Drive the mcp-gateway operator and client workflow end to end against the
  harmless demo server: discover, diff, approve, serve, call a tool, get
  blocked, revoke, and verify the audit log. Use when verifying gateway
  behavior, checking a change against the user workflow, or producing a
  verification report. Fake secrets only.
---

# Verify the gateway user workflow

This skill checks the **user-facing** gateway workflow. It is a change-control
walkthrough, not a prompt-injection detector, malware sandbox, or DLP test.

Read [docs/design.md](../../../docs/design.md) before treating a pass as a
security certification. Use fake secrets only. Do not point the script at a
real upstream, a real credential, or a non-demo server.

## User-level feature map

The operator and the MCP client share one 8-step path. A tool is usable only
after both an explicit allow entry and a matching approved pin. Deny overrides
allow. Approval is a local operator action, never an MCP tool.

| Step | Who | User action | What success looks like |
| --- | --- | --- | --- |
| 1. `discover` | Operator | Run `discover` against the configured demo server | A candidate catalog is written. Nothing is approved. `tools.lock.json` is still absent. |
| 2. `diff` | Operator | Run `diff` and read the candidate as untrusted data | The candidate digest is printed. Demo tool metadata appears in the escaped diff. Control and non-ASCII characters stay escaped. |
| 3. `approve` | Operator | Copy the reviewed candidate digest and approve one tool (`demo/add`) | The pin is saved. Allow-list membership alone still does not expose unapproved tools. |
| 4. `serve` | Operator / client | Start `serve` and connect a real stdio MCP client | The client initializes. Only approved, allowed, unchanged tools are listed (`demo__add`). |
| 5. Call a tool | Client | Call the approved tool (`demo__add` with `a=2`, `b=3`) | The gateway forwards the call and returns `5`. |
| 6. Get blocked | Client | Guess the hidden unapproved name `demo__sample_secret` | Listing still hides it. The call fails closed with the generic gateway error. The demo secret text is not returned. |
| 7. `revoke` | Operator | Stop `serve`, then `revoke --tool demo/add` | The pin is removed. A later `serve` lists no tools, and calling `demo__add` is blocked. |
| 8. Verify the audit log | Operator | Run `verify-audit`, then `verify-audit --head` with the printed head | The hash chain is intact. The saved head matches. A wrong head is rejected. Audit records contain decisions and hashes, not raw arguments or demo secret text. |

Public MCP tool names use `server__tool`. Policy and approval commands use
`server/tool`. Stop `serve` before discovery, approval, revocation, or audit
verification: one writer holds the state directory at a time.

## How to run

From the repository root, use the locked environment:

```bash
uv sync --locked
uv run --locked python scripts/verify_gateway.py
```

The script:

- Creates a temporary working directory and leaves the repository tree clean
- Writes a demo `gateway.json` that launches `examples/server.py`
- Invokes the real CLI (`python -m mcp_gateway.cli`) for operator steps
- Connects a real stdio MCP client for `serve`, tool calls, and blocked calls
- Uses only the demo server's fake token and email (`demo-only-secret`,
  `demo@example.com`)
- Writes a Markdown report to stdout

Optional flags:

```bash
uv run --locked python scripts/verify_gateway.py --output /tmp/verify-gateway-report.md
```

`--output` writes the same report to a file. Do not commit generated reports
unless a later change adds that convention. Keep the working tree clean.

## Pass criteria

All 8 steps must pass. The process exits `0` only then. A failed step still
produces a report that records the command or action, the observed behavior,
and pass/fail.

After the script, confirm the repository is unchanged:

```bash
git diff --exit-code
test -z "$(git status --porcelain)"
```

## What this does not prove

A passing report means the demo workflow enforced pins, hid the unapproved
tool, forwarded the approved call, revoked the pin, and verified the audit
chain on this machine. It does not prove semantic safety of approved tool
prose, host isolation, comprehensive redaction, or production audit
immutability.
