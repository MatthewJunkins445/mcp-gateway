# Agent verification guide

Local MCP gateway that exposes only operator-approved, pinned tools. Read [docs/design.md](docs/design.md) before changing security behavior.

## Feature map

| Path | Responsibility |
| --- | --- |
| `mcp_gateway/cli.py` | Operator commands: discover, diff, approve, revoke, serve, verify-audit |
| `mcp_gateway/gateway.py` | Config validation, upstream stdio sessions, catalog checks, call forwarding |
| `mcp_gateway/security.py` | Canonical hashes, policy/pin checks, schema restrictions, redaction |
| `mcp_gateway/state.py` | Atomic JSON writes, exclusive state lock, hash-chained audit log |
| `tests/` | Unit tests plus a real stdio integration test against `tests/fixture_server.py` |
| `evaluation/` | Inert policy fixtures (`cases.json`) and `python -m evaluation.run` |
| `docs/` | Design/security boundaries, evaluation method, and handoff notes |
| `examples/` | Harmless demo server and sample gateway config |
| `.cursor/skills/verify-gateway/` | Agent skill for the 8-step operator and client workflow |
| `scripts/verify_gateway.py` | End-to-end demo verification against `examples/server.py` |

## Required local verification

Run these from the repo root before opening a pull request. Use the locked environment; do not refresh `uv.lock` unless the change intentionally updates dependencies.

```bash
uv sync --locked
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pyright
uv run --locked python -m unittest discover -s tests -v
uv run --locked python -m evaluation.run
uv run --locked python scripts/verify_gateway.py
git diff --exit-code
test -z "$(git status --porcelain)"
```

`evaluation.run` asserts every fixture's pinning-policy decision and prints a JSON report. It writes a file only when `--output` is passed. CI runs it without `--output` so the working tree stays clean. Do not treat the printed block rates as poisoning-classifier accuracy; see [docs/evaluation.md](docs/evaluation.md).

If `ruff format --check` fails, run `uv run --locked ruff format .` and re-run the full list.

## Security invariants

Do not weaken these boundaries:

- Default deny. A tool is usable only with both an explicit allow entry and a matching approved pin. Deny overrides allow. No wildcards and no automatic first-use approval.
- Pins cover the complete tool definition and the server command, arguments, and working directory. Object key order is ignored; string content, types, arrays, and metadata changes are significant. Canonical hashes must keep booleans distinct from numbers.
- Listing hides unapproved, denied, or changed tools. Calls refresh the upstream catalog and enforce the same rules if a client guesses a hidden name.
- Arguments are validated against the pinned schema. External schema references, duplicate JSON keys, duplicate tool names, and invalid pagination fail closed.
- Approval is an operator action bound to the reviewed candidate digest. It is never exposed as an MCP tool. Diff output must keep escaping control and non-ASCII characters.
- Text responses redact configured secret literals, private key blocks, common token formats, bearer tokens, common secret assignments, and email addresses. Structured JSON is redacted recursively, including sensitive field names. Sensitive object keys withhold the response.
- `secret_env` values must be present at startup and must not be forwarded to upstream processes.
- Binary or resource content is rejected. Upstream result metadata is removed. If redaction would violate a declared output schema, withhold the response.
- Audit records store decisions, hashes, timestamps, and counts, never raw arguments, responses, or upstream exception text. Audit write failure stops further successful forwarding. Upstream stderr is discarded.
- Unexpected errors fail closed with generic client messages. Commands run as an executable plus argument list, never through a shell. Executable paths and working directories must be absolute. Server aliases cannot contain `__`.
- Prompts, resources, sampling, elicitation, and upstream initialization instructions are not proxied.
- This gateway is a change-control boundary, not a semantic prompt-injection detector, malware sandbox, or comprehensive DLP system. Do not document or implement it as one.
