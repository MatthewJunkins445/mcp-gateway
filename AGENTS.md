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

## Required local verification

Run these from the repo root before opening a pull request. Use the locked environment; do not refresh `uv.lock` unless the change intentionally updates dependencies.

```bash
uv sync --locked
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pyright
uv run --locked python -m unittest discover -s tests -v
uv run --locked python -m evaluation.run
uv run --locked python scripts/check_invariants.py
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

## Invariant tests

`scripts/check_invariants.py` copies the repository, disables one safeguard at a time, and fails if the unittest suite still passes. The 18 required mutation targets are listed first. Additional `AGENTS.md` boundaries follow, including gaps where removal is not currently caught.

| Invariant | Safeguard | Test file | Test method(s) |
| --- | --- | --- | --- |
| deny list | Deny overrides allow | `tests/test_security.py`, `tests/test_gateway.py`, `tests/test_stdio.py` | `SecurityTests.test_deny_overrides_allow`, `GatewayTests.test_direct_unknown_and_denied_calls`, `StdioIntegrationTests.test_complete_operator_and_agent_workflow` |
| server change | Pin includes command, args, and cwd | `tests/test_security.py` | `SecurityTests.test_server_change_blocks` |
| unpinned tool | No automatic first-use approval | `tests/test_security.py`, `tests/test_stdio.py` | `SecurityTests.test_no_automatic_first_use`, `StdioIntegrationTests.test_complete_operator_and_agent_workflow` |
| external refs | External `$ref` / `$dynamicRef` / `$recursiveRef` fail closed | `tests/test_security.py` | `SecurityTests.test_external_schema_refs_block` |
| call-time check | Calls refresh the catalog and re-check the pin | `tests/test_gateway.py`, `tests/test_stdio.py` | `GatewayTests.test_mutation_between_list_and_call`, `GatewayTests.test_direct_unknown_and_denied_calls`, `StdioIntegrationTests.test_complete_operator_and_agent_workflow` |
| argument validation | Arguments must match the pinned input schema | `tests/test_gateway.py` | `GatewayTests.test_invalid_arguments_do_not_leak` |
| text redaction | Text responses redact secrets, tokens, and emails | `tests/test_security.py`, `tests/test_gateway.py`, `tests/test_stdio.py` | `SecurityTests.test_secret_patterns_and_literals`, `SecurityTests.test_redaction_nested_values_and_preserved_numbers`, `GatewayTests.test_list_and_redacted_call`, `StdioIntegrationTests.test_complete_operator_and_agent_workflow` |
| structured redaction | Structured JSON is redacted recursively | `tests/test_security.py`, `tests/test_gateway.py` | `SecurityTests.test_redaction_nested_values_and_preserved_numbers`, `GatewayTests.test_metadata_removed_and_structured_secrets_redacted` |
| definition size limit | Serialized definitions capped at 256 KB | `tests/test_gateway.py` | `GatewayTests.test_oversized_tool_definition_rejected` |
| argument size limit | Arguments capped at 1 MB | `tests/test_gateway.py` | `GatewayTests.test_oversized_arguments_blocked_without_forwarding` |
| response size limit | Results capped at 1 MB | `tests/test_gateway.py` | `GatewayTests.test_oversized_upstream_response_blocked` |
| tool count limit | Catalogs capped at 1,000 tools | `tests/test_gateway.py` | `GatewayTests.test_catalog_rejects_too_many_tools` |
| pagination limit | Catalog pagination capped at 1,000 transitions | `tests/test_gateway.py` | `GatewayTests.test_catalog_rejects_excessive_pagination` |
| call timeout | Tool execution is bounded by `TIMEOUT` | `tests/test_gateway.py` | `GatewayTests.test_slow_upstream_call_times_out` |
| absolute command | Server `command` must be an absolute path | `tests/test_gateway.py` | `ConfigTests.test_relative_command_and_cwd_rejected` |
| missing `secret_env` | Missing or empty `secret_env` values fail startup | `tests/test_gateway.py` | `ConfigTests.test_missing_or_empty_secret_env_rejected` |
| stale approval | Approval digest must match the reviewed candidate | `tests/test_cli.py`, `tests/test_stdio.py` | `ApprovalErrorTests.test_digest_mismatch_explains_recovery_without_exposing_candidate`, `StdioIntegrationTests.test_complete_operator_and_agent_workflow` |
| audit failure latch | Audit write failure stops further successful forwarding | `tests/test_gateway.py`, `tests/test_security.py` | `GatewayTests.test_audit_failure_prevents_upstream_execution`, `StateTests.test_failed_audit_remains_unavailable` |
| audit hash | Audit verification checks each record hash | `tests/test_security.py` | `StateTests.test_audit_edit_detected` |

The original 18 include the four size and count limits; argument and response size are mutated separately so one remaining check cannot hide a missing test. None of these currently lack a catching test. Pagination-limit removal is caught because the suite no longer terminates: `catalog()` keeps following unique cursors until the mutation runner times out.

### Additional invariants

| Invariant | Test file | Test method(s) |
| --- | --- | --- |
| default deny / explicit allow | `tests/test_security.py` | `SecurityTests.test_default_deny` |
| complete definition pin | `tests/test_security.py`, `tests/test_gateway.py`, `tests/test_stdio.py` | `SecurityTests.test_all_metadata_changes_block`, `GatewayTests.test_mutation_between_list_and_call`, `StdioIntegrationTests.test_complete_operator_and_agent_workflow` |
| boolean/number canonical hashes | `tests/test_security.py` | `SecurityTests.test_boolean_number_change_is_not_equal` |
| duplicate JSON keys | `tests/test_security.py` | `StateTests.test_duplicate_keys_and_nan_rejected` |
| duplicate tool names | `tests/test_gateway.py` | `GatewayTests.test_duplicate_tools_and_repeating_cursor_rejected` |
| repeating pagination cursor | `tests/test_gateway.py` | `GatewayTests.test_duplicate_tools_and_repeating_cursor_rejected` |
| absolute cwd | `tests/test_gateway.py` | `ConfigTests.test_relative_command_and_cwd_rejected` |
| catalog timeout | `tests/test_gateway.py` | `GatewayTests.test_slow_upstream_list_tools_times_out` |
| sensitive object keys | `tests/test_security.py` | `SecurityTests.test_sensitive_dictionary_key_blocks` |
| output schema after redaction | `tests/test_gateway.py` | `GatewayTests.test_redaction_schema_conflict_blocks` |
| listing hides unapproved tools | `tests/test_gateway.py`, `tests/test_stdio.py` | `GatewayTests.test_mutation_between_list_and_call`, `StdioIntegrationTests.test_complete_operator_and_agent_workflow` |
| upstream metadata removed | `tests/test_gateway.py` | `GatewayTests.test_metadata_removed_and_structured_secrets_redacted` |
| external audit checkpoint | `tests/test_security.py`, `tests/test_stdio.py` | `StateTests.test_tail_deletion_needs_external_checkpoint`, `StdioIntegrationTests.test_complete_operator_and_agent_workflow` |
| single-writer state lock | `tests/test_security.py` | `StateTests.test_exclusive_state` |
| binary or resource content rejected | `tests/test_gateway.py` | **GAP:** `GatewayTests.test_nontext_content_blocks` asserts only `isError`. Disabling the explicit rejection still fail-closes later, so the mutation is not caught. |
| server aliases cannot contain `__` | — | **GAP:** no test |
| diff escapes control and non-ASCII characters | — | **GAP:** no test |
| upstream stderr discarded | — | **GAP:** no test |
| `secret_env` values not forwarded upstream | — | **GAP:** no test |
| no wildcard policy entries | — | **GAP:** no test |
| commands never run through a shell | — | **GAP:** no test |
| approval is never an MCP tool | — | **GAP:** no test |
| prompts, resources, sampling, elicitation, and upstream initialization instructions are not proxied | — | **GAP:** no test |
| `secret_env` values loaded as redaction literals | — | **GAP:** no test; clearing `Gateway.literals` still passes the suite |
| SDK input validation disabled at the serve boundary | — | **GAP:** no test; `validate_input=True` still passes the suite |
| approval binds candidate name and server digest | — | **GAP:** no test |
| lock-file schemas reject external references | — | **GAP:** no test |
