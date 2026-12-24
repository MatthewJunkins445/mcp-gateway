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
uv run --locked python scripts/check_invariants.py
uv run --locked python scripts/verify_gateway.py
uv run --locked pip-audit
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

`scripts/check_invariants.py` copies the repository, disables one safeguard at a time, and fails unless every named unittest for that removal reports `FAIL`. Stdio integration tests are not used as mutation oracles. Each covered invariant has its own targeted removal.

| Invariant | Safeguard | Test file | Test method(s) |
| --- | --- | --- | --- |
| deny list | Deny overrides allow | `tests/test_security.py`, `tests/test_gateway.py` | `SecurityTests.test_deny_overrides_allow`, `GatewayTests.test_direct_unknown_and_denied_calls` |
| server change | Pin includes command, args, and cwd | `tests/test_security.py` | `SecurityTests.test_server_change_blocks` |
| live command pin | A live `command` change after listing is blocked | `tests/test_gateway.py` | `GatewayTests.test_live_command_change_blocks` |
| live args pin | A live `args` change after listing is blocked | `tests/test_gateway.py` | `GatewayTests.test_live_args_change_blocks` |
| live cwd pin | A live `cwd` change after listing is blocked | `tests/test_gateway.py` | `GatewayTests.test_live_cwd_change_blocks` |
| unpinned tool | No automatic first-use approval | `tests/test_security.py` | `SecurityTests.test_no_automatic_first_use` |
| external `$ref` | External `$ref` fails closed | `tests/test_security.py` | `SecurityTests.test_external_ref_blocks` |
| external `$dynamicRef` | External `$dynamicRef` fails closed | `tests/test_security.py` | `SecurityTests.test_external_dynamic_ref_blocks` |
| external `$recursiveRef` | External `$recursiveRef` fails closed | `tests/test_security.py` | `SecurityTests.test_external_recursive_ref_blocks` |
| catalog input schema refs | `catalog()` rejects external refs in `inputSchema` | `tests/test_gateway.py` | `GatewayTests.test_catalog_rejects_external_input_schema_ref` |
| catalog output schema refs | `catalog()` rejects external refs in `outputSchema` | `tests/test_gateway.py` | `GatewayTests.test_catalog_rejects_external_output_schema_ref` |
| call-time check | Calls refresh the catalog and re-check the pin | `tests/test_gateway.py` | `GatewayTests.test_mutation_between_list_and_call` |
| argument validation | Arguments must match the pinned input schema | `tests/test_gateway.py` | `GatewayTests.test_invalid_arguments_do_not_leak` |
| text redaction | Text responses redact secrets, tokens, and emails | `tests/test_security.py`, `tests/test_gateway.py` | `SecurityTests.test_secret_patterns_and_literals`, `GatewayTests.test_list_and_redacted_call` |
| structured redaction | Structured JSON is redacted recursively | `tests/test_security.py`, `tests/test_gateway.py` | `SecurityTests.test_redaction_nested_values_and_preserved_numbers`, `GatewayTests.test_metadata_removed_and_structured_secrets_redacted` |
| definition size limit | Serialized definitions capped at 256 KB | `tests/test_gateway.py` | `GatewayTests.test_oversized_tool_definition_rejected` |
| argument size limit | Arguments capped at 1 MB | `tests/test_gateway.py` | `GatewayTests.test_oversized_arguments_blocked_without_forwarding` |
| response size limit | Results capped at 1 MB | `tests/test_gateway.py` | `GatewayTests.test_oversized_upstream_response_blocked` |
| tool count limit | Catalogs capped at 1,000 tools | `tests/test_gateway.py` | `GatewayTests.test_catalog_rejects_too_many_tools` |
| pagination limit | Catalog pagination capped at 1,000 transitions | `tests/test_gateway.py` | `GatewayTests.test_catalog_rejects_excessive_pagination` |
| call timeout | Tool execution is bounded by `TIMEOUT` | `tests/test_gateway.py` | `GatewayTests.test_slow_upstream_call_times_out` |
| absolute command | Server `command` must be an absolute path | `tests/test_gateway.py` | `ConfigTests.test_relative_command_and_cwd_rejected` |
| missing `secret_env` | Missing or empty `secret_env` values fail startup | `tests/test_gateway.py` | `ConfigTests.test_missing_or_empty_secret_env_rejected` |
| stale approval | Approval digest must match the reviewed candidate | `tests/test_cli.py` | `ApprovalErrorTests.test_digest_mismatch_explains_recovery_without_exposing_candidate` |
| approval server binding | Approval rejects a matching digest after server `args` change | `tests/test_cli.py` | `ApprovalBindingTests.test_approve_rejects_changed_server_args` |
| approval tool name | Approval rejects a candidate whose definition name differs | `tests/test_cli.py` | `ApprovalBindingTests.test_approve_rejects_mismatched_tool_name` |
| audit failure latch | Audit write failure stops further successful forwarding | `tests/test_gateway.py`, `tests/test_security.py` | `GatewayTests.test_audit_failure_prevents_upstream_execution`, `StateTests.test_failed_audit_remains_unavailable` |
| audit hash | Audit verification checks each record hash | `tests/test_security.py` | `StateTests.test_audit_edit_detected` |
| audit sequence | Forged `sequence` with a recomputed hash is rejected | `tests/test_security.py` | `StateTests.test_forged_audit_sequence_with_valid_hash_detected` |
| audit previous | Forged `previous` with a recomputed hash is rejected | `tests/test_security.py` | `StateTests.test_forged_audit_previous_with_valid_hash_detected` |
| default deny / explicit allow | A tool needs an explicit allow entry | `tests/test_security.py` | `SecurityTests.test_default_deny` |
| complete definition pin | Pins cover the complete tool definition | `tests/test_security.py` | `SecurityTests.test_all_metadata_changes_block` |
| boolean/number canonical hashes | Canonical hashes keep booleans distinct from numbers | `tests/test_security.py` | `SecurityTests.test_boolean_number_change_is_not_equal` |
| duplicate JSON keys | Duplicate JSON keys fail closed | `tests/test_security.py` | `StateTests.test_duplicate_keys_and_nan_rejected` |
| duplicate tool names | Duplicate tool names fail closed | `tests/test_gateway.py` | `GatewayTests.test_duplicate_tool_names_rejected` |
| repeating pagination cursor | Repeated cursors fail closed with finite `["same", "same", None]` pages | `tests/test_gateway.py` | `GatewayTests.test_repeating_cursor_rejected` |
| absolute cwd | Server `cwd` must be an absolute path | `tests/test_gateway.py` | `ConfigTests.test_relative_command_and_cwd_rejected` |
| catalog timeout | Catalog collection is bounded by `TIMEOUT` | `tests/test_gateway.py` | `GatewayTests.test_slow_upstream_list_tools_times_out` |
| sensitive object keys | Sensitive object keys withhold the response | `tests/test_security.py` | `SecurityTests.test_sensitive_dictionary_key_blocks` |
| output schema after redaction | Redaction that would violate `outputSchema` withholds the response | `tests/test_gateway.py` | `GatewayTests.test_redaction_schema_conflict_blocks` |
| listing hides unapproved tools | Listing hides unapproved, denied, or changed tools | `tests/test_gateway.py` | `GatewayTests.test_mutation_between_list_and_call` |
| upstream metadata removed | Upstream result metadata is removed | `tests/test_gateway.py` | `GatewayTests.test_metadata_removed_and_structured_secrets_redacted` |
| external audit checkpoint | Verification can require an externally saved checkpoint | `tests/test_security.py` | `StateTests.test_tail_deletion_needs_external_checkpoint` |
| single-writer state lock | Only one process may use a state directory at a time | `tests/test_security.py` | `StateTests.test_exclusive_state` |
| `secret_env` redaction literals | Opaque `secret_env` values are redacted in text and structured output | `tests/test_gateway.py` | `GatewayTests.test_secret_env_opaque_literal_redacted_in_text`, `GatewayTests.test_secret_env_opaque_literal_redacted_in_structured` |
| SDK input validation disabled | `serve()` keeps `validate_input=False` | `tests/test_gateway.py` | `ConfigTests.test_serve_disables_sdk_input_validation` |
| lock-file schema validation | `load_pins` rejects external schema references | `tests/test_gateway.py` | `ConfigTests.test_load_pins_rejects_external_schema_refs` |

Argument and response size limits are mutated separately so one remaining check cannot hide a missing test. Pagination-limit removal is caught by `GatewayTests.test_catalog_rejects_excessive_pagination`, which uses `MAX_TOOLS + 1` unique cursors and then `None`. `ApprovalBindingTests.test_approve_succeeds_with_matching_candidate` is the passing control for the approval-binding tests.

### Remaining gaps

| Invariant | Test file | Test method(s) |
| --- | --- | --- |
| binary or resource content rejected | `tests/test_gateway.py` | **GAP:** `GatewayTests.test_nontext_content_blocks` asserts only `isError`. Disabling the explicit rejection still fail-closes later, so the mutation is not caught. |
| server aliases cannot contain `__` | — | **GAP:** no test |
| diff escapes control and non-ASCII characters | — | **GAP:** no test |
| upstream stderr discarded | — | **GAP:** no test |
| `secret_env` values not forwarded upstream | — | **GAP:** no test |
| no wildcard policy entries | — | **GAP:** no test |
| commands never run through a shell | — | **GAP:** no test |
| approval is never an MCP tool | — | **GAP:** no test |
| prompts, resources, sampling, elicitation, and upstream initialization instructions are not proxied | — | **GAP:** no test |
