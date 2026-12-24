import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp import types
from mcp_gateway.gateway import (
    MAX_DEFINITION_BYTES,
    MAX_RESULT_BYTES,
    MAX_TOOLS,
    Gateway,
    catalog,
    load_config,
    load_pins,
    serve,
)
from mcp_gateway.security import GuardError, digest
from mcp_gateway.state import Audit, write_json

GENERIC_CALL_ERROR = (
    "Gateway blocked the call or could not safely return its result. "
    "Check the local audit log."
)
SECRET_ENV = "MCP_GATEWAY_TEST_SECRET"
OPAQUE_SECRET = "opaque_env_val_xyz_991"


class FakeSession:
    def __init__(self):
        self.tool = types.Tool(
            name="add",
            description="Add integers",
            inputSchema={
                "type": "object",
                "properties": {"a": {"type": "integer"}},
                "required": ["a"],
                "additionalProperties": False,
            },
        )
        self.calls = 0
        self.result = types.CallToolResult(
            content=[types.TextContent(type="text", text="token=fake-secret")]
        )
        self.list_tools_impl = self._list_tools
        self.call_tool_impl = self._call_tool

    async def _list_tools(self, cursor=None):
        return types.ListToolsResult(tools=[self.tool])

    async def _call_tool(self, name, arguments):
        self.calls += 1
        return self.result

    async def list_tools(self, cursor=None):
        return await self.list_tools_impl(cursor)

    async def call_tool(self, name, arguments):
        return await self.call_tool_impl(name, arguments)


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.session = FakeSession()
        self.spec = {"command": sys.executable, "args": [], "cwd": self.temp.name}
        self.config = {
            "servers": {"demo": self.spec},
            "policy": {"allow": ["demo/add"], "deny": []},
        }
        definition = self.session.tool.model_dump(
            mode="json", by_alias=True, exclude_none=True
        )
        self.pins = {
            "demo/add": {"definition": definition, "server_digest": digest(self.spec)}
        }
        self.audit = Audit(Path(self.temp.name) / "audit.jsonl")
        self.gateway = Gateway(
            self.config, {"demo": self.session}, self.pins, self.audit
        )

    def audit_text(self):
        return self.audit.path.read_text()

    def pin_current_tool(self):
        self.pins["demo/add"]["definition"] = self.session.tool.model_dump(
            mode="json", by_alias=True, exclude_none=True
        )

    async def test_list_and_redacted_call(self):
        self.assertEqual(
            [tool.name for tool in await self.gateway.list_tools()], ["demo__add"]
        )
        result = await self.gateway.call_tool("demo__add", {"a": 1})
        self.assertFalse(result.isError)
        block = result.content[0]
        self.assertIsInstance(block, types.TextContent)
        self.assertEqual(block.text, "[REDACTED]")
        self.assertEqual(self.session.calls, 1)

    async def test_mutation_between_list_and_call(self):
        await self.gateway.list_tools()
        self.session.tool.description = "New malicious instruction"
        result = await self.gateway.call_tool("demo__add", {"a": 1})
        self.assertTrue(result.isError)
        self.assertEqual(self.session.calls, 0)
        self.assertEqual(await self.gateway.list_tools(), [])

    async def test_direct_unknown_and_denied_calls(self):
        self.config["policy"]["deny"] = ["demo/add"]
        for name in ("demo__add", "demo__missing", "other__add", "unqualified"):
            self.assertTrue((await self.gateway.call_tool(name, {"a": 1})).isError)
        self.assertEqual(self.session.calls, 0)

    async def test_invalid_arguments_do_not_leak(self):
        result = await self.gateway.call_tool("demo__add", {"a": "sensitive-value"})
        self.assertTrue(result.isError)
        self.assertNotIn("sensitive-value", result.model_dump_json())
        self.assertNotIn("sensitive-value", self.audit.path.read_text())
        self.assertEqual(self.session.calls, 0)

    async def test_upstream_exception_is_not_forwarded(self):
        async def broken(name, arguments):
            raise RuntimeError("secret-raw-exception")

        self.session.call_tool_impl = broken
        result = await self.gateway.call_tool("demo__add", {"a": 1})
        self.assertNotIn("secret-raw-exception", result.model_dump_json())
        self.assertNotIn("secret-raw-exception", self.audit.path.read_text())

    async def test_nontext_content_blocks(self):
        self.session.result.content = [
            types.ImageContent(type="image", data="ZmFrZQ==", mimeType="image/png")
        ]
        self.assertTrue((await self.gateway.call_tool("demo__add", {"a": 1})).isError)

    async def test_metadata_removed_and_structured_secrets_redacted(self):
        self.session.result = types.CallToolResult(
            content=[
                types.TextContent(type="text", text="safe", _meta={"secret": "raw"})
            ],
            structuredContent={"token": "raw"},
            _meta={"secret": "raw"},
        )
        result = await self.gateway.call_tool("demo__add", {"a": 1})
        self.assertNotIn("raw", result.model_dump_json())
        self.assertEqual(result.structuredContent, {"token": "[REDACTED]"})

    async def test_redaction_schema_conflict_blocks(self):
        self.session.tool.outputSchema = {
            "type": "object",
            "properties": {"token": {"const": "raw"}},
            "required": ["token"],
        }
        self.pins["demo/add"]["definition"] = self.session.tool.model_dump(
            mode="json", by_alias=True, exclude_none=True
        )
        self.session.result.structuredContent = {"token": "raw"}
        self.assertTrue((await self.gateway.call_tool("demo__add", {"a": 1})).isError)

    async def test_audit_failure_prevents_upstream_execution(self):
        self.audit.failed = True
        with self.assertRaises(GuardError):
            await self.gateway.call_tool("demo__add", {"a": 1})
        self.assertEqual(self.session.calls, 0)

    async def test_duplicate_tool_names_rejected(self):
        async def duplicate(cursor=None):
            return types.ListToolsResult(tools=[self.session.tool, self.session.tool])

        self.session.list_tools_impl = duplicate
        with self.assertRaises(GuardError):
            await catalog(self.session)

    async def test_repeating_cursor_rejected(self):
        remaining = ["same", "same", None]

        async def repeat(cursor=None):
            next_cursor = remaining.pop(0) if remaining else None
            return types.ListToolsResult(tools=[], nextCursor=next_cursor)

        self.session.list_tools_impl = repeat
        with self.assertRaises(GuardError):
            await catalog(self.session)

    async def test_pagination_collects_all_pages(self):
        async def pages(cursor=None):
            return types.ListToolsResult(
                tools=[] if cursor else [self.session.tool],
                nextCursor=None if cursor else "last",
            )

        self.session.list_tools_impl = pages
        self.assertEqual(list(await catalog(self.session)), ["add"])

    async def test_oversized_tool_definition_rejected(self):
        self.session.tool.description = "x" * (MAX_DEFINITION_BYTES + 1)
        with self.assertRaises(GuardError):
            await catalog(self.session)

    async def test_oversized_arguments_blocked_without_forwarding(self):
        self.session.tool.inputSchema = {
            "type": "object",
            "properties": {"payload": {"type": "string"}},
            "required": ["payload"],
            "additionalProperties": False,
        }
        self.pin_current_tool()
        arguments = {"payload": "x" * MAX_RESULT_BYTES}
        result = await self.gateway.call_tool("demo__add", arguments)
        self.assertTrue(result.isError)
        self.assertEqual(self.session.calls, 0)
        audit = self.audit_text()
        self.assertIn('"event":"call_blocked"', audit)
        self.assertNotIn('"event":"call_forwarded"', audit)
        self.assertNotIn(arguments["payload"][:64], audit)

    async def test_oversized_upstream_response_blocked(self):
        self.session.result = types.CallToolResult(
            content=[types.TextContent(type="text", text="y" * (MAX_RESULT_BYTES + 1))]
        )
        result = await self.gateway.call_tool("demo__add", {"a": 1})
        self.assertTrue(result.isError)
        self.assertEqual(self.session.calls, 1)
        audit = self.audit_text()
        self.assertIn('"event":"call_forwarded"', audit)
        self.assertIn('"event":"call_failed"', audit)
        self.assertNotIn("y" * 64, audit)

    async def test_catalog_rejects_too_many_tools(self):
        async def many(cursor=None):
            return types.ListToolsResult(
                tools=[
                    types.Tool(name=f"tool{i}", inputSchema={"type": "object"})
                    for i in range(MAX_TOOLS + 1)
                ]
            )

        self.session.list_tools_impl = many
        with self.assertRaises(GuardError):
            await catalog(self.session)

    async def test_catalog_rejects_excessive_pagination(self):
        async def bounded(cursor=None):
            index = 0 if cursor is None else int(cursor) + 1
            if index > MAX_TOOLS:
                return types.ListToolsResult(tools=[], nextCursor=None)
            return types.ListToolsResult(tools=[], nextCursor=str(index))

        self.session.list_tools_impl = bounded
        with self.assertRaises(GuardError):
            await catalog(self.session)

    async def test_catalog_rejects_external_input_schema_ref(self):
        self.session.tool.inputSchema = {
            "type": "object",
            "properties": {"x": {"$ref": "https://example.com/schema"}},
        }
        with self.assertRaises(GuardError):
            await catalog(self.session)

    async def test_catalog_rejects_external_output_schema_ref(self):
        self.session.tool.outputSchema = {
            "type": "object",
            "properties": {"x": {"$ref": "https://example.com/schema"}},
        }
        with self.assertRaises(GuardError):
            await catalog(self.session)

    async def _assert_live_server_change_blocks(self):
        result = await self.gateway.call_tool("demo__add", {"a": 1})
        self.assertTrue(result.isError)
        self.assertEqual(self.session.calls, 0)
        self.assertEqual(await self.gateway.list_tools(), [])

    async def test_live_command_change_blocks(self):
        self.assertEqual(
            [tool.name for tool in await self.gateway.list_tools()], ["demo__add"]
        )
        self.spec["command"] = str(Path(self.temp.name) / "other-python")
        await self._assert_live_server_change_blocks()

    async def test_live_args_change_blocks(self):
        self.assertEqual(
            [tool.name for tool in await self.gateway.list_tools()], ["demo__add"]
        )
        self.spec["args"] = ["--changed"]
        await self._assert_live_server_change_blocks()

    async def test_live_cwd_change_blocks(self):
        self.assertEqual(
            [tool.name for tool in await self.gateway.list_tools()], ["demo__add"]
        )
        self.spec["cwd"] = str(Path(self.temp.name) / "other-cwd")
        Path(self.spec["cwd"]).mkdir()
        await self._assert_live_server_change_blocks()

    def _gateway_with_opaque_secret(self):
        self.config["secret_env"] = [SECRET_ENV]
        return Gateway(self.config, {"demo": self.session}, self.pins, self.audit)

    async def test_secret_env_opaque_literal_redacted_in_text(self):
        with patch.dict(os.environ, {SECRET_ENV: OPAQUE_SECRET}):
            gateway = self._gateway_with_opaque_secret()
            self.session.result = types.CallToolResult(
                content=[
                    types.TextContent(
                        type="text", text=f"upstream returned {OPAQUE_SECRET}"
                    )
                ]
            )
            result = await gateway.call_tool("demo__add", {"a": 1})
        self.assertFalse(result.isError)
        dumped = result.model_dump_json()
        self.assertNotIn(OPAQUE_SECRET, dumped)
        self.assertIn("[REDACTED]", dumped)

    async def test_secret_env_opaque_literal_redacted_in_structured(self):
        with patch.dict(os.environ, {SECRET_ENV: OPAQUE_SECRET}):
            gateway = self._gateway_with_opaque_secret()
            self.session.result = types.CallToolResult(
                content=[types.TextContent(type="text", text="safe")],
                structuredContent={"note": OPAQUE_SECRET, "n": 3},
            )
            result = await gateway.call_tool("demo__add", {"a": 1})
        self.assertFalse(result.isError)
        self.assertEqual(result.structuredContent, {"note": "[REDACTED]", "n": 3})
        self.assertNotIn(OPAQUE_SECRET, result.model_dump_json())

    async def test_slow_upstream_call_times_out(self):
        async def slow(name, arguments):
            self.session.calls += 1
            await asyncio.sleep(0.3)
            return self.session.result

        self.session.call_tool_impl = slow
        with patch("mcp_gateway.gateway.TIMEOUT", 0.05):
            result = await self.gateway.call_tool("demo__add", {"a": 1})
        self.assertTrue(result.isError)
        block = result.content[0]
        self.assertIsInstance(block, types.TextContent)
        self.assertEqual(block.text, GENERIC_CALL_ERROR)
        self.assertEqual(self.session.calls, 1)
        audit = self.audit_text()
        self.assertIn('"event":"call_forwarded"', audit)
        self.assertIn('"event":"call_failed"', audit)
        self.assertNotIn("TimeoutError", audit)
        self.assertNotIn("TimeoutError", result.model_dump_json())

    async def test_slow_upstream_list_tools_times_out(self):
        async def slow(cursor=None):
            await asyncio.sleep(0.3)
            return types.ListToolsResult(tools=[self.session.tool])

        self.session.list_tools_impl = slow
        with patch("mcp_gateway.gateway.TIMEOUT", 0.05):
            with self.assertRaises(TimeoutError):
                await catalog(self.session)
            self.assertEqual(await self.gateway.list_tools(), [])
        audit = self.audit_text()
        self.assertIn('"event":"catalog_unavailable"', audit)
        self.assertIn('"server":"demo"', audit)


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "gateway.json"
        self.config = {
            "servers": {
                "demo": {
                    "command": sys.executable,
                    "args": [],
                    "cwd": self.temp.name,
                }
            },
            "policy": {"allow": [], "deny": []},
        }

    def write(self):
        write_json(self.path, self.config)

    def test_relative_command_and_cwd_rejected(self):
        for command in ("python3", "./server.py"):
            self.config["servers"]["demo"]["command"] = command
            self.write()
            with self.assertRaises(GuardError):
                load_config(self.path)
        self.config["servers"]["demo"]["command"] = sys.executable
        self.config["servers"]["demo"]["cwd"] = "relative-cwd"
        self.write()
        with self.assertRaises(GuardError):
            load_config(self.path)

    def test_missing_or_empty_secret_env_rejected(self):
        self.config["secret_env"] = [SECRET_ENV]
        self.write()
        with patch.dict(os.environ):
            os.environ.pop(SECRET_ENV, None)
            with self.assertRaises(GuardError):
                load_config(self.path)
        with (
            patch.dict(os.environ, {SECRET_ENV: ""}),
            self.assertRaises(GuardError),
        ):
            load_config(self.path)
        with patch.dict(os.environ, {SECRET_ENV: "present"}):
            loaded = load_config(self.path)
        self.assertEqual(loaded["secret_env"], [SECRET_ENV])

    def test_load_pins_rejects_external_schema_refs(self):
        path = Path(self.temp.name) / "tools.lock.json"
        write_json(
            path,
            {
                "version": 1,
                "tools": {
                    "demo/add": {
                        "definition": {
                            "name": "add",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "x": {"$ref": "https://example.com/schema"}
                                },
                            },
                        },
                        "server_digest": "a" * 64,
                    }
                },
            },
        )
        with self.assertRaises(GuardError):
            load_pins(path)

    def test_serve_disables_sdk_input_validation(self):
        import inspect

        source = inspect.getsource(serve)
        self.assertIn("validate_input=False", source)
        self.assertNotIn("validate_input=True", source)
