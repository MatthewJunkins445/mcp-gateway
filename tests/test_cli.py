import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from mcp_gateway.cli import main
from mcp_gateway.security import digest
from mcp_gateway.state import read_json, write_json


class ApprovalErrorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.candidate_path = self.state / "candidate.json"

    def approve(self):
        errors = StringIO()
        argv = [
            "mcp-gateway",
            "--state",
            str(self.state),
            "approve",
            "--tool",
            "demo/add",
            "--digest",
            "wrong-digest",
        ]
        with patch("sys.argv", argv), redirect_stderr(errors):
            status = main()
        self.assertEqual(status, 1)
        self.assertFalse((self.state / "tools.lock.json").exists())
        return errors.getvalue()

    def test_digest_mismatch_explains_recovery_without_exposing_candidate(self):
        write_json(
            self.candidate_path, {"version": 1, "tools": {}, "private": "DO_NOT_EXPOSE"}
        )
        before = self.candidate_path.read_bytes()
        error = self.approve()
        self.assertIn("Candidate changed; review its diff again", error)
        self.assertNotIn("DO_NOT_EXPOSE", error)
        self.assertEqual(self.candidate_path.read_bytes(), before)

    def test_missing_candidate_tells_operator_to_discover(self):
        self.assertIn("run discover first", self.approve())

    def test_unexpected_errors_still_use_generic_message(self):
        write_json(self.candidate_path, {"version": 1, "tools": {}})
        with patch(
            "mcp_gateway.cli.read_json", side_effect=RuntimeError("DO_NOT_EXPOSE")
        ):
            error = self.approve()
        self.assertIn("Check configuration, state integrity", error)
        self.assertNotIn("DO_NOT_EXPOSE", error)


class ApprovalBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.config_path = self.root / "gateway.json"
        self.spec = {"command": sys.executable, "args": [], "cwd": str(self.root)}
        self.config = {
            "servers": {"demo": self.spec},
            "policy": {"allow": ["demo/add"], "deny": []},
        }
        write_json(self.config_path, self.config)
        self.definition = {
            "name": "add",
            "description": "Add integers",
            "inputSchema": {"type": "object"},
        }

    def write_candidate(self, definition=None, spec=None):
        candidate = {
            "version": 1,
            "tools": {
                "demo/add": {
                    "definition": definition or self.definition,
                    "server_digest": digest(spec or self.spec),
                }
            },
        }
        write_json(self.state / "candidate.json", candidate)
        return digest(candidate)

    def approve(self, candidate_digest):
        errors = StringIO()
        output = StringIO()
        argv = [
            "mcp-gateway",
            "--config",
            str(self.config_path),
            "--state",
            str(self.state),
            "approve",
            "--tool",
            "demo/add",
            "--digest",
            candidate_digest,
        ]
        with (
            patch("sys.argv", argv),
            redirect_stderr(errors),
            redirect_stdout(output),
        ):
            status = main()
        return status, errors.getvalue(), output.getvalue()

    def test_approve_succeeds_with_matching_candidate(self):
        status, error, output = self.approve(self.write_candidate())
        self.assertEqual(status, 0, error)
        self.assertIn("Approved pin", output)
        lock = read_json(self.state / "tools.lock.json")
        self.assertIn("demo/add", lock["tools"])

    def test_approve_rejects_changed_server_args(self):
        candidate_digest = self.write_candidate()
        self.spec["args"] = ["--changed"]
        write_json(self.config_path, self.config)
        status, error, _output = self.approve(candidate_digest)
        self.assertEqual(status, 1)
        self.assertIn("Candidate does not match current server configuration", error)
        self.assertFalse((self.state / "tools.lock.json").exists())

    def test_approve_rejects_mismatched_tool_name(self):
        definition = {**self.definition, "name": "other"}
        status, error, _output = self.approve(self.write_candidate(definition))
        self.assertEqual(status, 1)
        self.assertIn("Candidate does not match current server configuration", error)
        self.assertFalse((self.state / "tools.lock.json").exists())
