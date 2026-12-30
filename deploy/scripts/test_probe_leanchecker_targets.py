#!/usr/bin/env python3
# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Single-target replay policy. Real toolchain tests only enumerate filenames."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import probe_leanchecker_targets as probe


class PolicyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tools = Path(tmp.name)
        for name in ("lean", "leanchecker"):
            (self.tools / (name + (".exe" if os.name == "nt" else ""))).touch()
        self.version = f"Lean (version 4.36.0, test, commit {probe.REVISION}, Release)".encode()
        self.plan = b"A 1 true\nZ 1 true\n"

    def attempt(self, *results, targets=("A", "Z"), check=True):
        def invoke(cmd, **kwargs):
            self.calls.append((cmd, kwargs))
            reply = results[len(self.calls)-1]
            if isinstance(reply, BaseException):
                raise reply
            return subprocess.CompletedProcess(cmd, reply if isinstance(reply, int) else 0,
                                               reply if isinstance(reply, bytes) else b"", b"")

        self.calls = []
        args = ["probe", "--lean-bin", str(self.tools), "--lib", str(self.tools)]
        if check:
            args.append("--check")
        with patch.object(sys, "argv", args + list(targets)), \
                patch.object(subprocess, "run", invoke), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return probe.main()

    def test_expansion_missing_shadow_duplicate_or_unresolved_stops_whole_batch(self):
        for tail in [b"Z 2 false", b"Z 0 false", b"Z 1 false", b"Z 2 true", b"A 1 true", b""]:
            with self.subTest(tail=tail):
                self.assertEqual(self.attempt(self.version, b"A 1 true\n" + tail), 1)
                self.assertEqual(len(self.calls), 2)

    def test_invalid_or_duplicate_arguments_never_launch_a_tool(self):
        for names in [("A", "A"), ("../A",), ("A..B",), ("A,B",), ("A.pmt_",), ("A.B\n",)]:
            with self.subTest(names=names):
                self.assertEqual(self.attempt(targets=names), 1)
                self.assertEqual(self.calls, [])

    def test_release_mismatch_stops_before_inventory(self):
        other = self.version.replace(probe.REVISION.encode(), b"0"*40)
        self.assertEqual(self.attempt(other), 1)
        self.assertEqual(len(self.calls), 1)

    def test_inventory_only_and_separate_replays(self):
        self.assertEqual(self.attempt(self.version, self.plan, check=False), 0)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.attempt(self.version, self.plan, b"replaying A\r\n", b"replaying Z\n"), 0)
        self.assertEqual([cmd[-2:] for cmd, _ in self.calls[2:]],
                         [["--verbose", "A"], ["--verbose", "Z"]])
        self.assertNotIn("LEAN_PATH", self.calls[1][1]["env"])
        self.assertEqual(self.calls[2][1]["env"]["LEAN_PATH"], str(self.tools.resolve()))

    def test_abnormal_first_replay_is_never_retried_or_skipped(self):
        for err in [1, -11, subprocess.TimeoutExpired("checker", 120), b"", b"replaying Z",
                    b"replaying A\nreplaying A", b"replaying A\nreplaying A.More"]:
            with self.subTest(err=err):
                self.assertEqual(self.attempt(self.version, self.plan, err), 1)
                self.assertEqual(len(self.calls), 3)


@unittest.skipUnless(os.getenv("PMEV_LEAN_HOME"), "set PMEV_LEAN_HOME to Lean 4.36.0")
class ToolchainTest(unittest.TestCase):
    def test_real_prefix_and_leaf(self):
        tools = Path(os.environ["PMEV_LEAN_HOME"]) / "bin"
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(probe.Refused):
            probe.probe(tools, [], ["LeanExport", "LeanExport.Basic", "Std.Net", "Std.Net.Addr"], False)
        plan = json.loads(output.getvalue())["inventory"]
        self.assertEqual([(r["files"], r["exact"]) for r in plan],
                         [(3, False), (1, True), (2, False), (1, True)])

    def test_external_names_are_only_enumerated(self):
        tools = Path(os.environ["PMEV_LEAN_HOME"]) / "bin"
        with tempfile.TemporaryDirectory() as folder:
            lib = Path(folder)
            for name in ("R21", "R21/Child", "R21Other", "Solo/Child", "LeanExport/Basic"):
                fixture = lib / (name + ".olean")
                fixture.parent.mkdir(parents=True, exist_ok=True)
                fixture.touch()
            (lib / "Std").mkdir()
            output = io.StringIO()
            targets = ["R21", "R21.Child", "Solo", "Missing", "LeanExport.Basic", "Std.Net.Addr"]
            with redirect_stdout(output), self.assertRaises(probe.Refused):
                probe.probe(tools, [lib], targets, False)
            plan = json.loads(output.getvalue())["inventory"]
            # Prefix, exact leaf, only a child, absent, duplicate, hidden by an earlier Std root.
            self.assertEqual([(r["files"], r["exact"]) for r in plan],
                             [(2, False), (1, True), (1, False), (0, False), (2, False), (1, False)])


if __name__ == "__main__":
    unittest.main()
