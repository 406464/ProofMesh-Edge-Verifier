#!/usr/bin/env python3
# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Offline Mode-M and leanchecker characterization. Only built-in fixtures run."""
import argparse
import collections
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from test_cook_base_pack import LEGACY, MODULE
from without_core import without_core


def probe(rounds, lean_bin=None):
    # Keep the compiler, checker and the checker's own lookup of lean together.
    if lean_bin is None:
        found = shutil.which("lean")
        if not found:
            raise SystemExit("pass --lean-bin pointing at Lean 4.36.0/bin")
        lean_bin = Path(found).parent
    lean_bin = lean_bin.resolve(strict=True)
    suffix = ".exe" if os.name == "nt" else ""
    tools = {name: (lean_bin / (name + suffix)).resolve(strict=True)
             for name in ("lean", "leanchecker")}
    if any(tool.parent != lean_bin for tool in tools.values()):
        raise SystemExit("lean and leanchecker must be in the same toolchain bin directory")

    with tempfile.TemporaryDirectory(prefix="pmev-mode-m-") as folder:
        root = Path(folder)
        env = {"PATH": str(lean_bin) + os.pathsep + os.environ["PATH"],
               "HOME": folder, "LEAN_PATH": folder}
        if "SystemRoot" in os.environ:
            env["SystemRoot"] = os.environ["SystemRoot"]

        def run(name, *args):
            return subprocess.run(without_core([str(tools[name]), *args]), cwd=root,
                                  env=env, capture_output=True, timeout=120)

        version = run("lean", "--version")
        version.check_returncode()
        version = version.stdout.decode("utf-8", errors="replace").strip()
        if not re.fullmatch(r"Lean \(version 4\.36\.0, [\w.-]+, commit [0-9a-f]+, Release\)", version):
            raise SystemExit("this experiment requires Lean 4.36.0")

        def compile_module(name, source):
            (root / f"{name}.lean").write_text(source, encoding="utf-8")
            result = run("lean", "-DautoImplicit=false", "-DmaxHeartbeats=400000",
                         "-j1", "-o", f"{name}.olean", f"{name}.lean")
            if result.returncode:
                raise SystemExit(f"fixture {name} failed with {result.returncode}")

        # Same originals as the import-order regression in test_cook_base_pack.py.
        compile_module("Z", MODULE.replace("A.", "Z."))
        compile_module("A", MODULE.replace("module\n", "module\npublic import Z\n"))
        compile_module("L", LEGACY)
        # A's declarations without the import of Z, for a disjoint triple.
        compile_module("I", MODULE.replace("A.", "I."))
        fixtures = {
            "Defs": "import Init\ndef two : Nat := 2\n",
            "Inst": "import Init\nstructure Wrap where\n  val : Nat\ninstance : Inhabited Wrap := ⟨⟨0⟩⟩\n",
            "Attr": "import Defs\n@[simp] theorem two_eq : two = 2 := rfl\n",
            "Option": "import Init\nset_option autoImplicit false\nexample : True := by trivial\n",
            "Private": "module\nprivate def hidden : Nat := 2\npublic def visible := hidden\n",
            "LeftBranch": "module\nimport all Private\npublic theorem left_ok : True := by\n  have h : hidden = 2 := rfl\n  trivial\n",
            "RightBranch": "module\nimport all Private\npublic theorem right_ok : True := by\n  have h : visible = 2 := rfl\n  trivial\n",
            "Join": "import LeftBranch\nimport RightBranch\n"
                    "theorem done : True ∧ True := by\n  exact ⟨left_ok, right_ok⟩\n",
        }
        for name, source in fixtures.items():
            compile_module(name, source)
        private = root / "Private.olean.private"
        private.rename(root / "withheld")
        try:
            missing = run("lean", "-j1", "-DautoImplicit=false", "-DmaxHeartbeats=400000",
                          "LeftBranch.lean")
            if missing.returncode != 1 or b"Private.olean.private" not in missing.stdout + missing.stderr:
                raise SystemExit(f"missing sidecar was not cleanly rejected ({missing.returncode})")
        finally:
            (root / "withheld").rename(private)
        counts = {}
        cases = [("A", "L", "Z"), ("Z", "L", "A"), ("I", "L", "Z"),
                 ("A", "Z"), ("A", "L"), ("L", "Z"), ("Z",), ("A",), ("L",), ("I",)]
        for targets in cases:
            results = collections.Counter()
            for _ in range(rounds):
                try:
                    result = run("leanchecker", "--verbose", *targets)
                    code = str(result.returncode)
                    if result.returncode == 0:
                        replayed = [line.removeprefix(b"replaying ") for line in result.stdout.splitlines()
                                    if line.startswith(b"replaying ")]
                        if sorted(replayed) != sorted(name.encode("ascii") for name in targets):
                            code = "incomplete"
                    results[code] += 1
                except subprocess.TimeoutExpired:
                    results["timeout"] += 1
            counts[" ".join(targets)] = dict(results)
        print(json.dumps({"lean": version, "rounds": rounds, "codes": counts,
                          "compiled": list(fixtures), "missing_private": missing.returncode}))
        # A joint failure is a measured finding. No failed single-target run is accepted.
        return int(any(counts[name] != {"0": rounds} for name in "ALZI"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, choices=range(1, 101), default=10)
    parser.add_argument("--lean-bin", type=Path, help="directory with Lean 4.36.0 and leanchecker")
    args = parser.parse_args()
    raise SystemExit(probe(args.rounds, args.lean_bin))
