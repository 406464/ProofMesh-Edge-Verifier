#!/usr/bin/env python3
# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Plan exact Lean 4.36.0 checker targets. Replay only on explicit request."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from without_core import without_core


REVISION = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
MODULE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*")

# Use Lean's own filename and Name semantics. Load the program from stdin
# with just the toolchain on LEAN_PATH. Additional roots are data, not imports.
# Count matching files, even when LeanChecker would coalesce duplicate names.
SCAN = """import Lean.Util.Path
import Lean.Data.Name
open Lean System

#eval show IO Unit from do
  let extra := (← IO.getEnv "PMEV_R21_LIBS").map SearchPath.parse |>.getD []
  let sp : Lean.SearchPath := extra ++ (← searchPathRef.get)
  let targets := ((← IO.getEnv "PMEV_R21_MODULES").getD "").splitOn ","
  let mut files := #[]
  for path in (← SearchPath.findAllWithExt sp "olean") do
    if let some m ← searchModuleNameOfFileName path sp then
      files := files.push (m, path)
  for target in targets do
    let mod := target.toName
    let hits := files.filter fun (m, _) => mod.isPrefixOf m
    let mut exact := false
    if let #[(m, file)] := hits then
      if m == mod then
        if let some resolved ← sp.findModuleWithExt "olean" mod then
          exact := (← IO.FS.realPath resolved) == (← IO.FS.realPath file)
    IO.println s!"{target} {hits.size} {exact}"
""".encode("utf-8")


class Refused(Exception):
    """A controlled failure without module contents, paths or tool output."""


def run(command, env, data=b""):
    child = subprocess.run(without_core(command), env=env, input=data,
                           capture_output=True, timeout=120)
    if child.returncode:
        raise Refused(f"tool exit {child.returncode}")
    return child.stdout.splitlines()


def parse_plan(lines, targets):
    if len(lines) != len(targets):
        raise Refused("incomplete inventory")
    result = []
    for line, target in zip(lines, targets):
        row = re.fullmatch(rb"(\S+) ([0-9]+) (true|false)", line)
        if not row or row[1] != target.encode("ascii"):
            raise Refused("unexpected inventory")
        count = int(row[2])
        result.append(dict(target=target, files=count, exact=count == 1 and row[3] == b"true"))
    return result


def probe(lean_bin, libs, targets, check):
    if (not targets or len(set(targets)) != len(targets)
            or any(not MODULE.fullmatch(m) or "pmt_" in m.lower() for m in targets)):
        raise Refused("expected distinct, simple module names")
    folder = lean_bin.resolve(strict=True)
    roots = [path.resolve(strict=True) for path in libs]
    if any(not p.is_dir() or os.pathsep in str(p) for p in [folder, *roots]):
        raise Refused("invalid library or toolchain directory")
    suffix = ".exe" if os.name == "nt" else ""
    lean, checker = [(folder / (name + suffix)).resolve(strict=True)
                     for name in ("lean", "leanchecker")]
    if lean.parent != folder or checker.parent != folder:
        raise Refused("use the real toolchain bin directory")
    env = {"PATH": str(folder), "LEAN_SYSROOT": str(folder.parent)}
    if "SystemRoot" in os.environ:
        env["SystemRoot"] = os.environ["SystemRoot"]
    version = run([str(lean), "--version"], env)
    expected = rf"Lean \(version 4\.36\.0, [\w.-]+, commit {REVISION}, Release\)"
    if len(version) != 1 or not re.fullmatch(expected.encode("ascii"), version[0]):
        raise Refused("unexpected Lean release")
    scan_env = env | {"PMEV_R21_MODULES": ",".join(targets)}
    if roots:
        env["LEAN_PATH"] = scan_env["PMEV_R21_LIBS"] = os.pathsep.join(map(str, roots))
    lines = run([str(lean), "--stdin", "-j1"], scan_env, SCAN)
    plan = parse_plan(lines, targets)
    print(json.dumps({"lean": version[0].decode("ascii"), "inventory": plan}), flush=True)
    if not all(entry["exact"] for entry in plan):
        raise Refused("expected one exact file per target; no replay started")
    if check:
        for name in targets:
            print(f"checking {name}", flush=True)
            lines = run([str(checker), "--verbose", name], env)
            if lines != [b"replaying " + name.encode("ascii")]:
                raise Refused("unexpected replay coverage")
        print(f"replayed {len(targets)} target(s)")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lean-bin", required=True, type=Path)
    parser.add_argument("--lib", action="append", type=Path, default=[],
                        help="trusted library root in search order; repeat as needed")
    parser.add_argument("--check", action="store_true", help="replay exact targets individually")
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args()
    try:
        probe(args.lean_bin, args.lib, args.targets, args.check)
    except Refused as exc:
        print(f"stopped: {exc}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print("stopped: tool timeout", file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError):
        print("stopped: invalid input or tool unavailable", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
