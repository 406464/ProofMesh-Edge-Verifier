#!/usr/bin/env python3
# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Exercise an actual pmev-shadow process against two loopback-only fixtures.

Fresh journals, credentials and synthetic verdicts. No real verifier, Host,
Lean compilation, remote callback, service configuration or production data.
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from audit_m7 import audit

LOCAL = "127.0.0.1"
SUBMIT = "/v1/enqueue-lean"
STATUS = "/v1/status"
HISTORY = ("history-ok", "history-no")
REJECTED = {"history-no", "new-no", "different"}


class DrillError(Exception):
    """Only static descriptions are safe to display."""


def check(condition, description):
    if not condition:
        raise DrillError(description)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sample(name):
    headline = "theorem Demo.test : " + ("False" if name in REJECTED else "True")
    source = headline + " := by trivial\n"
    request = dict(schema_version=1, request_id=name, project_id="lab", bench_id="lean4",
                   manifest_version="m1", work_id=name, work_version=1, delivery_id=name,
                   capability="lean4:l1", environment_id="env-v1",
                   content_sha256=hashlib.sha256(source.encode()).hexdigest())
    return dict(request=request, source=source, signatures=[headline],
                allowed_imports=[], submitter_member_id="lab-submitter")


def sign(key, payload):
    return hmac.new(key.encode(), b"pm-verifier-v1\n" + payload.encode(), "sha256").hexdigest()


def result(name, candidate, key):
    rejected = name in REJECTED and not (candidate and name == "different")
    request = sample(name)["request"]
    payload = encode(dict(request, worker_id="lab-worker", lease_id="lease-0000000000000001",
                          epoch=1, attempt=1, trusted=True, detail="fixture",
                          outcome="failed" if rejected else "passed",
                          failure_class="proof_rejected" if rejected else None)).decode()
    if candidate and name == "wrong-key":
        key = secrets.token_hex(32)
    signed = dict(payload=payload, mac=sign(key, payload))
    return dict(request=request, state="completed", attempts=1, signed=signed)


@contextmanager
def verifier(candidate=False):
    """Each origin authenticates the relay before reading the request."""
    jobs = set()
    token, key = secrets.token_hex(32), secrets.token_hex(32)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, body):
            # Whitespace catches a relay that re-serializes the original reply.
            data = b" " + encode(body) + b"\n"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                return self.reply({"ok": True})
            self.send_error(404)

        def do_POST(self):
            if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token):
                return self.send_error(401)
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 4096:
                return self.send_error(400)
            body = json.loads(self.rfile.read(size))
            if self.path == SUBMIT:
                name = body["request"]["request_id"]
                if body != sample(name):
                    return self.send_error(409)
                status = "replayed" if name in jobs else "enqueued"
                jobs.add(name)
                return self.reply(dict(request_id=name, status=status))
            if self.path == STATUS and body["request_id"] in jobs:
                return self.reply(result(body["request_id"], candidate, key))
            self.send_error(404)

    with ThreadingHTTPServer((LOCAL, 0), Handler) as server:
        server.token, server.key = token, key
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def relay(binary, state, old, new):
    # Do not inherit a real verifier environment. Both upstreams are fixtures.
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "PATH") if k in os.environ}
    env.update(PM_SHADOW_STATE=str(state), PM_SHADOW_LANES="L1", PM_SHADOW_L1_BIND=f"{LOCAL}:0",
               PM_SHADOW_L1_PRIMARY_URL=f"http://{LOCAL}:{old.server_port}",
               PM_SHADOW_L1_CANDIDATE_URL=f"http://{LOCAL}:{new.server_port}",
               PM_SHADOW_L1_SUBMIT_TOKEN=old.token, PM_SHADOW_L1_CANDIDATE_TOKEN=new.token,
               PM_SHADOW_L1_PRIMARY_RECEIPT_KEYS=old.key,
               PM_SHADOW_L1_CANDIDATE_RECEIPT_KEYS=new.key,
               PM_SHADOW_L1_WORKER_ID="lab-worker")
    ready = threading.Event()
    port = None
    with subprocess.Popen([str(binary), "serve"], cwd=state, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        def listen():
            nonlocal port
            for line in proc.stderr:
                match = re.search(rb"\baddress=127\.0\.0\.1:(\d+)\b", line)
                if match and b"relaying to the previous verifier" in line:
                    port = int(match[1])
                    ready.set()
            ready.set()

        reader = threading.Thread(target=listen, daemon=True)
        reader.start()
        try:
            check(ready.wait(15) and port and proc.poll() is None, "relay startup failed")
            yield port
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            reader.join()


def call(port, token, path, obj=None):
    with closing(HTTPConnection(LOCAL, port, timeout=6)) as conn:
        if obj is None:
            conn.request("GET", path)
        else:
            conn.request("POST", path, encode(obj), {"Content-Type": "application/json",
                                                     "Authorization": "Bearer " + token})
        response = conn.getresponse()
        data = response.read(262144)
        check(response.status == 200 and len(data) < 262144, "unexpected HTTP result")
        return data


def check_status(port, old, name):
    data = call(port, old.token, STATUS, {"request_id": name})
    expected = result(name, False, old.key)
    check(data == b" " + encode(expected) + b"\n", "primary reply changed")
    signed = json.loads(data)["signed"]
    check(len(json.loads(signed["payload"])) == 19 and
          hmac.compare_digest(sign(old.key, signed["payload"]), signed["mac"]),
          "primary receipt verification failed")
    return data


def submit(port, old, name, ack="enqueued"):
    answer = call(port, old.token, SUBMIT, sample(name))
    check(json.loads(answer) == dict(request_id=name, status=ack), "unexpected acknowledgement")
    return check_status(port, old, name)


def wait_for(state, expected, submissions):
    """Close every read before waiting. The relay journals asynchronously."""
    stop = time.monotonic() + 30
    uri = (state / "shadow.db").as_uri() + "?mode=ro"
    while time.monotonic() < stop:
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            jobs = {name: (cls, kind, primary, candidate)
                    for name, cls, kind, primary, candidate in db.execute("""
                        SELECT request_id, class, kind, primary_verdict, candidate_verdict
                        FROM jobs WHERE lane='L1'
                    """)}
            acks = list(db.execute("""
                SELECT kind, primary_code, candidate_code FROM submissions WHERE lane='L1'
            """))
        if (len(acks) == submissions and all(a[0] for a in acks)
                and len(jobs) == len(expected) and all(j[1] for j in jobs.values())):
            check({name: row[:2] for name, row in jobs.items()} == expected,
                  "incorrect job comparison")
            return {name: row[2:] for name, row in jobs.items()}, acks
        time.sleep(0.1)
    raise DrillError("comparison did not finish")


def exercise(binary):
    with tempfile.TemporaryDirectory(prefix="m7-drill-") as scratch, verifier() as old:
        good, faults = (Path(scratch).resolve() / name for name in ("good", "faults"))
        good.mkdir()
        faults.mkdir()
        history = [submit(old.server_port, old, name) for name in HISTORY]

        with verifier(True) as new, relay(binary, good, old, new) as port:
            check([check_status(port, old, n) for n in HISTORY] == history, "missing history")
            first = submit(port, old, "new-ok")
            submit(port, old, "new-no")
            check(submit(port, old, "new-ok", "replayed") == first, "replay changed receipt")
            expected = {name: ("match", "verdict") for name in ("new-ok", "new-no")}
            decisions, acks = wait_for(good, expected, 3)
            check(decisions == {"new-ok": ("passed", "passed"), "new-no": ("rejected", "rejected")},
                  "wrong primary or candidate verdict")
            check(acks.count(("acknowledged", "enqueued", "enqueued")) == 2 and
                  acks.count(("acknowledged", "replayed", "replayed")) == 1,
                  "missing submission or replay")
            clean = audit(good, {"L1": (3, 2)}, 2)
            check(clean["complete"], "clean journal failed audit")

        # Separate fault journal. The primary result must survive every fault.
        with verifier(True) as new, relay(binary, faults, old, new) as port:
            submit(port, old, "different")
            submit(port, old, "wrong-key")
            expected = {"different": ("divergence", "candidate_accepts"),
                        "wrong-key": ("divergence", "candidate_receipt_signature")}
            decisions, _ = wait_for(faults, expected, 2)
            check(decisions["different"] == ("rejected", "passed"), "wrong divergence direction")
            new.shutdown()
            new.server_close()
            submit(port, old, "offline")
            expected["offline"] = ("inconclusive", "not_mirrored")
            _, acks = wait_for(faults, expected, 3)
            check(acks.count(("candidate_unavailable", "enqueued", None)) == 1,
                  "outage not recorded")
            fault = audit(faults, {"L1": (3, 3)}, 2)
            check(not fault["complete"] and fault["decisions"] == fault["lost"] == 0 and
                  fault["lanes"]["L1"]["submission_gaps"] == 1,
                  "fault journal did not fail closed")

        # The test client's only route is now the old origin. No OS route changes.
        start = time.monotonic()
        direct = old.server_port
        check(json.loads(call(direct, old.token, "/healthz"))["ok"], "primary not healthy")
        submit(direct, old, "after-return")
        check([check_status(direct, old, n) for n in HISTORY] == history, "history changed")
        elapsed = round((time.monotonic() - start) * 1000, 2)
        return dict(scope="synthetic_loopback", clean=clean["lanes"]["L1"],
                    faults=sorted(kind for _, kind in expected.values()), submission_outage=True,
                    history_verified=2, direct_recheck_ms=elapsed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shadow", required=True, type=Path, help="trusted pmev-shadow binary")
    args = parser.parse_args()
    try:
        print(json.dumps(exercise(args.shadow.resolve(strict=True)), sort_keys=True))
    except DrillError as exc:
        print(f"M7 drill failed: {exc}", file=sys.stderr)
        return 1
    except (OSError, HTTPException, sqlite3.Error, ValueError, KeyError,
            subprocess.SubprocessError):
        print("M7 drill could not complete. Check the local binary, HTTP and scratch directory.",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
