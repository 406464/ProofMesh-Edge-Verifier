#!/usr/bin/env python3
"""Synthetic fixtures only. The optional SDK test redirects transport to loopback."""

import io
import os
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

import publish_r2_packs as publish


ENDPOINT = "https://" + "0" * 32 + ".eu.r2.cloudflarestorage.com"
ENV = {
    "PMEV_R2_PUBLISH_ENDPOINT": ENDPOINT,
    "PMEV_R2_PUBLISH_BUCKET": "test-bucket",
    "PMEV_R2_PUBLISH_ACCESS_KEY_ID": "1" * 32,
    "PMEV_R2_PUBLISH_SECRET_ACCESS_KEY": "2" * 64,
}
ROW = "base-e7-0000\t" + "a" * 64 + "\t5\tleanprover/lean4:v4.36.0\t1\t20\n"
KEY = "packs/test/base-e7-0000"
FAKE_PACKER = """#!/usr/bin/python3
import os, sys
from pathlib import Path
cmd, src, out, threshold, *keys = sys.argv[1:]
assert (cmd, threshold, keys) == ("unpack", "2", ["a" * 64, "b" * 64])
assert "PMEV_R2_PUBLISH_SECRET_ACCESS_KEY" not in os.environ
assert Path(src).parent.stat().st_mode & 0o777 == 0o700
print("pmt_hidden_verifier_output", file=sys.stderr)
assert (Path(src)/"base-e7-0000.ltoc").read_bytes() == b"signed"
Path(out).mkdir()
(Path(out)/"Check.olean").touch()
"""


class Store:
    class exceptions:
        class NoSuchKey(Exception):
            pass

        class ClientError(Exception):
            response = {"ResponseMetadata": {"HTTPStatusCode": 412}}

    def __init__(self):
        self.data, self.gets, self.puts = {}, [], []

    def get_object(self, Bucket, Key):
        self.gets.append(Key)
        if Key not in self.data:
            raise self.exceptions.NoSuchKey()
        return {"Body": io.BytesIO(self.data[Key]), "ContentLength": len(self.data[Key])}

    def put_object(self, Bucket, Key, Body, IfNoneMatch, ContentLength, ContentType):
        assert IfNoneMatch == "*"
        self.puts.append(Key)
        if Key in self.data:
            raise self.exceptions.ClientError()
        self.data[Key] = Body.read()
        assert len(self.data[Key]) == ContentLength

    def close(self):
        pass


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux publisher")
class PublisherTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.packs = self.tmp / "packs"
        self.packs.mkdir()
        self.index = self.packs / "packs.tsv"
        self.index.write_text(ROW)
        self.files = {".lcas": b"small", ".obao": b"", ".ltoc": b"signed"}
        for suffix, value in self.files.items():
            (self.packs / ("base-e7-0000" + suffix)).write_bytes(value)
        tool = self.tmp / "fake-pack"
        tool.write_text(FAKE_PACKER)
        tool.chmod(0o700)
        self.args = ["--packs", str(self.packs), "--snapshot", "test", "--threshold", "2",
                     "--public-key", "a" * 64, "--public-key", "b" * 64, "--packer", str(tool)]
        env = patch.dict(os.environ, ENV | {"TMPDIR": str(self.tmp), "HOME": str(self.tmp)}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        resolve = socket.getaddrinfo

        def only_local(host, *args, **kwargs):
            self.assertEqual(host, "127.0.0.1")
            return resolve(host, *args, **kwargs)

        guard = patch.object(socket, "getaddrinfo", only_local)
        guard.start()
        self.addCleanup(guard.stop)

    def run_tool(self, *extra, expected=0):
        output = io.StringIO()
        with redirect_stderr(output), redirect_stdout(output):
            try:
                result = publish.main(self.args + list(extra))
            except SystemExit as exc:
                result = exc.code
        msg = output.getvalue()
        self.assertEqual(result, expected, msg)
        for secret in ("pmt_", "2" * 64, "1" * 32, "private-error", ENDPOINT):
            self.assertNotIn(secret, msg)
        self.assertFalse(list(self.tmp.glob("pmev-publish-*")))
        return msg

    def test_offline_default_and_fail_closed_inputs(self):
        with patch.object(publish, "publisher") as connect:
            self.assertIn("Offline plan", self.run_tool())
            self.run_tool("--pub", expected=2)
            self.run_tool("--publish", "--verify", expected=2)
            self.run_tool("--publish", "--threshold", "3", expected=2)
            self.run_tool("--publish", "--public-key", "A" * 64, expected=2)
            self.run_tool("--publish", "--token", "pmt_secret", expected=2)
            self.run_tool("--publish", "--packer", "/bin/true", expected=2)
            for name in [".", "..", "../outside", "a/b", "%2e", "x?", "x\\y", "x" * 129]:
                self.run_tool("--publish", "--snapshot", name, expected=2)
            (self.packs / "base-e7-0000.ltoc").write_bytes(b"draft")
            self.assertIn("unpack failed", self.run_tool("--publish", expected=2))
            connect.assert_not_called()

    def test_index_and_object_checks_before_network(self):
        with patch.object(publish, "publisher") as connect:
            for bad in ["", ROW * 2, ROW + ROW.replace("e7", "e8"), ROW.replace("base", "../bad"),
                        ROW.replace("base", "bad%00"), ROW.replace("a" * 64, "x" * 64),
                        ROW.replace("\t5\t", "\t6\t"), ROW.replace("v4.36", "nightly"),
                        ROW.replace("base", "bad\rname"), ROW.replace("base", "a" * 600)]:
                self.index.write_text(bad)
                self.run_tool("--publish", expected=2)
            self.index.write_text(ROW)
            (self.packs / "base-e7-0000.obao").write_bytes(b"oversized")
            self.run_tool("--publish", expected=2)
            (self.packs / "base-e7-0000.obao").write_bytes(b"")
            (self.packs / "secret.key").write_text("pmt_not_an_artifact")
            self.run_tool("--publish", expected=2)
            connect.assert_not_called()

    def test_refuse_linked_and_special_files(self):
        linked = self.tmp / "linked"
        linked.symlink_to(self.packs, target_is_directory=True)
        with patch.object(publish, "publisher") as connect:
            self.run_tool("--publish", "--packs", str(linked), expected=2)
            real = self.tmp / "actual.tsv"
            self.index.rename(real)
            self.index.symlink_to(real)
            self.run_tool("--publish", expected=2)
            self.index.unlink()
            self.index.hardlink_to(real)
            self.run_tool("--publish", expected=2)
            real.unlink()
            outboard = self.packs / "base-e7-0000.obao"
            outboard.unlink()
            os.mkfifo(outboard)
            self.run_tool("--publish", expected=2)
            connect.assert_not_called()

    def test_publish_private_copy_resume_and_verify(self):
        remote = Store()

        def swap_source(*_):
            (self.packs / "base-e7-0000.lcas").write_bytes(b"other")
            return remote, "test-bucket"

        with patch.object(publish, "publisher", side_effect=swap_source):
            self.run_tool("--publish")
        self.assertEqual(remote.data, {KEY + ext: b for ext, b in self.files.items()})
        self.assertEqual(remote.puts, list(remote.data))
        self.assertEqual(remote.gets, remote.puts * 2)
        (self.packs / "base-e7-0000.lcas").write_bytes(b"small")
        with patch.object(publish, "publisher", return_value=(remote, "test-bucket")):
            self.run_tool("--publish")
            self.run_tool("--verify")
            del remote.data[KEY + ".lcas"]
            self.run_tool("--verify", expected=2)
            remote.data[KEY + ".ltoc"] = b"alter!"
            self.assertIn("differs", self.run_tool("--publish", expected=2))
            self.assertEqual(len(remote.puts), 3)
            remote.data[KEY + ".ltoc"] = b"signed"
            self.run_tool("--publish")
            self.assertEqual(remote.puts[3:], [KEY + ".lcas"])

    def test_private_copy_rechecked_before_put(self):
        remote = Store()

        def replace_copy(items, _):
            items[0].path.unlink()
            items[0].path.write_bytes(b"wrong")
            return remote, "test-bucket"

        with patch.object(publish, "publisher", side_effect=replace_copy):
            self.assertIn("private copy changed", self.run_tool("--publish", expected=2))
        self.assertEqual(remote.puts, [])

    def test_multiple_packs_and_bounded_reads(self):
        size = publish.CHUNK + 1
        self.index.write_text(ROW + ROW.replace("0000", "0001").replace("a" * 64, "b" * 64)
                              .replace("\t5\t", f"\t{size}\t"))
        for ext, body in {".lcas": b"x" * size, ".obao": b"y" * 4096, ".ltoc": b"signed"}.items():
            (self.packs / ("base-e7-0001" + ext)).write_bytes(body)
        remote = Store()
        with patch.object(publish, "publisher", return_value=(remote, "test-bucket")):
            plan = self.run_tool().splitlines()[1]
            self.assertIn(plan, self.run_tool("--publish"))
        self.assertEqual([Path(key).suffix for key in remote.puts], [".lcas"] * 2 + [".obao"] * 2 + [".ltoc"] * 2)
        stream = io.BytesIO(b"x" * size)
        with patch.object(stream, "read", wraps=stream.read) as read:
            publish.digest(stream, size)
            self.assertTrue(all(0 < call.args[0] <= publish.CHUNK for call in read.call_args_list))
        for body in [b"short", b"toolong"]:
            with self.assertRaises(publish.PublishError):
                publish.digest(io.BytesIO(body), 6)

    def test_race_or_corrupt_readback_stops_on_conflict(self):
        for raced in (True, False):
            remote = Store()

            def conflict(**params):
                remote.data[params["Key"]] = b"other"
                if raced:
                    raise remote.exceptions.ClientError()

            remote.put_object = conflict
            with patch.object(publish, "publisher", return_value=(remote, "test-bucket")):
                self.assertIn("differs", self.run_tool("--publish", expected=2))
                self.assertEqual(len(remote.data), 1)

    def test_endpoint_credentials_and_errors_are_private(self):
        for endpoint in ("http://127.0.0.1", ENDPOINT + ":443", ENDPOINT + ".invalid", ENDPOINT + "/",
                         ENDPOINT + "?x", ENDPOINT.replace("://", "://pmt_user@")):
            with patch.dict(os.environ, PMEV_R2_PUBLISH_ENDPOINT=endpoint):
                self.assertIn("invalid publisher", self.run_tool("--verify", expected=2))
        with patch.dict(os.environ, PMEV_R2_PUBLISH_SECRET_ACCESS_KEY="pmt_secret",
                        AWS_SECRET_ACCESS_KEY="2" * 64):
            self.assertIn("dedicated", self.run_tool("--publish", expected=2))
        with patch.object(publish, "publisher", side_effect=RuntimeError("private-error")):
            self.run_tool("--publish", expected=2)

    @unittest.skipUnless(find_spec("botocore"), "optional botocore loopback test")
    def test_botocore_signed_conditional_put_and_get_on_loopback(self):
        wire, data = [], {}

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def reply(self, status, body):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                wire.append(("GET", self.path))
                if self.path not in data:
                    self.reply(404, b"<Error><Code>NoSuchKey</Code></Error>")
                else:
                    self.reply(200, data[self.path])

            def do_PUT(self):
                wire.append(("PUT", self.path))
                if self.headers.get("If-None-Match") != "*" or "AWS4-HMAC-SHA256" not in self.headers["Authorization"]:
                    self.reply(400, b"")
                    return
                data[self.path] = self.rfile.read(int(self.headers["Content-Length"]))
                # Model a concurrent writer with identical bytes on the first key.
                if len(data) == 1:
                    self.reply(412, b"<Error><Code>PreconditionFailed</Code></Error>")
                else:
                    self.reply(200, b"")

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            make_client = publish.publisher

            def local_only(items, writable):
                client, bucket = make_client(items, writable)
                transport = client._endpoint.http_session
                send = transport.send

                def loopback(request):
                    self.assertTrue(request.url.startswith(ENDPOINT + "/"))
                    request.url = f"http://127.0.0.1:{server.server_port}" + request.url[len(ENDPOINT):]
                    return send(request)

                transport.send = loopback
                return client, bucket

            try:
                with patch.object(publish, "publisher", side_effect=local_only):
                    self.run_tool("--publish")
                    self.run_tool("--verify")
                item = publish.Artifact(self.index, KEY + ".ltoc", 0, b"")
                client, bucket = local_only([item], True)
                try:
                    with self.assertRaises(publish.PublishError):
                        client.get_object(Bucket=bucket, Key="outside")
                    with self.assertRaises(publish.PublishError):
                        client.put_object(Bucket=bucket, Key=item.key, Body=b"unconditional")
                finally:
                    client.close()
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(len(wire), 12)
            self.assertEqual(data, {"/test-bucket/" + KEY + ext: b for ext, b in self.files.items()})


if __name__ == "__main__":
    unittest.main()
