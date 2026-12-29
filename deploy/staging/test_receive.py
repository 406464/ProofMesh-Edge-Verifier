"""Exercise the packaged server and the receiver without SSH or systemd."""
import gzip
import hashlib
import io
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from unittest import TestCase, main, mock

import receive


READY = """pmev_database_damaged 0
pmev_central_review_attached{environment="env-v1"} 1
pmev_canary_checker_attached{lane="L1"} 1
pmev_canaries_ready{lane="L1"} 0
"""


class Receiver(TestCase):
    def test_metrics_are_scoped_and_stock_may_be_empty(self):
        receive.check_metrics(READY, "env-v1")
        for old, new in (("env-v1", "env-v10"), ("L1", "L2"), ("damaged 0", "damaged 1"),
                         ('lane="L1"} 1', 'lane="L1"} 0')):
            with self.subTest(change=new), self.assertRaises(ValueError):
                receive.check_metrics(READY.replace(old, new), "env-v1")

    def test_tampered_release_is_rejected(self):
        # Preserve the tar entry size but invalidate the inner manifest.
        raw = gzip.decompress(archive)
        changed = gzip.compress(raw.replace(b"PM_VERIFY_ADMIN_TOKEN=", b"PM_VERIFY_ADMIX_TOKEN=", 1), compresslevel=1)
        for data, expected in ((archive, "0" * 64), (changed, hashlib.sha256(changed).hexdigest())):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                receive.unpack(io.BytesIO(data), Path(tmp), revision, expected)

    def test_packaged_server_without_review_is_unready(self):
        with tempfile.TemporaryDirectory() as tmp:
            with io.BytesIO(archive) as stream:
                receive.unpack(stream, Path(tmp), revision, digest)
            admin = secrets.token_hex(32)
            env = dict(PM_VERIFY_STATE=tmp, PM_VERIFY_ENVIRONMENT="env-v1",
                       PM_VERIFY_BIND="127.0.0.1:0", PM_VERIFY_ADMIN_BIND="127.0.0.1:0",
                       PM_VERIFY_SUBMIT_TOKEN=secrets.token_hex(32),
                       PM_VERIFY_RECEIPT_KEY=secrets.token_hex(32), PM_VERIFY_ADMIN_TOKEN=admin)
            with subprocess.Popen([Path(tmp) / "bin/pmev-server"], env=env,
                                  stderr=subprocess.PIPE, text=True) as proc:
                try:
                    ports = {}
                    for line in proc.stderr:
                        match = re.search(r'listener="(L1|admin)" address=127.0.0.1:(\d+)', line)
                        if match:
                            ports[match[1]] = int(match[2])
                        if len(ports) == 2:
                            break
                    self.assertTrue(receive.request(ports["L1"], "/healthz")["ok"])
                    with self.assertRaisesRegex(ValueError, "401"):
                        receive.request(ports["admin"], "/metrics", env["PM_VERIFY_SUBMIT_TOKEN"])
                    text = receive.request(ports["admin"], "/metrics", admin)
                    self.assertIn("pmev_database_damaged 0", text.splitlines())
                    with self.assertRaisesRegex(ValueError, "central_review_attached"):
                        receive.check_metrics(text, "env-v1")
                finally:
                    proc.terminate()

    def test_healthy_http_and_ready_worker_cannot_mask_missing_reviewer(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            etc = base / "etc"
            shutil.copytree(Path(__file__).with_name("templates"), etc)
            (etc / "origin").write_text("https://staging.example.org")
            (etc / "server.env").write_text(
                "PM_VERIFY_ENVIRONMENT=env-v1\nPM_VERIFY_SUBMIT_TOKEN=new\nPM_VERIFY_RECEIPT_KEY=new-key\n"
                "PM_VERIFY_ADMIN_TOKEN=admin\nPM_VERIFY_HOST_CALLBACK_TOKEN=callback\n"
                "PM_VERIFY_EDGE_CENTRAL_MEMBERS=candidate\n")
            (etc / "shadow.env").write_text(
                "PM_SHADOW_L1_SUBMIT_TOKEN=old\nPM_SHADOW_L1_PRIMARY_RECEIPT_KEYS=old-key\n"
                "PM_SHADOW_L1_CANDIDATE_TOKEN=new\nPM_SHADOW_L1_CANDIDATE_RECEIPT_KEYS=new-key\n")
            current, previous = base / "current", base / "previous"
            previous.mkdir()
            current.symlink_to(previous)
            checked = []

            def request(port, path, token=None, status=200, method="GET"):
                if path == "/metrics":
                    self.assertEqual((port, token), (19793, "admin"))
                    checked.append(current.resolve())
                    return READY if checked[-1] == previous else READY.replace('env-v1"} 1', 'env-v1"} 0')
                if path == "/healthz":
                    return {"ok": True}
                if status == 401:
                    return {"error": "unauthorized"}
                worker = dict(ready=True, capability="lean4:l1", environment_id="env-v1",
                              member_id="candidate" if port == 19791 else "primary",
                              worker_version="pmev-0.4.0", trusted_dispatch=True, last_seen=101)
                return dict(online_workers=1, total_slots=1, workers=[worker])

            clock = mock.Mock()
            clock.time.return_value = 100
            clock.monotonic.side_effect = [0, 181, 182]
            with mock.patch.multiple(receive, BASE=base, CURRENT=current, ETC=etc, UNITS=etc,
                                     request=request, time=clock), \
                    mock.patch.object(sys, "stdin", buffer=io.BytesIO(archive)), \
                    mock.patch.object(Path, "samefile", return_value=True), \
                    mock.patch.object(subprocess, "check_output", return_value="123"), \
                    mock.patch.object(subprocess, "run") as control:
                with self.assertRaisesRegex(ValueError, "wrong staging origin"):
                    receive.deploy(f"{revision} {digest} https://wrong.example.org")
                control.assert_not_called()
                with self.assertRaisesRegex(ValueError, "central_review_attached"):
                    receive.deploy(f"{revision} {digest} https://staging.example.org")
            self.assertEqual(checked, [base / f"{revision}-{digest}", previous])
            self.assertEqual(current.resolve(), previous)
            self.assertEqual(sum(call.args[0][1] == "restart" for call in control.call_args_list), 2)


if __name__ == "__main__":
    _, revision, filename = sys.argv
    archive = Path(filename).read_bytes()
    digest = hashlib.sha256(archive).hexdigest()
    main(argv=sys.argv[:1], verbosity=2)
