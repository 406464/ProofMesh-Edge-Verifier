# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Synthetic R03 evidence. The bytes stand in for a certificate, not a Lean proof."""
import hashlib
import io
import json
import sqlite3
import sys
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

import audit_r03


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AuditR03Test(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.raw = b"KPRF\x01" + b"synthetic " * 30
        self.seed()

    def seed(self, lease="lease-0000000000000001", allow_sorry=0):
        # Exercise the real immutable schema, including malformed incoming records.
        self.db = self.folder / "pmev.sqlite3"
        if self.db.exists():
            self.db.unlink()
        schema = Path(__file__).resolve().parents[2] / "crates/pmev-store/src/schema.sql"
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript(schema.read_text(encoding="utf-8"))
            db.execute("""
                INSERT INTO jobs(job_id,lane_id,request_id,project_id,bench_id,manifest_version,
                    work_id,work_version,delivery_id,capability,environment_id,content_sha256,
                    request_envelope,payload_format,payload_sha256,payload_path,submitter_member_id,
                    required_closure_id,minhash_a1,minhash_a2,minhash_a3,preferred_tier,state,
                    outcome,trusted,winner_worker_id,winner_lease_id,winner_epoch,
                    signed_payload,signed_mac,created_at_ms,updated_at_ms,allow_sorry)
                VALUES(1,'L1','sample-job','a','b','1','w',1,'d','lean4:l1','env','source',
                    '{}',1,'digest','blob','author','closure',0,0,0,1,'completed','passed',1,
                    'node',?,2,'synthetic presence','not verified',0,2,?)
            """, (lease, allow_sorry))
            db.execute("""
                INSERT INTO job_leases(lease_id,job_id,worker_id,member_id,ip_prefix_16,
                    worker_tier,memory_cap_mb,epoch,attempt_no,lease_state,reported_outcome,
                    kproof_sha256,kproof_size_bytes,central_attempts,acquired_at_ms,expires_at_ms)
                VALUES(?,1,'node','other','local',1,128,2,2,'submitted',
                    'passed',?,?,1,0,1)
            """, (lease, sha(self.raw), len(self.raw)))
            db.commit()
        self.put = dict(job_id=1, request_sha256=sha(b"sample-job"),
                        lease_sha256=sha(f'["node","{lease}"]'.encode()),
                        object_sha256=sha(b'["origin","bucket","sample"]'))
        self.get = dict(object_sha256=self.put["object_sha256"], http_status=200,
                        content_range=None, content_encoding=None)
        self.set_body(self.raw, "identity")

    def set_body(self, body, encoding):
        self.put.update(encoded_sha256=sha(body), encoded_size_bytes=len(body), encoding=encoding)
        self.get.update(metadata_sha256=sha(body), content_length=len(body))
        (self.folder / "readback.bin").write_bytes(body)

    def check(self, expected, reason):
        for name, obj in [("upload", self.put), ("readback", self.get)]:
            (self.folder / (name + ".json")).write_text(json.dumps(obj), encoding="utf-8")
        output = io.StringIO()
        with redirect_stderr(output), redirect_stdout(output):
            code = audit_r03.main([str(self.folder)])
        text = output.getvalue()
        self.assertEqual(code, expected, text)
        self.assertIn(reason, text)
        for forbidden in ("sample-job", "lease-0000000000000001", self.folder.name, self.put["encoded_sha256"]):
            self.assertNotIn(forbidden, text)

    def test_snapshot_and_output_are_read_only_and_redacted(self):
        before = self.db.read_bytes()
        self.check(0, "not checked")
        self.assertEqual(before, self.db.read_bytes())
        self.assertEqual(len(list(self.folder.iterdir())), 4)

    def test_missing_artifacts_and_unsafe_database(self):
        self.put["job_id"] = True
        self.check(2, "invalid")
        self.put["job_id"] = 1
        wal = self.folder / "pmev.sqlite3-wal"
        wal.touch()
        self.check(2, "invalid")
        wal.unlink()
        self.db.unlink()
        self.check(2, "missing")
        self.assertFalse(self.db.exists())

    def test_mixed_evidence(self):
        for obj, key, replacement, reason in [
            (self.get, "http_status", 206, "incomplete_get"),
            (self.get, "content_range", "partial", "incomplete_get"),
            (self.get, "content_encoding", "gzip", "incomplete_get"),
            (self.get, "object_sha256", "0" * 64, "object"),
            (self.get, "metadata_sha256", "0" * 64, "encoded"),
            (self.get, "content_length", 1, "encoded"),
            (self.put, "encoded_sha256", "0" * 64, "encoded"),
            (self.put, "request_sha256", "0" * 64, "request_or_lease"),
            (self.put, "lease_sha256", "0" * 64, "request_or_lease"),
            (self.put, "job_id", 2, "winner"),
        ]:
            with self.subTest(key=key):
                original = obj[key]
                obj[key] = replacement
                self.check(1, reason)
                obj[key] = original
        self.set_body(self.raw[:-1] + b"!", "identity")
        self.check(1, "decoded")

    def test_wrong_member_epoch_or_missing_review(self):
        for assignment in ["member_id='author'", "member_id='AUTHOR'", "epoch=1",
                           "central_attempts=0", "reported_failure_class='environment'"]:
            with self.subTest(assignment=assignment), closing(sqlite3.connect(self.db)) as db:
                db.execute("UPDATE job_leases SET member_id='other',epoch=2,central_attempts=1")
                db.execute("UPDATE job_leases SET " + assignment)
                db.commit()
                self.check(1, "winner")

    def test_rejects_draft_policy(self):
        self.seed(allow_sorry=1)
        self.check(1, "winner")

    def test_rejects_invalid_winner_even_when_both_records_agree(self):
        for lease in ("lease-0000000000000000", "lease-000000000000000A", "lease-1"):
            with self.subTest(lease=lease):
                self.seed(lease)
                self.check(2, "invalid")

    @unittest.skipUnless(sys.version_info >= (3, 14), "compression.zstd requires Python 3.14")
    def test_zstd_and_two_different_digest_layers(self):
        from compression import zstd
        frame = zstd.compress(self.raw)
        self.set_body(frame, "zstd")
        self.assertNotEqual(self.put["encoded_sha256"], sha(self.raw))
        self.check(0, "byte and record match")
        self.put["encoded_sha256"] = sha(self.raw)
        self.check(1, "encoded")
        for bad in (frame[:-1], frame + frame, zstd.compress(self.raw * 4)):
            self.set_body(bad, "zstd")
            self.check(1, "mismatch")


if __name__ == "__main__":
    unittest.main()
