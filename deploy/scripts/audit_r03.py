#!/usr/bin/env python3
# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Compare a recovered R03 direct upload with an independent GET and a closed snapshot.

Usage: python3 -B deploy/scripts/audit_r03.py WORKING_COPY
Only byte and record consistency are checked. No network, keys, or HMAC verification.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from contextlib import closing


MAX_DIRECT = 16 * 1024 * 1024
SMALL_PROOF = 32 * 1024  # Below the worker's KPZ2 threshold.
UPLOAD = {"job_id", "request_sha256", "lease_sha256", "object_sha256",
          "encoding", "encoded_size_bytes", "encoded_sha256"}
GET = {"object_sha256", "http_status", "content_length", "metadata_sha256",
       "content_range", "content_encoding"}


class Mismatch(Exception):
    """Only fixed diagnostic codes may be emitted."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_file(path, limit):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError
    return data


def unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def metadata(path, expected):
    data = json.loads(load_file(path, 16384).decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(data, dict) or data.keys() != expected:
        raise ValueError
    for key, value in data.items():
        if key.endswith("_sha256"):
            if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
                raise ValueError
        if key in ("job_id", "encoded_size_bytes", "http_status", "content_length"):
            if type(value) is not int or not 0 < value < 2**63:
                raise ValueError
    return data


def winner(path, upload):
    # Never treat a live WAL database as a standalone image.
    if not stat.S_ISREG(path.lstat().st_mode) or any(
        os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")
    ):
        raise ValueError
    uri = path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        rows = db.execute("""
            SELECT j.request_id, l.worker_id, l.lease_id, l.kproof_size_bytes, l.kproof_sha256
            FROM jobs j JOIN job_leases l ON j.job_id=l.job_id
                AND l.lease_id=j.winner_lease_id AND l.worker_id=j.winner_worker_id
                AND l.epoch=j.winner_epoch
            WHERE j.job_id=? AND j.capability='lean4:l1' AND j.canary_kind IS NULL
                AND j.verification_mode='kproof_central' AND j.state='completed'
                AND j.outcome='passed' AND j.failure_class IS NULL AND j.trusted=1 AND j.allow_sorry=0
                AND length(j.signed_payload)>0 AND length(j.signed_mac)>0
                AND length(trim(j.submitter_member_id))>0 AND length(trim(l.member_id))>0
                AND j.submitter_member_id<>l.member_id COLLATE NOCASE
                AND l.lease_state='submitted' AND l.reported_outcome='passed'
                AND l.reported_failure_class IS NULL AND l.central_attempts>0 AND l.evidence_rejected_at_ms IS NULL
            LIMIT 2
        """, (upload["job_id"],)).fetchall()
    if len(rows) != 1:
        raise Mismatch("winner")
    request, worker, lease, size, sha = rows[0]
    if not all(isinstance(s, str) and s for s in (request, worker, lease, sha)):
        raise ValueError
    if not re.fullmatch(r"lease-[0-9a-f]{16}", lease) or lease == "lease-0000000000000000":
        raise ValueError
    # Edge request handles and epochs are different from the center's values.
    binding = json.dumps([worker, lease], ensure_ascii=False, separators=(",", ":"))
    if (digest(request.encode()) != upload["request_sha256"]
            or digest(binding.encode()) != upload["lease_sha256"]):
        raise Mismatch("request_or_lease")
    if type(size) is not int or not 0 < size < SMALL_PROOF or not re.fullmatch("[0-9a-f]{64}", sha):
        raise ValueError
    return size, sha


def decode(body, encoding, size):
    if encoding == "identity":
        return body
    if encoding != "zstd":
        raise ValueError
    from compression import zstd
    try:
        decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 24})
        raw = decoder.decompress(body, max_length=size + 1)
        if not decoder.eof or decoder.unused_data:
            raise Mismatch("zstd_frame")
        return raw
    except zstd.ZstdError:
        raise Mismatch("zstd_frame") from None


def audit(folder):
    upload = metadata(folder / "upload.json", UPLOAD)
    get = metadata(folder / "readback.json", GET)
    if get["http_status"] != 200 or any(get[k] is not None for k in ("content_range", "content_encoding")):
        raise Mismatch("incomplete_get")
    if upload["object_sha256"] != get["object_sha256"]:
        raise Mismatch("object")
    size, sha = winner(folder / "pmev.sqlite3", upload)
    body = load_file(folder / "readback.bin", MAX_DIRECT)
    if not (len(body) == get["content_length"] == upload["encoded_size_bytes"]
            and digest(body) == get["metadata_sha256"] == upload["encoded_sha256"]):
        raise Mismatch("encoded")
    raw = decode(body, upload["encoding"], size)
    if len(raw) != size or not raw.startswith(b"KPRF\x01") or digest(raw) != sha:
        raise Mismatch("decoded")


def main(argv):
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if len(argv) == 1 else 2
    try:
        audit(Path(argv[0]))
    except Mismatch as failure:
        print("mismatch:", failure)
        return 1
    except ImportError:
        print("zstd decoder unavailable", file=sys.stderr)
        return 2
    except (ValueError, OSError, sqlite3.Error, RecursionError, OverflowError):
        print("missing, unsupported or invalid R03 evidence", file=sys.stderr)
        return 2
    print("R03 byte and record match only. GET provenance and receipt HMAC not checked.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
