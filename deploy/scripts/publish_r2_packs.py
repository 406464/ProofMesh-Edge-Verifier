#!/usr/bin/env python3
"""Verify a signed base release offline. Only --publish can create R2 objects."""

import argparse
import hashlib
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

MAX_PACKS = 1024
MAX_LCAS = 512 << 20
MAX_LTOC = 8 << 20
CHUNK = 1 << 20
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}")
TOOLCHAIN = re.compile(r"leanprover/lean4:v[0-9]{1,6}(?:\.[0-9]{1,6}){2}(?:-rc[0-9]{1,6})?")
ENDPOINT = re.compile(r"https://[0-9a-f]{32}(?:\.(?:eu|us|fedramp))?\.r2\.cloudflarestorage\.com")


class PublishError(Exception):
    """Safe diagnostic. Never include untrusted strings, URLs or SDK exceptions."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error("invalid arguments, see --help")


@dataclass(frozen=True)
class Artifact:
    path: Path
    key: str
    size: int
    digest: bytes


@contextmanager
def directory(path):
    # Pin each component. Substituting a parent symlink cannot redirect later opens.
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path.anchor or ".", flags)
    try:
        for part in path.parts:
            if part == path.anchor:
                continue
            if part == "..":
                raise PublishError("use a packs directory without parent traversal")
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def regular(fd, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
        raise PublishError("expected a regular file")
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise PublishError("expected a regular file without links")
        yield stream, info.st_size


def digest(stream, size, dest=None):
    h = hashlib.sha256()
    while block := stream.read(min(CHUNK, size + 1)):
        size -= len(block)
        if size < 0:
            raise PublishError("object longer than expected")
        if dest is not None:
            dest.write(block)
        h.update(block)
    if size:
        raise PublishError("object shorter than expected")
    return h.digest()


def inventory(fd, stage):
    # pmev-pack build emits the four required columns plus module and raw byte counts.
    roots, toolchains, sizes = set(), set(), {}
    with regular(fd, "packs.tsv") as (index, _), (stage / "packs.tsv").open("xb") as out:
        while line := index.readline(513):
            cols = line.decode("ascii").removesuffix("\n").removesuffix("\r").split("\t")
            if len(line) > 512 or len(cols) not in (4, 6) or len(sizes) >= MAX_PACKS:
                raise PublishError("invalid or excessive packs.tsv rows")
            name, root, length, toolchain = cols[:4]
            if (not NAME.fullmatch(name) or not re.fullmatch("[0-9a-f]{64}", root)
                    or not TOOLCHAIN.fullmatch(toolchain)
                    or not re.fullmatch("[1-9][0-9]{0,8}", length) or int(length) > MAX_LCAS
                    or any(not re.fullmatch("[0-9]{1,20}", c) for c in cols[4:])):
                raise PublishError("invalid pack identity, toolchain or length")
            if name in sizes or root in roots:
                raise PublishError("duplicate pack id or Bao root")
            sizes[name] = int(length)
            roots.add(root)
            toolchains.add(toolchain)
            out.write(line)
    if len(toolchains) != 1:
        raise PublishError("expected a nonempty release for one toolchain")
    files = {f"{name}.lcas": size for name, size in sizes.items()}
    # Outboard::encoded_len. A single 16 KiB group has a zero-byte outboard.
    files.update({f"{name}.obao": ((size - 1) // 16384) * 64 for name, size in sizes.items()})
    files.update({f"{name}.ltoc": None for name in sizes})
    with os.scandir(fd) as entries:
        if any(e.name != "packs.tsv" and e.name not in files for e in entries):
            raise PublishError("release directory contains unlisted entries")
    return files


def prepare(args, scratch):
    stage = scratch / "packs"
    stage.mkdir(mode=0o700)
    artifacts = []
    with directory(args.packs) as fd:
        for name, expected in inventory(fd, stage).items():
            path = stage / name
            with regular(fd, name) as (src, size), path.open("xb") as dest:
                valid = 1 <= size <= MAX_LTOC if expected is None else size == expected
                if not valid:
                    raise PublishError("invalid local file size")
                sha = digest(src, size, dest)
            path.chmod(0o400)
            artifacts.append(Artifact(path, f"packs/{args.snapshot}/{name}", size, sha))

    packer = shutil.which(args.packer)
    if not packer:
        raise PublishError("cannot find pmev-pack")
    # Neither publication secrets nor SDK configuration belong in the verifier process.
    unpacked = scratch / "unpacked"
    result = subprocess.run(
        [packer, "unpack", stage, unpacked, str(args.threshold), *args.public_key],
        env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if result.returncode or not unpacked.is_dir() or not any(unpacked.iterdir()):
        raise PublishError("pmev-pack unpack failed, check signed release, trust keys and scratch space")
    return artifacts


def publisher(artifacts, writable):
    env = os.environ
    endpoint = env.get("PMEV_R2_PUBLISH_ENDPOINT", "")
    bucket = env.get("PMEV_R2_PUBLISH_BUCKET", "")
    key = env.get("PMEV_R2_PUBLISH_ACCESS_KEY_ID", "")
    secret = env.get("PMEV_R2_PUBLISH_SECRET_ACCESS_KEY", "")
    if not ENDPOINT.fullmatch(endpoint) or not re.fullmatch("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket):
        raise PublishError("invalid publisher R2 origin or bucket")
    if not re.fullmatch("[0-9a-f]{32}", key) or not re.fullmatch("[0-9a-f]{64}", secret):
        raise PublishError("expected dedicated R2 publisher S3 access key id and secret")
    try:
        from botocore.config import Config
        from botocore.session import Session
    except ImportError:
        raise PublishError("install botocore for --publish or --verify") from None

    client = Session().create_client(
        "s3", endpoint_url=endpoint, region_name="auto", verify=True,
        aws_access_key_id=key, aws_secret_access_key=secret,
        config=Config(signature_version="s3v4", proxies={}, ignore_configured_endpoint_urls=True,
                      s3={"addressing_style": "path", "payload_signing_enabled": True},
                      request_checksum_calculation="when_required", response_checksum_validation="when_required",
                      retries={"mode": "standard", "total_max_attempts": 3}),
    )
    urls = {f"{endpoint}/{bucket}/{item.key}" for item in artifacts}

    def guard(request, **_):
        # Recheck the signed request on every SDK attempt, including any redirect.
        allowed_put = (writable and request.method == "PUT"
                       and request.headers.get("If-None-Match") in (b"*", "*"))
        if request.url not in urls or not (request.method == "GET" or allowed_put):
            raise PublishError("refusing unexpected SDK request")

    client.meta.events.register("before-send.s3", guard)
    return client, bucket


def matches(client, bucket, item):
    try:
        response = client.get_object(Bucket=bucket, Key=item.key)
    except client.exceptions.NoSuchKey:
        return False
    with closing(response["Body"]) as body:
        if response.get("ContentLength") != item.size or digest(body, item.size) != item.digest:
            raise PublishError("R2 object differs from the signed release, stop and use a new snapshot")
    return True


def transfer(client, bucket, artifacts, writable):
    # Detect any pre-existing conflict before creating a single object. Manifests go last.
    missing = [item for item in artifacts if not matches(client, bucket, item)]
    if missing and not writable:
        raise PublishError("R2 snapshot is incomplete")
    for item in missing:
        with directory(item.path.parent) as fd, regular(fd, item.path.name) as (src, size):
            if size != item.size or digest(src, size) != item.digest:
                raise PublishError("private copy changed after verification")
            src.seek(0)
            try:
                client.put_object(Bucket=bucket, Key=item.key, Body=src, ContentLength=item.size,
                                  IfNoneMatch="*", ContentType="application/octet-stream")
            except client.exceptions.ClientError as exc:
                if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 412:
                    raise
                # A concurrent creator won. Only an identical readback can succeed.
        if not matches(client, bucket, item):
            raise PublishError("object missing after conditional upload")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--packs", type=Path, required=True, help="dedicated directory with signed release and packs.tsv")
    parser.add_argument("--snapshot", required=True, help="immutable name under packs/")
    parser.add_argument("--threshold", type=int, required=True)
    parser.add_argument("--public-key", action="append", required=True, help="trusted base public key, repeatable")
    parser.add_argument("--packer", default="pmev-pack")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--publish", action="store_true", help="conditionally create missing objects and check readback")
    mode.add_argument("--verify", action="store_true", help="compare R2 objects with local snapshot by GET only")
    args = parser.parse_args(argv)
    try:
        if not sys.platform.startswith("linux"):
            raise PublishError("use Linux for signed pack publishing")
        keys = {k.lower() for k in args.public_key}
        if (not 1 <= args.threshold <= len(keys) <= 16 or len(keys) != len(args.public_key)
                or not all(re.fullmatch("[0-9a-f]{64}", k) for k in keys)):
            raise PublishError("invalid threshold or trusted public keys")
        if not NAME.fullmatch(args.snapshot):
            raise PublishError("invalid snapshot name")
        with tempfile.TemporaryDirectory(prefix="pmev-publish-", dir=os.getenv("TMPDIR") or "/var/tmp") as tmp:
            items = prepare(args, Path(tmp))
            plan = hashlib.sha256()
            for item in items:
                plan.update(item.key.encode("ascii") + b"\0" + item.digest)
            print(f"Verified locally: {len(items) // 3} signed packs, {len(items)} objects, "
                  f"{sum(a.size for a in items)} bytes")
            print(f"Plan SHA-256: {plan.hexdigest()}", flush=True)
            if not (args.publish or args.verify):
                print("Offline plan only. No R2 requests.")
                return 0
            client, bucket = publisher(items, args.publish)
            with closing(client):
                transfer(client, bucket, items, args.publish)
            print(f"R2 readback verified: {len(items)} objects matched SHA-256 and length")
            return 0
    except PublishError as exc:
        print(f"publish_r2_packs: {exc}", file=sys.stderr)
    except OSError:
        print("publish_r2_packs: file, directory or connection unavailable", file=sys.stderr)
    except Exception:
        # SDK errors can contain authorization headers, object names or remote response text.
        print("publish_r2_packs: invalid input or R2 request failed", file=sys.stderr)
    return 2


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    sys.exit(main())
