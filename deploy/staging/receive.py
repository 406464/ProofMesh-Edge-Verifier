#!/usr/bin/python3 -I
"""Root-installed staging forced command. Never run scripts or install units from stdin."""
import fcntl
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time

BASE = Path("/opt/pmev-staging")
ETC = Path("/etc/pmev-staging")
UNITS = Path("/etc/systemd/system")
CURRENT = BASE / "current"
ROLES = ("server", "shadow")
FILES = {"REVISION"}
for role in ROLES:
    FILES.update((f"bin/pmev-{role}", f"templates/{role}.env.example",
                  f"templates/pmev-staging-{role}.service"))
LIMIT = 128 << 20


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unpack(stream, dest, revision, digest):
    data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT and hashlib.sha256(data).hexdigest() == digest, "archive digest")
    remaining = FILES | {"SHA256SUMS"}
    budget = LIMIT
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for entry in archive:
            if entry.isdir() and entry.name in ("bin", "templates"):
                continue
            name = entry.name
            require(name in remaining and entry.isfile() and 0 < entry.size <= budget, "archive member")
            remaining.remove(name)
            budget -= entry.size
            path = dest / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(archive.extractfile(entry).read())
            if name.startswith("bin/"):
                path.chmod(0o755)
    require(not remaining and (dest / "REVISION").read_text() == revision + "\n", "revision or missing file")
    sums = {f"{hashlib.sha256((dest / name).read_bytes()).hexdigest()}  {name}" for name in FILES}
    require(set((dest / "SHA256SUMS").read_text().splitlines()) == sums, "manifest")


def settings(role):
    # Only the fields in the administrator's template may override the unit.
    path = ETC / f"{role}.env"
    allowed = {line.split("=")[0] for line in (ETC / f"{role}.env.example").read_text().splitlines()
               if line and not line.startswith("#")}
    values = {}
    for line in path.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        require(key in allowed and key not in values and re.fullmatch(r"[!-~]+", value)
                and not any(c in value for c in "\\'\""), f"invalid {role} configuration")
        values[key] = value
    require(values.keys() == allowed, f"incomplete {role} configuration")
    return values


def request(port, path, token=None, status=200, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        headers = {"Authorization": "Bearer " + token} if token else {}
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        require(response.status == status, f"{port}{path} returned {response.status}")
        body = response.read(1048577)
        require(len(body) <= 1048576, "oversized response")
        return body.decode() if path == "/metrics" else json.loads(body)
    finally:
        conn.close()


def pool(port, token, environment):
    require(request(port, "/healthz").get("ok") is True, f"{port} unhealthy")
    stats = request(port, "/v1/stats", token)
    require(stats["online_workers"] > 0 and stats["total_slots"] > 0, f"{port} no online slots")
    return [w for w in stats["workers"] if w["ready"] and w["capability"] == "lean4:l1"
            and w["environment_id"] == environment]


def service(role):
    return f"pmev-staging-{role}.service"


def check_metrics(text, environment):
    lines = text.splitlines()
    for metric, expected in (
        (f'pmev_central_review_attached{{environment="{environment}"}}', "1"),
        ('pmev_canary_checker_attached{lane="L1"}', "1"),
        ("pmev_database_damaged", "0"),
    ):
        samples = [line for line in lines if line.startswith(metric + " ")]
        require(samples == [f"{metric} {expected}"], f"expected {metric} {expected}")


def smoke(server, shadow, since):
    for role in ROLES:
        pid = subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", service(role)], text=True).strip()
        require(pid != "0" and (CURRENT / f"bin/pmev-{role}").samefile(f"/proc/{pid}/exe"),
                f"{role} not running this release")
    env = server["PM_VERIFY_ENVIRONMENT"]
    primary = shadow["PM_SHADOW_L1_SUBMIT_TOKEN"]
    members = server["PM_VERIFY_EDGE_CENTRAL_MEMBERS"].lower().split(",")
    for port in (8791, 18781):
        rows = pool(port, primary, env)
        require(any(w["trusted_dispatch"] for w in rows), f"{port} primary not ready")
        require(not any((w.get("member_id") or "").lower() in members for w in rows),
                "candidate member also present on primary")
    for port, path, method in ((19791, "/v1/stats", "GET"), (19792, "/edge/v2/claim", "POST")):
        reply = request(port, path, status=401, method=method)
        require(reply.get("error") == "unauthorized", f"{port} candidate authentication")
    workers = pool(19791, server["PM_VERIFY_SUBMIT_TOKEN"], env)
    require(any(w["member_id"].lower() in members and w["last_seen"] >= since and
                w.get("worker_version", "").startswith("pmev-") for w in workers), "no fresh candidate worker")
    check_metrics(request(19793, "/metrics", server["PM_VERIFY_ADMIN_TOKEN"]), env)


def activate(path, server, shadow):
    link = BASE / ".next"
    link.unlink(missing_ok=True)
    link.symlink_to(path)
    link.replace(CURRENT)
    subprocess.run(["systemctl", "reset-failed", *map(service, ROLES)], check=False)
    subprocess.run(["systemctl", "restart", *map(service, ROLES)], check=True)
    since = int(time.time()) + 1
    deadline = time.monotonic() + 180
    while True:
        try:
            smoke(server, shadow, since)
            return
        except (OSError, ValueError, http.client.HTTPException):
            if time.monotonic() >= deadline:
                raise
            time.sleep(5)


def deploy(command):
    match = re.fullmatch(r"([0-9a-f]{40}) ([0-9a-f]{64}) (https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?)", command)
    require(match, "expected revision, digest and origin")
    revision, digest, origin = match.groups()
    require(origin == (ETC / "origin").read_text().strip(), "wrong staging origin")
    server, shadow = map(settings, ROLES)
    primary = shadow["PM_SHADOW_L1_SUBMIT_TOKEN"]
    keys = shadow["PM_SHADOW_L1_PRIMARY_RECEIPT_KEYS"].split(",")
    token, key = server["PM_VERIFY_SUBMIT_TOKEN"], server["PM_VERIFY_RECEIPT_KEY"]
    require(token == shadow["PM_SHADOW_L1_CANDIDATE_TOKEN"] and key == shadow["PM_SHADOW_L1_CANDIDATE_RECEIPT_KEYS"]
            and not {primary, *keys}.intersection((token, key)) and key != token, "candidate credentials")
    require(server["PM_VERIFY_ADMIN_TOKEN"] not in {primary, *keys, token, key, server["PM_VERIFY_HOST_CALLBACK_TOKEN"]},
            "admin credentials must be independent")
    with (BASE / ".lock").open("a") as lock, tempfile.TemporaryDirectory(dir=BASE) as work:
        fcntl.flock(lock, fcntl.LOCK_EX)
        dest = Path(work)
        unpack(sys.stdin.buffer, dest, revision, digest)
        require(any(w["trusted_dispatch"] for w in pool(8791, primary, server["PM_VERIFY_ENVIRONMENT"])),
                "old primary not ready")
        for role in ROLES:
            unit = UNITS / service(role)
            require(unit.read_bytes() == (dest / "templates" / service(role)).read_bytes(), "install reviewed units first")
        previous = CURRENT.resolve(strict=True) if CURRENT.is_symlink() else None
        release = BASE / f"{revision}-{digest}"
        if not release.exists():
            dest.chmod(0o755)
            dest.rename(release)
        try:
            activate(release, server, shadow)
        except Exception:
            if previous:
                activate(previous, server, shadow)
            else:
                subprocess.run(["systemctl", "stop", *map(service, ROLES)], check=True)
                CURRENT.unlink(missing_ok=True)
            raise
    print(f"Staging PMEV {revision} ready. Shadow verdict coverage not evaluated.")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--check":
        archive = Path(sys.argv[3])
        digest = Path(str(archive) + ".sha256").read_text().split()[0]
        with tempfile.TemporaryDirectory() as tmp, archive.open("rb") as stream:
            unpack(stream, Path(tmp), sys.argv[2], digest)
    elif len(sys.argv) == 1:
        os.umask(0o022)
        deploy(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    else:
        sys.exit("expected a single forced command or --check REVISION ARCHIVE")
