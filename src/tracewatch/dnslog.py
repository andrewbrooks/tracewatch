"""The DNS log: a logging resolver, in a container, for the traced process tree to use.

`resolver.py` is the program; this module decides where it listens, what it forwards to, what the target will see as its
`/etc/resolv.conf`, how the container is started, and how its output is redacted and kept. Nothing here touches the
target: pointing it at the resolver is the recorder's job (see spikes/p0_7_resolver.sh for how that works).

The container needs three capabilities, all measured (spikes/p0_7_resolver.sh and the resolver tests):
  NET_BIND_SERVICE  to listen on port 53 (a resolv.conf cannot name another port);
  SYS_PTRACE and DAC_READ_SEARCH  to find which process owns a query's source port, through /proc/PID/fd. Either one
  alone leaves every pid unknown."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import resolver, tracee
from .redact import Redactor
from .rundir import DNS_ERR, DNS_LOG, DNS_RESOLV_CONF, RunDir

# Pinned by digest: the resolver runs with host-pid access and should never change underneath a recording.
IMAGE = "python:3.12-alpine@sha256:bc21b0346f531d55bcf3759f1f03df668fa0f0ba6bb1f5fa50f395f9dd680ea7"
CAPABILITIES = ("NET_BIND_SERVICE", "SYS_PTRACE", "DAC_READ_SEARCH")
PIDS_LIMIT = 128  # the forwarder runs a pool of 32 workers; anything near this limit is a bug, not load
READY_TIMEOUT_S = 90  # the first run on a machine pulls the image
HOST_RESOLV_CONF = "/etc/resolv.conf"
PROBE_TIMEOUT_S = 15
# What the target runs inside: bind our resolv.conf over /etc/resolv.conf, then drop every capability the namespace
# gave it, so it cannot undo the mount or do anything else a namespace's root could. The uid stays the user's own and
# there is no pid or network namespace, so pids, sockets and the proxy are exactly as without it.
NAMESPACE_SCRIPT = (
    'mount --bind "$0" /etc/resolv.conf && exec setpriv --inh-caps=-all --ambient-caps=-all --bounding-set=-all "$@"'
)
NAMESPACE_CAVEAT = (
    "The target ran in a user and mount namespace (its uid unchanged, every capability dropped). Programs that rely "
    "on setuid-root helpers, such as sudo, do not gain privileges there, and programs that need file capabilities, "
    "such as ping, cannot run, so they behave differently from an unrecorded run."
)


class Unavailable(Exception):
    """The DNS log cannot be provided for this run. The message says why; the run goes on without it."""


def listen_address(run_id: str) -> str:
    """A loopback address of its own for this run, so two recordings on one machine never fight over port 53. Linux
    routes all of 127.0.0.0/8 to the loopback interface."""
    d = hashlib.sha256(run_id.encode()).digest()
    return f"127.77.{d[0]}.{d[1] % 254 + 1}"


def host_upstream(resolv_conf: str, own_address: str | None = None) -> str | None:
    """The first IPv4 nameserver in a resolv.conf, which is where queries are forwarded. IPv6-only hosts get None."""
    for line in resolv_conf.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                ip = ipaddress.ip_address(parts[1])
            except ValueError:
                continue
            if ip.version == 4 and str(ip) != own_address:
                return str(ip)
    return None


def target_resolv_conf(host_text: str, address: str) -> str:
    """What the target sees as /etc/resolv.conf: ours as its only nameserver, and everything else the host has (search
    domains, options) unchanged, so names resolve and time out exactly as they would without us."""
    kept = [ln for ln in host_text.splitlines() if ln.split()[:1] != ["nameserver"]]
    return "\n".join([f"nameserver {address}", *kept]) + "\n"


def wrap_command(conf: Path, argv: list[str], uid: int, gid: int) -> list[str]:
    """`argv` run in a user and mount namespace whose /etc/resolv.conf is `conf`. The process is exec'd, never forked,
    so its pid is the pid of the first command: pids, parent links and PDEATHSIG all carry through unchanged."""
    return [
        "unshare",
        "--user",
        f"--map-user={uid}",
        f"--map-group={gid}",
        "--keep-caps",
        "--mount",
        "sh",
        "-c",
        NAMESPACE_SCRIPT,
        str(conf),
        *argv,
    ]


def probe_namespace(conf: Path, address: str) -> str | None:
    """Try the namespace for real, with a harmless command, and check what the target would see: our nameserver, its own
    uid, no capabilities. Returns None if all is well, else why not (unprivileged user namespaces are disabled on some
    systems, or `unshare`, `mount` or `setpriv` is missing)."""
    uid, gid = os.getuid(), os.getgid()
    report = 'echo "$(id -u) $(grep CapEff /proc/self/status | cut -f2) $(head -1 /etc/resolv.conf)"'
    try:
        r = subprocess.run(
            wrap_command(conf, ["sh", "-c", report], uid, gid), capture_output=True, text=True, timeout=PROBE_TIMEOUT_S
        )
    except FileNotFoundError as e:
        return f"cannot make a namespace for the target: {e.filename} is not installed"
    except subprocess.TimeoutExpired:
        return f"cannot make a namespace for the target: the test took more than {PROBE_TIMEOUT_S} s"
    if r.returncode != 0:
        return f"cannot make a namespace for the target: {_tail(r.stderr)}"
    want = f"{uid} 0000000000000000 nameserver {address}"
    if r.stdout.strip() != want:
        return f"the namespace test saw {r.stdout.strip()!r}, not {want!r}"
    return None


def container_flags(resolver_py: Path) -> list[str]:
    """Docker flags before the image: host network and pids, only the capabilities above, a read-only root."""
    return [
        "--net=host",
        "--pid=host",
        "--cap-drop=ALL",
        *(f"--cap-add={c}" for c in CAPABILITIES),
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--pids-limit",
        str(PIDS_LIMIT),
        "-v",
        f"{resolver_py}:/r.py:ro",
    ]


def container_args(address: str, upstream: str) -> list[str]:
    """The command inside the container, after the image."""
    return ["python", "/r.py", "--listen", address, "--upstream", upstream]


def redact_line(redactor: Redactor) -> Callable[[bytes], bytes]:
    """A transform for the collector: query names and TXT answers can carry secrets (a token as a subdomain is a known
    exfiltration trick), so they go through the same redaction as everything else before they are written."""

    def transform(raw: bytes) -> bytes:
        line = raw.decode("utf-8", "replace").rstrip("\n")
        try:
            rec: Any = json.loads(line)
        except ValueError:
            return (json.dumps({"kind": "dns_text", "text": redactor.text(line)}) + "\n").encode()
        if isinstance(rec, dict):
            if isinstance(rec.get("name"), str):
                rec["name"] = redactor.text(rec["name"])
            if isinstance(rec.get("answers"), list):
                rec["answers"] = [redactor.text(a) if isinstance(a, str) else a for a in rec["answers"]]
        return (json.dumps(rec, separators=(",", ":")) + "\n").encode()

    return transform


def wait_ready(err: Path, alive: Callable[[], bool], timeout: float, poll: float = 0.1) -> str | None:
    """Wait for the resolver to say `ready` on stderr. Returns None when it has, else why not: it exited, or time ran
    out (with whatever it printed, which is usually the reason)."""
    end = time.monotonic() + timeout
    while True:
        text = err.read_text(errors="replace") if err.exists() else ""
        if "ready" in text.split():
            return None
        if not alive():
            return f"the resolver exited before it was ready: {_tail(text)}"
        if time.monotonic() >= end:
            return f"the resolver was not ready after {timeout:.0f} s: {_tail(text)}"
        time.sleep(poll)


def _tail(text: str) -> str:
    lines = [ln for ln in text.strip().splitlines() if ln.strip()]
    return (lines[-1] if lines else "no output")[:200]


@dataclass
class DnsLog:
    """A running resolver container and its collector."""

    name: str
    address: str
    upstream: str
    collector: tracee.Collector
    resolv_conf: Path

    def running(self) -> bool:
        """Whether the container is up."""
        return tracee.container_running(self.name)

    def summary(self) -> dict[str, Any]:
        """What the manifest records about this log once the run is over."""
        c = self.collector
        return {
            "status": "active",
            "address": self.address,
            "upstream": self.upstream,
            "image": IMAGE,
            "capabilities": list(CAPABILITIES),
            "namespace": {"user": True, "mount": True, "caveat": NAMESPACE_CAVEAT},
            "records": c.lines,
            "bytes_written": c.written,
            "capped": c.capped,
            "lines_dropped": c.dropped,
            "redaction_failures": c.redaction_failures,
        }

    def stop(self) -> None:
        """Stop the container, let the collector read what is left, and remove the container."""
        tracee.stop_and_remove(self.name)
        self.collector.join(timeout=10)
        self.collector.stop()
        tracee.remove(self.name)


def start(
    run: RunDir, run_id: str, redactor: Redactor, max_bytes: int, host_resolv_conf: str = HOST_RESOLV_CONF
) -> DnsLog:
    """Start the resolver for this run and wait until it is listening. Raises Unavailable, with the container already
    cleaned up, if it cannot be provided."""
    try:
        host_text = Path(host_resolv_conf).read_text()
    except OSError as e:
        raise Unavailable(f"cannot read {host_resolv_conf}: {e.strerror or e}") from e
    address = listen_address(run_id)
    upstream = host_upstream(host_text, address)
    if upstream is None:
        raise Unavailable(f"{host_resolv_conf} names no IPv4 nameserver to forward to")
    conf = run.p(DNS_RESOLV_CONF)
    conf.parent.mkdir(mode=0o700, exist_ok=True)
    conf.write_text(target_resolv_conf(host_text, address))
    why = probe_namespace(conf, address)  # before any container exists: a namespace we cannot make costs nothing
    if why is not None:
        raise Unavailable(why)
    name = f"tw-{run_id}-dns"
    collector = tracee.Collector(
        run_id,
        name,
        container_args(address, upstream),
        run.p(DNS_LOG),
        run.p(DNS_ERR),
        transform=redact_line(redactor),
        max_bytes=max_bytes,
        image=IMAGE,
        base_flags=container_flags(Path(resolver.__file__)),
    )
    collector.start()
    # The collector thread lives exactly as long as the attached container does, so it is the liveness signal here (the
    # container does not exist for a moment after `collector.start()`, which would look like "exited").
    why = wait_ready(run.p(DNS_ERR), collector.is_alive, READY_TIMEOUT_S)
    log = DnsLog(name, address, upstream, collector, conf)
    if why is not None:
        log.stop()
        raise Unavailable(why)
    return log
