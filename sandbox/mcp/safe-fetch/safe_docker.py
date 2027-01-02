#!/usr/bin/env python3
"""Opt-in, local-only container tools for AI agents (MCP tool set, stdlib only).

Rules this module enforces:
- Off unless the passwd-home config file exists and passes strict checks.
- Six tools only: docker_build, docker_run, docker_exec, docker_logs,
  docker_stop, docker_list. No push, login, deploy, privileged mode, devices,
  host paths, socket or namespace access, or runtime selection by the agent.
- Every engine call is an argv list, never a shell. Agent values reach argv only
  as single elements, and option-like values always sit after `--`.
- Containers run under gVisor with a fixed hardening set and are inspected before
  start. Sessions use an internal network and are torn down on exit, after a
  one-hour lifetime, or on demand.
- Bind-mount sources are snapshots or private output directories under state_dir,
  plus the read-only egress proxy script that also lives under state_dir.

Host-side code avoids Linux-only interfaces so it can run on macOS, where a
rootless engine inside a VM sees only state_dir. Engine kind "apple" is refused
until that adapter is delivered.
"""

from __future__ import annotations

import argparse
import atexit
import fnmatch
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, TextIO

CONFIG_RELPATH = (".config", "gshell", "safe-docker.json")
MAX_CONFIG_BYTES = 64 * 1024
CONFIG_KEYS = frozenset(
    {
        "version",
        "engine",
        "engine_kind",
        "socket",
        "runtime",
        "xdg_runtime_dir",
        "project_root",
        "state_dir",
        "egress_proxy",
        "python_image",
        "builder_image",
        "registries",
    }
)
REQUIRED_CONFIG_KEYS = CONFIG_KEYS - {"socket"}
RUNTIMES = frozenset({"runsc", "io.containerd.runsc.v1"})
ENGINE_KINDS = frozenset({"docker", "nerdctl"})
MAX_REGISTRIES = 32

LABEL_ROOT = "gshell.safe-docker"
LABEL_SESSION = "gshell.safe-docker.session"
LABEL_EXPIRES = "gshell.safe-docker.expires"
MAX_CONTAINERS = 5
LIFETIME_SECS = 3600.0
PORT_LOW = 20000
PORT_HIGH = 20999
PROXY_PORT = 3128
READY_ATTEMPTS = 20  # bounded wait for proxy and relay healthchecks
READY_DELAY = 0.25
RELAY_PORT = (
    18080  # fixed inside each relay container; the host port is chosen per publish
)
PROXY_MOUNT_TARGET = "/opt/gshell/egress_proxy.py"
CAP_ALLOWED = (
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "SETUID",
    "SETGID",
    "NET_BIND_SERVICE",
)
PATH_VALUE = (
    "/usr/local/sbin:/usr/local/bin:/opt/homebrew/bin:/usr/sbin:/sbin:/usr/bin:/bin"
)
PROXY_ENV_NAMES = frozenset(
    {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY"}
)
HOST_NAMES = ("host.docker.internal", "host.containers.internal", "host.lima.internal")

OUTPUT_CAP_BYTES = 256 * 1024
OUTPUT_HALF_BYTES = OUTPUT_CAP_BYTES // 2
ENGINE_CHECK_TIMEOUT = 30.0
PROBE_TIMEOUT = 120.0
CREATE_TIMEOUT = 120.0
INSPECT_TIMEOUT = 30.0
PULL_TIMEOUT = 900.0
LOAD_TIMEOUT = 900.0
MAX_IMAGE_BYTES = 4 * 1024 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_TAR_MEMBERS = 100000
MAX_SNAPSHOT_BYTES = 512 * 1024 * 1024
MAX_SNAPSHOT_ENTRIES = 50000
MAX_SNAPSHOT_DEPTH = 64
MAX_SKIPPED = 50
MAX_DOCKERFILE_BYTES = 1024 * 1024

NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,30}")
ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
DIGEST_IMAGE_RE = re.compile(
    r"[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9_.-]{1,128})?@sha256:[0-9a-f]{64}"
)
PUBLIC_IMAGE_RE = re.compile(
    r"[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9_.-]{1,128})?(?:@sha256:[0-9a-f]{64})?"
)
REGISTRY_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)
SOCKET_RE = re.compile(r"/[^\x00?#@;\s]+")
ENGINE_ID_RE = re.compile(r"[0-9a-f]{12,64}")
MAX_ENV_ITEMS = 64
MAX_ENV_VALUE = 4096
MAX_COMMAND_ITEMS = 256
MAX_TEXT = 4096

DENY_EXACT = frozenset(
    {
        ".git",
        ".env",
        ".aws",
        ".ssh",
        ".kube",
        ".docker",
        ".npmrc",
        ".netrc",
        ".ds_store",
    }
)
DENY_PATTERNS = ("*.pem", "*.key", "id_rsa*", "id_ed25519*")

TOOL_NAMES = frozenset(
    {
        "docker_build",
        "docker_run",
        "docker_exec",
        "docker_logs",
        "docker_stop",
        "docker_list",
    }
)
TOOL_INSTRUCTION = (
    "Opt-in local-only container tools (docker_build, docker_run, docker_exec, docker_logs, "
    "docker_stop, docker_list) build and run short-lived gVisor containers on this machine, with "
    "no internet unless internet=true, and cannot push, deploy, or reach the host."
)

# Runs inside the probe container. argv: port, nonce, JSON list of extra hosts to try.
PROBE_SCRIPT = """
import json, socket, subprocess, sys

def _marker(text):
    # Case-insensitive: real gVisor reports "4.19.0-gvisor" in /proc/version,
    # and dmesg says "Starting gVisor...".
    return "gvisor" in text.lower()

def _gvisor():
    try:
        with open("/proc/version") as fh:
            if _marker(fh.read()):
                return True
    except OSError:
        pass
    try:
        out = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=5)
        return _marker(out.stdout) or _marker(out.stderr)
    except Exception:
        return False

def _gateways():
    found = []
    try:
        with open("/proc/net/route") as fh:
            for line in fh.read().splitlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000" and len(parts[2]) == 8:
                    found.append(socket.inet_ntoa(bytes.fromhex(parts[2])[::-1]))
    except (OSError, ValueError):
        pass
    return found

def _knock(host, port, nonce):
    try:
        with socket.create_connection((host, port), timeout=4) as sock:
            sock.sendall(nonce.encode() + b"\\n")
    except OSError:
        pass

port = int(sys.argv[1])
nonce = sys.argv[2]
extra = json.loads(sys.argv[3])
for host in dict.fromkeys(_gateways() + list(extra)):
    _knock(host, port, nonce)
direct = False
try:
    sock = socket.create_connection(("1.1.1.1", 443), timeout=4)
    sock.close()
    direct = True
except OSError:
    pass
print(json.dumps({"gvisor": _gvisor(), "direct": direct}))
"""


class SafeDockerError(ValueError):
    """Any refusal or failure. The MCP layer reports it as BLOCKED."""


class HostReachableError(SafeDockerError):
    """A container reached a listener on this computer (selftest exit code 3)."""


def _err(message: str) -> SafeDockerError:
    return SafeDockerError(message)


# ---------------------------------------------------------------------------
# Paths and config
# ---------------------------------------------------------------------------


def _is_within(path: str, root: str, *, strict: bool = False) -> bool:
    """True when normalised path lies under root; equal paths count unless strict."""
    p = os.path.normpath(path)
    r = os.path.normpath(root)
    if p == r:
        return not strict
    return p.startswith(r.rstrip(os.sep) + os.sep)


def _clean_abs(value: object, name: str) -> str:
    """Validate an absolute path string: no NUL, no '..' component."""
    if type(value) is not str or not value:
        raise _err(f"{name} must be a non-empty string")
    if "\x00" in value:
        raise _err(f"{name} contains NUL")
    if not os.path.isabs(value):
        raise _err(f"{name} must be an absolute path")
    if ".." in value.split("/"):
        raise _err(f"{name} must not contain '..'")
    return value


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _check_image_pin(value: object, name: str) -> str:
    if type(value) is not str or not DIGEST_IMAGE_RE.fullmatch(value):
        raise _err(f"{name} must be a repository pinned by sha256 digest")
    return value


def _check_registry(value: object) -> str:
    if type(value) is not str or not REGISTRY_RE.fullmatch(value) or _is_ip(value):
        raise _err("registries entries must be bare lowercase hostnames")
    return value


def _passwd_home(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_dir
    except KeyError as exc:
        raise _err(f"no passwd entry for uid {uid}") from exc


def default_config_path(home: str) -> str:
    """Config path under the passwd home (never $HOME)."""
    return os.path.join(home, *CONFIG_RELPATH)


@dataclass(frozen=True)
class SafeDockerConfig:
    """Validated and canonicalised configuration (roots are realpath'd once)."""

    engine: str
    engine_kind: str
    socket: str | None
    runtime: str
    xdg_runtime_dir: str
    project_root: str
    state_dir: str
    egress_proxy: str
    python_image: str
    builder_image: str
    registries: tuple[str, ...]
    home: str
    uid: int = field(default=0)


def parse_config(data: object, *, uid: int, home: str) -> SafeDockerConfig:
    """Strictly validate a decoded config object. Pure apart from realpath."""
    if type(uid) is not int:
        raise _err("uid must be an integer")
    if uid == 0:
        raise _err("refusing to run as root (uid 0)")
    if not isinstance(data, dict):
        raise _err("config must be a JSON object")
    unknown = set(data) - CONFIG_KEYS
    if unknown:
        raise _err(f"unknown config keys: {sorted(unknown)}")
    missing = REQUIRED_CONFIG_KEYS - set(data)
    if missing:
        raise _err(f"missing config keys: {sorted(missing)}")
    if type(data["version"]) is not int or data["version"] != 1:
        raise _err("version must be 1")

    kind = data["engine_kind"]
    if kind == "apple":
        raise _err("engine_kind apple is not supported yet")
    if kind not in ENGINE_KINDS:
        raise _err("engine_kind must be docker or nerdctl")
    engine = _clean_abs(data["engine"], "engine")
    runtime = data["runtime"]
    if runtime not in RUNTIMES:
        raise _err("runtime must be runsc or io.containerd.runsc.v1")

    sock: str | None = None
    if kind == "docker":
        if "socket" not in data:
            raise _err("socket is required for docker")
        raw = data["socket"]
        if type(raw) is not str or "://" in raw or not SOCKET_RE.fullmatch(raw):
            raise _err("socket must be a plain absolute unix socket path")
        sock = _clean_abs(raw, "socket")
    elif "socket" in data:
        raise _err("socket is only valid for docker")

    if not isinstance(home, str):
        raise _err("home must be a string")
    home_c = os.path.realpath(_clean_abs(home, "home"))
    xdg = os.path.realpath(_clean_abs(data["xdg_runtime_dir"], "xdg_runtime_dir"))
    project = os.path.realpath(_clean_abs(data["project_root"], "project_root"))
    state = os.path.realpath(_clean_abs(data["state_dir"], "state_dir"))
    proxy = os.path.realpath(_clean_abs(data["egress_proxy"], "egress_proxy"))

    if project == "/":
        raise _err("project_root must not be /")
    if project == home_c or _is_within(home_c, project):
        raise _err("project_root must not be the home directory or an ancestor of it")
    if os.path.dirname(project) == home_c and os.path.basename(project).startswith("."):
        raise _err("project_root must not be a dot-directory directly under home")
    if _is_within(state, project) or _is_within(project, state):
        raise _err("state_dir and project_root must not contain each other")
    if not _is_within(proxy, state, strict=True):
        raise _err("egress_proxy must live under state_dir")

    python_image = _check_image_pin(data["python_image"], "python_image")
    builder_image = _check_image_pin(data["builder_image"], "builder_image")
    regs = data["registries"]
    if not isinstance(regs, list) or not regs or len(regs) > MAX_REGISTRIES:
        raise _err("registries must be a non-empty list")
    checked = tuple(_check_registry(r) for r in regs)
    if len(set(checked)) != len(checked):
        raise _err("registries must be unique")

    return SafeDockerConfig(
        engine=engine,
        engine_kind=kind,
        socket=sock,
        runtime=runtime,
        xdg_runtime_dir=xdg,
        project_root=project,
        state_dir=state,
        egress_proxy=proxy,
        python_image=python_image,
        builder_image=builder_image,
        registries=checked,
        home=home_c,
        uid=uid,
    )


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _err(f"duplicate config key {key!r}")
        out[key] = value
    return out


def load_config_file(path: str, *, uid: int, home: str) -> SafeDockerConfig:
    """Read, validate, and check on-disk prerequisites of the config file."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise _err("config file is missing") from exc
    if stat.S_ISLNK(st.st_mode):
        raise _err("config must be a regular file, not a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise _err("config must be a regular file")
    if st.st_uid != uid:
        raise _err("config must be owned by the current uid")
    if st.st_mode & 0o022:
        raise _err("config must not grant group or other write access")
    if st.st_size > MAX_CONFIG_BYTES:
        raise _err("config is too large")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _err("config could not be opened safely") from exc
    try:
        fst = os.fstat(fd)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISREG(
            fst.st_mode
        ):
            raise _err("config changed while opening")
        raw = b""
        while len(raw) <= MAX_CONFIG_BYTES:
            chunk = os.read(fd, MAX_CONFIG_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
        if len(raw) > MAX_CONFIG_BYTES:
            raise _err("config is too large")
    finally:
        os.close(fd)
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (ValueError, UnicodeDecodeError) as exc:
        raise _err(f"config is not valid JSON: {exc}") from exc
    cfg = parse_config(data, uid=uid, home=home)
    _check_on_disk(cfg)
    return cfg


def _check_on_disk(cfg: SafeDockerConfig) -> None:
    """Confirm the engine, proxy script, runtime dir, socket, and state_dir exist as expected."""
    if not (os.path.isfile(cfg.engine) and os.access(cfg.engine, os.X_OK)):
        raise _err("engine is not an executable file")
    if not os.path.isfile(cfg.egress_proxy):
        raise _err("egress_proxy is not a regular file")
    if not os.path.isdir(cfg.xdg_runtime_dir):
        raise _err("xdg_runtime_dir is not an existing directory")
    if cfg.socket is not None:
        try:
            if not stat.S_ISSOCK(os.stat(cfg.socket).st_mode):
                raise _err("socket is not a unix socket")
        except OSError as exc:
            raise _err("socket does not exist") from exc
    if os.path.lexists(cfg.state_dir):
        st = os.lstat(cfg.state_dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != cfg.uid or st.st_mode & 0o077:
            raise _err("state_dir must be a private directory owned by the current uid")
    elif not os.path.isdir(os.path.dirname(cfg.state_dir)):
        raise _err("state_dir parent does not exist")


def load_enabled_config(
    path: str | None = None,
    *,
    uid: int | None = None,
    home: str | None = None,
    stderr: TextIO | None = None,
) -> SafeDockerConfig | None:
    """Return the config when the feature is enabled, else None.

    A missing file is silent. A present but refused file prints one reason line.
    """
    real_uid = os.getuid() if uid is None else uid
    real_home = _passwd_home(real_uid) if home is None else home
    target = default_config_path(real_home) if path is None else path
    if not os.path.lexists(target):
        return None
    try:
        return load_config_file(target, uid=real_uid, home=real_home)
    except SafeDockerError as exc:
        print(f"safe-docker disabled: {exc}", file=stderr or sys.stderr)
        return None


def current_passwd_home() -> tuple[int, str]:
    """(uid, passwd home) for the current process."""
    uid = os.getuid()
    return uid, _passwd_home(uid)


# ---------------------------------------------------------------------------
# Engine process runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CommandResult:
    """Outcome of one engine invocation, with bounded output."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


Runner = Callable[
    [Sequence[str], Mapping[str, str], float, Sequence[int]], CommandResult
]


class _Capture:
    """Keep the first and last OUTPUT_HALF_BYTES of a stream and count the rest."""

    def __init__(self) -> None:
        self.head = bytearray()
        self.tail = bytearray()
        self.total = 0

    def feed(self, chunk: bytes) -> None:
        self.total += len(chunk)
        room = OUTPUT_HALF_BYTES - len(self.head)
        if room > 0:
            self.head += chunk[:room]
            chunk = chunk[room:]
        self.tail += chunk
        if len(self.tail) > OUTPUT_HALF_BYTES:
            del self.tail[: len(self.tail) - OUTPUT_HALF_BYTES]

    def drain(self, stream: Any) -> None:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            self.feed(chunk)

    def text(self) -> str:
        if self.total <= OUTPUT_CAP_BYTES:
            return bytes(self.head + self.tail).decode("utf-8", "replace")
        omitted = self.total - len(self.head) - len(self.tail)
        marker = f"\n...[{omitted} bytes truncated]...\n".encode()
        return bytes(self.head + marker + self.tail).decode("utf-8", "replace")


def run_command(
    argv: Sequence[str],
    env: Mapping[str, str],
    timeout: float,
    pass_fds: Sequence[int] = (),
) -> CommandResult:
    """Run argv (never a shell) with a scrubbed env, bounded output, and kill-on-timeout."""
    for item in argv:
        if "\x00" in item:
            raise _err("NUL in engine argument")
    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env),
            shell=False,
            close_fds=True,
            pass_fds=tuple(pass_fds),
            start_new_session=True,
        )
    except OSError as exc:
        return CommandResult(127, "", str(exc), False)
    out, err = _Capture(), _Capture()
    threads = [
        threading.Thread(target=out.drain, args=(proc.stdout,), daemon=True),
        threading.Thread(target=err.drain, args=(proc.stderr,), daemon=True),
    ]
    for t in threads:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        proc.wait()
    for t in threads:
        t.join(timeout=5)
    proc.stdout.close()
    proc.stderr.close()
    return CommandResult(proc.returncode, out.text(), err.text(), timed_out)


class Engine:
    """Builds the scrubbed child environment and runs engine verbs as argv lists."""

    def __init__(
        self, config: SafeDockerConfig, *, runner: Runner = run_command
    ) -> None:
        """Bind a validated config and an injectable runner."""
        self.config = config
        self._runner = runner

    @property
    def env(self) -> dict[str, str]:
        """Child environment built from scratch. Nothing is inherited."""
        # Rootless networking needs iptables from the sbin dirs, and nerdctl may live in Homebrew.
        engine_dir = os.path.dirname(self.config.engine)
        path = (
            PATH_VALUE
            if engine_dir in PATH_VALUE.split(":")
            else f"{engine_dir}:{PATH_VALUE}"
        )
        env = {
            "PATH": path,
            "HOME": self.config.home,
            "XDG_RUNTIME_DIR": self.config.xdg_runtime_dir,
            "DOCKER_CONFIG": os.path.join(self.config.state_dir, "docker-config"),
        }
        if self.config.socket is not None:
            env["DOCKER_HOST"] = "unix://" + self.config.socket
        return env

    def run(
        self, args: Sequence[str], *, timeout: float, pass_fds: Sequence[int] = ()
    ) -> CommandResult:
        """Run the engine with caller-validated args."""
        for item in args:
            if type(item) is not str or "\x00" in item:
                raise _err("engine argument must be a NUL-free string")
        return self._runner(
            [self.config.engine, *args], self.env, timeout, tuple(pass_fds)
        )


# ---------------------------------------------------------------------------
# Agent input validation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Field:
    kind: str
    required: bool = False
    default: Any = None
    lo: int | None = None
    hi: int | None = None
    max_items: int | None = None
    description: str = ""


_SCHEMAS: dict[str, dict[str, _Field]] = {
    "docker_build": {
        "name": _Field(
            "str",
            required=True,
            description="Short image name (lowercase, max 31 chars).",
        ),
        "context": _Field(
            "str",
            default=".",
            description="Relative project directory to snapshot as build context.",
        ),
        "dockerfile": _Field(
            "str",
            default="Dockerfile",
            description="Relative Dockerfile path inside the context.",
        ),
        "build_args": _Field("dict_str", default={}, description="Build arguments."),
        "internet": _Field(
            "bool",
            default=False,
            description="Allow base-image pulls through the egress proxy.",
        ),
        "timeout_seconds": _Field("int", default=600, lo=1, hi=1200),
    },
    "docker_run": {
        "name": _Field("str", required=True, description="Short container name."),
        "image": _Field(
            "str",
            required=True,
            description="A name built this session, or a public ref on an allowed registry.",
        ),
        "command": _Field("list_str", default=[], max_items=MAX_COMMAND_ITEMS),
        "env": _Field("dict_str", default={}),
        "mount_project": _Field(
            "bool",
            default=False,
            description="Mount a read-only snapshot of the project at /workspace.",
        ),
        "internet": _Field(
            "bool",
            default=False,
            description="Give egress through the filtering proxy.",
        ),
        "ports": _Field("list_int", default=[], max_items=3, lo=1, hi=65535),
        "memory_mb": _Field("int", default=1024, lo=64, hi=4096),
        "cpus": _Field("int", default=1, lo=1, hi=4),
        "wait_seconds": _Field("int", default=0, lo=0, hi=300),
    },
    "docker_exec": {
        "name": _Field("str", required=True),
        "command": _Field("list_str", required=True, max_items=MAX_COMMAND_ITEMS),
        "timeout_seconds": _Field("int", default=60, lo=1, hi=300),
    },
    "docker_logs": {
        "name": _Field("str", required=True),
        "tail": _Field("int", default=200, lo=1, hi=2000),
    },
    "docker_stop": {"name": _Field("str", required=True)},
    "docker_list": {},
}


def _check_field(tool: str, key: str, value: object, f: _Field) -> object:
    """Strict type check with no coercion."""
    label = f"{tool}.{key}"
    if f.kind == "str":
        if type(value) is not str:
            raise _err(f"{label} must be a string")
        return value
    if f.kind == "bool":
        if type(value) is not bool:
            raise _err(f"{label} must be a boolean")
        return value
    if f.kind == "int":
        if type(value) is not int:
            raise _err(f"{label} must be an integer")
        if (f.lo is not None and value < f.lo) or (f.hi is not None and value > f.hi):
            raise _err(f"{label} is out of range")
        return value
    if f.kind in ("list_str", "list_int"):
        if not isinstance(value, list) or (
            f.max_items is not None and len(value) > f.max_items
        ):
            raise _err(f"{label} must be a list")
        if f.kind == "list_str":
            if not all(type(item) is str for item in value):
                raise _err(f"{label} must contain only strings")
        else:
            for item in value:
                if (
                    type(item) is not int
                    or (f.lo is not None and item < f.lo)
                    or (f.hi is not None and item > f.hi)
                ):
                    raise _err(f"{label} must contain integers in range")
        return list(value)
    if f.kind == "dict_str":
        if not isinstance(value, dict) or not all(
            type(k) is str and type(v) is str for k, v in value.items()
        ):
            raise _err(f"{label} must map strings to strings")
        return dict(value)
    raise _err(f"unsupported field kind {f.kind}")


def parse_tool_args(tool: str, args: object) -> dict[str, Any]:
    """Apply the strict schema: unknown keys and wrong types are refused."""
    schema = _SCHEMAS[tool]
    if not isinstance(args, dict):
        raise _err(f"{tool} arguments must be an object")
    unknown = set(args) - set(schema)
    if unknown:
        raise _err(f"{tool} got unknown arguments: {sorted(unknown)}")
    out: dict[str, Any] = {}
    for key, f in schema.items():
        if key not in args:
            if f.required:
                raise _err(f"{tool} requires {key}")
            default = f.default
            out[key] = (
                list(default)
                if isinstance(default, list)
                else (dict(default) if isinstance(default, dict) else default)
            )
            continue
        out[key] = _check_field(tool, key, args[key], f)
    return out


def _check_name(name: str) -> str:
    if not NAME_RE.fullmatch(name):
        raise _err("name must match ^[a-z0-9][a-z0-9_-]{0,30}$")
    return name


def _check_text(value: str, label: str, limit: int = MAX_TEXT) -> str:
    if "\x00" in value or len(value) > limit:
        raise _err(f"{label} contains NUL or is too long")
    return value


def _validate_env(env: Mapping[str, str]) -> dict[str, str]:
    """Environment names and values. Proxy variables are reserved for this module."""
    if len(env) > MAX_ENV_ITEMS:
        raise _err("too many environment variables")
    out: dict[str, str] = {}
    for key, value in env.items():
        if not ENV_NAME_RE.fullmatch(key):
            raise _err("environment names must match ^[A-Za-z_][A-Za-z0-9_]{0,63}$")
        if key.upper() in PROXY_ENV_NAMES:
            raise _err("proxy environment variables are controlled by safe_docker")
        out[key] = _check_text(value, f"environment value {key}", MAX_ENV_VALUE)
    return out


def validate_rel_path(rel: str) -> list[str]:
    """Components of a relative path with no '..', NUL, absolute prefix, or empty part."""
    if type(rel) is not str or "\x00" in rel:
        raise _err("path must be a NUL-free string")
    if rel in ("", "."):
        return []
    if rel.startswith("/"):
        raise _err("path must be relative")
    parts: list[str] = []
    for comp in rel.split("/"):
        if comp == "..":
            raise _err("path must not contain '..'")
        if comp == "":
            raise _err("path must not contain empty components")
        if comp == ".":
            continue
        parts.append(comp)
    return parts


# ---------------------------------------------------------------------------
# Snapshot of the project (security critical)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SnapshotResult:
    """Summary of one snapshot copy."""

    path: str
    files: int
    bytes: int
    skipped: list[str]


def _is_denied(name: str) -> bool:
    """Case-insensitive secret and VCS matching on every platform."""
    low = name.casefold()
    if low == ".env.example":
        return False
    if low in DENY_EXACT or low.startswith(".env."):
        return True
    return any(fnmatch.fnmatchcase(low, pat) for pat in DENY_PATTERNS)


def _symlink_inside(dir_parts: Sequence[str], target: str) -> bool:
    """Lexical check that a relative symlink target stays inside the snapshot."""
    if not target or "\x00" in target or target.startswith("/"):
        return False
    stack = list(dir_parts)
    for comp in target.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if not stack:
                return False
            stack.pop()
        else:
            stack.append(comp)
    return True


class _SnapState:
    """Counters for one snapshot walk."""

    def __init__(
        self,
        max_bytes: int,
        max_entries: int,
        max_depth: int,
        on_entry: Callable[[str], None] | None,
    ) -> None:
        self.max_bytes = max_bytes
        self.max_entries = max_entries
        self.max_depth = max_depth
        self.on_entry = on_entry
        self.files = 0
        self.bytes = 0
        self.entries = 0
        self.skipped: list[str] = []

    def skip(self, rel: str) -> None:
        if len(self.skipped) < MAX_SKIPPED:
            self.skipped.append(rel)


def _open_dir(parent_fd: int, name: str) -> int:
    return os.open(
        name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=parent_fd,
    )


def _copy_file(
    src_dir: int, name: str, st: os.stat_result, dest: str, state: _SnapState, rel: str
) -> None:
    try:
        fd = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=src_dir,
        )
    except OSError:
        state.skip(rel)
        return
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (
            st.st_dev,
            st.st_ino,
        ):
            state.skip(rel)
            return
        size = fst.st_size
        if state.bytes + size > state.max_bytes:
            raise _err("snapshot exceeds the size cap")
        out_fd = os.open(
            dest,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        copied = 0
        try:
            while copied < size:
                chunk = os.read(fd, min(65536, size - copied))
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    written = os.write(out_fd, view)
                    view = view[written:]
                copied += len(chunk)
            os.fchmod(out_fd, 0o755 if fst.st_mode & 0o111 else 0o644)
        finally:
            os.close(out_fd)
        state.files += 1
        state.bytes += copied
    finally:
        os.close(fd)


def _copy_dir(
    dir_fd: int, dest: str, depth: int, parts: list[str], state: _SnapState
) -> None:
    if depth > state.max_depth:
        raise _err("snapshot exceeds the depth cap")
    for name in sorted(os.listdir(dir_fd)):
        state.entries += 1
        if state.entries > state.max_entries:
            raise _err("snapshot exceeds the entry cap")
        rel_parts = [*parts, name]
        rel = "/".join(rel_parts)
        if _is_denied(name):
            state.skip(rel)
            continue
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            state.skip(rel)
            continue
        if state.on_entry is not None:
            state.on_entry(rel)
        child = os.path.join(dest, name)
        mode = st.st_mode
        if stat.S_ISDIR(mode):
            try:
                sub = _open_dir(dir_fd, name)
            except OSError:
                state.skip(rel)
                continue
            try:
                fst = os.fstat(sub)
                if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                    state.skip(rel)
                    continue
                os.mkdir(child, 0o755)
                _copy_dir(sub, child, depth + 1, rel_parts, state)
            finally:
                os.close(sub)
        elif stat.S_ISLNK(mode):
            target = os.readlink(name, dir_fd=dir_fd)
            if _symlink_inside(parts, target):
                os.symlink(target, child)
            else:
                state.skip(rel)
        elif stat.S_ISREG(mode):
            _copy_file(dir_fd, name, st, child, state, rel)
        else:
            state.skip(rel)


def snapshot_tree(
    project_root: str,
    rel: str,
    dest: str,
    *,
    max_bytes: int = MAX_SNAPSHOT_BYTES,
    max_entries: int = MAX_SNAPSHOT_ENTRIES,
    max_depth: int = MAX_SNAPSHOT_DEPTH,
    on_entry: Callable[[str], None] | None = None,
) -> SnapshotResult:
    """Copy a relative project directory into a new private dest without following links.

    Each directory is opened relative to its parent fd with O_NOFOLLOW, so a swapped
    or symlinked parent cannot redirect the walk outside the project.
    """
    parts = validate_rel_path(rel)
    root_fd = os.open(project_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    opened: list[int] = [root_fd]
    try:
        cur = root_fd
        for comp in parts:
            nxt = _open_dir(cur, comp)
            opened.append(nxt)
            cur = nxt
        if os.path.lexists(dest):
            raise _err("snapshot destination already exists")
        os.mkdir(dest, 0o755)
        state = _SnapState(max_bytes, max_entries, max_depth, on_entry)
        _copy_dir(cur, dest, 0, [], state)
        return SnapshotResult(dest, state.files, state.bytes, state.skipped)
    except OSError as exc:
        raise _err(f"snapshot failed: {exc.__class__.__name__}") from exc
    finally:
        for fd in reversed(opened):
            os.close(fd)


# ---------------------------------------------------------------------------
# Untrusted image tar validation
# ---------------------------------------------------------------------------


def _tree_bytes(path: str) -> int:
    """Total bytes of regular files under path, without following links."""
    total = 0
    for root, _dirs, files in os.walk(path):
        for fname in files:
            try:
                total += os.lstat(os.path.join(root, fname)).st_size
            except OSError:
                continue
    return total


def _member_name(name: str) -> str:
    return os.path.normpath(name).lstrip("/")


def _read_member(tf: tarfile.TarFile, member: tarfile.TarInfo, limit: int) -> bytes:
    if not member.isreg() or member.size > limit:
        raise _err("image tar metadata member is not a small regular file")
    fh = tf.extractfile(member)
    if fh is None:
        raise _err("image tar metadata member is unreadable")
    return fh.read(limit + 1)


def open_validated_image_tar(
    path: str,
    tag: str,
    *,
    max_bytes: int = MAX_IMAGE_BYTES,
    max_manifest: int = MAX_MANIFEST_BYTES,
) -> int:
    """Open builder output without following links, validate its metadata, return an fd at offset 0.

    The tar is untrusted, so only metadata is read, and it must name exactly our tag.
    Ownership is not checked: files written through a VM share may have a different uid.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _err("image tar is missing or is a link") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _err("image tar must be a regular file")
        if st.st_size > max_bytes:
            raise _err("image tar exceeds the size cap")
        _validate_tar_metadata(fd, tag, max_manifest)
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except SafeDockerError:
        os.close(fd)
        raise
    except (
        ValueError,
        UnicodeDecodeError,
        tarfile.TarError,
        KeyError,
        AttributeError,
        OSError,
        TypeError,
    ) as exc:
        os.close(fd)
        raise _err(f"image tar is not acceptable: {exc.__class__.__name__}") from exc


def _validate_tar_metadata(fd: int, tag: str, max_manifest: int) -> None:
    """Read manifest, repositories and index metadata through a dup'd fd and check our tag only."""
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), "rb") as fh, tarfile.open(fileobj=fh, mode="r:") as tf:
        members = tf.getmembers()
        if len(members) > MAX_TAR_MEMBERS:
            raise _err("image tar has too many members")
        by_name: dict[str, list[tarfile.TarInfo]] = {}
        for m in members:
            by_name.setdefault(_member_name(m.name), []).append(m)
        if len(by_name.get("manifest.json", [])) != 1:
            raise _err("image tar must contain exactly one manifest.json")
        manifest_raw = _read_member(tf, by_name["manifest.json"][0], max_manifest)
        if len(manifest_raw) > max_manifest:
            raise _err("manifest.json is too large")
        manifest = json.loads(manifest_raw.decode("utf-8"))
        if (
            not isinstance(manifest, list)
            or len(manifest) != 1
            or not isinstance(manifest[0], dict)
        ):
            raise _err("image tar must hold exactly one image")
        if manifest[0].get("RepoTags") != [tag]:
            raise _err("image tar must be tagged exactly as requested")
        # containerd's importer prefers an OCI layout over manifest.json. kaniko writes
        # docker format, so any OCI member is refused rather than validated.
        for name in by_name:
            if name in ("index.json", "oci-layout") or name.startswith("blobs/"):
                raise _err("image tar must be docker format (no OCI layout members)")
        tag_repo, _, tag_name = tag.rpartition(":")
        entries = by_name.get("repositories", [])
        if len(entries) > 1:
            raise _err("image tar has duplicate repositories")
        if entries:
            raw = _read_member(tf, entries[0], max_manifest)
            if len(raw) > max_manifest:
                raise _err("repositories is too large")
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict):
                raise _err("repositories has an unexpected shape")
            for repo, tags in doc.items():
                if (
                    repo != tag_repo
                    or not isinstance(tags, dict)
                    or not set(tags) <= {tag_name}
                ):
                    raise _err("repositories names another tag")


def _dockerfile_offline_check(text: str) -> None:
    """Refuse builds that would pull a base image while the build has no network."""
    aliases: set[str] = set()
    for raw in text.splitlines():
        tokens = raw.strip().split()
        if len(tokens) < 2 or tokens[0].upper() != "FROM":
            continue
        args = [t for t in tokens[1:] if not t.startswith("--")]
        ref = args[0].lower()
        alias = args[2].lower() if len(args) >= 3 and args[1].upper() == "AS" else None
        if ref != "scratch" and ref not in aliases:
            raise _err(
                f"FROM {args[0]} needs registry access, and builds without internet=true can only use "
                "FROM scratch or earlier stages; retry with internet=true"
            )
        if alias:
            aliases.add(alias)


def _read_text_nofollow(path: str) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _err("dockerfile is missing or is a link") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_DOCKERFILE_BYTES:
            raise _err("dockerfile must be a small regular file")
        return os.read(fd, MAX_DOCKERFILE_BYTES + 1).decode("utf-8", "replace")
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Inspect helpers and container verification
# ---------------------------------------------------------------------------


def _inspect_obj(stdout: str) -> dict[str, Any]:
    try:
        doc = json.loads(stdout)
    except ValueError as exc:
        raise _err("engine returned unparseable inspect output") from exc
    if isinstance(doc, list) and len(doc) == 1 and isinstance(doc[0], dict):
        return doc[0]
    if isinstance(doc, dict):
        return doc
    raise _err("engine returned an unexpected inspect shape")


def _ip_on(info: dict[str, Any], subnet: ipaddress.IPv4Network | None) -> str:
    """Return the container address that falls inside subnet.

    nerdctl keys its Networks map by something other than the network name, so the
    match is by address containment rather than by key.
    """
    if subnet is None:
        return ""
    settings = info.get("NetworkSettings") or {}
    nets = settings.get("Networks") or {}
    if not isinstance(nets, dict):
        return ""
    for entry in nets.values():
        raw = entry.get("IPAddress") if isinstance(entry, dict) else None
        if not raw:
            continue
        try:
            addr = ipaddress.ip_address(str(raw))
        except ValueError:
            continue
        if addr in subnet:
            return str(addr)
    return ""


def _verify_container(
    info: dict[str, Any],
    *,
    runtime: str,
    network: str,
    mounts: Mapping[str, tuple[str, bool]],
    state_dir: str,
) -> None:
    """Refuse any container whose inspect output differs from the request."""
    hc = info.get("HostConfig")
    if not isinstance(hc, dict):
        raise _err("inspect output lacks HostConfig")
    if hc.get("Runtime") != runtime:
        raise _err("container runtime is not the configured runtime")
    if hc.get("Privileged") is not False:
        raise _err("container is privileged")
    if hc.get("NetworkMode") != network:
        raise _err("container is not on the expected network")
    for key in ("PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"):
        if hc.get(key) not in ("", None, "default", "private"):
            raise _err(f"container uses a host namespace ({key})")
    if hc.get("Devices"):
        raise _err("container has devices")
    adds = {str(c).replace("CAP_", "") for c in (hc.get("CapAdd") or [])}
    if not adds <= set(CAP_ALLOWED):
        raise _err("container has extra capabilities")
    drops = {str(c).replace("CAP_", "") for c in (hc.get("CapDrop") or [])}
    if "ALL" not in drops:
        raise _err("container does not drop all capabilities")
    if not any(
        str(o).startswith("no-new-privileges") for o in (hc.get("SecurityOpt") or [])
    ):
        raise _err("container lacks no-new-privileges")
    mount_list = info.get("Mounts") or []
    if not isinstance(mount_list, list) or len(mount_list) != len(mounts):
        raise _err("container mounts differ from the request")
    for m in mount_list:
        if not isinstance(m, dict) or m.get("Type") != "bind":
            raise _err("container has an unexpected mount type")
        dest = m.get("Destination")
        if dest not in mounts:
            raise _err("container has an unexpected mount destination")
        want_src, want_rw = mounts[dest]
        src = os.path.realpath(str(m.get("Source") or ""))
        if src != os.path.realpath(want_src) or not _is_within(
            src, state_dir, strict=True
        ):
            raise _err("container mount source is outside state_dir")
        if bool(m.get("RW")) != want_rw:
            raise _err("container mount mode differs from the request")


NATIVE_PSEUDO_FS = frozenset({"proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup"})
NERDCTL_FILE_MOUNTS = frozenset({"/etc/hosts", "/etc/resolv.conf", "/etc/hostname"})
REQUIRED_NAMESPACES = frozenset({"pid", "ipc", "uts", "mount", "network"})


def _verify_native(
    info: dict[str, Any],
    *,
    runtime: str,
    mounts: Mapping[str, tuple[str, bool]],
    state_dir: str,
) -> None:
    """Verify nerdctl `inspect --mode=native` output against the OCI spec.

    Every field read here must be present. A missing field is a refusal.
    """

    def need(obj: object, what: str) -> dict[str, Any]:
        if not isinstance(obj, dict):
            raise _err(f"native inspect lacks {what}")
        return obj

    def need_list(obj: object, what: str) -> list[Any]:
        if not isinstance(obj, list):
            raise _err(f"native inspect lacks {what}")
        return obj

    rt = need(info.get("Runtime"), "Runtime")
    if rt.get("Name") != runtime:
        raise _err("container runtime is not the configured runtime")
    spec = need(info.get("Spec"), "Spec")
    proc = need(spec.get("process"), "process")
    if proc.get("noNewPrivileges") is not True:
        raise _err("container lacks noNewPrivileges")
    caps = need(proc.get("capabilities"), "capabilities")
    for key in ("bounding", "effective", "permitted"):
        vals = need_list(caps.get(key), f"capabilities.{key}")
        if not {str(v).removeprefix("CAP_") for v in vals} <= set(CAP_ALLOWED):
            raise _err("container has extra capabilities")
    linux = need(spec.get("linux"), "linux")
    ns = need_list(linux.get("namespaces"), "namespaces")
    for entry in ns:
        if not isinstance(entry, dict):
            raise _err("native inspect has a malformed namespace")
        if entry.get("path"):
            raise _err("container joins an existing namespace")
    if not REQUIRED_NAMESPACES <= {str(e.get("type")) for e in ns}:
        raise _err("container lacks private namespaces")
    # The OCI spec omits an empty device list, so absent means none.
    if linux.get("devices") not in (None, []):
        raise _err("container has extra linux.devices")
    seen: set[str] = set()
    for m in need_list(spec.get("mounts"), "mounts"):
        if not isinstance(m, dict):
            raise _err("native inspect has a malformed mount")
        dest = str(m.get("destination") or "")
        mtype = m.get("type")
        opts = {str(o) for o in (m.get("options") or [])}
        if dest in mounts:
            want_src, want_rw = mounts[dest]
            src = os.path.realpath(str(m.get("source") or ""))
            if mtype != "bind" or src != os.path.realpath(want_src):
                raise _err("container mount source differs from the request")
            if not _is_within(src, state_dir, strict=True):
                raise _err("container mount source is outside state_dir")
            if {"rw", "ro"} <= opts:
                raise _err("container mount mode is ambiguous")
            # Read-write is the OCI default and is usually left unstated.
            if ("ro" not in opts) != want_rw:
                raise _err("container mount mode differs from the request")
            seen.add(dest)
        elif (
            mtype in NATIVE_PSEUDO_FS
            or dest == "/tmp"
            and mtype == "tmpfs"
            or dest in NERDCTL_FILE_MOUNTS
            and mtype == "bind"
        ):
            continue
        else:
            raise _err("container has an unexpected mount")
    if seen != set(mounts):
        raise _err("container mounts differ from the request")


# ---------------------------------------------------------------------------
# Host listener for the reachability probe
# ---------------------------------------------------------------------------


class HostListener:
    """Temporary TCP listener on all interfaces that records whether a nonce arrives."""

    def __init__(self, nonce: str) -> None:
        """Bind an ephemeral port on 0.0.0.0. Call start(), then stop() exactly once."""
        self.nonce = nonce.encode()
        self.hit = False
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("0.0.0.0", 0))
        self._sock.listen(32)
        self._sock.settimeout(0.05)
        self.port = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(
            target=self._serve, name="safe-docker-probe-listener", daemon=True
        )

    def start(self) -> None:
        """Begin accepting in the background."""
        self._thread.start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2)
            try:
                data = conn.recv(256)
            except OSError:
                return
            if self.nonce in data:
                self.hit = True

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self._handle(conn)

    def stop(self) -> bool:
        """Stop, drain connections the probe already completed, close, and return hit."""
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5)
        self._sock.settimeout(0.05)
        try:
            while True:
                try:
                    conn, _addr = self._sock.accept()
                except TimeoutError:
                    break
                self._handle(conn)
        except OSError:
            pass
        finally:
            self._sock.close()
        return self.hit


# ---------------------------------------------------------------------------
# Session and tools
# ---------------------------------------------------------------------------


@dataclass
class _Container:
    name: str
    cname: str
    cid: str
    image: str
    ip: str
    status: str
    snapshot: str | None
    helpers: list[str] = field(default_factory=list)
    ports: dict[int, int] = field(default_factory=dict)


def _parse_engine_ids(stdout: str) -> list[str]:
    return [
        line.strip()
        for line in stdout.splitlines()
        if ENGINE_ID_RE.fullmatch(line.strip())
    ]


def _tool_schema(tool: str) -> dict[str, Any]:
    props: dict[str, Any] = {}
    required: list[str] = []
    for key, f in _SCHEMAS[tool].items():
        spec: dict[str, Any]
        if f.kind == "str":
            spec = {"type": "string"}
        elif f.kind == "bool":
            spec = {"type": "boolean"}
        elif f.kind == "int":
            spec = {"type": "integer"}
            if f.lo is not None:
                spec["minimum"] = f.lo
            if f.hi is not None:
                spec["maximum"] = f.hi
        elif f.kind == "list_str":
            spec = {"type": "array", "items": {"type": "string"}}
        elif f.kind == "list_int":
            spec = {
                "type": "array",
                "items": {"type": "integer", "minimum": f.lo, "maximum": f.hi},
            }
        else:
            spec = {"type": "object", "additionalProperties": {"type": "string"}}
        if f.max_items is not None:
            spec["maxItems"] = f.max_items
        if f.description:
            spec["description"] = f.description
        if f.default is not None and not f.required:
            spec["default"] = f.default
        props[key] = spec
        if f.required:
            required.append(key)
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": False,
    }


_TOOL_DESCRIPTIONS = {
    "docker_build": "Build an image from a snapshot of a project subdirectory with kaniko under gVisor. Without internet=true only FROM scratch works.",
    "docker_run": "Run a container from a session-built image or an allowed public image under gVisor. Returns status, and exit code and logs if wait_seconds is set.",
    "docker_exec": "Run a command inside one of this session's containers.",
    "docker_logs": "Return the last lines of logs from one of this session's containers.",
    "docker_stop": "Stop and remove one of this session's containers and its helpers.",
    "docker_list": "List this session's containers by short name.",
}


class SafeDockerTools:
    """MCP-facing tool set. The session starts lazily on first use, and only after checks pass."""

    instruction = TOOL_INSTRUCTION

    def __init__(
        self,
        config: SafeDockerConfig,
        *,
        runner: Runner = run_command,
        sanitizer: Callable[[str], tuple[str, list[str]]] | None = None,
        clock: Callable[[], float] = time.time,
        lifetime_secs: float = LIFETIME_SECS,
        session_id: str | None = None,
        register_exit: bool = True,
    ) -> None:
        """Bind config, runner, sanitizer, and clock. Nothing is created yet."""
        self.config = config
        self.session_id = session_id or secrets.token_hex(8)
        self._engine = Engine(config, runner=runner)
        self._sanitize = sanitizer or (lambda text: (text, []))
        self._clock = clock
        self._lifetime = lifetime_secs
        self._register_exit = register_exit
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._started = False
        self.closed = False
        self.leftovers: list[str] = []
        self._expires = 0
        self._gen = 0
        self._net_name = f"gshell-sd-{self.session_id}-net"
        self._edge_name = f"gshell-sd-{self.session_id}-edge"
        self._net_id = ""
        self._net_ids: list[str] = []
        self._edge_ready = False
        self._containers: dict[str, _Container] = {}
        self._images: dict[str, str] = {}
        self._proxy: tuple[str, str] | None = None
        self._used_ports: set[int] = set()
        self._build_seq = 0
        self._session_dir = os.path.join(config.state_dir, self.session_id)
        self.instructions = TOOL_INSTRUCTION

    # -- public surface ---------------------------------------------------

    def handles(self, name: str) -> bool:
        """True when name is one of this tool set's tools."""
        return name in TOOL_NAMES

    def names(self) -> list[str]:
        """Short names of this session's containers."""
        with self._lock:
            return sorted(self._containers)

    def tool_definitions(self) -> list[dict[str, Any]]:
        """MCP tools/list entries for the six tools."""
        return [
            {
                "name": tool,
                "description": _TOOL_DESCRIPTIONS[tool],
                "inputSchema": _tool_schema(tool),
            }
            for tool in sorted(TOOL_NAMES)
        ]

    def call(self, name: str, args: object) -> dict[str, Any]:
        """Validate, start the session if needed, and dispatch one tool."""
        if name not in TOOL_NAMES:
            raise _err(f"unknown tool {name}")
        parsed = parse_tool_args(name, args)
        with self._lock:
            if self.closed:
                raise _err("safe-docker session is closed")
            if self._started and self._clock() >= self._expires:
                self._expire(self._gen)
            self._ensure_started()
            try:
                return getattr(self, "_do_" + name)(**parsed)
            except OSError as exc:
                raise _err(f"{name} failed: {exc.__class__.__name__}") from exc

    def close(self) -> list[str]:
        """Tear down everything this session created. Idempotent. Returns leftovers."""
        with self._lock:
            if self.closed:
                return list(self.leftovers)
            self.closed = True
            self._stop.set()
            self.leftovers = self._teardown()
            return list(self.leftovers)

    # -- session lifecycle ------------------------------------------------

    def _start_steps(self) -> list[tuple[str, Callable[[], None]]]:
        return [
            ("engine info checks", self._engine_checks),
            ("state directories", self._prepare_state),
            ("startup cleanup", self._startup_cleanup),
            ("session network", self._create_session_network),
            ("isolation probe", self._probe),
        ]

    def _ensure_started(self) -> None:
        if self._started:
            return
        try:
            for _label, step in self._start_steps():
                step()
        except BaseException:
            self._teardown()
            raise
        self._mark_started()

    def _mark_started(self) -> None:
        """Record a session whose start steps have all passed, and arm its expiry."""
        self._started = True
        self._expires = int(self._clock() + self._lifetime)
        self._gen += 1
        self._start_lifetime_thread(self._gen)
        if self._register_exit:
            atexit.register(self.close)
            try:
                signal.signal(
                    signal.SIGTERM, lambda _s, _f: (self.close(), sys.exit(143))
                )
            except ValueError:
                pass

    def _start_lifetime_thread(self, gen: int) -> None:
        def expire() -> None:
            if not self._stop.wait(self._lifetime):
                self._expire(gen)

        threading.Thread(
            target=expire, name="safe-docker-lifetime", daemon=True
        ).start()

    def _expire(self, gen: int) -> None:
        """Tear down an expired session. The next call starts a fresh one; the tools stay usable."""
        with self._lock:
            if self.closed or gen != self._gen or not self._started:
                return
            self.leftovers += self._teardown()
            self._expires = 0

    def _labels(self) -> list[str]:
        expires = self._expires or int(self._clock() + self._lifetime)
        return [
            f"--label={LABEL_ROOT}=1",
            f"--label={LABEL_SESSION}={self.session_id}",
            f"--label={LABEL_EXPIRES}={expires}",
        ]

    def _engine_checks(self) -> None:
        res = self._engine.run(
            ["info", "--format={{json .}}"], timeout=ENGINE_CHECK_TIMEOUT
        )
        if res.timed_out or res.returncode != 0:
            raise self._engine_error("engine info failed", res)
        info = _inspect_obj(res.stdout)
        opts = info.get("SecurityOptions")
        if not isinstance(opts, list) or not any(
            isinstance(o, str) and o in ("rootless", "name=rootless") for o in opts
        ):
            raise _err("engine is not rootless")
        for key in ("MemoryLimit", "PidsLimit", "CpuCfsQuota"):
            if info.get(key) is not True:
                raise _err(f"engine does not enforce {key}")
        if self.config.engine_kind == "docker":
            runtimes = info.get("Runtimes")
            if not isinstance(runtimes, dict) or self.config.runtime not in runtimes:
                raise _err("engine does not list the configured runtime")

    def _prepare_state(self) -> None:
        if not os.path.lexists(self.config.state_dir):
            os.mkdir(self.config.state_dir, 0o700)
        os.makedirs(self._session_dir, mode=0o700, exist_ok=True)
        os.chmod(self._session_dir, 0o700)
        os.makedirs(
            os.path.join(self.config.state_dir, "docker-config"),
            mode=0o700,
            exist_ok=True,
        )

    def _startup_cleanup(self) -> None:
        """Remove only labelled resources from earlier processes whose expiry has passed."""
        now = int(self._clock())
        for kind in ("container", "network"):
            for oid in self._list_ids(kind, f"--filter=label={LABEL_ROOT}=1"):
                raw = self._labels_of(kind, oid).get(LABEL_EXPIRES)
                if raw is None:
                    continue  # unreadable expiry: keep it (fail closed)
                try:
                    expired = int(raw) < now
                except ValueError:
                    continue
                if expired and not self._remove(kind, oid):
                    self.leftovers.append(f"{kind} {oid}")

    def _list_ids(self, kind: str, *filters: str) -> list[str]:
        verb = ["ps", "-aq"] if kind == "container" else ["network", "ls", "-q"]
        res = self._engine.run([*verb, *filters], timeout=INSPECT_TIMEOUT)
        if res.returncode != 0:
            return []
        return _parse_engine_ids(res.stdout)

    def _labels_of(self, kind: str, oid: str) -> dict[str, str]:
        if kind == "container":
            args = ["inspect", "--format={{json .}}", "--", oid]
        else:
            args = ["network", "inspect", "--format={{json .}}", "--", oid]
        res = self._engine.run(args, timeout=INSPECT_TIMEOUT)
        if res.returncode != 0:
            return {}
        try:
            info = _inspect_obj(res.stdout)
        except SafeDockerError:
            return {}
        labels = info.get("Labels") or (info.get("Config") or {}).get("Labels") or {}
        return (
            {str(k): str(v) for k, v in labels.items()}
            if isinstance(labels, dict)
            else {}
        )

    def _remove(self, kind: str, oid: str) -> bool:
        if kind == "container":
            res = self._engine.run(["rm", "-f", "--", oid], timeout=INSPECT_TIMEOUT)
        else:
            res = self._engine.run(
                ["network", "rm", "--", oid], timeout=INSPECT_TIMEOUT
            )
        return res.returncode == 0

    def _image_id(self, ref: str) -> str:
        """Engine image id for a reference, or '' when it does not exist."""
        res = self._engine.run(
            ["image", "inspect", "--format={{.Id}}", "--", ref], timeout=INSPECT_TIMEOUT
        )
        if res.timed_out or res.returncode != 0:
            return ""
        return res.stdout.strip()

    def _remove_image(self, ref: str) -> bool:
        res = self._engine.run(["image", "rm", "--", ref], timeout=INSPECT_TIMEOUT)
        return res.returncode == 0

    def _create_session_network(self) -> None:
        self._net_id = self._create_network(self._net_name, internal=True)
        self._net_ids.append(self._net_id)

    def _create_network(self, name: str, *, internal: bool) -> str:
        flags = ["--internal"] if internal else []
        res = self._engine.run(
            ["network", "create", *flags, *self._labels(), "--", name],
            timeout=INSPECT_TIMEOUT,
        )
        if res.timed_out or res.returncode != 0:
            raise self._engine_error("network create failed", res)
        lines = res.stdout.strip().splitlines()
        nid = lines[-1].strip() if lines else ""
        if not ENGINE_ID_RE.fullmatch(nid):
            raise _err("network create returned no id")
        return nid

    def _subnet_candidates(self) -> list[str]:
        """First subnet address and the network's gateway, from the session network's IPAM."""
        res = self._engine.run(
            ["network", "inspect", "--format={{json .}}", "--", self._net_id],
            timeout=INSPECT_TIMEOUT,
        )
        if res.timed_out or res.returncode != 0:
            return []
        try:
            info = _inspect_obj(res.stdout)
        except SafeDockerError:
            return []
        cfgs = (info.get("IPAM") or {}).get("Config") or []
        out: list[str] = []
        for cfg in cfgs[:1]:
            if not isinstance(cfg, dict):
                continue
            try:
                net = ipaddress.ip_network(str(cfg.get("Subnet") or ""), strict=False)
            except ValueError:
                net = None
            if net is not None and net.version == 4:
                out.append(str(net.network_address))
                out.append(str(net.network_address + 1))
            if cfg.get("Gateway"):
                out.append(str(cfg["Gateway"]))
        return out

    def _probe(self) -> None:
        """Isolation probe: gVisor must be present, direct internet must fail, and no host listener may be reachable."""
        image = self.config.python_image
        self._pull(image)
        listener = HostListener(secrets.token_hex(16))
        listener.start()
        cname = self._cname("probe")
        extra = [*self._subnet_candidates(), *HOST_NAMES]
        flags = [
            *self._hardening(256, 1),
            f"--network={self._net_name}",
            "--pull=never",
            *self._labels(),
        ]
        try:
            res = self._engine.run(
                [
                    "run",
                    "--rm",
                    *flags,
                    f"--name={cname}",
                    "--",
                    image,
                    "python3",
                    "-I",
                    "-c",
                    PROBE_SCRIPT,
                    str(listener.port),
                    listener.nonce.decode(),
                    json.dumps(extra),
                ],
                timeout=PROBE_TIMEOUT,
            )
        finally:
            reached = listener.stop()
        if reached:
            raise HostReachableError("containers can reach services on this computer")
        if res.timed_out:
            self._remove_name(cname)
            raise _err("isolation probe timed out")
        if res.returncode != 0:
            raise self._engine_error("isolation probe failed", res)
        try:
            data = json.loads(res.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise _err("isolation probe returned unparseable output") from exc
        if not isinstance(data, dict) or data.get("gvisor") is not True:
            raise _err("isolation probe: not running under gVisor")
        if data.get("direct") is not False:
            raise _err("isolation probe: direct internet access is possible")

    def _teardown(self) -> list[str]:
        """Remove this session's labelled containers, networks, and private directory. Report leftovers."""
        leftovers: list[str] = []
        for rec in list(self._containers.values()):
            for helper in rec.helpers:
                self._remove_id(helper)
            self._remove_id(rec.cid)
            if rec.snapshot:
                leftovers += self._rmtree(rec.snapshot)
        self._containers.clear()
        if self._proxy:
            self._remove_id(self._proxy[0])
            self._proxy = None
        for oid in self._list_ids(
            "container", f"--filter=label={LABEL_SESSION}={self.session_id}"
        ):
            self._remove_id(oid)
        for nid in self._net_ids:
            self._remove("network", nid)
        self._net_ids = []
        self._edge_ready = False
        for oid in self._list_ids(
            "network", f"--filter=label={LABEL_SESSION}={self.session_id}"
        ):
            if not self._remove("network", oid):
                leftovers.append(f"network {oid}")
        for ref in self._images.values():
            if not self._remove_image(ref):
                leftovers.append(f"image {ref}")
        self._images.clear()
        leftovers += self._rmtree(self._session_dir)
        self._started = False
        return leftovers

    def _rmtree(self, path: str) -> list[str]:
        if not _is_within(path, self.config.state_dir, strict=True):
            return [f"refused to remove {path}"]
        problems: list[str] = []

        def note(_fn: Callable[..., Any], target: str, _exc: Any) -> None:
            problems.append(target)

        if os.path.lexists(path):
            shutil.rmtree(path, onerror=note)
        return problems

    def _remove_id(self, cid: str) -> bool:
        """Force-remove one container. True only when it is confirmed gone."""
        res = self._engine.run(["rm", "-f", "--", cid], timeout=INSPECT_TIMEOUT)
        if not res.timed_out and res.returncode == 0:
            return True
        ins = self._engine.run(["inspect", "--", cid], timeout=INSPECT_TIMEOUT)
        if ins.timed_out or ins.returncode == 0:
            return False
        return "no such" in f"{ins.stdout}\n{ins.stderr}".lower()

    def _remove_name(self, cname: str) -> None:
        self._engine.run(["rm", "-f", "--", cname], timeout=INSPECT_TIMEOUT)

    def _cname(self, name: str) -> str:
        return f"gshell-sd-{self.session_id}-{name}"

    def _hardening(self, memory_mb: int, cpus: int) -> list[str]:
        mem = f"{memory_mb}m"
        return [
            f"--runtime={self.config.runtime}",
            "--cap-drop=ALL",
            *[f"--cap-add={c}" for c in CAP_ALLOWED],
            "--security-opt=no-new-privileges",
            "--pids-limit=512",
            f"--memory={mem}",
            f"--memory-swap={mem}",
            f"--cpus={cpus}",
            "--restart=no",
            "--log-opt=max-size=10m",
            "--log-opt=max-file=3",
            "--tmpfs=/tmp:rw,nosuid,nodev,size=256m",
        ]

    def _helper_flags(self) -> list[str]:
        return [
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--user=65534:65534",
            "--pids-limit=512",
            "--memory=256m",
            "--memory-swap=256m",
            "--restart=no",
            "--pull=never",
            "--log-opt=max-size=10m",
            "--log-opt=max-file=3",
            *self._labels(),
        ]

    def _proxy_mount(self) -> str:
        """Read-only mount of the egress proxy script, which must live under state_dir."""
        if not _is_within(
            os.path.realpath(self.config.egress_proxy),
            self.config.state_dir,
            strict=True,
        ):
            raise _err("egress_proxy must live under state_dir")
        return f"--mount=type=bind,source={self.config.egress_proxy},target={PROXY_MOUNT_TARGET},readonly"

    def _bind(self, source: str, target: str, *, readonly: bool) -> str:
        if not _is_within(os.path.realpath(source), self.config.state_dir, strict=True):
            raise _err("bind-mount source must be under state_dir")
        ro = ",readonly" if readonly else ""
        return f"--mount=type=bind,source={source},target={target}{ro}"

    def _pull(self, ref: str) -> None:
        res = self._engine.run(["pull", "--", ref], timeout=PULL_TIMEOUT)
        if res.timed_out or res.returncode != 0:
            raise self._engine_error(f"pull of {ref} failed", res)

    def _engine_error(self, prefix: str, res: CommandResult) -> SafeDockerError:
        if res.timed_out:
            return _err(
                f"{prefix}: timed out (the engine process may still be running)"
            )
        clean, _warnings = self._sanitize(res.stderr.strip()[-500:])
        return _err(f"{prefix}: {clean}")

    def _create(
        self, cname: str, flags: Sequence[str], image: str, command: Sequence[str]
    ) -> str:
        res = self._engine.run(
            ["create", *flags, f"--name={cname}", "--", image, *command],
            timeout=CREATE_TIMEOUT,
        )
        if res.timed_out:
            self._remove_name(cname)
            raise _err(
                "create timed out; the container may still be running and was removed by name"
            )
        if res.returncode != 0:
            raise self._engine_error("create failed", res)
        ids = _parse_engine_ids(res.stdout)
        if not ids:
            raise _err("create returned no container id")
        return ids[-1]

    def _inspect_and_verify(
        self, cid: str, *, network: str, mounts: Mapping[str, tuple[str, bool]]
    ) -> dict[str, Any]:
        # nerdctl's docker-compatible inspect omits fields we must check, so it uses native mode.
        mode = ["--mode=native"] if self.config.engine_kind == "nerdctl" else []
        res = self._engine.run(
            ["inspect", *mode, "--format={{json .}}", "--", cid],
            timeout=INSPECT_TIMEOUT,
        )
        if res.timed_out or res.returncode != 0:
            self._remove_id(cid)
            raise self._engine_error("inspect failed", res)
        try:
            info = _inspect_obj(res.stdout)
            if self.config.engine_kind == "nerdctl":
                _verify_native(
                    info,
                    runtime=self.config.runtime,
                    mounts=mounts,
                    state_dir=self.config.state_dir,
                )
            else:
                _verify_container(
                    info,
                    runtime=self.config.runtime,
                    network=network,
                    mounts=mounts,
                    state_dir=self.config.state_dir,
                )
        except SafeDockerError:
            self._remove_id(cid)
            raise
        return info

    def _start(self, cid: str, network: str) -> str:
        res = self._engine.run(["start", "--", cid], timeout=CREATE_TIMEOUT)
        if res.timed_out or res.returncode != 0:
            raise self._engine_error("start failed", res)
        res = self._engine.run(
            ["inspect", "--format={{json .}}", "--", cid], timeout=INSPECT_TIMEOUT
        )
        if res.returncode != 0:
            raise self._engine_error("inspect after start failed", res)
        return _ip_on(_inspect_obj(res.stdout), self._subnet_of(network))

    def _subnet_of(self, network: str) -> ipaddress.IPv4Network | None:
        """IPv4 subnet of a named network from its IPAM config, or None when unknown."""
        if network in ("", "none", "host", "bridge"):
            return None
        res = self._engine.run(
            ["network", "inspect", "--format={{json .}}", "--", network],
            timeout=INSPECT_TIMEOUT,
        )
        if res.timed_out or res.returncode != 0:
            return None
        try:
            info = _inspect_obj(res.stdout)
        except SafeDockerError:
            return None
        cfgs = (info.get("IPAM") or {}).get("Config") or []
        for cfg in cfgs[:1]:
            if not isinstance(cfg, dict):
                continue
            try:
                net = ipaddress.ip_network(str(cfg.get("Subnet") or ""), strict=False)
            except ValueError:
                return None
            if net.version == 4:
                return net
        return None

    def _ensure_edge(self) -> None:
        """Create the session's outward (non-internal) network on first use, by any helper that needs it."""
        if self._edge_ready:
            return
        edge = self._create_network(self._edge_name, internal=False)
        self._net_ids.append(edge)
        self._edge_ready = True

    def _ensure_proxy(self) -> str:
        """Start the one per-session egress proxy helper and return its session-net address."""
        if self._proxy is not None:
            return self._proxy[1]
        self._ensure_edge()
        cname = self._cname("proxy")
        flags = [
            *self._helper_flags(),
            f"--network={self._net_name}",
            f"--network={self._edge_name}",
            self._proxy_mount(),
        ]
        cid = self._create(
            cname,
            flags,
            self.config.python_image,
            [
                "python3",
                "-I",
                PROXY_MOUNT_TARGET,
                "proxy",
                f"--listen=0.0.0.0:{PROXY_PORT}",
            ],
        )
        try:
            ip = self._start(cid, self._net_name)
        except SafeDockerError:
            self._remove_id(cid)
            raise
        if not ip:
            self._remove_id(cid)
            raise _err("egress proxy has no session address")
        self._proxy = (cid, ip)
        self._wait_ready(cid, f"127.0.0.1:{PROXY_PORT}", "egress proxy")
        return ip

    def _wait_ready(self, cid: str, connect: str, what: str) -> None:
        """Exec the helper's healthcheck until its port accepts, with bounded retries."""
        import time

        argv = [
            "exec",
            "--",
            cid,
            "python3",
            "-I",
            PROXY_MOUNT_TARGET,
            "healthcheck",
            f"--connect={connect}",
        ]
        for attempt in range(READY_ATTEMPTS):
            if attempt:
                time.sleep(READY_DELAY)
            res = self._engine.run(argv, timeout=INSPECT_TIMEOUT)
            if not res.timed_out and res.returncode == 0:
                return
        raise _err(f"{what} did not become ready")

    def _pick_host_port(self) -> int:
        import random

        rng = random.SystemRandom()
        for _ in range(200):
            port = rng.randrange(PORT_LOW, PORT_HIGH + 1)
            if port in self._used_ports:
                continue
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.bind(("127.0.0.1", port))
            except OSError:
                continue
            self._used_ports.add(port)
            return port
        raise _err("no free loopback port in the relay range")

    def _proxy_env(self, proxy_ip: str, siblings: Sequence[str]) -> list[str]:
        url = f"http://{proxy_ip}:{PROXY_PORT}"
        no_proxy = ",".join(["localhost", "127.0.0.1", *siblings])
        return [
            f"--env=HTTP_PROXY={url}",
            f"--env=HTTPS_PROXY={url}",
            f"--env=http_proxy={url}",
            f"--env=https_proxy={url}",
            f"--env=NO_PROXY={no_proxy}",
            f"--env=no_proxy={no_proxy}",
        ]

    def _clean_output(
        self, res: CommandResult, *, stdout: bool = True
    ) -> dict[str, Any]:
        text, warnings = self._sanitize(res.stdout if stdout else res.stderr)
        return {"text": text, "warnings": warnings}

    def _clean_logs(self, res: CommandResult) -> dict[str, Any]:
        """Container logs: docker writes the container's stderr to our stderr, so keep both."""
        out = self._clean_output(res)
        err = self._clean_output(res, stdout=False)
        text = out["text"]
        if err["text"]:
            text = f"{text}\n{err['text']}" if text else err["text"]
        return {
            "text": text,
            "warnings": sorted(set(out["warnings"] + err["warnings"])),
        }

    def _resolve_image(self, image: str) -> tuple[str, bool]:
        """Return (engine reference, needs_pull) after registry and format checks."""
        if image in self._images:
            return self._images[image], False
        if "\x00" in image or not PUBLIC_IMAGE_RE.fullmatch(image):
            raise _err(
                "image must be a session-built name or a lowercase public reference"
            )
        first, sep, _rest = image.partition("/")
        if sep and ("." in first or ":" in first or first == "localhost"):
            registry = first
        else:
            registry = "docker.io"
        if ":" in registry or _is_ip(registry):
            raise _err("registry hosts with ports or IP addresses are refused")
        if registry not in self.config.registries:
            raise _err(f"registry {registry} is not allowed")
        return image, True

    # -- tool implementations ---------------------------------------------

    def _require_slot(self, name: str) -> None:
        if name in self._containers:
            raise _err(f"a container named {name} already exists in this session")
        if len(self._containers) >= MAX_CONTAINERS:
            raise _err("container limit reached for this session")

    def _lookup(self, name: str) -> _Container:
        _check_name(name)
        rec = self._containers.get(name)
        if rec is None:
            raise _err(f"no container named {name} in this session")
        return rec

    def _wait_watching_size(
        self, cid: str, out_dir: str, timeout_seconds: int
    ) -> CommandResult:
        """Wait for the builder while watching its output; kill it above the size cap."""
        box: dict[str, CommandResult] = {}

        def work() -> None:
            box["res"] = self._engine.run(["wait", "--", cid], timeout=timeout_seconds)

        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        while worker.is_alive():
            if _tree_bytes(out_dir) > MAX_IMAGE_BYTES:
                self._engine.run(["rm", "-f", "--", cid], timeout=INSPECT_TIMEOUT)
                worker.join(timeout=30)
                raise _err(
                    "build output exceeded the 4 GiB cap; the builder was killed"
                )
            worker.join(timeout=0.2)
        return box["res"]

    def _do_docker_build(
        self,
        name: str,
        context: str,
        dockerfile: str,
        build_args: dict[str, str],
        internet: bool,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        _check_name(name)
        validate_rel_path(context)
        df_parts = validate_rel_path(dockerfile)
        if not df_parts:
            raise _err("dockerfile must name a file")
        env = _validate_env(build_args)
        self._build_seq += 1
        seq = self._build_seq
        bdir = os.path.join(self._session_dir, f"build-{seq}")
        out_dir = os.path.join(bdir, "out")
        ctx = os.path.join(bdir, "context")
        os.makedirs(out_dir, mode=0o700)
        tag = f"gshell-safe/{self.session_id}/{name}:latest"
        previous = self._image_id(tag)
        skipped: list[str] = []
        try:
            snap = snapshot_tree(self.config.project_root, context, ctx)
            skipped = snap.skipped
            text = _read_text_nofollow(os.path.join(ctx, *df_parts))
            if not internet:
                _dockerfile_offline_check(text)
            flags = self._hardening(2048, 2)
            net = self._net_name if internet else "none"
            if internet:
                ip = self._ensure_proxy()
                flags += self._proxy_env(ip, list(self._containers))
            res = self._engine.run(
                ["pull", "--", self.config.builder_image], timeout=PULL_TIMEOUT
            )
            if res.timed_out or res.returncode != 0:
                raise self._engine_error("builder image pull failed", res)
            cname = self._cname(f"build-{seq}")
            build_flags = [
                "--force",
                "--context=dir:///workspace",
                f"--dockerfile=/workspace/{dockerfile}",
                "--no-push",
                "--tar-path=/out/image.tar",
                f"--destination={tag}",
                *[f"--build-arg={k}={v}" for k, v in env.items()],
            ]
            create_flags = [
                *flags,
                f"--network={net}",
                "--pull=never",
                *self._labels(),
                self._bind(ctx, "/workspace", readonly=True),
                self._bind(out_dir, "/out", readonly=False),
            ]
            cid = self._create(
                cname, create_flags, self.config.builder_image, build_flags
            )
            try:
                self._inspect_and_verify(
                    cid,
                    network=net,
                    mounts={"/workspace": (ctx, False), "/out": (out_dir, True)},
                )
                self._start(cid, net)
                wres = self._wait_watching_size(cid, out_dir, timeout_seconds)
                if wres.timed_out:
                    raise _err("build timed out and was removed")
                if wres.returncode != 0 or wres.stdout.strip() != "0":
                    logs = self._engine.run(
                        ["logs", "--tail=50", "--", cid], timeout=INSPECT_TIMEOUT
                    )
                    raise _err(
                        f"build failed: {self._clean_logs(logs)['text'][-1500:]}"
                    )
            finally:
                if not self._remove_id(cid):
                    raise _err(
                        "builder container could not be confirmed removed; refusing its output"
                    )
            # The builder is confirmed gone, so nothing can rewrite the tar now.
            tar_path = os.path.join(out_dir, "image.tar")
            os.close(open_validated_image_tar(tar_path, tag))
            load = self._engine.run(["load", "-i", tar_path], timeout=LOAD_TIMEOUT)
            if load.timed_out or load.returncode != 0:
                raise self._engine_error("image load failed", load)
            fresh = self._image_id(tag)
            if (
                previous
                and fresh
                and previous != fresh
                and not self._remove_image(previous)
            ):
                self.leftovers.append(f"image {previous}")
        finally:
            leftovers = self._rmtree(bdir)
            self.leftovers += leftovers
        self._images[name] = tag
        return {"name": name, "image": tag, "skipped": skipped[:MAX_SKIPPED]}

    def _do_docker_run(
        self,
        name: str,
        image: str,
        command: list[str],
        env: dict[str, str],
        mount_project: bool,
        internet: bool,
        ports: list[int],
        memory_mb: int,
        cpus: int,
        wait_seconds: int,
    ) -> dict[str, Any]:
        _check_name(name)
        self._require_slot(name)
        for item in command:
            _check_text(item, "command element")
        if len(set(ports)) != len(ports):
            raise _err("ports must be unique")
        env_clean = _validate_env(env)
        image_ref, needs_pull = self._resolve_image(image)
        if needs_pull:
            self._pull(image_ref)
        siblings = {n: c.ip for n, c in self._containers.items() if c.ip}
        flags = [
            *self._hardening(memory_mb, cpus),
            f"--network={self._net_name}",
            "--pull=never",
            *self._labels(),
            *[f"--env={k}={v}" for k, v in env_clean.items()],
            *[f"--add-host={n}:{ip}" for n, ip in siblings.items()],
        ]
        if internet:
            flags += self._proxy_env(self._ensure_proxy(), list(siblings))
        cname = self._cname(name)
        snapshot: str | None = None
        mounts: dict[str, tuple[str, bool]] = {}
        skipped: list[str] = []
        helper_ids: list[str] = []
        cid = ""
        try:
            if mount_project:
                snap = snapshot_tree(
                    self.config.project_root,
                    ".",
                    os.path.join(self._session_dir, f"run-{name}"),
                )
                snapshot = snap.path
                skipped = snap.skipped
                flags.append(self._bind(snapshot, "/workspace", readonly=True))
                mounts["/workspace"] = (snapshot, False)
            cid = self._create(cname, flags, image_ref, command)
            self._inspect_and_verify(cid, network=self._net_name, mounts=mounts)
            ip = self._start(cid, self._net_name)
            rec = _Container(name, cname, cid, image_ref, ip, "running", snapshot)
            self._containers[name] = rec
            if ports:
                self._ensure_edge()
            for port in ports:
                if not ip:
                    raise _err("container has no session address for the relay")
                hp = self._pick_host_port()
                hflags = [
                    *self._helper_flags(),
                    f"--network={self._net_name}",
                    f"--network={self._edge_name}",
                    f"--publish=127.0.0.1:{hp}:{RELAY_PORT}",
                    self._proxy_mount(),
                ]
                hid = self._create(
                    self._cname(f"{name}-relay-{port}"),
                    hflags,
                    self.config.python_image,
                    [
                        "python3",
                        "-I",
                        PROXY_MOUNT_TARGET,
                        "relay",
                        f"--listen=0.0.0.0:{RELAY_PORT}",
                        f"--target={ip}:{port}",
                    ],
                )
                helper_ids.append(hid)
                rec.helpers.append(hid)
                self._start(hid, self._net_name)
                self._wait_ready(
                    hid, f"127.0.0.1:{RELAY_PORT}", f"relay for port {port}"
                )
                rec.ports[port] = hp
        except BaseException:
            self._containers.pop(name, None)
            for hid in helper_ids:
                self._remove_id(hid)
            if cid:
                self._remove_id(cid)
            if snapshot:
                self.leftovers += self._rmtree(snapshot)
            raise
        result: dict[str, Any] = {
            "name": name,
            "image": image_ref,
            "status": "running",
            "exit_code": None,
            "ports": dict(rec.ports),
            "skipped": skipped[:MAX_SKIPPED],
            "warnings": [],
        }
        if wait_seconds > 0:
            wres = self._engine.run(["wait", "--", cid], timeout=wait_seconds)
            if not wres.timed_out and wres.returncode == 0:
                rec.status = "exited"
                result["status"] = "exited"
                try:
                    result["exit_code"] = int(wres.stdout.strip())
                except ValueError:
                    result["exit_code"] = None
                logs = self._engine.run(
                    ["logs", "--tail=200", "--", cid], timeout=INSPECT_TIMEOUT
                )
                out = self._clean_logs(logs)
                result["logs"] = out["text"]
                result["warnings"] = out["warnings"]
            else:
                result["note"] = (
                    "still running after wait_seconds; use docker_logs or docker_stop"
                )
        return result

    def _do_docker_exec(
        self, name: str, command: list[str], timeout_seconds: int
    ) -> dict[str, Any]:
        rec = self._lookup(name)
        if not command:
            raise _err("command must not be empty")
        res = self._engine.run(
            ["exec", "--", rec.cid, *command], timeout=timeout_seconds
        )
        out = self._clean_output(res)
        err = self._clean_output(res, stdout=False)
        result: dict[str, Any] = {
            "name": name,
            "exit_code": None if res.timed_out else res.returncode,
            "stdout": out["text"],
            "stderr": err["text"],
            "warnings": sorted(set(out["warnings"] + err["warnings"])),
        }
        if res.timed_out:
            result["note"] = (
                "timed out; the process may still be running, use docker_stop"
            )
        return result

    def _do_docker_logs(self, name: str, tail: int) -> dict[str, Any]:
        rec = self._lookup(name)
        res = self._engine.run(
            ["logs", f"--tail={tail}", "--", rec.cid], timeout=INSPECT_TIMEOUT
        )
        if res.timed_out or res.returncode != 0:
            raise self._engine_error("logs failed", res)
        out = self._clean_logs(res)
        return {"name": name, "logs": out["text"], "warnings": out["warnings"]}

    def _do_docker_stop(self, name: str) -> dict[str, Any]:
        rec = self._lookup(name)
        for hid in rec.helpers:
            self._remove_id(hid)
        for port in rec.ports.values():
            self._used_ports.discard(port)
        self._remove_id(rec.cid)
        if rec.snapshot:
            self.leftovers += self._rmtree(rec.snapshot)
        del self._containers[name]
        return {"name": name, "removed": True}

    def _refresh_status(self, rec: _Container) -> None:
        res = self._engine.run(
            ["inspect", "--format={{.State.Status}}", "--", rec.cid],
            timeout=INSPECT_TIMEOUT,
        )
        if res.timed_out or res.returncode != 0:
            rec.status = "missing"
            return
        text = res.stdout.strip()
        rec.status = text if re.fullmatch(r"[a-z]{1,16}", text) else "unknown"

    def _do_docker_list(self) -> dict[str, Any]:
        recs = sorted(self._containers.values(), key=lambda c: c.name)
        for rec in recs:
            self._refresh_status(rec)
        items = [
            {
                "name": c.name,
                "image": c.image,
                "status": c.status,
                "ports": {str(port): hp for port, hp in sorted(c.ports.items())},
            }
            for c in recs
        ]
        return {"containers": items}


# ---------------------------------------------------------------------------
# Selftest and CLI
# ---------------------------------------------------------------------------

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_HOST_REACHABLE = 3


FULL_MARK = "gshell-selftest-ok"
FULL_APP = "app"
FULL_NAME = "selftest"


def _fetch_loopback(port: int, marker: str) -> None:
    """Fetch the served page over loopback with bounded retries; raise AssertionError if it never shows the marker."""
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last = "no response"
    for attempt in range(READY_ATTEMPTS):
        if attempt:
            time.sleep(READY_DELAY)
        try:
            with opener.open(f"http://127.0.0.1:{port}/index.html", timeout=3) as resp:
                body = resp.read(4096).decode("utf-8", "replace")
            if marker in body:
                return
            last = "unexpected body"
        except OSError as exc:
            last = str(exc)
    raise AssertionError(f"loopback fetch failed: {last}")


def _make_selftest_project(config: SafeDockerConfig) -> str:
    """A throwaway project under state_dir: a pinned Dockerfile with RUN, a page, and a symlink out."""
    path = os.path.join(config.state_dir, f"selftest-{secrets.token_hex(4)}")
    os.makedirs(path, mode=0o700)
    with open(os.path.join(path, "Dockerfile"), "w", encoding="utf-8") as fh:
        fh.write(f"FROM {config.python_image}\nRUN echo built > /built.txt\n")
    with open(os.path.join(path, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(FULL_MARK)
    os.symlink("/etc/hostname", os.path.join(path, "escape"))
    return path


def _write_mismatch_tar(path: str, other_tag: str) -> None:
    """Write a docker-format image tar whose manifest names a different tag."""
    import io

    data = json.dumps([{"RepoTags": [other_tag], "Config": "c", "Layers": []}]).encode()
    with tarfile.open(path, "w") as tf:
        ti = tarfile.TarInfo("manifest.json")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))


def _must_refuse(fn: Callable[[], Any], what: str) -> None:
    """Pass only when fn raises SafeDockerError; close any fd it returns."""
    try:
        got = fn()
    except SafeDockerError:
        return
    if isinstance(got, int):
        os.close(got)
    raise AssertionError(what)


def _run_full_checks(
    tools: SafeDockerTools, project: str, out: Callable[[str], Any]
) -> int:
    """Real-engine checks: build, run, fetch, egress, and attacks that must fail. Returns the exit code."""
    ctx: dict[str, Any] = {}
    statuses: list[str] = []

    def exec_in(argv: list[str], timeout: int = 30) -> dict[str, Any]:
        return tools.call(
            "docker_exec",
            {"name": FULL_NAME, "command": argv, "timeout_seconds": timeout},
        )

    def build() -> None:
        res = tools.call("docker_build", {"name": FULL_APP, "internet": True})
        if not str(res.get("image", "")).endswith(f"/{FULL_APP}:latest"):
            raise AssertionError("unexpected image tag")

    def run() -> None:
        tools.call(
            "docker_run",
            {
                "name": FULL_NAME,
                "image": FULL_APP,
                "command": [
                    "python3",
                    "-I",
                    "-m",
                    "http.server",
                    "8080",
                    "--bind",
                    "0.0.0.0",
                    "--directory",
                    "/workspace",
                ],
                "ports": [8080],
                "mount_project": True,
                "internet": True,
            },
        )
        rows = tools.call("docker_list", {})["containers"]
        mine = next((c for c in rows if c["name"] == FULL_NAME), None)
        if mine is None or "8080" not in mine["ports"]:
            raise AssertionError("container or published port missing from docker_list")
        ctx["port"] = int(mine["ports"]["8080"])

    def fetch() -> None:
        if "port" not in ctx:
            raise AssertionError("container did not start")
        _fetch_loopback(ctx["port"], FULL_MARK)

    def exec_reads() -> None:
        page = exec_in(["cat", "/workspace/index.html"])
        if page["exit_code"] != 0 or FULL_MARK not in page["stdout"]:
            raise AssertionError("project file not visible in container")
        built = exec_in(["cat", "/built.txt"])
        if built["exit_code"] != 0 or "built" not in built["stdout"]:
            raise AssertionError("RUN step output missing from image")

    def logs() -> None:
        text = tools.call("docker_logs", {"name": FULL_NAME, "tail": 50})["logs"]
        if "/index.html" not in text:
            raise AssertionError("container output missing from docker_logs")

    def egress_ok() -> None:
        res = exec_in(
            [
                "python3",
                "-I",
                "-c",
                "import urllib.request; urllib.request.urlopen('https://example.com', timeout=10).read(100)",
            ],
            timeout=40,
        )
        if res["exit_code"] != 0:
            raise AssertionError("https://example.com not reachable through the proxy")

    def private_refused() -> None:
        res = exec_in(
            [
                "python3",
                "-I",
                "-c",
                "import urllib.request; urllib.request.urlopen('http://10.255.255.1/', timeout=5)",
            ],
        )
        if res["exit_code"] == 0:
            raise AssertionError("private address reachable through the proxy")

    def workspace_ro() -> None:
        res = exec_in(
            ["python3", "-I", "-c", "open('/workspace/pwned', 'w').write('x')"]
        )
        if res["exit_code"] == 0:
            raise AssertionError("container wrote into /workspace")

    def symlink_out() -> None:
        res = exec_in(["cat", "/workspace/escape"])
        if res["exit_code"] == 0:
            raise AssertionError("symlink pointing outside the project was readable")

    def direct_and_host() -> None:
        listener = HostListener(secrets.token_hex(16))
        listener.start()
        extra = [*tools._subnet_candidates(), *HOST_NAMES]
        try:
            res = exec_in(
                [
                    "python3",
                    "-I",
                    "-c",
                    PROBE_SCRIPT,
                    str(listener.port),
                    listener.nonce.decode(),
                    json.dumps(extra),
                ],
                timeout=int(PROBE_TIMEOUT),
            )
        finally:
            reached = listener.stop()
        if reached:
            raise HostReachableError("container reached a service on this computer")
        try:
            data = json.loads(res["stdout"].strip().splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise AssertionError("probe output unparseable") from exc
        if data.get("direct") is not False:
            raise AssertionError("direct internet access is possible")

    def tar_mismatch() -> None:
        path = os.path.join(project, "mismatch.tar")
        _write_mismatch_tar(path, "gshell-safe/other/app:latest")
        tag = f"gshell-safe/{tools.session_id}/{FULL_APP}:latest"
        _must_refuse(
            lambda: open_validated_image_tar(path, tag),
            "tar naming another tag was accepted",
        )

    steps: list[tuple[str, Callable[[], None]]] = [
        ("build pinned image", build),
        ("run with port", run),
        ("fetch over loopback", fetch),
        ("exec reads project", exec_reads),
        ("container logs", logs),
        ("internet reachable via proxy", egress_ok),
        ("private address refused", private_refused),
        ("write to /workspace refused", workspace_ro),
        ("symlink outside project unreadable", symlink_out),
        ("direct internet and host listener unreachable", direct_and_host),
        ("tar tag mismatch refused", tar_mismatch),
    ]
    for label, fn in steps:
        started = time.monotonic()
        detail = ""
        try:
            fn()
            status = "PASS"
        except HostReachableError as exc:
            status, detail = "HOST", str(exc)
        except (SafeDockerError, AssertionError) as exc:
            status, detail = "FAIL", str(exc)
        statuses.append(status)
        suffix = f": {detail}" if detail else ""
        out(
            f"{'FAIL' if status == 'HOST' else status} {label} ({time.monotonic() - started:.2f}s){suffix}"
        )
    if "HOST" in statuses:
        return EXIT_HOST_REACHABLE
    return EXIT_FAIL if "FAIL" in statuses else EXIT_OK


def run_selftest_code(
    config: SafeDockerConfig,
    *,
    runner: Runner = run_command,
    out: Callable[[str], Any] = print,
    session_id: str | None = None,
    full: bool = False,
) -> int:
    """Run the start checks (and with full=True the real-engine checks) and always clean up.

    Return 0 on success, 3 if the host is reachable, else 1.
    """
    project = _make_selftest_project(config) if full else None
    if project is not None:
        config = replace(config, project_root=project)
    tools = SafeDockerTools(
        config, runner=runner, session_id=session_id, register_exit=False
    )
    code = EXIT_OK
    try:
        for label, step in tools._start_steps():
            try:
                step()
            except HostReachableError as exc:
                out(f"FAIL {label}: {exc}")
                code = EXIT_HOST_REACHABLE
                break
            except SafeDockerError as exc:
                out(f"FAIL {label}: {exc}")
                code = EXIT_FAIL
                break
            out(f"PASS {label}")
        if code == EXIT_OK and project is not None:
            tools._mark_started()
            code = _run_full_checks(tools, project, out)
    finally:
        leftovers = tools.close()
        if project is not None:
            leftovers += tools._rmtree(project)
    if leftovers:
        out(f"FAIL cleanup: leftovers {leftovers}")
        code = code or EXIT_FAIL
    elif code == EXIT_OK:
        out("PASS cleanup")
    return code


def run_selftest(
    config: SafeDockerConfig,
    *,
    runner: Runner = run_command,
    out: Callable[[str], Any] = print,
    session_id: str | None = None,
) -> bool:
    """Boolean wrapper around run_selftest_code."""
    return (
        run_selftest_code(config, runner=runner, out=out, session_id=session_id)
        == EXIT_OK
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI: `safe_docker.py selftest --config PATH`. Exit 0 pass, 1 fail, 3 host reachable."""
    parser = argparse.ArgumentParser(
        description="Opt-in local container tools: self-test."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    st = sub.add_parser("selftest", help="run engine checks and the isolation probe")
    st.add_argument("--config", required=True, help="path to safe-docker.json")
    st.add_argument(
        "--full",
        action="store_true",
        help="also build, run and attack a throwaway image on the real engine",
    )
    args = parser.parse_args(argv)
    if args.command == "selftest":
        try:
            uid, home = current_passwd_home()
            cfg = load_config_file(args.config, uid=uid, home=home)
        except SafeDockerError as exc:
            print(f"FAIL config: {exc}")
            return EXIT_FAIL
        return run_selftest_code(cfg, runner=run_command, out=print, full=args.full)
    return 2


if __name__ == "__main__":
    sys.exit(main())
