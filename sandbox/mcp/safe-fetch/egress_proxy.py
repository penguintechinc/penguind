#!/usr/bin/env python3
"""Egress proxy and TCP relay for the self-hosted Firecrawl internal network.

Subcommands:
- proxy: HTTP forward proxy. Supports CONNECT host:port and absolute-form
  http:// requests only. Egress is limited to ports 80 and 443 and to
  addresses that are globally routable (checked on every resolved address,
  then enforced on the dialed peer). Dials the validated IPs, never re-resolves.
- relay: plain TCP relay with a connection cap and idle timeout, used to
  publish an internal service. Its target comes only from the command line.
- healthcheck: TCP connect probe that exits 0 when the port accepts.

This file is mounted alone into a python:3.13-slim container, so it must not
import any sibling module. Standard library only.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import signal
import socket
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import TextIO

CANARY_HOST = "gshell-egress-check.invalid"
CANARY_TOKEN = "gshell-egress-proxy-ok"
ALLOWED_PORTS = frozenset({80, 443})
DEFAULT_MAX_CONNECTIONS = 128
DEFAULT_HEADER_TIMEOUT_SECS = 10.0
DEFAULT_CONNECT_TIMEOUT_SECS = 10.0
DEFAULT_TUNNEL_IDLE_SECS = 60.0
DEFAULT_RELAY_IDLE_SECS = 120.0
MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 16 * 1024 * 1024
RECV_CHUNK = 65536
LISTEN_BACKLOG = 128
POLL_INTERVAL_SECS = 0.05
CONNECT_ESTABLISHED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_STATUS_TEXT = {
    400: "Bad Request",
    403: "Forbidden",
    408: "Request Timeout",
    411: "Length Required",
    413: "Payload Too Large",
    431: "Request Header Fields Too Large",
    502: "Bad Gateway",
    503: "Service Unavailable",
}
_TOKEN_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_LABEL_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_DIGITS_RE = re.compile(r"[0-9]{1,10}")
_PORT_RE = re.compile(r"[0-9]{1,5}")
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_EXTRA_BLOCKED_V6 = (
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 well-known prefix
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # NAT64 local-use prefix
    ipaddress.IPv6Network("2002::/16"),  # 6to4
    ipaddress.IPv6Network("2001::/32"),  # Teredo
)

Handler = Callable[[socket.socket], None]
Resolver = Callable[[str], list[str]]
Dialer = Callable[[str, int, float], socket.socket]


def is_public_ip(ip_str: str) -> bool:
    """Return True iff ip_str is a globally routable unicast IP address.

    Blocks loopback, private, link-local, multicast, reserved, unspecified,
    RFC 6598 CGNAT, IPv4-mapped IPv6, NAT64, 6to4, Teredo, and any address
    carrying an IPv6 scope id.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id:
            return False
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif any(ip in network for network in _EXTRA_BLOCKED_V6):
            return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return False
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _default_resolve(host: str) -> list[str]:
    """Resolve every TCP address for host through the system resolver.

    Returns a sorted, deduplicated list. Scope ids are preserved so that
    is_public_ip can reject them.
    """
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({str(info[4][0]) for info in infos})


def _default_dial(host: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP connection to host:port with a bounded connect timeout."""
    return socket.create_connection((host, port), timeout=timeout)


def _http_response(
    status: int, body: bytes = b"", content_type: str = "text/plain"
) -> bytes:
    """Build a minimal HTTP/1.1 response that closes the connection."""
    head = (
        f"HTTP/1.1 {status} {_STATUS_TEXT.get(status, 'OK')}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    )
    return head.encode("ascii") + body


def _canary_response() -> bytes:
    """Return the local answer for the egress canary hostname."""
    body = f"<html><body>{CANARY_TOKEN}</body></html>\n".encode("ascii")
    head = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    )
    return head.encode("ascii") + body


def _shutdown_quietly(sock: socket.socket, how: int) -> None:
    """Shut down one direction of a socket, ignoring already-closed peers."""
    try:
        sock.shutdown(how)
    except OSError:
        pass


def _close_after_reply(sock: socket.socket, linger_secs: float) -> None:
    """Close a socket after draining a bounded amount of unread client bytes.

    Avoids a TCP reset that would discard the reply still queued for the client.
    """
    try:
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(linger_secs)
        drained = 0
        while drained < MAX_HEADER_BYTES:
            data = sock.recv(RECV_CHUNK)
            if not data:
                break
            drained += len(data)
    except OSError:
        pass
    finally:
        sock.close()


def _pump(src: socket.socket, dst: socket.socket, idle_secs: float) -> None:
    """Copy bytes from src to dst, propagating half-close on EOF.

    Any error or idle timeout aborts both directions so the peer pump ends too.
    """
    try:
        src.settimeout(idle_secs)
        while True:
            data = src.recv(RECV_CHUNK)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        _shutdown_quietly(src, socket.SHUT_RDWR)
        _shutdown_quietly(dst, socket.SHUT_RDWR)
        return
    _shutdown_quietly(dst, socket.SHUT_WR)


def _tunnel(client: socket.socket, upstream: socket.socket, idle_secs: float) -> None:
    """Relay bytes in both directions until both sides finish or go idle."""
    backward = threading.Thread(
        target=_pump, args=(upstream, client, idle_secs), daemon=True
    )
    backward.start()
    _pump(client, upstream, idle_secs)
    backward.join()


class EventLog:
    """Thread-safe writer that emits one JSON line per decision."""

    def __init__(self, stream: TextIO | None = None) -> None:
        """Bind the output stream, defaulting to stderr."""
        self._stream = stream if stream is not None else sys.stderr
        self._lock = threading.Lock()

    def record(self, decision: str, host: str, port: int, reason: str) -> None:
        """Write one decision line. Never includes paths, queries, headers, or bodies."""
        line = json.dumps(
            {"decision": decision, "host": host[:253], "port": port, "reason": reason},
            separators=(",", ":"),
        )
        with self._lock:
            try:
                self._stream.write(line + "\n")
                self._stream.flush()
            except OSError:
                pass


class _Reject(Exception):
    """Carries an HTTP status for a rejected request and the target it concerned."""

    def __init__(self, status: int, reason: str, host: str = "", port: int = 0) -> None:
        """Record the status, machine-readable reason, and optional target."""
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.host = host
        self.port = port


class _ClientClosed(Exception):
    """The client disconnected before a complete request arrived."""


@dataclass
class RequestHead:
    """Validated request line and headers. Header names are kept as sent."""

    method: str
    target: str
    headers: list[tuple[str, str]] = field(default_factory=list)

    def header_values(self, name: str) -> list[str]:
        """Return all values for a header name, case-insensitively."""
        lowered = name.lower()
        return [value for key, value in self.headers if key.lower() == lowered]


def read_head(
    sock: socket.socket, timeout_secs: float, leftover: bytes = b""
) -> tuple[bytes, bytes]:
    """Read one header block under a single deadline.

    Returns the head bytes without the blank line, plus any bytes that followed it.
    """
    buf = bytearray(leftover)
    deadline = time.monotonic() + timeout_secs
    while True:
        end = buf.find(b"\r\n\r\n")
        if end != -1:
            if end + 4 > MAX_HEADER_BYTES:
                raise _Reject(431, "header-too-large")
            return bytes(buf[:end]), bytes(buf[end + 4 :])
        if len(buf) > MAX_HEADER_BYTES:
            raise _Reject(431, "header-too-large")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _Reject(408, "header-timeout")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(4096)
        except TimeoutError as exc:
            raise _Reject(408, "header-timeout") from exc
        if not chunk:
            raise _ClientClosed()
        buf.extend(chunk)


def parse_head(raw: bytes) -> RequestHead:
    """Parse and validate a header block, rejecting framing that could smuggle requests."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise _Reject(400, "non-ascii-header") from exc
    stripped = text.replace("\r\n", "")
    if "\r" in stripped or "\n" in stripped:
        raise _Reject(400, "bare-cr-or-lf")
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise _Reject(400, "malformed-request-line")
    method, target, version = parts
    if not _TOKEN_RE.fullmatch(method) or version not in ("HTTP/1.0", "HTTP/1.1"):
        raise _Reject(400, "malformed-request-line")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in target):
        raise _Reject(400, "malformed-request-line")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            raise _Reject(400, "malformed-header")
        if line[0] in " \t":
            raise _Reject(400, "obs-fold-not-allowed")
        name, sep, value = line.partition(":")
        if not sep or not _TOKEN_RE.fullmatch(name):
            raise _Reject(400, "malformed-header")
        headers.append((name, value.strip(" \t")))
    head = RequestHead(method=method, target=target, headers=headers)
    lengths = head.header_values("content-length")
    encodings = head.header_values("transfer-encoding")
    if encodings and lengths:
        raise _Reject(400, "transfer-encoding-with-content-length")
    if len(lengths) > 1:
        raise _Reject(400, "duplicate-content-length")
    if lengths and not _DIGITS_RE.fullmatch(lengths[0].strip()):
        raise _Reject(400, "invalid-content-length")
    if encodings:
        raise _Reject(411, "chunked-bodies-not-supported")
    return head


def normalize_host(raw: str) -> str:
    """Lowercase a host, drop trailing dots and brackets, and validate hostname syntax.

    IP literals (including scoped IPv6) are returned as-is for the policy check.
    """
    host = raw.strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.rstrip(".")
    if not host:
        raise _Reject(400, "empty-host")
    if _ip_literal(host) is not None:
        return host
    if len(host) > 253 or not all(
        _LABEL_RE.fullmatch(label) for label in host.split(".")
    ):
        raise _Reject(400, "malformed-host")
    return host


def _ip_literal(host: str) -> str | None:
    """Return host when it parses as an IP address (scope ids allowed), else None."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host


def parse_authority(authority: str) -> tuple[str, int]:
    """Parse a CONNECT authority of the form host:port or [v6]:port."""
    if "@" in authority:
        raise _Reject(400, "userinfo-in-target")
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1 or not authority[end + 1 :].startswith(":"):
            raise _Reject(400, "malformed-authority")
        host, port_text = authority[1:end], authority[end + 2 :]
    else:
        host, sep, port_text = authority.rpartition(":")
        if not sep or not host or ":" in host:
            raise _Reject(400, "malformed-authority")
    if not _PORT_RE.fullmatch(port_text) or not 1 <= int(port_text) <= 65535:
        raise _Reject(400, "malformed-authority")
    return normalize_host(host), int(port_text)


def parse_absolute_target(target: str) -> tuple[str, int, str]:
    """Parse an absolute-form http:// target into (host, port, origin-form path)."""
    if target[:8].lower().startswith("https://"):
        raise _Reject(400, "https-absolute-form-not-supported")
    if target[:7].lower() != "http://":
        raise _Reject(400, "unsupported-target")
    parts = urllib.parse.urlsplit(target)
    if "@" in parts.netloc:
        raise _Reject(400, "userinfo-in-target")
    try:
        port = parts.port
    except ValueError as exc:
        raise _Reject(400, "malformed-port") from exc
    if not parts.hostname:
        raise _Reject(400, "missing-host")
    host = normalize_host(parts.hostname)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, port or 80, path


def _host_header(host: str, port: int) -> str:
    """Build the Host header from validated components, omitting the default port 80."""
    name = f"[{host}]" if ":" in host else host
    return name if port == 80 else f"{name}:{port}"


def _connection_tokens(head: RequestHead) -> set[str]:
    """Return lowercase header names listed in Connection, which are hop-by-hop."""
    tokens: set[str] = set()
    for value in head.header_values("connection"):
        tokens.update(part.strip().lower() for part in value.split(",") if part.strip())
    return tokens


def rewrite_request(head: RequestHead, path: str, host: str, port: int) -> bytes:
    """Produce the origin-form request sent upstream, with hop-by-hop headers removed."""
    hop_named = _connection_tokens(head)
    lines = [f"{head.method} {path} HTTP/1.1", f"Host: {_host_header(host, port)}"]
    for name, value in head.headers:
        lowered = name.lower()
        if lowered == "host" or lowered.startswith("proxy-"):
            continue
        if lowered in HOP_BY_HOP_HEADERS or lowered in hop_named:
            continue
        lines.append(f"{name}: {value}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


class Listener:
    """Bounded accept loop: one thread per admitted connection, at most max_connections."""

    def __init__(
        self,
        host: str,
        port: int,
        handler: Handler,
        *,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        log: EventLog | None = None,
    ) -> None:
        """Bind the listening socket. Port 0 selects an ephemeral port."""
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.create_server(
            (host, port), family=family, backlog=LISTEN_BACKLOG
        )
        self._sock.settimeout(POLL_INTERVAL_SECS)
        self._handler = handler
        self._slots = threading.BoundedSemaphore(max_connections)
        self._log = log

    @property
    def address(self) -> tuple[str, int]:
        """Return the bound (host, port)."""
        name = self._sock.getsockname()
        return str(name[0]), int(name[1])

    def serve(self, stop: threading.Event) -> None:
        """Accept connections until stop is set, then close the listening socket."""
        try:
            while not stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                if not self._slots.acquire(blocking=False):
                    if self._log is not None:
                        self._log.record("reject", "", 0, "too-many-connections")
                    _close_after_reply(_busy_socket(conn), 0.05)
                    continue
                worker = threading.Thread(target=self._run, args=(conn,), daemon=True)
                try:
                    worker.start()
                except RuntimeError:
                    self._slots.release()
                    conn.close()
        finally:
            self._sock.close()

    def _run(self, conn: socket.socket) -> None:
        """Run the handler for one connection and always release its slot."""
        try:
            self._handler(conn)
        except OSError:
            pass
        except Exception:  # noqa: BLE001 - a bad connection must never stop the server
            if self._log is not None:
                self._log.record("error", "", 0, "internal-error")
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._slots.release()


def _busy_socket(conn: socket.socket) -> socket.socket:
    """Send the 503 for a connection that exceeded the cap, without blocking the accept loop."""
    try:
        conn.settimeout(0.05)
        conn.sendall(_http_response(503))
    except OSError:
        pass
    return conn


class EgressProxy:
    """HTTP forward proxy enforcing the Firecrawl egress policy."""

    def __init__(
        self,
        *,
        resolver: Resolver | None = None,
        dialer: Dialer | None = None,
        peer_check: Callable[[str], bool] | None = None,
        deny_domains: Sequence[str] = (),
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        header_timeout: float = DEFAULT_HEADER_TIMEOUT_SECS,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECS,
        idle_timeout: float = DEFAULT_TUNNEL_IDLE_SECS,
        log: EventLog | None = None,
    ) -> None:
        """Configure the policy. Resolver, dialer, and peer_check are injectable for tests."""
        self._resolver = resolver or _default_resolve
        self._dialer = dialer or _default_dial
        self._peer_check = peer_check or is_public_ip
        self._deny = frozenset(
            d.strip().lower().strip(".") for d in deny_domains if d.strip()
        )
        self._max_connections = max_connections
        self._header_timeout = header_timeout
        self._connect_timeout = connect_timeout
        self._idle_timeout = idle_timeout
        self._log = log or EventLog()

    def listen(self, host: str, port: int) -> Listener:
        """Create a listener that serves this proxy on host:port."""
        return Listener(
            host,
            port,
            self.handle,
            max_connections=self._max_connections,
            log=self._log,
        )

    def handle(self, client: socket.socket) -> None:
        """Serve exactly one request on client, then return so the caller closes it."""
        host, port = "", 0
        try:
            raw, leftover = read_head(client, self._header_timeout)
            head = parse_head(raw)
            if head.method == "CONNECT":
                host, port = self._handle_connect(client, head, leftover)
            else:
                host, port = self._handle_absolute(client, head, leftover)
        except _ClientClosed:
            return
        except _Reject as exc:
            decision = {403: "deny", 502: "error"}.get(exc.status, "reject")
            self._log.record(decision, exc.host, exc.port, exc.reason)
            _close_after_reply(_send(client, _http_response(exc.status)), 0.2)
            return
        except Exception:  # noqa: BLE001 - never let one request take the server down
            self._log.record("error", host, port, "internal-error")
            _close_after_reply(_send(client, _http_response(502)), 0.2)

    def _handle_connect(
        self, client: socket.socket, head: RequestHead, leftover: bytes
    ) -> tuple[str, int]:
        """Serve a CONNECT tunnel, or the canary answer for the canary host on port 80."""
        if head.header_values("content-length"):
            raise _Reject(400, "body-not-allowed-on-connect")
        host, port = parse_authority(head.target)
        if port not in ALLOWED_PORTS:
            raise _Reject(403, "port-not-allowed", host, port)
        if host == CANARY_HOST and port == 80:
            client.sendall(CONNECT_ESTABLISHED)
            try:
                raw, _ = read_head(client, self._header_timeout, leftover)
                inner = parse_head(raw)
                if inner.method not in ("GET", "HEAD") or not inner.target.startswith(
                    "/"
                ):
                    raise _Reject(400, "canary-expects-origin-get", host, port)
            except _Reject as exc:
                self._log.record("reject", host, port, exc.reason)
                return host, port
            self._log.record("canary", host, port, "canary")
            client.sendall(_canary_response())
            return host, port
        self._enforce_denylist(host, port)
        upstream = self._open_upstream(host, port)
        try:
            client.sendall(CONNECT_ESTABLISHED)
            self._log.record("allow", host, port, "ok")
            if leftover:
                upstream.sendall(leftover)
            _tunnel(client, upstream, self._idle_timeout)
        finally:
            upstream.close()
        return host, port

    def _handle_absolute(
        self, client: socket.socket, head: RequestHead, leftover: bytes
    ) -> tuple[str, int]:
        """Forward one absolute-form http:// request, or answer the canary host."""
        if head.target == "*" or head.target.startswith("/"):
            raise _Reject(400, "origin-form-not-supported")
        host, port, path = parse_absolute_target(head.target)
        if port not in ALLOWED_PORTS:
            raise _Reject(403, "port-not-allowed", host, port)
        if host == CANARY_HOST and port == 80:
            self._log.record("canary", host, port, "canary")
            client.sendall(_canary_response())
            return host, port
        self._enforce_denylist(host, port)
        body = self._read_body(client, head, leftover)
        upstream = self._open_upstream(host, port)
        try:
            upstream.sendall(rewrite_request(head, path, host, port) + body)
            self._log.record("allow", host, port, "ok")
            _pump(upstream, client, self._idle_timeout)
        finally:
            upstream.close()
        return host, port

    def _read_body(
        self, client: socket.socket, head: RequestHead, leftover: bytes
    ) -> bytes:
        """Read exactly Content-Length bytes. Bytes past the body are never forwarded."""
        lengths = head.header_values("content-length")
        if not lengths:
            return b""
        length = int(lengths[0].strip())
        if length > MAX_BODY_BYTES:
            raise _Reject(413, "body-too-large")
        body = bytearray(leftover[:length])
        while len(body) < length:
            client.settimeout(self._header_timeout)
            try:
                chunk = client.recv(min(RECV_CHUNK, length - len(body)))
            except TimeoutError as exc:
                raise _Reject(408, "body-timeout") from exc
            if not chunk:
                raise _ClientClosed()
            body.extend(chunk)
        return bytes(body)

    def _enforce_denylist(self, host: str, port: int) -> None:
        """Reject hosts matching the deny list by exact name or domain suffix."""
        if any(host == d or host.endswith("." + d) for d in self._deny):
            raise _Reject(403, "denied-domain", host, port)

    def _open_upstream(self, host: str, port: int) -> socket.socket:
        """Validate every address for host, then dial the validated IPs in order.

        IP literals skip resolution. Resolution happens exactly once per request.
        """
        literal = _ip_literal(host)
        if literal is not None:
            addresses = [literal]
        else:
            try:
                addresses = [str(ip) for ip in self._resolver(host)]
            except OSError as exc:
                raise _Reject(502, "resolution-failed", host, port) from exc
            if not addresses:
                raise _Reject(502, "resolution-failed", host, port)
        if not all(is_public_ip(ip) for ip in addresses):
            raise _Reject(403, "non-public-address", host, port)
        for ip in addresses:
            try:
                sock = self._dialer(ip, port, self._connect_timeout)
            except OSError:
                continue
            try:
                peer = str(sock.getpeername()[0])
            except OSError:
                sock.close()
                continue
            if not self._peer_check(peer):
                sock.close()
                raise _Reject(403, "peer-not-public", host, port)
            return sock
        raise _Reject(502, "connect-failed", host, port)


def _send(sock: socket.socket, payload: bytes) -> socket.socket:
    """Best-effort send that returns the socket so callers can chain a close."""
    try:
        sock.sendall(payload)
    except OSError:
        pass
    return sock


class TcpRelay:
    """Plain TCP relay to a fixed target. The target may be a private address."""

    def __init__(
        self,
        *,
        target: tuple[str, int],
        dialer: Dialer | None = None,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECS,
        idle_timeout: float = DEFAULT_RELAY_IDLE_SECS,
        log: EventLog | None = None,
    ) -> None:
        """Configure the fixed upstream target and limits."""
        self._target = target
        self._dialer = dialer or _default_dial
        self._max_connections = max_connections
        self._connect_timeout = connect_timeout
        self._idle_timeout = idle_timeout
        self._log = log or EventLog()

    def listen(self, host: str, port: int) -> Listener:
        """Create a listener that relays accepted connections to the target."""
        return Listener(
            host,
            port,
            self.handle,
            max_connections=self._max_connections,
            log=self._log,
        )

    def handle(self, client: socket.socket) -> None:
        """Dial the target and pump bytes both ways until either side finishes."""
        host, port = self._target
        try:
            upstream = self._dialer(host, port, self._connect_timeout)
        except OSError:
            self._log.record("error", host, port, "connect-failed")
            return
        try:
            self._log.record("allow", host, port, "ok")
            _tunnel(client, upstream, self._idle_timeout)
        finally:
            upstream.close()


def split_host_port(value: str) -> tuple[str, int]:
    """Split HOST:PORT or [IPv6]:PORT into its parts, validating the port range."""
    text = value.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1 or not text[end + 1 :].startswith(":"):
            raise ValueError(f"expected [host]:port, got '{value}'")
        host, port_text = text[1:end], text[end + 2 :]
    else:
        host, sep, port_text = text.rpartition(":")
        if not sep or not host:
            raise ValueError(f"expected host:port, got '{value}'")
    if not _PORT_RE.fullmatch(port_text) or not 0 <= int(port_text) <= 65535:
        raise ValueError(f"port out of range in '{value}'")
    return host, int(port_text)


def healthcheck(host: str, port: int, timeout_secs: float = 3.0) -> int:
    """Return 0 when a TCP connection to host:port succeeds, otherwise 1."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout_secs)
    except OSError:
        return 1
    sock.close()
    return 0


def _serve_until_signalled(listener: Listener) -> int:
    """Serve until SIGTERM or SIGINT, then return 0."""
    stop = threading.Event()

    def on_signal(signum: int, frame: object) -> None:
        del signum, frame
        stop.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    listener.serve(stop)
    return 0


def _host_port_arg(value: str) -> tuple[str, int]:
    """argparse type for HOST:PORT values."""
    try:
        return split_host_port(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and run the requested subcommand. Returns the process exit code."""
    parser = argparse.ArgumentParser(
        description="Firecrawl egress proxy and TCP relay."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    proxy_parser = sub.add_parser("proxy", help="run the HTTP forward proxy")
    proxy_parser.add_argument(
        "--listen", required=True, type=_host_port_arg, metavar="HOST:PORT"
    )

    relay_parser = sub.add_parser("relay", help="run a plain TCP relay")
    relay_parser.add_argument(
        "--listen", required=True, type=_host_port_arg, metavar="HOST:PORT"
    )
    relay_parser.add_argument(
        "--target", required=True, type=_host_port_arg, metavar="HOST:PORT"
    )

    check_parser = sub.add_parser("healthcheck", help="TCP connect probe")
    check_parser.add_argument(
        "--connect", required=True, type=_host_port_arg, metavar="HOST:PORT"
    )

    args = parser.parse_args(argv)
    if args.command == "healthcheck":
        return healthcheck(*args.connect)

    log = EventLog(sys.stderr)
    if args.command == "proxy":
        deny = os.environ.get("GSHELL_EGRESS_DENY_DOMAINS", "").split(",")
        proxy = EgressProxy(deny_domains=[d for d in deny if d.strip()], log=log)
        listener = proxy.listen(*args.listen)
    else:
        relay = TcpRelay(target=args.target, log=log)
        listener = relay.listen(*args.listen)
    return _serve_until_signalled(listener)


if __name__ == "__main__":
    sys.exit(main())
