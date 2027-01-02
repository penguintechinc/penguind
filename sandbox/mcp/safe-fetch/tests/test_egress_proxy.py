"""Tests for egress_proxy.py using real loopback sockets and injected resolver/dialer."""

from __future__ import annotations

import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
from collections.abc import Callable

_PACKAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PACKAGE_DIR not in sys.path:
    sys.path.insert(0, _PACKAGE_DIR)

import egress_proxy as ep

PUBLIC_IP = "93.184.216.34"
CANARY_HOST = "gshell-egress-check.invalid"
CANARY_TOKEN = b"gshell-egress-proxy-ok"

NON_PUBLIC_ADDRESSES = [
    "127.0.0.1",
    "10.0.0.5",
    "172.16.4.4",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "100.127.255.254",
    "0.0.0.0",
    "224.0.0.1",
    "240.0.0.1",
    "::1",
    "::",
    "fe80::1",
    "fc00::5",
    "ff02::1",
    "::ffff:10.0.0.5",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::a00:5",
    "64:ff9b:1::a00:5",
    "2002:a00:5::1",
    "2001::a00:5",
    "fe80::1%eth0",
]
PUBLIC_ADDRESSES = ["93.184.216.34", "8.8.8.8", "2606:4700:4700::1111"]


def _status(resp: bytes) -> int:
    """Return the HTTP status code of a raw response, or 0 when absent."""
    if not resp.startswith(b"HTTP/"):
        return 0
    return int(resp.split(b" ", 2)[1])


def _read_all(sock: socket.socket, timeout: float = 5.0) -> bytes:
    """Read until the peer closes or the timeout expires."""
    sock.settimeout(timeout)
    chunks: list[bytes] = []
    while True:
        try:
            data = sock.recv(65536)
        except TimeoutError:
            break
        except ConnectionResetError:
            break
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


def _read_head(sock: socket.socket, timeout: float = 5.0) -> bytes:
    """Read up to and including the first blank line."""
    sock.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def _raw(port: int, payload: bytes) -> bytes:
    """Send payload to the proxy on loopback and return everything it answers."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        try:
            sock.sendall(payload)
        except OSError:
            pass
        return _read_all(sock)


def _connect(port: int, authority: str) -> tuple[socket.socket, bytes]:
    """Open a CONNECT tunnel request and return the socket with the response head."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
    return sock, _read_head(sock)


def _find_free_port() -> int:
    """Return a loopback port that is currently unused."""
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return int(sock.getsockname()[1])


def _echo_handler(conn: socket.socket) -> None:
    """Stream every received byte back to the sender until EOF."""
    with conn:
        conn.settimeout(5)
        while True:
            try:
                chunk = conn.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            conn.sendall(chunk)


def _capture_handler(store: list[bytes]) -> Callable[[socket.socket], None]:
    """Record one HTTP request (head plus Content-Length body) and answer 200."""

    def handle(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(3)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            head, _, rest = buf.partition(b"\r\n\r\n")
            match = re.search(rb"(?im)^content-length:\s*(\d+)", head)
            length = int(match.group(1)) if match else 0
            while len(rest) < length:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                rest += chunk
            store.append(head + b"\r\n\r\n" + rest[:length])
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )

    return handle


class PublicAddressTests(unittest.TestCase):
    """Unit tests for the public-address classifier."""

    def test_non_public_addresses_are_rejected(self) -> None:
        for address in NON_PUBLIC_ADDRESSES:
            with self.subTest(address=address):
                self.assertFalse(ep.is_public_ip(address))

    def test_public_addresses_are_accepted(self) -> None:
        for address in PUBLIC_ADDRESSES:
            with self.subTest(address=address):
                self.assertTrue(ep.is_public_ip(address))

    def test_garbage_is_not_public(self) -> None:
        self.assertFalse(ep.is_public_ip("not-an-ip"))


class _ProxyCase(unittest.TestCase):
    """Base case: starts proxy listeners on loopback with injected collaborators."""

    def setUp(self) -> None:
        self.resolved: list[str] = []
        self.dialed: list[tuple[str, int]] = []
        self.answers: list[str] = [PUBLIC_IP]
        self.resolver_error: BaseException | None = None
        self.log = io.StringIO()
        self.upstream_port = 0
        self._stops: list[tuple[threading.Event, threading.Thread]] = []
        self._servers: list[socket.socket] = []

    def tearDown(self) -> None:
        for stop, thread in self._stops:
            stop.set()
            thread.join(timeout=2)
        for server in self._servers:
            server.close()

    def _resolver(self, host: str) -> list[str]:
        self.resolved.append(host)
        if self.resolver_error is not None:
            raise self.resolver_error
        return list(self.answers)

    def _dialer_to(
        self, target_port: int
    ) -> Callable[[str, int, float], socket.socket]:
        def dial(ip: str, port: int, timeout: float) -> socket.socket:
            self.dialed.append((ip, port))
            if not target_port:
                raise ConnectionRefusedError("no upstream in this test")
            return socket.create_connection(("127.0.0.1", target_port), timeout=timeout)

        return dial

    def _start_upstream(self, handler: Callable[[socket.socket], None]) -> int:
        server = socket.create_server(("127.0.0.1", 0))
        server.settimeout(0.05)
        self._servers.append(server)

        def accept_loop() -> None:
            while True:
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    continue
                except OSError:
                    return
                threading.Thread(target=handler, args=(conn,), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()
        return int(server.getsockname()[1])

    def _run(self, listener: ep.Listener) -> int:
        stop = threading.Event()
        thread = threading.Thread(target=listener.serve, args=(stop,), daemon=True)
        thread.start()
        self._stops.append((stop, thread))
        return int(listener.address[1])

    def _start_proxy(
        self,
        *,
        dialer: Callable[[str, int, float], socket.socket] | None = None,
        peer_check: Callable[[str], bool] | None = None,
        **kwargs: object,
    ) -> int:
        """Start a proxy. Tests bypass only the peer check, since upstreams are on loopback."""
        proxy = ep.EgressProxy(
            resolver=self._resolver,
            dialer=dialer or self._dialer_to(self.upstream_port),
            peer_check=peer_check or (lambda _ip: True),
            log=ep.EventLog(self.log),
            **kwargs,  # type: ignore[arg-type]
        )
        return self._run(proxy.listen("127.0.0.1", 0))

    def _lines(self) -> list[dict[str, object]]:
        return [json.loads(line) for line in self.log.getvalue().splitlines() if line]


class ProxyPolicyTests(_ProxyCase):
    """Resolution, address, port, and domain policy for CONNECT and absolute-form."""

    def test_private_resolution_is_forbidden(self) -> None:
        port = self._start_proxy()
        for address in [
            "10.0.0.5",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "::ffff:10.0.0.5",
            "64:ff9b::a00:5",
            "2002:a00:5::1",
            "2001::a00:5",
            "fe80::1%eth0",
        ]:
            with self.subTest(address=address):
                self.answers = [address]
                sock, head = _connect(port, "example.test:443")
                sock.close()
                self.assertEqual(_status(head), 403)
        self.assertEqual(self.dialed, [])

    def test_mixed_answers_are_forbidden(self) -> None:
        port = self._start_proxy()
        self.answers = [PUBLIC_IP, "10.0.0.5"]
        sock, head = _connect(port, "example.test:443")
        sock.close()
        self.assertEqual(_status(head), 403)
        self.assertEqual(self.dialed, [])

    def test_resolver_called_once_and_dialer_gets_validated_ip(self) -> None:
        self.upstream_port = self._start_upstream(_echo_handler)
        port = self._start_proxy()
        sock, head = _connect(port, "example.test:443")
        sock.close()
        self.assertEqual(_status(head), 200)
        self.assertEqual(self.resolved, ["example.test"])
        self.assertEqual(self.dialed, [(PUBLIC_IP, 443)])

    def test_port_22_is_forbidden_without_resolution(self) -> None:
        port = self._start_proxy()
        sock, head = _connect(port, "example.test:22")
        sock.close()
        self.assertEqual(_status(head), 403)
        self.assertEqual(self.resolved, [])

    def test_absolute_form_other_port_is_forbidden(self) -> None:
        port = self._start_proxy()
        resp = _raw(
            port,
            b"GET http://example.test:8080/ HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )
        self.assertEqual(_status(resp), 403)
        self.assertEqual(self.resolved, [])

    def test_ip_literal_private_is_forbidden_without_resolution(self) -> None:
        port = self._start_proxy()
        sock, head = _connect(port, "127.0.0.1:443")
        sock.close()
        self.assertEqual(_status(head), 403)
        self.assertEqual(self.resolved, [])
        self.assertEqual(self.dialed, [])

    def test_scoped_ipv6_literal_is_forbidden(self) -> None:
        port = self._start_proxy()
        sock, head = _connect(port, "[fe80::1%eth0]:443")
        sock.close()
        self.assertEqual(_status(head), 403)
        self.assertEqual(self.dialed, [])

    def test_bracketed_public_ipv6_literal_is_dialed_without_resolution(self) -> None:
        port = self._start_proxy()
        sock, head = _connect(port, "[2606:4700:4700::1111]:443")
        sock.close()
        self.assertEqual(_status(head), 502)
        self.assertEqual(self.dialed, [("2606:4700:4700::1111", 443)])
        self.assertEqual(self.resolved, [])

    def test_trailing_dot_is_normalized_before_resolution(self) -> None:
        port = self._start_proxy()
        sock, head = _connect(port, "example.test.:443")
        sock.close()
        self.assertEqual(self.resolved, ["example.test"])
        self.assertEqual(_status(head), 502)

    def test_resolution_failure_is_502(self) -> None:
        self.resolver_error = socket.gaierror("no such host")
        port = self._start_proxy()
        sock, head = _connect(port, "example.test:443")
        sock.close()
        self.assertEqual(_status(head), 502)

    def test_connect_failure_is_502(self) -> None:
        def refuse(ip: str, port: int, timeout: float) -> socket.socket:
            del ip, port, timeout
            raise ConnectionRefusedError("refused in test")

        port = self._start_proxy(dialer=refuse)
        sock, head = _connect(port, "example.test:443")
        sock.close()
        self.assertEqual(_status(head), 502)

    def test_peer_must_be_public_after_connect(self) -> None:
        self.upstream_port = self._start_upstream(_echo_handler)
        port = self._start_proxy(peer_check=ep.is_public_ip)
        sock, head = _connect(port, "example.test:443")
        sock.close()
        self.assertEqual(_status(head), 403)

    def test_denied_domain_suffix_is_forbidden(self) -> None:
        port = self._start_proxy(deny_domains={"blocked.test"})
        sock, head = _connect(port, "api.blocked.test:443")
        sock.close()
        self.assertEqual(_status(head), 403)
        self.assertEqual(self.resolved, [])


class ParsingTests(_ProxyCase):
    """Request validation, canary answers, and request-smuggling rejection."""

    def test_origin_form_is_400(self) -> None:
        port = self._start_proxy()
        resp = _raw(port, b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n")
        self.assertEqual(_status(resp), 400)

    def test_https_absolute_form_is_400(self) -> None:
        port = self._start_proxy()
        resp = _raw(
            port, b"GET https://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n"
        )
        self.assertEqual(_status(resp), 400)

    def test_userinfo_in_target_is_400(self) -> None:
        port = self._start_proxy()
        sock, head = _connect(port, "user:pw@example.test:443")
        sock.close()
        self.assertEqual(_status(head), 400)
        resp = _raw(
            port,
            b"GET http://user@example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )
        self.assertEqual(_status(resp), 400)
        self.assertEqual(self.resolved, [])

    def test_invalid_connect_port_is_400(self) -> None:
        port = self._start_proxy()
        sock, head = _connect(port, "example.test:99999")
        sock.close()
        self.assertEqual(_status(head), 400)

    def test_canary_absolute_form_is_answered_locally(self) -> None:
        port = self._start_proxy()
        resp = _raw(
            port,
            f"GET http://{CANARY_HOST}/ HTTP/1.1\r\nHost: {CANARY_HOST}\r\n\r\n".encode(),
        )
        self.assertEqual(_status(resp), 200)
        self.assertIn(b"Content-Type: text/html", resp)
        self.assertIn(CANARY_TOKEN, resp)
        self.assertEqual(self.resolved, [])

    def test_canary_connect_then_get_is_answered_locally(self) -> None:
        port = self._start_proxy()
        sock, head = _connect(port, f"{CANARY_HOST}:80")
        self.assertEqual(_status(head), 200)
        sock.sendall(f"GET / HTTP/1.1\r\nHost: {CANARY_HOST}\r\n\r\n".encode())
        resp = _read_all(sock)
        sock.close()
        self.assertEqual(_status(resp), 200)
        self.assertIn(CANARY_TOKEN, resp)
        self.assertEqual(self.resolved, [])

    def test_smuggling_and_malformed_framing_is_rejected(self) -> None:
        cases = [
            ("Transfer-Encoding: chunked\r\nContent-Length: 4", 400),
            ("Content-Length: 4\r\nContent-Length: 4", 400),
            ("Content-Length: 4x", 400),
            ("Content-Length: -1", 400),
            ("X-Folded: a\r\n  b", 400),
            ("X-Bare: a\nb", 400),
            ("Transfer-Encoding: chunked", 411),
            ("Transfer-Encoding: gzip, chunked", 411),
        ]
        port = self._start_proxy()
        for extra, expected in cases:
            with self.subTest(extra=extra):
                payload = f"POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\n{extra}\r\n\r\n"
                resp = _raw(port, payload.encode("latin-1"))
                self.assertEqual(_status(resp), expected)
        self.assertEqual(self.resolved, [])

    def test_oversized_header_block_is_431(self) -> None:
        port = self._start_proxy()
        payload = (
            b"GET http://example.test/ HTTP/1.1\r\nX-Big: " + b"a" * 70000 + b"\r\n\r\n"
        )
        self.assertEqual(_status(_raw(port, payload)), 431)
        self.assertEqual(self.resolved, [])

    def test_slow_header_read_is_408(self) -> None:
        port = self._start_proxy(header_timeout=0.3)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(b"GET http://example.test/ HTTP/1.1\r\nHost: exa")
            resp = _read_all(sock, timeout=3)
        self.assertEqual(_status(resp), 408)


class ForwardingTests(_ProxyCase):
    """Absolute-form forwarding, CONNECT tunnels, idle timeouts, and logging."""

    def test_absolute_form_rewrite_and_header_stripping(self) -> None:
        store: list[bytes] = []
        self.upstream_port = self._start_upstream(_capture_handler(store))
        port = self._start_proxy()
        request = (
            b"GET http://example.test:80/path?q=1 HTTP/1.1\r\n"
            b"Host: evil.example\r\nProxy-Authorization: Basic eA==\r\n"
            b"Connection: X-Secret, keep-alive\r\nX-Secret: s3cr3t\r\n"
            b"Keep-Alive: timeout=5\r\nTE: trailers\r\nUser-Agent: test-agent\r\n\r\n"
        )
        resp = _raw(port, request)
        self.assertEqual(_status(resp), 200)
        self.assertEqual(len(store), 1)
        forwarded = store[0].decode("latin-1")
        self.assertTrue(forwarded.startswith("GET /path?q=1 HTTP/1.1\r\n"))
        self.assertIn("\r\nHost: example.test\r\n", forwarded)
        self.assertIn("\r\nConnection: close\r\n", forwarded)
        self.assertIn("\r\nUser-Agent: test-agent\r\n", forwarded)
        for absent in (
            "Proxy-Authorization",
            "X-Secret",
            "Keep-Alive",
            "\r\nTE:",
            "evil.example",
        ):
            self.assertNotIn(absent, forwarded)
        self.assertEqual(self.dialed, [(PUBLIC_IP, 80)])

    def test_content_length_body_is_relayed_and_pipelined_bytes_dropped(self) -> None:
        store: list[bytes] = []
        self.upstream_port = self._start_upstream(_capture_handler(store))
        port = self._start_proxy()
        request = (
            b"POST http://example.test/upload HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"
            b"GET http://example.test/second HTTP/1.1\r\nHost: example.test\r\n\r\n"
        )
        _raw(port, request)
        self.assertEqual(len(store), 1)
        self.assertTrue(store[0].endswith(b"\r\n\r\nhello"))
        self.assertNotIn(b"second", store[0])

    def test_connect_tunnel_round_trip(self) -> None:
        self.upstream_port = self._start_upstream(_echo_handler)
        port = self._start_proxy()
        sock, head = _connect(port, "example.test:443")
        self.assertEqual(_status(head), 200)
        sock.sendall(b"tunnel-payload")
        self.assertEqual(sock.recv(64), b"tunnel-payload")
        sock.close()

    def test_idle_tunnel_is_closed(self) -> None:
        self.upstream_port = self._start_upstream(_echo_handler)
        port = self._start_proxy(idle_timeout=0.3)
        sock, head = _connect(port, "example.test:443")
        self.assertEqual(_status(head), 200)
        time.sleep(0.8)
        self.assertEqual(_read_all(sock, timeout=3), b"")
        sock.close()

    def test_log_records_decision_without_path_query_or_headers(self) -> None:
        store: list[bytes] = []
        self.upstream_port = self._start_upstream(_capture_handler(store))
        port = self._start_proxy()
        _raw(
            port,
            b"GET http://example.test/secret-path?token=abc HTTP/1.1\r\n"
            b"Host: example.test\r\nX-Auth: hunter2\r\n\r\n",
        )
        lines = self._lines()
        self.assertEqual(
            lines[-1],
            {"decision": "allow", "host": "example.test", "port": 80, "reason": "ok"},
        )
        logged = self.log.getvalue()
        for secret in ("secret-path", "token", "hunter2"):
            self.assertNotIn(secret, logged)


class ConcurrencyTests(_ProxyCase):
    """Connection cap and robustness against client disconnects."""

    def test_connection_cap_returns_503(self) -> None:
        port = self._start_proxy(max_connections=2, header_timeout=2.0)
        idle = [
            socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(2)
        ]
        try:
            time.sleep(0.2)
            resp = _raw(
                port, b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n"
            )
            self.assertEqual(_status(resp), 503)
        finally:
            for sock in idle:
                sock.close()

    def test_abrupt_client_disconnect_does_not_stop_server(self) -> None:
        self.upstream_port = self._start_upstream(_echo_handler)
        port = self._start_proxy()
        sock, head = _connect(port, "example.test:443")
        self.assertEqual(_status(head), 200)
        sock.setsockopt(
            socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00"
        )
        sock.close()
        time.sleep(0.1)
        sock, head = _connect(port, "example.test:443")
        sock.sendall(b"still-alive")
        self.assertEqual(sock.recv(64), b"still-alive")
        sock.close()


class RelayTests(unittest.TestCase):
    """Plain TCP relay used to publish Firecrawl's API from the internal network."""

    def setUp(self) -> None:
        self._stops: list[tuple[threading.Event, threading.Thread]] = []
        self._servers: list[socket.socket] = []

    def tearDown(self) -> None:
        for stop, thread in self._stops:
            stop.set()
            thread.join(timeout=2)
        for server in self._servers:
            server.close()

    def _echo_port(self) -> int:
        server = socket.create_server(("127.0.0.1", 0))
        server.settimeout(0.05)
        self._servers.append(server)

        def accept_loop() -> None:
            while True:
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    continue
                except OSError:
                    return
                threading.Thread(
                    target=_echo_handler, args=(conn,), daemon=True
                ).start()

        threading.Thread(target=accept_loop, daemon=True).start()
        return int(server.getsockname()[1])

    def _relay(self, target_port: int, max_connections: int = 128) -> int:
        relay = ep.TcpRelay(
            target=("127.0.0.1", target_port),
            max_connections=max_connections,
            idle_timeout=5.0,
            log=ep.EventLog(io.StringIO()),
        )
        listener = relay.listen("127.0.0.1", 0)
        stop = threading.Event()
        thread = threading.Thread(target=listener.serve, args=(stop,), daemon=True)
        thread.start()
        self._stops.append((stop, thread))
        return int(listener.address[1])

    def test_relay_round_trip_propagates_half_close(self) -> None:
        port = self._relay(self._echo_port())
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(b"hello relay")
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(_read_all(sock), b"hello relay")

    def test_relay_connection_cap_returns_503(self) -> None:
        port = self._relay(self._echo_port(), max_connections=1)
        holder = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            time.sleep(0.2)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                self.assertEqual(_status(_read_all(sock)), 503)
        finally:
            holder.close()


class HealthcheckAndLifecycleTests(unittest.TestCase):
    """Healthcheck exit codes and clean SIGTERM shutdown."""

    def test_healthcheck_exit_codes(self) -> None:
        server = socket.create_server(("127.0.0.1", 0))
        try:
            port = int(server.getsockname()[1])
            self.assertEqual(
                ep.main(["healthcheck", "--connect", f"127.0.0.1:{port}"]), 0
            )
        finally:
            server.close()
        self.assertEqual(
            ep.main(["healthcheck", "--connect", f"127.0.0.1:{_find_free_port()}"]), 1
        )

    def test_sigterm_stops_proxy_cleanly(self) -> None:
        port = _find_free_port()
        script = os.path.join(_PACKAGE_DIR, "egress_proxy.py")
        with subprocess.Popen(
            [sys.executable, "-I", script, "proxy", "--listen", f"127.0.0.1:{port}"],
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if ep.main(["healthcheck", "--connect", f"127.0.0.1:{port}"]) == 0:
                        break
                    time.sleep(0.05)
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == "__main__":
    unittest.main()
