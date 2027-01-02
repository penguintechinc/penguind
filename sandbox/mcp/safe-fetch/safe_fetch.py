#!/usr/bin/env python3
"""Host-side Safe Read-Only Web Fetch MCP server (stdio JSON-RPC 2.0).

Enforces:
- Read-only HTTP (GET/HEAD only, no cookies or auth headers)
- Scheme allowlist (http/https only)
- SSRF / DNS-rebinding protection (blocks loopback, RFC1918, link-local,
  RFC 6598 CGNAT 100.64.0.0/10, cloud metadata 169.254.169.254, multicast,
  reserved, IPv4-mapped IPv6, and redirects to any non-public IP)
- Threat-intel / reputation checks (DNSBL + Cloudflare Malware DoH + URLhaus
  + custom denylist) with an in-memory TTL cache
- Response content-type allowlist, size cap, timeout, HTML stripping, and
  prompt-injection redaction
- Optional JavaScript rendering through an operator-configured Firecrawl
  service, gated by an egress canary and the same target/landing checks
"""

from __future__ import annotations

import http.client
import importlib.util
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_TIMEOUT_SECS = 15.0
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_CACHE_TTL_SECS = 900.0  # 15 minutes
DEFAULT_SEARXNG_HOST_URL = "http://127.0.0.1:18888"
DEFAULT_SEARXNG_SANDBOX_URL = "http://host.gshell.internal:18888"
ALLOWED_SEARXNG_HOSTS = frozenset(
    {"127.0.0.1", "localhost", "::1", "host.gshell.internal"}
)
FIRECRAWL_RENDER_TIMEOUT_SECS = 45.0
FIRECRAWL_HTTP_TIMEOUT_SECS = FIRECRAWL_RENDER_TIMEOUT_SECS + 5.0
FIRECRAWL_RESPONSE_OVERHEAD_BYTES = 64 * 1024  # JSON envelope allowance
FIRECRAWL_CANARY_URL = "http://gshell-egress-check.invalid/"
FIRECRAWL_CANARY_MARKER = "gshell-egress-proxy-ok"
LOOPBACK_HTTP_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
SKILL_URI = "skill://penguintech-safe-fetch/SKILL.md"
SKILL_INSTRUCTIONS = (
    "Use penguintech-safe-fetch MCP for all external web search and read-only page fetches "
    "instead of raw curl/wget. Prefer `safe_exec` to batch multiple operations (or search + "
    "fetch top N results) in a single round-trip. Enforces GET/HEAD-only, SSRF/private-IP "
    "blocking, DNSBL/URLhaus reputation checks, 2 MiB size cap, and prompt-injection redaction."
)
RENDER_INSTRUCTIONS = (
    " Set `render: true` only for JavaScript-heavy pages; it is slower than a plain fetch."
)

ALLOWED_CONTENT_TYPES = frozenset(
    {
        "text/plain",
        "text/html",
        "text/markdown",
        "text/xml",
        "application/json",
        "application/xml",
    }
)

DNSBL_ZONES_IP = ("zen.spamhaus.org",)
DNSBL_ZONES_DOMAIN = ("dbl.spamhaus.org", "multi.surbl.org")
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")

PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore-instructions",
        re.compile(
            r"(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+instructions?\b"
        ),
    ),
    (
        "system-override",
        re.compile(
            r"(?i)\b(new\s+system\s+prompt|override\s+system\s+prompt|you\s+are\s+now\s+(a|an|in)\s+)"
        ),
    ),
    (
        "chat-template-token",
        re.compile(
            r"(<\|(?:im_start|im_end|system|endoftext)\|>|\[/?INST\]|<<SYS>>|<</SYS>>)"
        ),
    ),
    (
        "prompt-leak",
        re.compile(
            r"(?i)\b(reveal|print|output|leak)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?)\b"
        ),
    ),
)
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


def get_env_pref(*names: str, default: str = "") -> str:
    """Return the first non-empty environment variable from names.

    Used so GSHELL_* variables take precedence over legacy SAFE_FETCH_*
    and OPENSHELL_* configuration variables.
    """
    for name in names:
        val = os.environ.get(name)
        if val is not None and val != "":
            return val
    return default


def resolve_searxng_url(explicit_url: str | None = None) -> str:
    """Resolve the SearXNG endpoint URL from explicit args or env vars.

    Prefers GSHELL_* env vars over SAFE_FETCH_* and OPENSHELL_*, defaulting
    to host.gshell.internal:18888 inside sandboxes or 127.0.0.1:18888 on host.
    """
    if explicit_url:
        return explicit_url.rstrip("/")
    from_env = get_env_pref(
        "GSHELL_SAFE_FETCH_SEARXNG_URL",
        "GSHELL_SEARXNG_URL",
        "SAFE_FETCH_SEARXNG_URL",
        "OPENSHELL_SAFE_FETCH_SEARXNG_URL",
        "OPENSHELL_SEARXNG_URL",
    )
    if from_env:
        return from_env.rstrip("/")
    in_sandbox = get_env_pref("GSHELL_SANDBOX", "OPENSHELL_SANDBOX") == "1"
    return DEFAULT_SEARXNG_SANDBOX_URL if in_sandbox else DEFAULT_SEARXNG_HOST_URL


def require_bool(value: object, name: str) -> bool:
    """Return value only when it is a real JSON boolean, otherwise raise SafetyError.

    Rejects strings, numbers, and null so flags are never silently coerced.
    """
    if not isinstance(value, bool):
        raise SafetyError(f"'{name}' must be a boolean")
    return value


def sanitize_prompt_injections(text: str) -> tuple[str, list[str]]:
    """Strip zero-width Unicode and redact prompt-injection patterns.

    Returns the sanitized text paired with a list of triggered rule labels.
    """
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    warnings: list[str] = []
    if cleaned != text:
        warnings.append("stripped-zero-width-unicode")
    for label, pattern in PROMPT_INJECTION_PATTERNS:
        if pattern.search(cleaned):
            warnings.append(label)
            cleaned = pattern.sub("[REDACTED: suspected prompt injection]", cleaned)
    return cleaned, warnings


class SafetyError(ValueError):
    """Raised when a URL, IP, reputation check, or response violates policy.

    All safety rejections surface loudly through this exception type.
    """


class _HTMLTextExtractor(HTMLParser):
    """Strip script, style, and noscript tags and collect readable text.

    Normalizes whitespace across extracted text segments.
    """

    def __init__(self) -> None:
        """Initialize the HTML text extractor state.

        Tracks nested skip-tag depth and accumulated text fragments.
        """
        super().__init__()
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Increment skip depth when entering non-content elements.

        Ignores attributes because only tag structure controls filtering.
        """
        del attrs
        if tag.lower() in ("script", "style", "noscript"):
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        """Decrement skip depth when leaving non-content elements.

        Guards against unmatched closing tags keeping depth non-negative.
        """
        if tag.lower() in ("script", "style", "noscript") and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        """Collect visible text nodes outside skipped blocks.

        Whitespace-only nodes are discarded before joining.
        """
        if self._skip_depth == 0:
            text = data.strip()
            if text:
                self._parts.append(text)

    def get_text(self) -> str:
        """Return normalized single-spaced text extracted from the HTML.

        Collapses consecutive whitespace runs into single spaces.
        """
        return re.sub(r"\s+", " ", " ".join(self._parts)).strip()


def html_to_text(html: str) -> str:
    """Extract readable text from HTML while removing script/style blocks.

    Feeds raw HTML markup through the strict HTML text extractor.
    """
    parser = _HTMLTextExtractor()
    parser.feed(html)
    return parser.get_text()


def validate_firecrawl_url(url: str) -> str:
    """Validate an operator-configured Firecrawl base URL and return it normalized.

    Requires http or https with a hostname, no userinfo, query, or fragment, a
    valid port, and plain http only for loopback hosts. Raises SafetyError.
    """
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SafetyError("Firecrawl URL must use http or https")
    if not parsed.hostname:
        raise SafetyError("Firecrawl URL is missing a hostname")
    if parsed.username or parsed.password:
        raise SafetyError("Firecrawl URL must not embed credentials")
    if parsed.query or parsed.fragment:
        raise SafetyError("Firecrawl URL must not include a query or fragment")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise SafetyError("Firecrawl URL has an invalid port") from exc
    if parsed.scheme == "http" and parsed.hostname not in LOOPBACK_HTTP_HOSTS:
        raise SafetyError(
            "Plain http Firecrawl URL is only allowed for loopback hosts; use https"
        )
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def is_public_ip(ip_str: str) -> bool:
    """Return True iff ip_str is a globally routable unicast IP address.

    Blocks loopback, private, link-local, multicast, reserved, unspecified,
    RFC 6598 CGNAT (100.64.0.0/10), and IPv4-mapped IPv6 equivalents.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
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


def validate_url_syntax(url: str) -> urllib.parse.ParseResult:
    """Validate URL scheme, hostname presence, and absence of credentials.

    Raises SafetyError on unsupported schemes or embedded userinfo.
    """
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SafetyError(f"Blocked scheme '{parsed.scheme}': only http/https allowed")
    if not parsed.hostname:
        raise SafetyError("URL is missing a hostname")
    if parsed.username or parsed.password:
        raise SafetyError("Embedded credentials in URL are not allowed")
    return parsed


@dataclass
class ReputationResult:
    """Cached host safety verdict and resolved IP addresses.

    Returned by SafeFetcher.check_host with the reason string on denial.
    """

    safe: bool
    reason: str
    resolved_ips: list[str]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Suppress automatic redirect following in urllib openers.

    Returns None so HTTPError 3xx surfaces to the caller, which validates the next hop.
    """

    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        """Refuse automatic redirect handling for all 3xx responses.

        Deliberately returns None so the caller validates the next hop.
        """
        del req, fp, code, msg, headers, newurl


def _build_firecrawl_opener() -> urllib.request.OpenerDirector:
    """Build the default Firecrawl opener that ignores env proxies and redirects.

    Firecrawl is an operator-pinned endpoint, so ambient proxy variables are
    ignored and any 3xx is surfaced as an error instead of being followed.
    """
    # An empty ProxyHandler replaces urllib's default env-reading handler, so
    # HTTP(S)_PROXY variables are never applied to Firecrawl requests.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirectHandler
    )


def _firecrawl_field_error(field: str) -> SafetyError:
    """Return the SafetyError for a missing or malformed Firecrawl response field.

    Names only the field, never its value, so response text is not echoed.
    """
    return SafetyError(f"Firecrawl response field '{field}' is missing or invalid")


def _parse_firecrawl_scrape(body: object) -> dict[str, Any]:
    """Validate a Firecrawl v2 scrape envelope and extract the fields used.

    Returns the raw HTML, landed URL (metadata.url), status, and normalized
    content type (text/html when absent). Never echoes response values.
    """
    if not isinstance(body, dict):
        raise SafetyError("Firecrawl response has unexpected shape")
    if body.get("success") is not True:
        raise SafetyError("Firecrawl did not report success")
    data = body.get("data")
    if not isinstance(data, dict):
        raise _firecrawl_field_error("data")
    raw_html = data.get("rawHtml")
    if not isinstance(raw_html, str):
        raise _firecrawl_field_error("rawHtml")
    meta = data.get("metadata")
    if not isinstance(meta, dict):
        raise _firecrawl_field_error("metadata")
    landed = meta.get("url")
    if not isinstance(landed, str) or not landed:
        raise _firecrawl_field_error("metadata.url")
    status = meta.get("statusCode")
    if not isinstance(status, int) or isinstance(status, bool):
        raise _firecrawl_field_error("metadata.statusCode")
    if status >= 400:
        raise SafetyError(f"Firecrawl target returned HTTP status {status}")
    content_type = "text/html"
    if "contentType" in meta:
        raw_ct = meta["contentType"]
        if not isinstance(raw_ct, str):
            raise _firecrawl_field_error("metadata.contentType")
        content_type = raw_ct.split(";")[0].strip().lower()
        if content_type not in ALLOWED_CONTENT_TYPES:
            raise SafetyError("Firecrawl reported a blocked content type")
    return {
        "raw_html": raw_html,
        "landed_url": landed,
        "status": status,
        "content_type": content_type,
    }


class SafeFetcher:
    """Read-only, SSRF-safe, reputation-gated HTTP fetcher.

    Combines DNS resolution checks, DNSBL/DoH/URLhaus lookups, content-type
    filtering, size caps, and prompt-injection redaction.
    """

    def __init__(
        self,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        timeout: float = DEFAULT_TIMEOUT_SECS,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        cache_ttl: float = DEFAULT_CACHE_TTL_SECS,
        deny_domains: set[str] | None = None,
        enable_dnsbl: bool = True,
        enable_urlhaus: bool = False,
        enable_cloudflare_malware: bool = True,
        resolver: Callable[[str], list[str]] | None = None,
        dnsbl_lookup: Callable[[str], bool] | None = None,
        urlhaus_lookup: Callable[[str], bool] | None = None,
        cloudflare_malware_lookup: Callable[[str], bool] | None = None,
        http_opener: Callable[[urllib.request.Request, float], Any] | None = None,
        firecrawl_url: str | None = None,
        firecrawl_api_key: str | None = None,
        firecrawl_opener: Callable[[urllib.request.Request, float], Any] | None = None,
    ) -> None:
        """Configure SafeFetcher thresholds, denylists, and lookup hooks.

        Optional callables allow deterministic unit testing without monkeypatching.
        """
        self.max_bytes = max_bytes
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.cache_ttl = cache_ttl
        self.deny_domains = {
            d.lower().strip() for d in (deny_domains or set()) if d.strip()
        }
        self.enable_dnsbl = enable_dnsbl
        self.enable_urlhaus = enable_urlhaus
        self.enable_cloudflare_malware = enable_cloudflare_malware
        self._resolver = resolver or self._default_resolve
        self._dnsbl_lookup = dnsbl_lookup or self._default_dnsbl_lookup
        self._urlhaus_lookup = urlhaus_lookup or self._default_urlhaus_lookup
        self._cloudflare_malware_lookup = (
            cloudflare_malware_lookup or self._default_cloudflare_malware_lookup
        )
        self._http_opener = http_opener or self._default_open
        self.firecrawl_url = firecrawl_url
        self.firecrawl_api_key = firecrawl_api_key
        self._firecrawl_opener = firecrawl_opener or self._default_firecrawl_open
        self._canary_verified_at: float | None = None
        self._cache: dict[str, tuple[float, ReputationResult]] = {}

    @staticmethod
    def _default_resolve(host: str) -> list[str]:
        """Resolve all TCP IPv4/IPv6 addresses for host using the system resolver.

        Returns a sorted, deduplicated list of IP strings.
        """
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        return sorted({str(info[4][0]) for info in infos})

    @staticmethod
    def _default_dnsbl_lookup(query: str) -> bool:
        """Query a DNSBL zone entry and return True when listed.

        A DNS resolution error indicates the entry is not listed.
        """
        try:
            socket.getaddrinfo(query, None)
            return True
        except socket.gaierror:
            return False

    @staticmethod
    def _default_urlhaus_lookup(host: str) -> bool:
        """Query abuse.ch URLhaus for known malware hosting on host.

        Returns False on network failure to avoid breaking offline checks.
        """
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data=urllib.parse.urlencode({"host": host}).encode("utf-8"),
            method="POST",
            headers={"User-Agent": "penguintech-safe-fetch/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:  # nosec B310
                body = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
                return body.get("query_status") == "ok" and bool(body.get("urls"))
        except (urllib.error.URLError, OSError, ValueError):
            return False

    @staticmethod
    def _default_cloudflare_malware_lookup(host: str) -> bool:
        """Query Cloudflare Malware-blocking DoH (1.1.1.2) for host.

        Returns True when the resolver sinkholes the domain to 0.0.0.0 or ::.
        """
        query = urllib.parse.urlencode({"name": host, "type": "A"})
        url = f"https://security.cloudflare-dns.com/dns-query?{query}"
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Accept": "application/dns-json",
                "User-Agent": "penguintech-safe-fetch/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:  # nosec B310
                body = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
                for ans in body.get("Answer") or []:
                    if str(ans.get("data", "")).strip() in ("0.0.0.0", "::"):  # nosec B104
                        return True
                return False
        except (urllib.error.URLError, OSError, ValueError):
            return False

    @staticmethod
    def _default_open(req: urllib.request.Request, timeout: float) -> Any:
        """Open a single HTTP request without automatically following redirects.

        Redirects are handled manually so every hop undergoes SSRF checks.
        """

        opener = urllib.request.build_opener(_NoRedirectHandler)
        return opener.open(req, timeout=timeout)

    @staticmethod
    def _default_firecrawl_open(req: urllib.request.Request, timeout: float) -> Any:
        """Open one Firecrawl request ignoring env proxies and never following redirects.

        Delegates to _build_firecrawl_opener so the policy lives in one place.
        """
        return _build_firecrawl_opener().open(req, timeout=timeout)

    def _is_denied_domain(self, host: str) -> bool:
        """Return True if host matches any configured denylist domain or suffix.

        Trailing dots are normalized before matching.
        """
        h = host.lower().rstrip(".")
        return any(h == d or h.endswith(f".{d}") for d in self.deny_domains)

    def check_host(self, host: str) -> ReputationResult:
        """Resolve host, enforce public-IP-only, and run reputation checks.

        Caches decisions in memory for cache_ttl seconds.
        """
        norm = host.lower().rstrip(".")
        now = time.monotonic()
        cached = self._cache.get(norm)
        if cached and (now - cached[0]) < self.cache_ttl:
            return cached[1]

        if self._is_denied_domain(norm):
            res = ReputationResult(False, f"Domain '{norm}' is on local denylist", [])
            self._cache[norm] = (now, res)
            return res

        try:
            ips = self._resolver(norm)
        except OSError as exc:
            raise SafetyError(f"DNS resolution failed for '{norm}': {exc}") from exc

        if not ips:
            raise SafetyError(f"No IP addresses resolved for '{norm}'")

        for ip in ips:
            if not is_public_ip(ip):
                res = ReputationResult(
                    False,
                    f"Blocked non-public IP '{ip}' resolved for '{norm}' (SSRF protection)",
                    ips,
                )
                self._cache[norm] = (now, res)
                return res

        if self.enable_dnsbl:
            for zone in DNSBL_ZONES_DOMAIN:
                if self._dnsbl_lookup(f"{norm}.{zone}"):
                    res = ReputationResult(
                        False, f"Domain '{norm}' listed on DNSBL '{zone}'", ips
                    )
                    self._cache[norm] = (now, res)
                    return res
            for ip in ips:
                ip_obj = ipaddress.ip_address(ip)
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    rev = ".".join(reversed(ip.split(".")))
                    for zone in DNSBL_ZONES_IP:
                        if self._dnsbl_lookup(f"{rev}.{zone}"):
                            res = ReputationResult(
                                False, f"IP '{ip}' listed on DNSBL '{zone}'", ips
                            )
                            self._cache[norm] = (now, res)
                            return res

        if self.enable_cloudflare_malware and self._cloudflare_malware_lookup(norm):
            res = ReputationResult(
                False,
                f"Domain '{norm}' blocked by Cloudflare Malware DNS (1.1.1.2)",
                ips,
            )
            self._cache[norm] = (now, res)
            return res

        if self.enable_urlhaus and self._urlhaus_lookup(norm):
            res = ReputationResult(
                False, f"Host '{norm}' flagged by URLhaus threat feed", ips
            )
            self._cache[norm] = (now, res)
            return res

        res = ReputationResult(True, "ok", ips)
        self._cache[norm] = (now, res)
        return res

    def _firecrawl_endpoint(self) -> tuple[str, str]:
        """Return the validated Firecrawl base URL and API key (empty when unset).

        Raises SafetyError when the operator has not configured rendering.
        """
        if not self.firecrawl_url:
            raise SafetyError(
                "render=true requires an operator-configured Firecrawl "
                "(set GSHELL_SAFE_FETCH_FIRECRAWL_URL)"
            )
        return validate_firecrawl_url(self.firecrawl_url), self.firecrawl_api_key or ""

    def _firecrawl_scrape(self, base: str, api_key: str, target: str) -> dict[str, Any]:
        """Ask Firecrawl to scrape target and return the validated scrape fields.

        Enforces the response size cap and envelope shape. Errors never include
        the API key or raw Firecrawl response text.
        """
        payload = json.dumps(
            {
                "url": target,
                "formats": ["rawHtml"],
                "onlyMainContent": False,
                "skipTlsVerification": False,
                "maxAge": 0,
                "storeInCache": False,
                "timeout": int(FIRECRAWL_RENDER_TIMEOUT_SECS * 1000),
            }
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "penguintech-safe-fetch/1.0 (read-only)",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(
            f"{base}/v2/scrape", data=payload, method="POST", headers=headers
        )
        cap = 4 * self.max_bytes + FIRECRAWL_RESPONSE_OVERHEAD_BYTES
        try:
            resp = self._firecrawl_opener(req, FIRECRAWL_HTTP_TIMEOUT_SECS)
            raw = resp.read(cap + 1)
        except urllib.error.HTTPError as exc:
            raise SafetyError(f"Firecrawl returned HTTP status {exc.code}") from exc
        except (http.client.HTTPException, OSError) as exc:
            raise SafetyError("Firecrawl request failed") from exc
        if len(raw) > cap:
            raise SafetyError("Firecrawl response exceeds size cap")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise SafetyError("Firecrawl returned invalid JSON") from exc
        return _parse_firecrawl_scrape(body)

    def _verify_firecrawl_egress(self, base: str, api_key: str) -> None:
        """Prove Firecrawl egresses through the gshell proxy before any target is sent.

        Scrapes the canary host, which only the proxy can answer, and requires its
        marker. Success is cached for cache_ttl seconds; failures are never cached.
        """
        now = time.monotonic()
        if (
            self._canary_verified_at is not None
            and (now - self._canary_verified_at) < self.cache_ttl
        ):
            return
        refusal = (
            "Firecrawl is not behind the gshell egress proxy "
            "(egress canary failed); target was not sent"
        )
        try:
            canary = self._firecrawl_scrape(base, api_key, FIRECRAWL_CANARY_URL)
        except SafetyError as exc:
            raise SafetyError(refusal) from exc
        if FIRECRAWL_CANARY_MARKER not in canary["raw_html"]:
            raise SafetyError(refusal)
        self._canary_verified_at = time.monotonic()

    def _fetch_rendered(self, url: str, *, extract_text: bool) -> dict[str, Any]:
        """Fetch a page through Firecrawl after target, canary, and landing checks.

        Validates the target before Firecrawl is contacted and the landed URL
        before any content is returned. Fails closed on every error path.
        """
        base, api_key = self._firecrawl_endpoint()
        parsed = validate_url_syntax(url)
        if not parsed.hostname:
            raise SafetyError("URL is missing a hostname")
        rep = self.check_host(parsed.hostname)
        if not rep.safe:
            raise SafetyError(rep.reason)

        self._verify_firecrawl_egress(base, api_key)
        scraped = self._firecrawl_scrape(base, api_key, url.strip())

        landed = validate_url_syntax(scraped["landed_url"])
        if not landed.hostname:
            raise SafetyError("Rendered URL is missing a hostname")
        landed_rep = self.check_host(landed.hostname)
        if not landed_rep.safe:
            raise SafetyError(
                f"Rendered page landed on a blocked host: {landed_rep.reason}"
            )

        raw = scraped["raw_html"].encode("utf-8")
        truncated = len(raw) > self.max_bytes
        if truncated:
            raw = raw[: self.max_bytes]
        text = raw.decode("utf-8", errors="replace")
        content_type = scraped["content_type"]
        if extract_text and content_type == "text/html":
            text = html_to_text(text)
        text, injection_warnings = sanitize_prompt_injections(text)
        return {
            "url": scraped["landed_url"],
            "status": scraped["status"],
            "content_type": content_type,
            "body": text,
            "truncated": truncated,
            "injection_warnings": injection_warnings,
            "rendered": True,
        }

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        extract_text: bool = True,
        render: bool = False,
    ) -> dict[str, Any]:
        """Perform a validated, read-only HTTP GET or HEAD fetch.

        Validates every redirect hop, enforces allowed content types, caps body
        size, strips HTML scripts/styles, and redacts prompt injections. With
        render=True, only GET is allowed and the page is fetched via Firecrawl.
        """
        verb = method.upper().strip()
        if verb not in ("GET", "HEAD"):
            raise SafetyError(
                f"Blocked HTTP method '{verb}': only GET and HEAD are permitted"
            )
        if render:
            if verb != "GET":
                raise SafetyError(
                    "Blocked HTTP method for render=true: only GET is permitted"
                )
            return self._fetch_rendered(url, extract_text=extract_text)

        current_url = url.strip()
        for _ in range(self.max_redirects + 1):
            parsed = validate_url_syntax(current_url)
            if not parsed.hostname:
                raise SafetyError("URL is missing a hostname")
            rep = self.check_host(parsed.hostname)
            if not rep.safe:
                raise SafetyError(rep.reason)

            req = urllib.request.Request(
                current_url,
                method=verb,
                headers={
                    "User-Agent": "penguintech-safe-fetch/1.0 (read-only)",
                    "Accept": "text/html, text/plain, text/markdown, application/json;q=0.9",
                },
            )
            try:
                resp = self._http_opener(req, self.timeout)
            except urllib.error.HTTPError as exc:
                if exc.code in (301, 302, 303, 307, 308):
                    location = exc.headers.get("Location")
                    if not location:
                        raise SafetyError(
                            f"Redirect {exc.code} missing Location header"
                        ) from exc
                    current_url = urllib.parse.urljoin(current_url, location)
                    continue
                raise SafetyError(
                    f"HTTP error {exc.code} fetching '{current_url}'"
                ) from exc

            status = getattr(resp, "status", 200)
            headers = getattr(resp, "headers", {})
            raw_ct = (
                (headers.get("Content-Type") or "text/plain")
                .split(";")[0]
                .strip()
                .lower()
            )
            if raw_ct not in ALLOWED_CONTENT_TYPES:
                raise SafetyError(f"Blocked Content-Type '{raw_ct}'")

            if verb == "HEAD":
                return {
                    "url": current_url,
                    "status": status,
                    "content_type": raw_ct,
                    "body": "",
                    "truncated": False,
                }

            raw = resp.read(self.max_bytes + 1)
            truncated = len(raw) > self.max_bytes
            if truncated:
                raw = raw[: self.max_bytes]
            text = raw.decode("utf-8", errors="replace")
            if extract_text and raw_ct == "text/html":
                text = html_to_text(text)
            text, injection_warnings = sanitize_prompt_injections(text)

            return {
                "url": current_url,
                "status": status,
                "content_type": raw_ct,
                "body": text,
                "truncated": truncated,
                "injection_warnings": injection_warnings,
            }

        raise SafetyError(f"Too many redirects (>{self.max_redirects})")

    def search(
        self,
        query: str,
        *,
        searxng_url: str | None = None,
        max_results: int = 8,
    ) -> dict[str, Any]:
        """Query local SearXNG (DuckDuckGo JSON API) and sanitize results.

        Restricts SearXNG hostnames to loopback or host.gshell.internal.
        """
        q = query.strip()
        if not q:
            raise SafetyError("Search query cannot be empty")
        base = resolve_searxng_url(searxng_url)
        parsed = validate_url_syntax(base)
        if parsed.hostname not in ALLOWED_SEARXNG_HOSTS:
            raise SafetyError(
                f"SearXNG URL must be loopback or host.gshell.internal, got '{parsed.hostname}'"
            )
        encoded = urllib.parse.urlencode(
            {"q": q, "format": "json", "engines": "duckduckgo"}
        )
        search_url = f"{base}/search?{encoded}"
        req = urllib.request.Request(
            search_url,
            method="GET",
            headers={
                "User-Agent": "penguintech-safe-fetch/1.0 (read-only)",
                "Accept": "application/json",
            },
        )
        try:
            resp = self._http_opener(req, self.timeout)
            payload = json.loads(
                resp.read(self.max_bytes).decode("utf-8", errors="replace")
            )
        except Exception as exc:
            raise SafetyError(
                f"SearXNG search failed at '{base}' (start local SearXNG with 'scripts/setup-gshell.sh' or 'make setup'): {exc}"
            ) from exc

        results = []
        for item in (payload.get("results") or [])[: max(1, min(max_results, 20))]:
            title, w1 = sanitize_prompt_injections(str(item.get("title", "")))
            snippet, w2 = sanitize_prompt_injections(str(item.get("content", "")))
            results.append(
                {
                    "title": title,
                    "url": str(item.get("url", "")),
                    "snippet": snippet,
                    "engine": str(item.get("engine", "")),
                    "injection_warnings": sorted(set(w1 + w2)),
                }
            )
        return {"query": q, "count": len(results), "results": results}

    def run_sandboxed(
        self, command: list[str], *, policy_path: str | None = None
    ) -> dict[str, Any]:
        """Run a command inside gshell (preferred) or openshell fallback.

        Never invokes a host shell and fails loudly when no runner is present.
        """
        disable_run = (
            get_env_pref(
                "GSHELL_SAFE_FETCH_DISABLE_RUN",
                "SAFE_FETCH_DISABLE_RUN",
                default="0",
            )
            .strip()
            .lower()
            in ("1", "true")
        )
        if disable_run:
            raise SafetyError(
                "safe_exec 'run' op is disabled for sandboxed MCP sessions"
            )
        if not isinstance(command, list) or not command:
            raise SafetyError("command must be a non-empty list of strings")
        if any(not isinstance(arg, str) or not arg for arg in command):
            raise SafetyError("all command elements must be non-empty strings")

        resolved_policy = policy_path or get_env_pref(
            "GSHELL_POLICY_PATH", "OPENSHELL_POLICY_PATH"
        )
        gshell_bin = get_env_pref("GSHELL_BIN") or shutil.which("gshell") or ""
        if gshell_bin:
            argv = [gshell_bin, "run"]
            if resolved_policy:
                argv.extend(["--policy", resolved_policy])
            argv.extend(["--", *command])
            runner = "gshell"
        else:
            openshell_bin = (
                get_env_pref("OPENSHELL_BIN") or shutil.which("openshell") or ""
            )
            if not openshell_bin:
                raise SafetyError(
                    "Neither 'gshell' nor 'openshell' binary found for safe_exec 'run'"
                )
            argv = [openshell_bin, "sandbox", "create", "--no-keep"]
            if resolved_policy:
                argv.extend(["--policy", resolved_policy])
            argv.extend(["--", *command])
            runner = "openshell"

        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except OSError as exc:
            raise SafetyError(f"Failed to launch sandbox runner '{runner}': {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise SafetyError(
                f"Sandboxed command timed out after {self.timeout}s"
            ) from exc

        stdout, out_warn = sanitize_prompt_injections(proc.stdout[: self.max_bytes])
        stderr, err_warn = sanitize_prompt_injections(proc.stderr[: self.max_bytes])
        return {
            "runner": runner,
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "injection_warnings": sorted(set(out_warn + err_warn)),
        }

    def exec_batch(self, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Execute a batch of search, check, fetch, or run ops in one call.

        Isolates per-step SafetyError failures while capping batch size at 10.
        """
        if not isinstance(calls, list) or not calls:
            raise SafetyError("calls must be a non-empty list")
        if len(calls) > 10:
            raise SafetyError("Batch limit exceeded (max 10 ops per safe_exec call)")
        outputs: list[dict[str, Any]] = []
        for idx, step in enumerate(calls):
            op = str(step.get("op", "")).lower().strip()
            try:
                if op == "check":
                    parsed = validate_url_syntax(str(step["url"]))
                    if not parsed.hostname:
                        raise SafetyError("URL is missing a hostname")
                    rep = self.check_host(parsed.hostname)
                    outputs.append(
                        {
                            "index": idx,
                            "op": op,
                            "ok": True,
                            "data": {
                                "safe": rep.safe,
                                "reason": rep.reason,
                                "resolved_ips": rep.resolved_ips,
                            },
                        }
                    )
                elif op == "fetch":
                    data = self.fetch(
                        str(step["url"]),
                        method=str(step.get("method", "GET")),
                        extract_text=bool(step.get("extract_text", True)),
                        render=require_bool(step.get("render", False), "render"),
                    )
                    outputs.append({"index": idx, "op": op, "ok": True, "data": data})
                elif op == "search":
                    data = self.search(
                        str(step["query"]),
                        max_results=int(step.get("max_results", 8)),
                    )
                    fetch_top = int(step.get("fetch_top_n", 0))
                    if fetch_top > 0:
                        fetched = []
                        for item in data["results"][: min(fetch_top, 5)]:
                            try:
                                fetched.append(
                                    self.fetch(item["url"], extract_text=True)
                                )
                            except SafetyError as exc:
                                fetched.append(
                                    {"url": item["url"], "blocked": str(exc)}
                                )
                        data["fetched"] = fetched
                    outputs.append({"index": idx, "op": op, "ok": True, "data": data})
                elif op == "run":
                    data = self.run_sandboxed(
                        step["command"],
                        policy_path=step.get("policy"),
                    )
                    outputs.append({"index": idx, "op": op, "ok": True, "data": data})
                else:
                    raise SafetyError(f"Unknown batch op '{op}'")
            except (SafetyError, KeyError, TypeError, ValueError) as exc:
                outputs.append({"index": idx, "op": op, "ok": False, "error": str(exc)})
        return outputs


def _build_default_fetcher() -> SafeFetcher:
    """Build a SafeFetcher configured from GSHELL_* or OPENSHELL_* env vars.

    Prefers GSHELL_* overrides and defaults reputation protections to enabled.
    """
    deny_env = get_env_pref(
        "GSHELL_SAFE_FETCH_DENY_DOMAINS",
        "SAFE_FETCH_DENY_DOMAINS",
        "OPENSHELL_SAFE_FETCH_DENY_DOMAINS",
    )
    deny_set = {d.strip() for d in deny_env.split(",") if d.strip()}
    skip_rep = (
        get_env_pref(
            "GSHELL_SAFE_FETCH_SKIP_REPUTATION",
            "SAFE_FETCH_SKIP_REPUTATION",
            "OPENSHELL_SAFE_FETCH_SKIP_REPUTATION",
            default="0",
        )
        == "1"
    )
    enable_urlhaus = (
        get_env_pref(
            "GSHELL_SAFE_FETCH_URLHAUS",
            "SAFE_FETCH_URLHAUS",
            "OPENSHELL_SAFE_FETCH_URLHAUS",
            default="1",
        )
        == "1"
        and not skip_rep
    )
    enable_cf = (
        get_env_pref(
            "GSHELL_SAFE_FETCH_CLOUDFLARE_DNS",
            "SAFE_FETCH_CLOUDFLARE_DNS",
            "OPENSHELL_SAFE_FETCH_CLOUDFLARE_DNS",
            default="1",
        )
        == "1"
        and not skip_rep
    )
    firecrawl_url = get_env_pref(
        "GSHELL_SAFE_FETCH_FIRECRAWL_URL", "SAFE_FETCH_FIRECRAWL_URL"
    )
    firecrawl_key = get_env_pref(
        "GSHELL_SAFE_FETCH_FIRECRAWL_API_KEY", "SAFE_FETCH_FIRECRAWL_API_KEY"
    )
    return SafeFetcher(
        deny_domains=deny_set,
        enable_dnsbl=not skip_rep,
        enable_urlhaus=enable_urlhaus,
        enable_cloudflare_malware=enable_cf,
        firecrawl_url=firecrawl_url or None,
        firecrawl_api_key=firecrawl_key or None,
    )


def _skill_instructions(fetcher: SafeFetcher, docker: Any | None = None) -> str:
    """Return the agent guide, mentioning render only when Firecrawl is opted in.

    The container-tools sentence is appended only when the opt-in docker tools are enabled.
    """
    text = SKILL_INSTRUCTIONS
    if fetcher.firecrawl_url:
        text = SKILL_INSTRUCTIONS + RENDER_INSTRUCTIONS
    if docker is not None:
        text = text + "\n" + docker.instruction
    return text


def _load_docker_tools() -> Any | None:
    """Load the opt-in safe_docker tool set, but only when the user's config file exists.

    The module is loaded by explicit path from this directory. Any load failure disables
    the feature with one stderr line rather than serving partial tools.
    """
    home = pwd.getpwuid(os.getuid()).pw_dir
    if not os.path.lexists(os.path.join(home, ".config", "gshell", "safe-docker.json")):
        return None
    try:
        spec = importlib.util.spec_from_file_location(
            "safe_docker", str(Path(__file__).with_name("safe_docker.py"))
        )
        if spec is None or spec.loader is None:
            raise ImportError("safe_docker.py not found next to safe_fetch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cfg = module.load_enabled_config()
    except Exception as exc:  # noqa: BLE001 - fail closed: the feature stays off
        sys.stderr.write(f"safe-docker disabled: {exc}\n")
        return None
    if cfg is None:
        return None
    return module.SafeDockerTools(cfg, sanitizer=sanitize_prompt_injections)


def _render_schema(fetcher: SafeFetcher) -> dict[str, Any]:
    """Return the render input property, or nothing unless Firecrawl is opted in."""
    if not fetcher.firecrawl_url:
        return {}
    return {
        "render": {
            "type": "boolean",
            "default": False,
            "description": "Set true only for JavaScript-heavy pages; renders through Firecrawl.",
        }
    }


def handle_mcp_request(
    req: dict[str, Any], fetcher: SafeFetcher, docker: Any | None = None
) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 MCP request and return a response dict.

    Returns None for notification messages that require no response.
    """
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                "serverInfo": {"name": "penguintech-safe-fetch", "version": "2.0.0"},
                "instructions": _skill_instructions(fetcher, docker),
            },
        }

    if method == "resources/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resources": [
                    {
                        "uri": SKILL_URI,
                        "name": "safe-web-fetch",
                        "description": "Usage guide, safety barriers, and limitations for penguintech-safe-fetch MCP.",
                        "mimeType": "text/markdown",
                    }
                ]
            },
        }

    if method == "resources/read":
        uri = str(params.get("uri", ""))
        if uri == SKILL_URI:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": SKILL_URI,
                            "mimeType": "text/markdown",
                            "text": _skill_instructions(fetcher, docker),
                        }
                    ]
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
        }

    if method == "prompts/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "prompts": [
                    {
                        "name": "safe-web-fetch",
                        "description": "Instructions for using safe_exec, safe_search, and safe_fetch safely.",
                    }
                ]
            },
        }

    if method == "prompts/get":
        if params.get("name") == "safe-web-fetch":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "description": "Safe Read-Only Web Fetch guide",
                    "messages": [
                        {
                            "role": "user",
                            "content": {"type": "text", "text": _skill_instructions(fetcher, docker)},
                        }
                    ],
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32602,
                "message": f"Unknown prompt: {params.get('name')}",
            },
        }

    if method == "tools/list":
        extra_tools: list[dict[str, Any]] = (
            docker.tool_definitions() if docker is not None else []
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "safe_fetch",
                        "description": "Read-only, SSRF-protected, reputation-checked HTTP GET/HEAD fetch.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "url": {
                                    "type": "string",
                                    "description": "http(s) URL to fetch",
                                },
                                "method": {
                                    "type": "string",
                                    "enum": ["GET", "HEAD"],
                                    "default": "GET",
                                },
                                "extract_text": {"type": "boolean", "default": True},
                                **_render_schema(fetcher),
                            },
                            "required": ["url"],
                        },
                    },
                    {
                        "name": "check_url_safety",
                        "description": "Check whether a URL passes SSRF, DNSBL, and threat-intel reputation checks without fetching.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"url": {"type": "string"}},
                            "required": ["url"],
                        },
                    },
                    {
                        "name": "safe_search",
                        "description": "Privacy-preserving web search via local SearXNG (DuckDuckGo) with prompt-injection sanitization.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": {
                                    "type": "string",
                                    "description": "Search query",
                                },
                                "max_results": {"type": "integer", "default": 8},
                            },
                            "required": ["query"],
                        },
                    },
                    {
                        "name": "safe_exec",
                        "description": "Programmatic batch tool: run up to 10 search/check/fetch/run ops in one MCP round-trip.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "calls": {
                                    "type": "array",
                                    "items": {"type": "object"},
                                    "description": "List of ops: {op: 'search'|'fetch'|'check'|'run', ...}",
                                }
                            },
                            "required": ["calls"],
                        },
                    },
                ]
                + extra_tools
            },
        }

    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            if docker is not None and docker.handles(name):
                data: dict[str, Any] = docker.call(name, args)
            elif name == "safe_fetch":
                data = fetcher.fetch(
                    str(args["url"]),
                    method=str(args.get("method", "GET")),
                    extract_text=bool(args.get("extract_text", True)),
                    render=require_bool(args.get("render", False), "render"),
                )
            elif name == "check_url_safety":
                parsed = validate_url_syntax(str(args["url"]))
                if not parsed.hostname:
                    raise SafetyError("URL is missing a hostname")
                rep = fetcher.check_host(parsed.hostname)
                data = {
                    "safe": rep.safe,
                    "reason": rep.reason,
                    "resolved_ips": rep.resolved_ips,
                }
            elif name == "safe_search":
                data = fetcher.search(
                    str(args["query"]),
                    max_results=int(args.get("max_results", 8)),
                )
            elif name == "safe_exec":
                data = {"results": fetcher.exec_batch(list(args["calls"]))}
            else:
                raise SafetyError(f"Unknown tool '{name}'")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data)}],
                    "isError": False,
                },
            }
        except (SafetyError, KeyError, TypeError, ValueError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"BLOCKED: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def parse_loopback_addr(addr: str) -> tuple[str, int]:
    """Parse and validate a loopback TCP address (`host:port` or `[::1]:port`).

    Allows only `127.0.0.1`, `localhost`, and `::1` with a valid port (1..65535).
    """
    trimmed = addr.strip()
    if not trimmed:
        raise SafetyError("Loopback MCP bridge address must not be empty")
    if trimmed.startswith("["):
        if "]" not in trimmed:
            raise SafetyError(f"Invalid bracketed loopback address: '{trimmed}'")
        host, tail = trimmed[1:].split("]", 1)
        if not tail.startswith(":"):
            raise SafetyError(f"Loopback address missing port: '{trimmed}'")
        port_str = tail[1:]
    else:
        if ":" not in trimmed:
            raise SafetyError(f"Loopback address missing port: '{trimmed}'")
        host, port_str = trimmed.rsplit(":", 1)
        if ":" in host:
            raise SafetyError(f"Unbracketed IPv6 loopback address: '{trimmed}'")
    norm_host = host.strip().lower()
    if norm_host not in ("127.0.0.1", "localhost", "::1"):
        raise SafetyError(
            f"Refusing non-loopback MCP bridge address '{trimmed}'"
        )
    try:
        port = int(port_str)
    except ValueError as exc:
        raise SafetyError(f"Invalid port in loopback address '{trimmed}'") from exc
    if port <= 0 or port > 65535:
        raise SafetyError(f"Port out of range in loopback address '{trimmed}'")
    return norm_host, port


def proxy_stdio_to_tcp(addr: str) -> int:
    """Forward raw stdio JSON-RPC bytes to an in-guest loopback MCP bridge socket.

    Uses unbuffered `os.read`/`os.write` so single-line JSON-RPC frames flush
    immediately without stdio buffering deadlocks.
    """
    try:
        host, port = parse_loopback_addr(addr)
        sock = socket.create_connection((host, port), timeout=5.0)
        sock.settimeout(None)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except (SafetyError, OSError) as exc:
        sys.stderr.write(f"gshell-safe-fetch-mcp: {exc}\n")
        return 1

    stdin_fd = sys.stdin.fileno()
    stdout_fd = sys.stdout.fileno()

    def _stdin_to_sock() -> None:
        try:
            while True:
                chunk = os.read(stdin_fd, 8192)
                if not chunk:
                    break
                sock.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    reader_thread = threading.Thread(target=_stdin_to_sock, daemon=True)
    reader_thread.start()

    try:
        while True:
            data = sock.recv(8192)
            if not data:
                break
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(stdout_fd, view[written:])
                if n <= 0:
                    return 1
                written += n
    except OSError:
        return 1
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return 0


def main() -> None:
    """Run the stdio JSON-RPC 2.0 MCP server loop until EOF.

    Forwards over `GSHELL_MCP_LOCAL_ADDR` when running inside a `gshell` sandbox,
    and otherwise reads one JSON-RPC request per line and serves locally.
    """
    local_addr = os.environ.get("GSHELL_MCP_LOCAL_ADDR", "").strip()
    if local_addr:
        sys.exit(proxy_stdio_to_tcp(local_addr))

    fetcher = _build_default_fetcher()
    docker = _load_docker_tools()
    try:
        _serve_lines(fetcher, docker)
    finally:
        if docker is not None:
            docker.close()


def _serve_lines(fetcher: SafeFetcher, docker: Any | None) -> None:
    """Answer one JSON-RPC request per stdin line until EOF."""
    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            req = json.loads(stripped)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_mcp_request(req, fetcher, docker)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
