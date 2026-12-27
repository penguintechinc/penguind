//! `http_request`: a credential-attaching HTTP executor.
//!
//! The guest never sees a secret or a URL. It names a *credential ref* that
//! the host declared for its module; the host resolves the base URL (from the
//! module's config) and the bearer secret (from the secret store), builds the
//! URL itself from a validated relative path, checks every resolved address
//! against the egress [`NetworkPolicy`], pins the connection to the checked
//! address, refuses redirects, and returns only the status, an allowlisted
//! set of response headers and a size-capped body. The secret is never
//! logged, and a response that echoes it is withheld.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use penguin_sdk::{LicenseChecker, SecretStore};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Client, Method, redirect};
use serde_json::{Map, Value, json};
use url::{Host, Url};

use crate::distribution::{NetworkPolicy, Resolver};
use crate::executors::{Refusal, ToolExecutor, refuse};

/// PostHog flag gating the executor; unseen = OFF.
pub const HTTP_REQUEST_FLAG: &str = "penguind.wasm-http-request";
/// Largest raw response body accepted (half the guest output buffer, leaving
/// room for JSON escaping; the serialized result is re-checked).
pub const MAX_RESPONSE_BODY_BYTES: usize = penguin_wasm_guest::codes::MAX_OUTPUT_BYTES / 2;
/// Per-request network deadline (inside the registry's own call deadline).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Response headers a guest may see; everything else is dropped.
const RESPONSE_HEADERS: [&str; 6] = [
    "content-type",
    "content-length",
    "etag",
    "last-modified",
    "cache-control",
    "retry-after",
];

/// One declared credential: where the base URL lives in the module config and
/// which secret-store key holds the bearer token (scheme is always bearer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSpec {
    /// Dot-path into the module's YAML config holding the base URL.
    pub base_url_config_key: String,
    /// Secret-store key holding the bearer token.
    pub secret_key: String,
}

/// Host-side wiring for one module's `http_request` executor.
pub struct HttpRequestSetup {
    /// Credential refs the module's manifest declares (deny-all when empty).
    pub credentials: HashMap<String, CredentialSpec>,
    /// The module's raw YAML config (source of base URLs).
    pub config_yaml: Vec<u8>,
    /// The module's namespaced secret store.
    pub secrets: Arc<dyn SecretStore>,
    /// Flag source for [`HTTP_REQUEST_FLAG`].
    pub license: Arc<dyn LicenseChecker>,
    /// Egress policy every resolved address must pass.
    pub policy: NetworkPolicy,
    /// Dev/test only: permit a plain-`http` base URL on a loopback host
    /// (the policy must also opt in to loopback). Production wiring leaves
    /// this `false`, so only `https` base URLs work.
    pub allow_insecure_loopback: bool,
}

impl HttpRequestSetup {
    /// Wires `credentials` with an egress policy that allows exactly the
    /// hosts of their declared base URLs (global addresses only; no loopback,
    /// private or metadata space). An unreadable base URL contributes no host,
    /// so that credential is denied at call time rather than widened.
    pub fn with_declared_egress(
        credentials: HashMap<String, CredentialSpec>,
        config_yaml: &[u8],
        secrets: Arc<dyn SecretStore>,
        license: Arc<dyn LicenseChecker>,
    ) -> Self {
        let doc: Value = serde_norway::from_slice(config_yaml).unwrap_or_default();
        let hosts: Vec<String> = credentials
            .values()
            .filter_map(|spec| {
                let mut node = &doc;
                for part in spec.base_url_config_key.split('.') {
                    node = node.get(part)?;
                }
                let url = Url::parse(node.as_str()?).ok()?;
                url.host_str().map(str::to_string)
            })
            .collect();
        let policy = NetworkPolicy::new(hosts, Vec::new()).unwrap_or_default();
        Self {
            credentials,
            config_yaml: config_yaml.to_vec(),
            secrets,
            license,
            policy,
            allow_insecure_loopback: false,
        }
    }
}

/// Executes credential-attaching requests; see the module docs.
pub struct HttpRequestExecutor {
    credentials: HashMap<String, CredentialSpec>,
    config: Value,
    secrets: Arc<dyn SecretStore>,
    license: Arc<dyn LicenseChecker>,
    policy: NetworkPolicy,
    resolver: Arc<dyn Resolver>,
    client: Client,
    allow_insecure_loopback: bool,
}

impl HttpRequestExecutor {
    /// Builds the executor; a malformed declaration or config is an error
    /// here (startup), never a silent no-op later.
    pub fn new(setup: HttpRequestSetup) -> Result<Self, String> {
        for (name, spec) in &setup.credentials {
            if name.is_empty() || spec.base_url_config_key.is_empty() || spec.secret_key.is_empty()
            {
                return Err(format!("credential {name:?} has an empty field"));
            }
        }
        let config: Value = if setup.config_yaml.is_empty() {
            json!({})
        } else {
            serde_norway::from_slice(&setup.config_yaml).map_err(|e| e.to_string())?
        };
        crate::tls::ensure_crypto_provider();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::distribution::SystemResolver);
        let client = build_client(&setup.policy, &resolver)?;
        Ok(Self {
            credentials: setup.credentials,
            config,
            secrets: setup.secrets,
            license: setup.license,
            policy: setup.policy,
            resolver,
            client,
            allow_insecure_loopback: setup.allow_insecure_loopback,
        })
    }

    /// Replaces the DNS resolver (tests: rebinding defence); errors if the client rebuild fails.
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Result<Self, String> {
        self.client = build_client(&self.policy, &resolver)?;
        self.resolver = resolver;
        Ok(self)
    }

    /// Reads the declared base URL out of the module config and validates it.
    fn base_url(&self, key: &str) -> Result<Url, String> {
        let mut node = &self.config;
        for part in key.split('.').filter(|p| !p.is_empty()) {
            node = node
                .get(part)
                .ok_or_else(|| format!("base URL config key not found: {key}"))?;
        }
        let raw = node
            .as_str()
            .ok_or("base URL config value is not a string")?;
        let url = Url::parse(raw).map_err(|e| format!("bad base URL: {e}"))?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("base URL must not carry userinfo, query or fragment".into());
        }
        let loopback = self.allow_insecure_loopback
            && (matches!(url.host(), Some(Host::Domain("localhost")))
                || matches!(url.host(), Some(Host::Ipv4(a)) if a.is_loopback())
                || matches!(url.host(), Some(Host::Ipv6(a)) if a.is_loopback()));
        match url.scheme() {
            "https" => {}
            "http" if loopback => {}
            other => return Err(format!("base URL scheme {other} is not allowed")),
        }
        if url.host().is_none() {
            return Err("base URL has no host".into());
        }
        Ok(url)
    }
}

/// Resolver wired into the shared client: every address a connection could
/// use must pass the egress policy, so the connection is pinned to checked
/// addresses even though the client is reused across calls.
struct CheckedResolver {
    inner: Arc<dyn Resolver>,
    policy: NetworkPolicy,
}

impl reqwest::dns::Resolve for CheckedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let inner = self.inner.clone();
        let policy = self.policy.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = inner.resolve(&host).await?;
            if addrs.is_empty() || addrs.iter().any(|ip| !policy.is_allowed(&host, Some(*ip))) {
                return Err("egress denied".into());
            }
            let socks: Vec<SocketAddr> =
                addrs.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            Ok(Box::new(socks.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Builds the module's one reusable client: no redirects, no proxy, bounded
/// time, policy-checked DNS.
fn build_client(policy: &NetworkPolicy, resolver: &Arc<dyn Resolver>) -> Result<Client, String> {
    Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(CheckedResolver {
            inner: resolver.clone(),
            policy: policy.clone(),
        }))
        .build()
        .map_err(|e| format!("client setup failed: {e}"))
}

/// Shortest secret fragment treated as a reflection of the credential.
const MIN_FRAGMENT: usize = 8;

/// Every form in which an upstream might reflect the secret: exact, base64
/// (std and url-safe, padded and unpadded), percent-encoded, JSON-escaped,
/// plus any substring of at least [`MIN_FRAGMENT`] characters.
struct EchoForms {
    forms: Vec<String>,
    fragments: Vec<String>,
}

/// Base64-encodes `data` with the given alphabet; `pad` adds `=` padding.
fn b64(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        let chars = chunk.len() + 1;
        for i in 0..4 {
            if i < chars {
                out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

impl EchoForms {
    fn new(secret: &str) -> Self {
        const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut forms = vec![secret.to_string()];
        // The "Bearer <secret>" header value is reflected in these forms too.
        for base in [secret.to_string(), format!("Bearer {secret}")] {
            for alphabet in [STD, URL] {
                for pad in [true, false] {
                    forms.push(b64(base.as_bytes(), alphabet, pad));
                }
            }
        }
        forms.push(secret.bytes().map(|b| format!("%{b:02X}")).collect());
        forms.push(secret.bytes().map(|b| format!("%{b:02x}")).collect());
        forms.push(
            secret
                .chars()
                .map(|c| format!("\\u{:04x}", c as u32))
                .collect(),
        );
        forms.push(
            secret
                .chars()
                .map(|c| format!("\\u{:04X}", c as u32))
                .collect(),
        );
        if let Ok(json) = serde_json::to_string(secret) {
            forms.push(json.trim_matches('"').to_string());
        }
        let chars: Vec<char> = secret.chars().collect();
        let fragments = if chars.len() >= MIN_FRAGMENT {
            (0..=chars.len() - MIN_FRAGMENT)
                .map(|i| chars[i..i + MIN_FRAGMENT].iter().collect())
                .collect()
        } else {
            Vec::new()
        };
        Self { forms, fragments }
    }

    /// Whether `text` contains the secret in any guarded form.
    fn reflects(&self, text: &str) -> bool {
        self.forms.iter().any(|f| text.contains(f.as_str()))
            || self.fragments.iter().any(|f| text.contains(f.as_str()))
    }
}

/// Validates a guest path against a character allowlist: relative,
/// `/`-prefixed, segments of unreserved/sub-delim characters, and single-level
/// `%XX` escapes of bytes that are neither delimiters nor dots. `%25`
/// (double-encoding) is rejected, and no decoded segment may be `.` or `..`.
fn validate_path(path: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("invalid path: {why}"));
    if !path.starts_with('/') {
        return bad("must start with /");
    }
    if path.contains("//") {
        return bad("empty segment (//)");
    }
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b'='
            | b':'
            | b'/' => {
                decoded.push(b);
                i += 1;
            }
            b'%' => {
                let hex = path
                    .get(i + 1..i + 3)
                    .ok_or("invalid path: truncated escape")?;
                let v = u8::from_str_radix(hex, 16)
                    .map_err(|_| "invalid path: bad percent escape".to_string())?;
                if v == b'%' {
                    return bad("double-encoded escape (%25)");
                }
                if v < 0x20 || v == 0x7f || matches!(v, b'/' | b'\\' | b'?' | b'#' | b'@' | b'.') {
                    return bad("encoded dot, slash or delimiter");
                }
                decoded.push(v);
                i += 3;
            }
            _ => return bad("forbidden character"),
        }
    }
    if decoded
        .split(|b| *b == b'/')
        .any(|seg| seg == b".." || seg == b".")
    {
        return bad("dot segment");
    }
    Ok(())
}

/// Joins the validated path onto the base and proves the origin is unchanged.
fn build_url(base: &Url, path: &str, query: Option<&Map<String, Value>>) -> Result<Url, String> {
    validate_path(path)?;
    let mut url = base.clone();
    let prefix = base.path().trim_end_matches('/');
    url.set_path(&format!("{prefix}{path}"));
    if let Some(q) = query {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in q {
            let text = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => return Err(format!("query value for {k:?} must be a scalar")),
            };
            pairs.append_pair(k, &text);
        }
    }
    if url.scheme() != base.scheme()
        || url.host() != base.host()
        || url.port_or_known_default() != base.port_or_known_default()
        || !url.username().is_empty()
    {
        return Err("invalid path: escapes the declared base URL".into());
    }
    Ok(url)
}

#[async_trait]
impl ToolExecutor for HttpRequestExecutor {
    fn id(&self) -> &str {
        "http_request"
    }

    async fn execute(&self, args: Value) -> Result<Value, String> {
        if !self.license.feature_enabled(HTTP_REQUEST_FLAG) {
            tracing::warn!(flag = HTTP_REQUEST_FLAG, "http_request refused: flag off");
            return Err(refuse(
                Refusal::Disabled,
                &format!("http_request disabled by flag {HTTP_REQUEST_FLAG}"),
            ));
        }
        // 1. Declared ref only; no secret lookup or config read before this.
        let cref = args["credential_ref"].as_str().unwrap_or("");
        let Some(spec) = self.credentials.get(cref) else {
            tracing::warn!(
                credential_ref = cref,
                "http_request: undeclared credential ref"
            );
            return Err(refuse(
                Refusal::Forbidden,
                &format!("credential ref {cref:?} is not declared by this module"),
            ));
        };
        // 2. Build and validate the URL before any network or secret access.
        let base = self.base_url(&spec.base_url_config_key)?;
        let method = match args["method"].as_str().unwrap_or("") {
            "GET" => Method::GET,
            "POST" => Method::POST,
            "PUT" => Method::PUT,
            "PATCH" => Method::PATCH,
            "DELETE" => Method::DELETE,
            other => return Err(format!("unsupported method {other:?}")),
        };
        let url = build_url(
            &base,
            args["path"].as_str().unwrap_or(""),
            args.get("query").and_then(Value::as_object),
        )?;
        let body = args.get("body").filter(|b| !b.is_null());
        if body.is_some() && matches!(method, Method::GET | Method::DELETE) {
            return Err(format!("{method} requests cannot carry a body"));
        }

        // 3. Egress: every resolved address must pass; connect only to a checked one.
        let name = base.host_str().unwrap_or_default().to_string();
        let addrs: Vec<IpAddr> = match base.host() {
            Some(Host::Ipv4(a)) => vec![IpAddr::V4(a)],
            Some(Host::Ipv6(a)) => vec![IpAddr::V6(a)],
            _ => self
                .resolver
                .resolve(&name)
                .await
                .map_err(|e| format!("resolve failed: {e}"))?,
        };
        if addrs.is_empty() {
            return Err(format!("no addresses for {name}"));
        }
        if let Some(bad) = addrs
            .iter()
            .find(|ip| !self.policy.is_allowed(&name, Some(**ip)))
        {
            tracing::warn!(host = %name, addr = %bad, "http_request: egress denied");
            return Err(refuse(
                Refusal::Forbidden,
                "egress denied for the declared host",
            ));
        }

        // 4. Only now touch the secret store.
        let secret = self
            .secrets
            .get(&spec.secret_key)
            .await
            .map_err(|_| "credential secret unavailable".to_string())?;
        let secret = String::from_utf8(secret)
            .map_err(|_| "credential secret is not UTF-8".to_string())?
            .trim()
            .to_string();
        if secret.is_empty() {
            return Err("credential secret is empty".into());
        }
        let mut auth = HeaderValue::from_str(&format!("Bearer {secret}"))
            .map_err(|_| "credential secret is not a valid header value".to_string())?;
        auth.set_sensitive(true);

        let mut req = self.client.request(method, url).header(AUTHORIZATION, auth);
        if let Some(body) = body {
            req = req.json(body);
        }
        let mut resp = req.send().await.map_err(|e| {
            // The error text carries the URL (no secret) but never headers.
            format!("request failed: {}", e.without_url())
        })?;

        let status = resp.status().as_u16();
        let mut headers = Map::new();
        for allowed in RESPONSE_HEADERS {
            if let Some(v) = resp.headers().get(allowed).and_then(|v| v.to_str().ok()) {
                headers.insert(allowed.to_string(), Value::String(v.to_string()));
            }
        }
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BODY_BYTES as u64)
        {
            return Err("response too large".into());
        }
        let mut raw: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("response read failed: {}", e.without_url()))?
        {
            if raw.len() + chunk.len() > MAX_RESPONSE_BODY_BYTES {
                return Err("response too large".into());
            }
            raw.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(raw).map_err(|_| "response body is not UTF-8".to_string())?;
        // An upstream that reflects the credential must not hand it to a guest.
        let leaks = EchoForms::new(&secret);
        if leaks.reflects(&text)
            || headers
                .values()
                .any(|v| v.as_str().is_some_and(|h| leaks.reflects(h)))
        {
            tracing::warn!("http_request: response echoed the credential; withheld");
            return Err("upstream response echoed the credential; withheld".into());
        }
        let out = json!({
            "status": status,
            "headers_allowlisted": headers,
            "body": text,
        });
        if serde_json::to_vec(&out).map_or(true, |b| {
            b.len() > penguin_wasm_guest::codes::MAX_OUTPUT_BYTES
        }) {
            return Err("response too large".into());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_forms_catch_encoded_and_partial_reflections() {
        let secret = "wdl_c_SuperSecret+/=token9";
        let f = EchoForms::new(secret);
        let std_pad = b64(
            secret.as_bytes(),
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            true,
        );
        let std_nopad = std_pad.trim_end_matches('=').to_string();
        let url_nopad = std_nopad.replace('+', "-").replace('/', "_");
        let url_pad = format!("{url_nopad}{}", &std_pad[std_nopad.len()..]);
        let pct: String = secret.bytes().map(|b| format!("%{b:02X}")).collect();
        let pct_lower = pct.to_ascii_lowercase();
        let json_u: String = secret
            .chars()
            .map(|c| format!("\\u{:04x}", c as u32))
            .collect();
        for (name, body) in [
            ("exact", format!("x {secret} y")),
            ("b64 std padded", format!("t={std_pad}")),
            ("b64 std unpadded", format!("t={std_nopad}")),
            ("b64 url unpadded", format!("t={url_nopad}")),
            ("b64 url padded", format!("t={url_pad}")),
            ("percent upper", format!("q={pct}")),
            ("percent lower", format!("q={pct_lower}")),
            ("json \\u", format!("\"{json_u}\"")),
            (
                "json escaped",
                serde_json::to_string(&json!({"k": secret})).expect("json"),
            ),
            ("fragment", "prefix SuperSec suffix".to_string()),
        ] {
            assert!(f.reflects(&body), "{name}");
        }
        // Benign text and short fragments are not flagged.
        assert!(!f.reflects("hello world, status ok"));
        assert!(!f.reflects("Super"));
        // Short secrets only match exactly.
        assert!(EchoForms::new("abc").reflects("zabcz") && !EchoForms::new("abc").reflects("ab"));
        // Bearer-prefixed base64 (header reflected through a proxy) is caught.
        let bearer = b64(
            format!("Bearer {secret}").as_bytes(),
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            true,
        );
        assert!(f.reflects(&bearer));
    }

    #[test]
    fn path_allowlist_rejects_double_and_single_encoding_tricks() {
        for bad in [
            "/..;/x",
            "/a;b",
            "/%252e%252e/admin",
            "/%2e%2e/admin",
            "/a%2fb",
            "/a%2Fb",
            "/a\\b",
            "/a%5cb",
            "/%25",
            "/%",
            "/%zz",
            "/a%00",
            "/a%0d%0a",
            "/a%3fb",
            "/a%40b",
            "/a%2e",
            "/é",
        ] {
            assert!(validate_path(bad).is_err(), "{bad}");
        }
        for ok in [
            "/a%20b",
            "/x/y.z",
            "/v1/a-b_c~d",
            "/a:b",
            "/it's",
            "/%C3%A9",
        ] {
            assert!(validate_path(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn path_rules() {
        for ok in ["/a", "/communities/my", "/a/b-c_d.e/1", "/"] {
            assert!(validate_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "a",
            "",
            "//evil.example/x",
            "/a//b",
            "/../x",
            "/a/..",
            "/a/./b",
            "/a\\b",
            "http://evil/",
            "/x@evil",
            "/x?y=1",
            "/x#f",
            "/%2e%2e/x",
            "/a%2Fb",
            "/a b",
            "/a\nb",
            "/%5Cx",
        ] {
            assert!(validate_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn url_building_keeps_the_base_origin_and_prefix() {
        let base = Url::parse("https://hub.example/api/v1/").expect("url");
        let q = json!({"a": "x y", "n": 3, "b": true});
        let url = build_url(&base, "/communities/my", q.as_object()).expect("url");
        assert_eq!(url.host_str(), Some("hub.example"));
        assert_eq!(url.path(), "/api/v1/communities/my");
        assert!(url.query().is_some_and(|q| q.contains("a=x+y")));
        let bad = json!({"o": {"x": 1}});
        assert!(build_url(&base, "/x", bad.as_object()).is_err());
    }

    #[test]
    fn construction_rejects_empty_declarations() {
        struct S;
        #[async_trait]
        impl SecretStore for S {
            async fn get(&self, _: &str) -> Result<Vec<u8>, penguin_sdk::SecretError> {
                Err(penguin_sdk::SecretError::NotFound)
            }
            async fn set(&self, _: &str, _: &[u8]) -> Result<(), penguin_sdk::SecretError> {
                Ok(())
            }
            async fn delete(&self, _: &str) -> Result<(), penguin_sdk::SecretError> {
                Ok(())
            }
        }
        struct L;
        impl LicenseChecker for L {
            fn feature_enabled(&self, _: &str) -> bool {
                true
            }
            fn tier(&self) -> String {
                "free".into()
            }
        }
        let mk = |spec: CredentialSpec, yaml: &[u8]| {
            HttpRequestExecutor::new(HttpRequestSetup {
                credentials: [("r".to_string(), spec)].into(),
                config_yaml: yaml.to_vec(),
                secrets: Arc::new(S),
                license: Arc::new(L),
                policy: NetworkPolicy::default(),
                allow_insecure_loopback: false,
            })
        };
        let good = CredentialSpec {
            base_url_config_key: "u".into(),
            secret_key: "k".into(),
        };
        assert!(mk(good.clone(), b"u: https://x\n").is_ok());
        assert!(
            mk(
                CredentialSpec {
                    secret_key: String::new(),
                    ..good.clone()
                },
                b""
            )
            .is_err()
        );
        assert!(mk(good, b": : not yaml [").is_err());
    }
}
