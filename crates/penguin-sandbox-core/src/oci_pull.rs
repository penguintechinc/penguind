//! Daemonless OCI Distribution v2 registry client and rootfs layer extractor.
//!
//! Invokes `curl` and `tar` directly so the workspace needs no external TLS
//! dependencies while still enforcing cryptographic SHA-256 verification on
//! manifest indexes, platform manifests, and every downloaded layer blob.

use crate::crypto::{generate_capability_token, sha256_file, sha256_hex};
use crate::tools::{BaseImageSpec, normalize_guest_arch};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Response returned by an internal `curl` HTTP fetch.
struct HttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body_path: PathBuf,
}

/// Validates and extracts lowercase hex from a `sha256:<64-hex>` digest string.
fn parse_sha256_digest(digest: &str) -> Result<String, String> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("digest '{digest}' must start with 'sha256:'"))?;
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("digest '{digest}' does not contain 64 hex chars"));
    }
    Ok(hex.to_ascii_lowercase())
}

/// Resolves registry base URL and normalized repository path for OCI v2 calls.
fn resolve_registry_endpoint(spec: &BaseImageSpec) -> (String, String) {
    let reg = spec.registry.trim().trim_end_matches('/');
    if reg.starts_with("http://") || reg.starts_with("https://") {
        return (
            reg.to_string(),
            spec.repository.trim_start_matches('/').to_string(),
        );
    }
    if reg == "docker.io" || reg == "index.docker.io" {
        let repo = if spec.repository.contains('/') {
            spec.repository.trim_start_matches('/').to_string()
        } else {
            format!("library/{}", spec.repository.trim_start_matches('/'))
        };
        return ("https://registry-1.docker.io".to_string(), repo);
    }
    (
        format!("https://{reg}"),
        spec.repository.trim_start_matches('/').to_string(),
    )
}

/// Parses a `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` header.
fn parse_bearer_challenge(header_val: &str) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = header_val.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;

    for part in rest.split(',') {
        let kv = part.trim();
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"').to_string();
        match key.as_str() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }
    realm.map(|r| (r, service, scope))
}

/// Percent-encodes query parameter values for OCI token endpoint requests.
fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Executes an HTTP GET via `curl`, passing sensitive headers over stdin config.
fn curl_get_to_file(
    url: &str,
    accept: Option<&str>,
    bearer_token: Option<&str>,
    temp_dir: &Path,
    tag: &str,
) -> Result<HttpResponse, String> {
    let nonce = generate_capability_token().unwrap_or_else(|_| "0".to_string());
    let hdr_path = temp_dir.join(format!("{tag}-{nonce}.hdr"));
    let body_path = temp_dir.join(format!("{tag}-{nonce}.body"));

    let mut cfg = String::new();
    cfg.push_str(&format!("url = \"{}\"\n", url.replace('"', "\\\"")));
    cfg.push_str(&format!(
        "output = \"{}\"\n",
        body_path.to_string_lossy().replace('"', "\\\"")
    ));
    cfg.push_str(&format!(
        "dump-header = \"{}\"\n",
        hdr_path.to_string_lossy().replace('"', "\\\"")
    ));
    if let Some(a) = accept {
        cfg.push_str(&format!(
            "header = \"Accept: {}\"\n",
            a.replace('"', "\\\"")
        ));
    }
    if let Some(tok) = bearer_token {
        cfg.push_str(&format!(
            "header = \"Authorization: Bearer {}\"\n",
            tok.replace('"', "\\\"")
        ));
    }

    let mut child = Command::new("curl")
        .args(["-sSL", "-w", "%{http_code}", "-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn curl for {url}: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.as_bytes())
            .map_err(|e| format!("failed to write curl config: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for curl: {e}"))?;
    let stdout_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let status: u16 = stdout_str.parse().unwrap_or(0);

    let mut headers = BTreeMap::new();
    if let Ok(raw_hdrs) = fs::read_to_string(&hdr_path) {
        // Keep headers from the final HTTP response block if redirects occurred.
        for line in raw_hdrs.lines() {
            if line.starts_with("HTTP/") {
                headers.clear();
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
    }
    let _ = fs::remove_file(&hdr_path);

    if status == 0 {
        let _ = fs::remove_file(&body_path);
        let stderr_str = String::from_utf8_lossy(&output.stderr);
        return Err(format!("curl transport error fetching {url}: {stderr_str}"));
    }

    Ok(HttpResponse {
        status,
        headers,
        body_path,
    })
}

/// Requests an anonymous Bearer token from an OCI registry auth realm.
fn fetch_bearer_token(www_auth: &str, temp_dir: &Path) -> Result<String, String> {
    let (realm, service, scope) = parse_bearer_challenge(www_auth).ok_or_else(|| {
        format!("unsupported WWW-Authenticate challenge from registry: '{www_auth}'")
    })?;
    let mut query_parts = Vec::new();
    if let Some(s) = service {
        query_parts.push(format!("service={}", url_encode_component(&s)));
    }
    if let Some(sc) = scope {
        query_parts.push(format!("scope={}", url_encode_component(&sc)));
    }
    let token_url = if query_parts.is_empty() {
        realm
    } else if realm.contains('?') {
        format!("{realm}&{}", query_parts.join("&"))
    } else {
        format!("{realm}?{}", query_parts.join("&"))
    };

    let resp = curl_get_to_file(&token_url, Some("application/json"), None, temp_dir, "tok")?;
    let bytes =
        fs::read(&resp.body_path).map_err(|e| format!("failed to read token response: {e}"))?;
    let _ = fs::remove_file(&resp.body_path);
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "OCI token endpoint {token_url} returned HTTP {}",
            resp.status
        ));
    }
    let json: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid JSON from OCI token endpoint: {e}"))?;
    json.get("token")
        .or_else(|| json.get("access_token"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| "OCI token response missing 'token' or 'access_token'".to_string())
}

/// Performs an OCI GET handling `401 Unauthorized` anonymous Bearer challenges.
fn oci_get_bytes(
    url: &str,
    accept: Option<&str>,
    cached_token: &mut Option<String>,
    temp_dir: &Path,
    tag: &str,
) -> Result<Vec<u8>, String> {
    let mut resp = curl_get_to_file(url, accept, cached_token.as_deref(), temp_dir, tag)?;
    if resp.status == 401 {
        let _ = fs::remove_file(&resp.body_path);
        let www_auth = resp
            .headers
            .get("www-authenticate")
            .cloned()
            .ok_or_else(|| format!("registry returned 401 without WWW-Authenticate for {url}"))?;
        let token = fetch_bearer_token(&www_auth, temp_dir)?;
        *cached_token = Some(token.clone());
        resp = curl_get_to_file(url, accept, Some(&token), temp_dir, tag)?;
    }

    let bytes = fs::read(&resp.body_path)
        .map_err(|e| format!("failed to read response body for {url}: {e}"))?;
    let _ = fs::remove_file(&resp.body_path);

    if !(200..300).contains(&resp.status) {
        return Err(format!("OCI GET {url} failed with HTTP {}", resp.status));
    }
    Ok(bytes)
}

/// Downloads an OCI blob if missing or digest-mismatched and verifies SHA-256.
fn fetch_verified_blob(
    url: &str,
    expected_hex: &str,
    blob_path: &Path,
    cached_token: &mut Option<String>,
    temp_dir: &Path,
) -> Result<(), String> {
    if blob_path.is_file()
        && let Ok(actual) = sha256_file(blob_path)
    {
        if actual == expected_hex {
            return Ok(());
        }
        tracing::warn!(path = %blob_path.display(), "cached OCI blob digest mismatch; re-downloading");
    }

    let mut resp = curl_get_to_file(url, None, cached_token.as_deref(), temp_dir, "blob")?;
    if resp.status == 401 {
        let _ = fs::remove_file(&resp.body_path);
        let www_auth = resp
            .headers
            .get("www-authenticate")
            .cloned()
            .ok_or_else(|| format!("registry returned 401 without WWW-Authenticate for {url}"))?;
        let token = fetch_bearer_token(&www_auth, temp_dir)?;
        *cached_token = Some(token.clone());
        resp = curl_get_to_file(url, None, Some(&token), temp_dir, "blob")?;
    }

    if !(200..300).contains(&resp.status) {
        let _ = fs::remove_file(&resp.body_path);
        return Err(format!(
            "OCI blob GET {url} failed with HTTP {}",
            resp.status
        ));
    }

    let actual_hex = sha256_file(&resp.body_path).map_err(|e| {
        let _ = fs::remove_file(&resp.body_path);
        format!("failed to hash downloaded blob {url}: {e}")
    })?;
    if actual_hex != expected_hex {
        let _ = fs::remove_file(&resp.body_path);
        return Err(format!(
            "OCI layer SHA-256 mismatch for {url}: expected {expected_hex}, got {actual_hex}"
        ));
    }

    if let Some(parent) = blob_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create blob cache dir {}: {e}", parent.display()))?;
    }
    fs::rename(&resp.body_path, blob_path)
        .or_else(|_| {
            fs::copy(&resp.body_path, blob_path)?;
            fs::remove_file(&resp.body_path)
        })
        .map_err(|e| format!("failed to store verified blob {}: {e}", blob_path.display()))?;
    Ok(())
}

/// Unpacks a verified OCI tarball layer into `dest_rootfs` using `tar`.
fn unpack_layer_tar(blob_path: &Path, dest_rootfs: &Path) -> Result<(), String> {
    let mut magic = [0u8; 2];
    let is_gzip = fs::File::open(blob_path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
        .map(|_| magic == [0x1f, 0x8b])
        .unwrap_or(true);

    let flag = if is_gzip { "-xzf" } else { "-xf" };
    let output = Command::new("tar")
        .arg("--no-same-owner")
        .arg(flag)
        .arg(blob_path)
        .arg("-C")
        .arg(dest_rootfs)
        .output()
        .map_err(|e| format!("failed to execute tar for {}: {e}", blob_path.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "tar {flag} {} failed (status {:?}): {stderr}",
            blob_path.display(),
            output.status.code()
        ));
    }
    Ok(())
}

/// Pulls a digest-pinned OCI base image via Distribution v2 and unpacks all layers.
///
/// Verifies SHA-256 digests for the top-level manifest/index, resolved
/// `linux/{amd64|arm64}` platform manifest, and every layer tarball before
/// extracting them in order into `dest_rootfs`. Returns the verified layer digests.
pub fn pull_and_extract_oci_base(
    spec: &BaseImageSpec,
    guest_arch: &str,
    cache_dir: &Path,
    dest_rootfs: &Path,
) -> Result<Vec<String>, String> {
    let norm_arch = normalize_guest_arch(guest_arch)?;
    let expected_top_hex = parse_sha256_digest(&spec.digest)?;
    let (base_url, repo) = resolve_registry_endpoint(spec);

    let blobs_dir = cache_dir.join("blobs");
    let tmp_dir = cache_dir.join("tmp");
    fs::create_dir_all(&blobs_dir).map_err(|e| {
        format!(
            "failed to create cache blobs dir {}: {e}",
            blobs_dir.display()
        )
    })?;
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("failed to create cache tmp dir {}: {e}", tmp_dir.display()))?;
    fs::create_dir_all(dest_rootfs).map_err(|e| {
        format!(
            "failed to create dest rootfs {}: {e}",
            dest_rootfs.display()
        )
    })?;

    let accept_all = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
    let accept_manifest = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

    let mut token: Option<String> = None;
    let top_url = format!("{base_url}/v2/{repo}/manifests/{}", spec.digest);
    let top_bytes = oci_get_bytes(&top_url, Some(accept_all), &mut token, &tmp_dir, "index")?;
    let actual_top_hex = sha256_hex(&top_bytes);
    if actual_top_hex != expected_top_hex {
        return Err(format!(
            "OCI manifest digest mismatch for {}: expected {expected_top_hex}, got {actual_top_hex}",
            spec.digest
        ));
    }

    let top_json: Value = serde_json::from_slice(&top_bytes)
        .map_err(|e| format!("invalid OCI manifest JSON: {e}"))?;

    let platform_manifest = if let Some(manifests) =
        top_json.get("manifests").and_then(Value::as_array)
    {
        let matched = manifests
            .iter()
            .find(|entry| {
                let plat = entry.get("platform");
                let os_ok = plat
                    .and_then(|p| p.get("os"))
                    .and_then(Value::as_str)
                    .map(|s| s == "linux")
                    .unwrap_or(false);
                let arch_ok = plat
                    .and_then(|p| p.get("architecture"))
                    .and_then(Value::as_str)
                    .map(|s| s == norm_arch)
                    .unwrap_or(false);
                os_ok && arch_ok
            })
            .ok_or_else(|| {
                format!(
                    "OCI image index {} contains no linux/{norm_arch} manifest",
                    spec.digest
                )
            })?;

        let plat_digest = matched
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| "OCI platform manifest entry missing 'digest'".to_string())?;
        let expected_plat_hex = parse_sha256_digest(plat_digest)?;
        let plat_url = format!("{base_url}/v2/{repo}/manifests/{plat_digest}");
        let plat_bytes = oci_get_bytes(
            &plat_url,
            Some(accept_manifest),
            &mut token,
            &tmp_dir,
            "manifest",
        )?;
        let actual_plat_hex = sha256_hex(&plat_bytes);
        if actual_plat_hex != expected_plat_hex {
            return Err(format!(
                "OCI platform manifest digest mismatch for {plat_digest}: expected {expected_plat_hex}, got {actual_plat_hex}"
            ));
        }
        serde_json::from_slice::<Value>(&plat_bytes)
            .map_err(|e| format!("invalid OCI platform manifest JSON: {e}"))?
    } else {
        top_json
    };

    let layers = platform_manifest
        .get("layers")
        .and_then(Value::as_array)
        .ok_or_else(|| "OCI platform manifest missing 'layers' array".to_string())?;
    if layers.is_empty() {
        return Err("OCI platform manifest contains zero layers".to_string());
    }

    let mut verified_digests = Vec::with_capacity(layers.len());
    for (idx, layer) in layers.iter().enumerate() {
        let digest = layer
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("OCI layer[{idx}] missing 'digest'"))?;
        let hex = parse_sha256_digest(digest)?;
        let blob_url = format!("{base_url}/v2/{repo}/blobs/{digest}");
        let blob_path = blobs_dir.join(format!("{hex}.tar.gz"));

        tracing::info!(layer = idx + 1, total = layers.len(), digest = %digest, "fetching and verifying OCI layer");
        fetch_verified_blob(&blob_url, &hex, &blob_path, &mut token, &tmp_dir)?;
        unpack_layer_tar(&blob_path, dest_rootfs)?;
        verified_digests.push(digest.to_string());
    }

    Ok(verified_digests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn test_pull_and_extract_oci_base_with_bearer_auth_and_mismatch_detection() {
        let tmp = std::env::temp_dir().join(format!(
            "gshell-oci-test-{}",
            generate_capability_token().expect("rand")
        ));
        let src_layer_dir = tmp.join("layer_src");
        let cache_dir = tmp.join("cache");
        let dest_rootfs = tmp.join("rootfs");
        fs::create_dir_all(src_layer_dir.join("etc")).expect("mkdir layer");
        fs::write(src_layer_dir.join("etc/gshell-marker"), b"hello-oci\n").expect("write marker");

        let layer_tgz = tmp.join("layer.tar.gz");
        let tar_status = Command::new("tar")
            .args(["-czf"])
            .arg(&layer_tgz)
            .arg("-C")
            .arg(&src_layer_dir)
            .arg(".")
            .status()
            .expect("create test tar.gz");
        assert!(tar_status.success());

        let layer_bytes = fs::read(&layer_tgz).expect("read layer bytes");
        let layer_digest = format!("sha256:{}", sha256_hex(&layer_bytes));

        let plat_manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "size": 2
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": layer_bytes.len()
            }]
        }))
        .expect("serialize plat manifest");
        let plat_digest = format!("sha256:{}", sha256_hex(&plat_manifest_bytes));

        let index_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": plat_digest,
                "size": plat_manifest_bytes.len(),
                "platform": { "os": "linux", "architecture": "amd64" }
            }]
        }))
        .expect("serialize index");
        let index_digest = format!("sha256:{}", sha256_hex(&index_bytes));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock registry");
        let port = listener.local_addr().expect("addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let idx_dg = index_digest.clone();
        let plat_dg = plat_digest.clone();
        let lay_dg = layer_digest.clone();
        let idx_b = index_bytes.clone();
        let plat_b = plat_manifest_bytes.clone();
        let lay_b = layer_bytes.clone();

        let srv = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_srv.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(&stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut has_auth = false;
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                        break;
                    }
                    if h.to_ascii_lowercase()
                        .starts_with("authorization: bearer test-token")
                    {
                        has_auth = true;
                    }
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                if path.starts_with("/token") {
                    let body = br#"{"token":"test-token"}"#;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(body);
                } else if !has_auth {
                    let hdr = format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://127.0.0.1:{port}/token\",service=\"mock\",scope=\"repository:test/base:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                } else if path == format!("/v2/test/base/manifests/{idx_dg}") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        idx_b.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&idx_b);
                } else if path == format!("/v2/test/base/manifests/{plat_dg}") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        plat_b.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&plat_b);
                } else if path == format!("/v2/test/base/blobs/{lay_dg}") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        lay_b.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&lay_b);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });

        let spec = BaseImageSpec {
            registry: format!("http://127.0.0.1:{port}"),
            repository: "test/base".to_string(),
            tag: "latest".to_string(),
            digest: index_digest.clone(),
        };

        let layers = pull_and_extract_oci_base(&spec, "x86_64", &cache_dir, &dest_rootfs)
            .expect("pull oci base");
        assert_eq!(layers, vec![layer_digest]);
        let extracted =
            fs::read_to_string(dest_rootfs.join("etc/gshell-marker")).expect("read marker");
        assert_eq!(extracted, "hello-oci\n");

        // Wrong digest must fail loudly.
        let bad_spec = BaseImageSpec {
            digest: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                .to_string(),
            ..spec
        };
        assert!(pull_and_extract_oci_base(&bad_spec, "amd64", &cache_dir, &dest_rootfs).is_err());

        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = srv.join();
        fs::remove_dir_all(&tmp).expect("cleanup");
    }
}
