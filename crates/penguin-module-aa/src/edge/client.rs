//! Pure-Rust TLS WebSocket (`wss://`) client used to invoke the local AA edge
//! server with strict `webpki-roots` + local CA verification and Bearer JWT auth.

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpStream;
use tokio_tungstenite::client_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use uuid::Uuid;

use crate::edge::dto::{EdgeWsRequest, EdgeWsResponse};
use crate::edge::error::EdgeError;
use crate::edge::tls::build_edge_tls_connector;

const MAX_WSS_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Issues an authenticated JSON RPC request over `wss://` to the local AA edge server.
///
/// Strictly verifies TLS certificates via `webpki-roots` plus optional `ca_path`,
/// sends `Authorization: Bearer <jwt>`, and fails loudly on `401`/`403`/TLS errors.
pub async fn edge_ws_call<Req: Serialize, Resp: DeserializeOwned>(
    endpoint: &str,
    ca_path: Option<&Path>,
    bearer_token: Option<&str>,
    route: &str,
    payload: &Req,
    timeout: Duration,
) -> Result<Resp, EdgeError> {
    edge_ws_call_with_origin(
        endpoint,
        ca_path,
        bearer_token,
        None,
        route,
        payload,
        timeout,
    )
    .await
}

/// Same as [`edge_ws_call`], with an optional `Origin` header (used to test CSWSH rejection).
pub async fn edge_ws_call_with_origin<Req: Serialize, Resp: DeserializeOwned>(
    endpoint: &str,
    ca_path: Option<&Path>,
    bearer_token: Option<&str>,
    origin: Option<&str>,
    route: &str,
    payload: &Req,
    timeout: Duration,
) -> Result<Resp, EdgeError> {
    let parsed = url::Url::parse(endpoint.trim()).map_err(|err| {
        EdgeError::InvalidRequest(format!("invalid edge WSS URL {endpoint:?}: {err}"))
    })?;
    if parsed.scheme() != "wss" {
        return Err(EdgeError::InvalidRequest(format!(
            "edge endpoint must use wss:// scheme, got {endpoint:?}"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| EdgeError::InvalidRequest("edge WSS URL missing host".to_string()))?;
    let port = parsed.port().unwrap_or(443);
    let connect_addr = format!("{host}:{port}");
    let host_header = format!("{host}:{port}");

    let server_name = if let Ok(ip) = host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(host.to_string())
            .map_err(|err| EdgeError::Tls(format!("invalid TLS server name {host:?}: {err}")))?
    };

    let connector = build_edge_tls_connector(ca_path)?;
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&connect_addr))
        .await
        .map_err(|_| {
            EdgeError::ServerUnavailable(format!("timed out connecting to {connect_addr}"))
        })?
        .map_err(EdgeError::Io)?;
    let _ = tcp.set_nodelay(true);

    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| EdgeError::Tls(format!("TLS handshake timed out with {connect_addr}")))?
        .map_err(|err| EdgeError::Tls(format!("TLS handshake failed: {err}")))?;

    let mut req_builder = Request::builder()
        .method("GET")
        .uri(parsed.as_str())
        .header("Host", &host_header)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key());

    if let Some(tok) = bearer_token.map(str::trim).filter(|s| !s.is_empty()) {
        req_builder = req_builder.header("Authorization", format!("Bearer {tok}"));
    }
    if let Some(orig) = origin.map(str::trim).filter(|s| !s.is_empty()) {
        req_builder = req_builder.header("Origin", orig);
    }

    let ws_request = req_builder.body(()).map_err(|err| {
        EdgeError::WebSocket(format!("failed building WS upgrade request: {err}"))
    })?;

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_WSS_RESPONSE_BYTES);
    ws_cfg.max_frame_size = Some(MAX_WSS_RESPONSE_BYTES);

    let (mut ws_stream, _resp) = tokio::time::timeout(
        timeout,
        client_async_with_config(ws_request, tls_stream, Some(ws_cfg)),
    )
    .await
    .map_err(|_| EdgeError::WebSocket("WebSocket upgrade timed out".to_string()))?
    .map_err(map_tungstenite_upgrade_err)?;

    let request_id = Uuid::new_v4().to_string();
    let frame = EdgeWsRequest {
        id: request_id.clone(),
        route: route.to_string(),
        payload: serde_json::to_value(payload)?,
    };
    let text = serde_json::to_string(&frame)?;

    tokio::time::timeout(timeout, ws_stream.send(Message::Text(text.into())))
        .await
        .map_err(|_| EdgeError::WebSocket("timed out sending WSS frame".to_string()))?
        .map_err(|err| EdgeError::WebSocket(format!("failed sending WSS frame: {err}")))?;

    let resp_msg = tokio::time::timeout(timeout, async {
        while let Some(msg) = ws_stream.next().await {
            match msg {
                Ok(Message::Text(t)) => return Ok(t.to_string()),
                Ok(Message::Binary(b)) => {
                    return String::from_utf8(b.to_vec()).map_err(|err| {
                        EdgeError::WebSocket(format!("non-UTF8 binary frame: {err}"))
                    });
                }
                Ok(Message::Ping(p)) => {
                    let _ = ws_stream.send(Message::Pong(p)).await;
                }
                Ok(Message::Pong(_)) => {}
                Ok(Message::Close(_)) => {
                    return Err(EdgeError::WebSocket(
                        "edge WSS closed connection before response".to_string(),
                    ));
                }
                Ok(Message::Frame(_)) => {}
                Err(err) => {
                    return Err(EdgeError::WebSocket(format!("WSS read error: {err}")));
                }
            }
        }
        Err(EdgeError::WebSocket(
            "edge WSS stream ended before response".to_string(),
        ))
    })
    .await
    .map_err(|_| EdgeError::WebSocket("timed out waiting for WSS response".to_string()))??;

    let _ = ws_stream.close(None).await;

    let ws_resp: EdgeWsResponse = serde_json::from_str(&resp_msg)?;
    if ws_resp.status == 401 {
        return Err(EdgeError::Unauthorized(
            ws_resp.error.unwrap_or_else(|| "unauthorized".to_string()),
        ));
    }
    if ws_resp.status == 403 {
        return Err(EdgeError::Forbidden(
            ws_resp.error.unwrap_or_else(|| "forbidden".to_string()),
        ));
    }
    if ws_resp.status >= 400 {
        return Err(EdgeError::HttpStatus {
            status: ws_resp.status,
            body: ws_resp.error.unwrap_or_else(|| "edge error".to_string()),
        });
    }

    let data = ws_resp.data.unwrap_or(serde_json::Value::Null);
    Ok(serde_json::from_value(data)?)
}

fn map_tungstenite_upgrade_err(err: tokio_tungstenite::tungstenite::Error) -> EdgeError {
    if let tokio_tungstenite::tungstenite::Error::Http(resp) = err {
        let status = resp.status().as_u16();
        let body = resp
            .body()
            .as_ref()
            .map(|b| String::from_utf8_lossy(b).to_string())
            .unwrap_or_default();
        return match status {
            401 => EdgeError::Unauthorized(body),
            403 => EdgeError::Forbidden(body),
            _ => EdgeError::HttpStatus { status, body },
        };
    }
    EdgeError::WebSocket(format!("WSS handshake failed: {err}"))
}
