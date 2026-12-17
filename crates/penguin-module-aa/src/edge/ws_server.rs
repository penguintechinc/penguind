//! Pure-Tokio TLS + RFC 6455 WebSocket (`wss://<bind_addr>/v1/ws`) server
//! with mandatory Bearer JWT verification, CSWSH `Origin` rejection, per-route
//! OIDC scope enforcement, and clean `CancellationToken` shutdown.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_util::sync::CancellationToken;

use crate::core::AaModes;
use crate::edge::auth::{
    EdgeIdentity, EdgeJwtAuthenticator, SCOPE_ASSISTANT_READ, SCOPE_ASSISTANT_WRITE,
    SCOPE_RULES_ADMIN,
};
use crate::edge::dto::{
    CreateHandoffHttpRequest, CreateHandoffHttpResponse, EdgeHealthResponse, EdgeWsRequest,
    EdgeWsResponse, EvaluateDocumentHttpRequest, EvaluateDocumentHttpResponse, HookHttpRequest,
    HookHttpResponse, MintEdgeTokenRequest, ModesUpdateRequest, ModesUpdateResponse,
    UniversalActionHttpRequest, UniversalActionHttpResponse,
};
use crate::edge::error::EdgeError;
use crate::grpc_client::WaddleAiAssistantClient;
use crate::metrics::AaMetrics;

const MAX_HTTP_HEAD_BYTES: usize = 8 * 1024;
const MAX_WS_FRAME_BYTES: usize = 8 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Shared runtime state backing the local AA WSS edge server.
#[derive(Clone)]
pub struct EdgeState {
    /// JWT verifier and local-mode token minter.
    pub authenticator: Arc<EdgeJwtAuthenticator>,
    /// Tonic gRPC client targeting WaddleAI's `AssistantService`.
    pub grpc: WaddleAiAssistantClient,
    /// Current AA mode toggles (`ea`, `tpm`, `dev`).
    pub modes: Arc<RwLock<AaModes>>,
    /// Optional Prometheus metrics collector.
    pub metrics: Option<AaMetrics>,
}

impl EdgeState {
    /// Reads a snapshot of the active [`AaModes`].
    pub fn current_modes(&self) -> AaModes {
        *self.modes.read().expect("modes lock poisoned")
    }

    /// Updates one or more mode flags and returns the resulting [`AaModes`].
    pub fn update_modes(&self, req: &ModesUpdateRequest) -> AaModes {
        let mut guard = self.modes.write().expect("modes lock poisoned");
        if let Some(ea) = req.ea {
            guard.ea = ea;
        }
        if let Some(tpm) = req.tpm {
            guard.tpm = tpm;
        }
        if let Some(dev) = req.dev {
            guard.dev = dev;
        }
        *guard
    }

    fn record_edge_metric(&self, route: &str, status: u16) {
        if let Some(ref metrics) = self.metrics {
            metrics
                .edge_requests_total
                .with_label_values(&[route, &status.to_string()])
                .inc();
        }
    }
}

/// Running handle for the background WSS+TLS+JWT edge server.
pub struct EdgeServerHandle {
    /// Actual bound socket address (useful when binding `127.0.0.1:0` in tests).
    pub bound_addr: SocketAddr,
    cancel: CancellationToken,
    join_handle: JoinHandle<()>,
}

impl EdgeServerHandle {
    /// Returns the `wss://.../v1/ws` URL for this running server.
    pub fn wss_url(&self) -> String {
        format!("wss://{}/v1/ws", self.bound_addr)
    }

    /// Signals shutdown and awaits clean termination of the accept loop.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.join_handle.await;
    }
}

/// Starts the authenticated WSS+TLS+JWT edge server on `bind_addr`.
///
/// Rejects non-loopback addresses unless `allow_non_loopback` is explicitly `true`.
pub async fn start_edge_server(
    bind_addr: &str,
    allow_non_loopback: bool,
    tls_acceptor: TlsAcceptor,
    state: EdgeState,
) -> Result<EdgeServerHandle, EdgeError> {
    let parsed: SocketAddr = bind_addr.parse().map_err(|err| {
        EdgeError::InvalidRequest(format!("invalid edge_bind_addr {bind_addr:?}: {err}"))
    })?;
    if !allow_non_loopback && !parsed.ip().is_loopback() {
        return Err(EdgeError::Forbidden(format!(
            "refusing non-loopback edge bind address {parsed} without allow_non_loopback=true"
        )));
    }

    let listener = TcpListener::bind(parsed).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::AddrInUse {
            EdgeError::BindInUse(bind_addr.to_string())
        } else {
            EdgeError::Io(err)
        }
    })?;
    let bound_addr = listener.local_addr()?;

    let cancel = CancellationToken::new();
    let loop_cancel = cancel.clone();

    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = loop_cancel.cancelled() => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let acceptor = tls_acceptor.clone();
                            let conn_state = state.clone();
                            tokio::spawn(async move {
                                let _ = handle_connection(stream, acceptor, conn_state).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "aa edge accept error");
                        }
                    }
                }
            }
        }
    });

    Ok(EdgeServerHandle {
        bound_addr,
        cancel,
        join_handle,
    })
}

async fn handle_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    state: EdgeState,
) -> Result<(), EdgeError> {
    let _ = tcp.set_nodelay(true);
    let tls_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| EdgeError::Tls("TLS accept timed out".to_string()))?
        .map_err(|err| EdgeError::Tls(format!("TLS accept failed: {err}")))?;

    let mut reader = BufReader::new(tls_stream);
    let mut head_bytes = 0usize;
    let mut request_line = String::new();
    let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_line(&mut request_line))
        .await
        .map_err(|_| EdgeError::HttpProtocol("HTTP request line timed out".to_string()))??;
    if n == 0 {
        return Ok(());
    }
    head_bytes += n;

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut auth_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut upgrade_header: Option<String> = None;
    let mut ws_key: Option<String> = None;

    loop {
        let mut line = String::new();
        let read = tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_line(&mut line))
            .await
            .map_err(|_| EdgeError::HttpProtocol("HTTP header read timed out".to_string()))??;
        head_bytes += read;
        if head_bytes > MAX_HTTP_HEAD_BYTES {
            write_http_error(reader.get_mut(), 431, "headers too large").await;
            return Ok(());
        }
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = val.trim().to_string();
            match key.as_str() {
                "authorization" => auth_header = Some(value),
                "origin" => origin_header = Some(value),
                "upgrade" => upgrade_header = Some(value),
                "sec-websocket-key" => ws_key = Some(value),
                _ => {}
            }
        }
    }

    // CSWSH protection: reject any request carrying a browser Origin header.
    if origin_header.is_some() {
        state.record_edge_metric("upgrade", 403);
        write_http_error(
            reader.get_mut(),
            403,
            "CSWSH Origin header rejected by AA edge server",
        )
        .await;
        return Ok(());
    }

    // Mandatory Bearer JWT authentication before upgrading or serving any route.
    let token = auth_header
        .as_deref()
        .and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
        })
        .map(str::trim)
        .unwrap_or("");
    let identity = match state.authenticator.authenticate_token(token) {
        Ok(id) => id,
        Err(err) => {
            state.record_edge_metric("upgrade", 401);
            write_http_error(reader.get_mut(), 401, &err.to_string()).await;
            return Ok(());
        }
    };

    if method != "GET" || !path.starts_with("/v1/ws") {
        state.record_edge_metric("http", 404);
        write_http_error(reader.get_mut(), 404, "use wss://<host>/v1/ws").await;
        return Ok(());
    }

    let is_ws = upgrade_header
        .as_deref()
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    let Some(client_key) = ws_key.filter(|k| !k.is_empty()) else {
        state.record_edge_metric("upgrade", 400);
        write_http_error(reader.get_mut(), 400, "missing Sec-WebSocket-Key").await;
        return Ok(());
    };
    if !is_ws {
        state.record_edge_metric("upgrade", 426);
        write_http_error(reader.get_mut(), 426, "Upgrade: websocket required").await;
        return Ok(());
    }

    let accept = derive_accept_key(client_key.as_bytes());
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    let mut tls = reader.into_inner();
    tls.write_all(handshake.as_bytes()).await?;
    tls.flush().await?;

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_WS_FRAME_BYTES);
    ws_cfg.max_frame_size = Some(MAX_WS_FRAME_BYTES);
    let ws = WebSocketStream::from_raw_socket(tls, Role::Server, Some(ws_cfg)).await;

    serve_ws_session(ws, identity, state).await
}

async fn serve_ws_session(
    mut ws: WebSocketStream<TlsStream<TcpStream>>,
    identity: EdgeIdentity,
    state: EdgeState,
) -> Result<(), EdgeError> {
    while let Some(next_msg) = ws.next().await {
        let msg = match next_msg {
            Ok(m) => m,
            Err(_) => break,
        };
        match msg {
            Message::Text(text) => {
                let resp = match serde_json::from_str::<EdgeWsRequest>(&text) {
                    Ok(req) => dispatch_ws_route(&req, &identity, &state).await,
                    Err(err) => EdgeWsResponse {
                        id: String::new(),
                        status: 400,
                        data: None,
                        error: Some(format!("invalid EdgeWsRequest JSON: {err}")),
                    },
                };
                let wire = serde_json::to_string(&resp)?;
                if ws.send(Message::Text(wire.into())).await.is_err() {
                    break;
                }
            }
            Message::Ping(payload) => {
                if ws.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Binary(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }
    Ok(())
}

async fn dispatch_ws_route(
    req: &EdgeWsRequest,
    identity: &EdgeIdentity,
    state: &EdgeState,
) -> EdgeWsResponse {
    let route = req.route.trim();
    let result: Result<Value, EdgeError> = match route {
        "health" => handle_health(identity, state).await,
        "modes.get" => handle_modes_get(identity, state),
        "modes.update" => handle_modes_update(req.payload.clone(), identity, state),
        "hook" => handle_hook_route(req.payload.clone(), identity, state).await,
        "action" => handle_action_route(req.payload.clone(), identity, state).await,
        "evaluate" => handle_evaluate_route(req.payload.clone(), identity, state).await,
        "handoffs" => handle_handoff_route(req.payload.clone(), identity, state).await,
        "auth.mint" => handle_auth_mint(req.payload.clone(), identity, state),
        _ => Err(EdgeError::HttpStatus {
            status: 404,
            body: format!("unknown edge route {route:?}"),
        }),
    };

    match result {
        Ok(data) => {
            state.record_edge_metric(route, 200);
            EdgeWsResponse {
                id: req.id.clone(),
                status: 200,
                data: Some(data),
                error: None,
            }
        }
        Err(err) => {
            let status = error_to_status(&err);
            state.record_edge_metric(route, status);
            EdgeWsResponse {
                id: req.id.clone(),
                status,
                data: None,
                error: Some(err.to_string()),
            }
        }
    }
}

async fn handle_health(identity: &EdgeIdentity, state: &EdgeState) -> Result<Value, EdgeError> {
    identity.require_scope(SCOPE_ASSISTANT_READ)?;
    let resp = EdgeHealthResponse {
        status: "ok".to_string(),
        server_connected: state.grpc.probe_reachable().await,
        modes: state.current_modes(),
    };
    Ok(serde_json::to_value(resp)?)
}

fn handle_modes_get(identity: &EdgeIdentity, state: &EdgeState) -> Result<Value, EdgeError> {
    identity.require_scope(SCOPE_ASSISTANT_READ)?;
    let resp = ModesUpdateResponse {
        ok: true,
        modes: state.current_modes(),
    };
    Ok(serde_json::to_value(resp)?)
}

fn handle_modes_update(
    payload: Value,
    identity: &EdgeIdentity,
    state: &EdgeState,
) -> Result<Value, EdgeError> {
    identity.require_scope(SCOPE_ASSISTANT_WRITE)?;
    let req: ModesUpdateRequest = serde_json::from_value(payload)?;
    let modes = state.update_modes(&req);
    Ok(serde_json::to_value(ModesUpdateResponse {
        ok: true,
        modes,
    })?)
}

async fn handle_hook_route(
    payload: Value,
    identity: &EdgeIdentity,
    state: &EdgeState,
) -> Result<Value, EdgeError> {
    identity.require_scope(SCOPE_ASSISTANT_WRITE)?;
    let mut req: HookHttpRequest = serde_json::from_value(payload)?;
    let ctx = req.context.get_or_insert_with(Default::default);
    identity.verify_tenant_match(Some(&ctx.tenant_id))?;
    ctx.tenant_id = identity.tenant_public_id.to_string();
    ctx.user_id = identity.subject.clone();

    let resp = match state.grpc.handle_hook(&req).await {
        Ok(r) => r,
        Err(err) if err.is_unavailable() => HookHttpResponse {
            allow: true,
            block_reason: None,
            injected_context: None,
            estimated_tokens: 0,
            warnings: vec![format!("WaddleAI gRPC offline (degraded): {err}")],
            degraded: true,
        },
        Err(err) => return Err(err),
    };
    Ok(serde_json::to_value(resp)?)
}

async fn handle_action_route(
    payload: Value,
    identity: &EdgeIdentity,
    state: &EdgeState,
) -> Result<Value, EdgeError> {
    let mut req: UniversalActionHttpRequest = serde_json::from_value(payload)?;
    let verb = req.verb.trim().to_ascii_lowercase();
    let is_read = matches!(verb.as_str(), "search" | "list" | "get" | "recall");
    if is_read {
        identity.require_scope(SCOPE_ASSISTANT_READ)?;
    } else {
        identity.require_scope(SCOPE_ASSISTANT_WRITE)?;
    }

    let ctx = req.context.get_or_insert_with(Default::default);
    identity.verify_tenant_match(Some(&ctx.tenant_id))?;
    ctx.tenant_id = identity.tenant_public_id.to_string();
    ctx.user_id = identity.subject.clone();

    if req.resource.eq_ignore_ascii_case("status") && verb == "get" {
        return Ok(serde_json::to_value(UniversalActionHttpResponse {
            ok: true,
            summary: "AA edge status".to_string(),
            total_count: 1,
            items: vec![json!({
                "modes": state.current_modes(),
                "tenant_id": identity.tenant_public_id.to_string(),
            })],
            degraded: false,
        })?);
    }

    let resp = match state.grpc.universal_action(&req).await {
        Ok(r) => r,
        Err(err) if err.is_unavailable() => UniversalActionHttpResponse {
            ok: false,
            summary: format!("WaddleAI gRPC unavailable: {err}"),
            total_count: 0,
            items: Vec::new(),
            degraded: true,
        },
        Err(err) => return Err(err),
    };
    Ok(serde_json::to_value(resp)?)
}

async fn handle_evaluate_route(
    payload: Value,
    identity: &EdgeIdentity,
    state: &EdgeState,
) -> Result<Value, EdgeError> {
    identity.require_scope(SCOPE_ASSISTANT_READ)?;
    let mut req: EvaluateDocumentHttpRequest = serde_json::from_value(payload)?;
    let ctx = req.context.get_or_insert_with(Default::default);
    identity.verify_tenant_match(Some(&ctx.tenant_id))?;
    ctx.tenant_id = identity.tenant_public_id.to_string();
    ctx.user_id = identity.subject.clone();

    let resp = match state.grpc.evaluate_document(&req).await {
        Ok(r) => r,
        Err(err) if err.is_unavailable() => EvaluateDocumentHttpResponse {
            file_path: req.file_path,
            diagnostics: Vec::new(),
            hover_markdown: None,
            degraded: true,
        },
        Err(err) => return Err(err),
    };
    Ok(serde_json::to_value(resp)?)
}

async fn handle_handoff_route(
    payload: Value,
    identity: &EdgeIdentity,
    state: &EdgeState,
) -> Result<Value, EdgeError> {
    identity.require_scope(SCOPE_ASSISTANT_WRITE)?;
    let mut req: CreateHandoffHttpRequest = serde_json::from_value(payload)?;
    let ctx = req.context.get_or_insert_with(Default::default);
    identity.verify_tenant_match(Some(&ctx.tenant_id))?;
    ctx.tenant_id = identity.tenant_public_id.to_string();
    ctx.user_id = identity.subject.clone();

    let resp = match state.grpc.create_handoff(&req).await {
        Ok(r) => r,
        Err(err) if err.is_unavailable() => CreateHandoffHttpResponse {
            ok: false,
            handoff_id: String::new(),
            title: req.title,
            degraded: true,
        },
        Err(err) => return Err(err),
    };
    Ok(serde_json::to_value(resp)?)
}

fn handle_auth_mint(
    payload: Value,
    identity: &EdgeIdentity,
    state: &EdgeState,
) -> Result<Value, EdgeError> {
    identity.require_scope(SCOPE_RULES_ADMIN)?;
    let req: MintEdgeTokenRequest = serde_json::from_value(payload)?;
    let minted = state.authenticator.mint_attenuated_token(identity, &req)?;
    Ok(serde_json::to_value(minted)?)
}

fn error_to_status(err: &EdgeError) -> u16 {
    match err {
        EdgeError::Unauthorized(_) => 401,
        EdgeError::Forbidden(_) => 403,
        EdgeError::InvalidRequest(_) | EdgeError::Json(_) | EdgeError::HttpProtocol(_) => 400,
        EdgeError::HttpStatus { status, .. } => *status,
        EdgeError::ServerUnavailable(_) => 502,
        _ => 500,
    }
}

async fn write_http_error(stream: &mut TlsStream<TcpStream>, status: u16, message: &str) {
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        426 => "Upgrade Required",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let body = json!({ "error": message }).to_string();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}
