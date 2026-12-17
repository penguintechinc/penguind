//! Local WSS + TLS + JWT edge plane ported from `feature/edge-wss-jwt`.
//!
//! Replaces legacy plaintext HTTP-over-UDS with an authenticated TLS 1.2/1.3
//! RFC 6455 WebSocket (`wss://<bind_addr>/v1/ws`) listener using `rcgen`,
//! `rustls` (`aws-lc-rs` + `webpki-roots`), and `jsonwebtoken` (`aws_lc_rs`).

pub mod auth;
pub mod client;
pub mod dto;
pub mod error;
pub mod paths;
pub mod tls;
pub mod ws_server;

pub use auth::{
    DEFAULT_TENANT_PUBLIC_ID, EdgeIdentity, EdgeJwtAuthenticator, LocalJwtAlgorithm,
    SCOPE_ASSISTANT_READ, SCOPE_ASSISTANT_WRITE, SCOPE_RULES_ADMIN,
};
pub use client::edge_ws_call;
pub use dto::{
    CreateHandoffHttpRequest, CreateHandoffHttpResponse, EdgeHealthResponse, EdgeWsRequest,
    EdgeWsResponse, EvaluateDocumentHttpRequest, EvaluateDocumentHttpResponse, HookHttpRequest,
    HookHttpResponse, MintEdgeTokenRequest, MintEdgeTokenResponse, ModesUpdateRequest,
    ModesUpdateResponse, RequestContextJson, UniversalActionHttpRequest,
    UniversalActionHttpResponse,
};
pub use error::EdgeError;
pub use tls::{
    EdgeTlsMaterial, build_edge_tls_acceptor_from_material, build_edge_tls_connector,
    ensure_edge_tls_material_in_dir, ensure_rustls_crypto_provider,
};
pub use ws_server::{EdgeServerHandle, EdgeState, start_edge_server};
