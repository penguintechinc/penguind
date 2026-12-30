//! An async REST client for Elder's `/api/v1` surface — the protocol layer
//! `penguin-module-elder` wraps. It owns request/response typing, the OIDC
//! authorization-code exchange, and the JWT session lifecycle (proactive
//! refresh, one 401 -> refresh -> retry, fail loud when refresh fails).
//!
//! # Auth flow (read from Elder's handlers, not its route table)
//!
//! * OIDC: `GET /api/v1/sso/oidc/authorize/<idp>` returns the IdP URL;
//!   after the browser round-trip `GET /api/v1/sso/oidc/callback` exchanges
//!   the code for Elder JWTs (`portal_user` access + `portal_refresh`).
//! * Refresh: `POST /api/v1/portal-auth/refresh` rotates both tokens
//!   (identity-type tokens, which Elder's password login mints, refresh at
//!   `POST /api/v1/auth/refresh` and only return a new access token).
//! * The tenant is carried by the JWT; this client never sends one.
//!
//! Tokens are held only through the caller-supplied [`TokenStore`] (the
//! daemon's secret store) and are never logged or `Debug`-printed.

pub mod client;
pub mod config;
pub mod error;
pub mod jwt;
pub mod models;
mod tls;
pub mod tokens;

pub use client::ElderClient;
pub use config::{Config, DEFAULT_BASE_URL};
pub use error::{ElderError, ErrorBody};
pub use jwt::{Claims, Principal};
pub use tokens::{TokenStore, Tokens};
