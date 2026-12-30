//! Real-HTTP tests of `ElderClient` against a loopback wiremock server whose
//! request/response contracts mirror Elder's handlers (read from
//! `apps/api/api/v1/{sso,portal_auth,auth,profile}.py` and
//! `apps/api/modules/issues/routes/issues.py`).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use elder_client::jwt::fixture_token;
use elder_client::models::IssueQuery;
use elder_client::{Config, ElderClient, ElderError, Principal, TokenStore, Tokens};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

/// In-memory `TokenStore` that counts writes.
#[derive(Default)]
struct MemStore {
    tokens: Mutex<Option<Tokens>>,
    saves: Mutex<u32>,
}

#[async_trait]
impl TokenStore for MemStore {
    async fn load(&self) -> Result<Option<Tokens>, ElderError> {
        Ok(self.tokens.lock().unwrap().clone())
    }
    async fn save(&self, tokens: &Tokens) -> Result<(), ElderError> {
        *self.tokens.lock().unwrap() = Some(tokens.clone());
        *self.saves.lock().unwrap() += 1;
        Ok(())
    }
    async fn clear(&self) -> Result<(), ElderError> {
        *self.tokens.lock().unwrap() = None;
        Ok(())
    }
}

/// Current epoch seconds.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A portal access JWT expiring `secs_from_now` from now, unique per `tag`.
fn portal_access(tag: &str, secs_from_now: i64) -> String {
    fixture_token(&json!({
        "type": "portal_user", "sub": "7", "tag": tag,
        "exp": (now() as i64 + secs_from_now) as u64
    }))
}

/// A portal refresh JWT.
fn portal_refresh(tag: &str) -> String {
    fixture_token(&json!({"type": "portal_refresh", "sub": "7", "tag": tag, "exp": now() + 86_400}))
}

/// A store holding a portal session, plus the client wired to `server`.
fn client_with(server: &MockServer, tokens: Option<Tokens>) -> (ElderClient, Arc<MemStore>) {
    let store = Arc::new(MemStore::default());
    *store.tokens.lock().unwrap() = tokens;
    let config = Config {
        base_url: server.uri(),
        ..Config::default()
    };
    let client = ElderClient::new(config, store.clone()).expect("client");
    (client, store)
}

/// A healthy portal session expiring in an hour.
fn session(access_tag: &str, refresh_tag: &str) -> Tokens {
    Tokens {
        access_token: portal_access(access_tag, 3600),
        refresh_token: portal_refresh(refresh_tag),
        expires_at: Some(now() + 3600),
    }
}

/// One issue as `IssueDTO` serialises it (lower-cased enums, null extras).
fn issue_json(id: i64, assignee: i64) -> Value {
    json!({
        "id": id, "title": format!("Issue {id}"), "description": null,
        "status": "open", "priority": "high", "issue_type": "support",
        "reporter_id": 1, "assignee_id": assignee, "resource_type": "entity",
        "resource_id": 4, "is_incident": 0, "closed_at": null,
        "created_at": "Wed, 02 Dec 2026 10:00:00 GMT",
        "updated_at": "Wed, 02 Dec 2026 10:00:00 GMT",
        "closed_by_id": null, "assignee_type": "identity", "metadata": null,
        "village_id": "abc123"
    })
}

fn paginated(items: Vec<Value>) -> Value {
    let total = items.len();
    json!({"items": items, "total": total, "page": 1, "per_page": 50, "pages": 1})
}

#[tokio::test]
async fn public_endpoints_decode_status_and_health() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/healthz"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"status":"healthy","service":"elder"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status":"operational","service":"elder","version":"4.0.1","environment":"alpha"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/null-env/api/v1/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status":"operational","service":"elder","version":"4.0.1","environment":null
        })))
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, None);
    let null_env = ElderClient::new(
        Config {
            base_url: format!("{}/null-env", server.uri()),
            ..Config::default()
        },
        Arc::new(MemStore::default()),
    )
    .unwrap();
    assert_eq!(null_env.status().await.unwrap().environment, None);
    assert_eq!(client.healthz().await.unwrap().status, "healthy");
    let status = client.status().await.unwrap();
    assert_eq!(
        (status.service.as_str(), status.version.as_str()),
        ("elder", "4.0.1")
    );
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| !r.headers.contains_key("authorization"))
    );
}

#[tokio::test]
async fn oidc_authorize_sends_the_redirect_uri() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/sso/oidc/authorize/3"))
        .and(query_param(
            "redirect_uri",
            "http://127.0.0.1:5555/callback",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "authorization_url": "https://idp.example/auth?state=S1", "state": "S1"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, None);
    let auth = client
        .oidc_authorize(3, "http://127.0.0.1:5555/callback")
        .await
        .unwrap();
    assert_eq!(auth.state, "S1");
    assert!(auth.authorization_url.starts_with("https://idp.example/"));
    assert!(matches!(
        client.oidc_authorize(0, "x").await,
        Err(ElderError::Invalid(_))
    ));
}

#[tokio::test]
async fn oidc_complete_stores_both_tokens_with_the_jwt_expiry() {
    let server = MockServer::start().await;
    let access = portal_access("a", 900);
    let refresh = portal_refresh("r");
    Mock::given(method("GET"))
        .and(path("/api/v1/sso/oidc/callback"))
        .and(query_param("code", "CODE1"))
        .and(query_param("idp_id", "3"))
        .and(query_param(
            "redirect_uri",
            "http://127.0.0.1:5555/callback",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user": {"id": 7, "email": "a@b.c"},
            "access_token": access, "refresh_token": refresh,
            "token_type": "Bearer", "expires_in": 900
        })))
        .mount(&server)
        .await;
    let (client, store) = client_with(&server, None);
    let tokens = client
        .oidc_complete(3, "CODE1", "http://127.0.0.1:5555/callback")
        .await
        .unwrap();
    assert_eq!(tokens.access_token, access);
    let saved = store.tokens.lock().unwrap().clone().expect("saved");
    assert_eq!(saved.refresh_token, refresh);
    assert!(saved.expires_at.unwrap() >= now() + 890);
    let info = client.session().await.unwrap().expect("session");
    assert_eq!(info.principal, Some(Principal::Portal));
    assert!(!info.access_expired);
}

#[tokio::test]
async fn oidc_complete_fails_loud_without_tokens_and_on_errors() {
    let server = MockServer::start().await;
    // Elder's MFA gate answers 200 without tokens.
    Mock::given(method("GET"))
        .and(path("/api/v1/sso/oidc/callback"))
        .and(query_param("code", "MFA"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"mfa_required": true})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/sso/oidc/callback"))
        .and(query_param("code", "BAD"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&server)
        .await;
    let (client, store) = client_with(&server, None);
    let err = client.oidc_complete(3, "MFA", "r").await.unwrap_err();
    assert!(matches!(err, ElderError::Decode(_)), "{err}");
    let err = client.oidc_complete(3, "BAD", "r").await.unwrap_err();
    assert!(
        matches!(err, ElderError::Status { status: 400, .. }),
        "{err}"
    );
    assert!(
        store.tokens.lock().unwrap().is_none(),
        "no half-logged-in state"
    );
}

#[tokio::test]
async fn not_logged_in_fails_before_any_request() {
    let server = MockServer::start().await;
    let (client, _) = client_with(&server, None);
    assert!(matches!(
        client.whoami().await,
        Err(ElderError::NotLoggedIn)
    ));
    assert!(matches!(
        client.list_issues(&IssueQuery::default()).await,
        Err(ElderError::NotLoggedIn)
    ));
    assert!(matches!(
        client.get_issue(1).await,
        Err(ElderError::NotLoggedIn)
    ));
    assert!(matches!(
        client.get_issue(0).await,
        Err(ElderError::Invalid(_))
    ));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn whoami_uses_the_endpoint_for_the_token_principal() {
    let server = MockServer::start().await;
    let tokens = session("a", "r");
    Mock::given(method("GET"))
        .and(path("/api/v1/portal-auth/me"))
        .and(header(
            "authorization",
            format!("Bearer {}", tokens.access_token).as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 7, "username": "a@b.c", "email": "a@b.c", "full_name": "Ann",
            "tenant_id": 1, "tenant_role": "admin", "global_role": null,
            "is_active": true, "permissions": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(tokens));
    let who = client.whoami().await.unwrap();
    assert_eq!(who.principal, Principal::Portal);
    assert_eq!(who.profile.id, 7);
    assert_eq!(who.profile.tenant_role.as_deref(), Some("admin"));

    // An identity (password-login) token reads /profile/me instead.
    let server2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/profile/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 12, "username": "jdoe", "email": "j@d.e", "is_superuser": false,
            "is_active": true, "identity_type": "human", "auth_provider": "local"
        })))
        .expect(1)
        .mount(&server2)
        .await;
    let identity = Tokens {
        access_token: fixture_token(&json!({"type": "access", "sub": "12", "exp": now() + 3600})),
        refresh_token: fixture_token(&json!({"type": "refresh", "sub": "12", "exp": now() + 9999})),
        expires_at: Some(now() + 3600),
    };
    let (client2, _) = client_with(&server2, Some(identity));
    let who = client2.whoami().await.unwrap();
    assert_eq!((who.principal, who.profile.id), (Principal::Identity, 12));
}

#[tokio::test]
async fn opaque_session_token_is_rejected_for_whoami() {
    let server = MockServer::start().await;
    let (client, _) = client_with(
        &server,
        Some(Tokens {
            access_token: "opaque".into(),
            refresh_token: "opaque-r".into(),
            expires_at: None,
        }),
    );
    assert!(matches!(client.whoami().await, Err(ElderError::Decode(_))));
}

#[tokio::test]
async fn list_issues_sends_exact_filters_and_never_a_tenant() {
    let server = MockServer::start().await;
    let tokens = session("a", "r");
    Mock::given(method("GET"))
        .and(path("/api/v1/issues"))
        .and(query_param("assignee_id", "7"))
        .and(query_param("status", "open"))
        .and(query_param("priority", "high"))
        .and(query_param("page", "2"))
        .and(query_param("per_page", "25"))
        .and(header(
            "authorization",
            format!("Bearer {}", tokens.access_token).as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(paginated(vec![issue_json(1, 7), issue_json(2, 7)])),
        )
        .expect(1)
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(tokens));
    let page = client
        .list_issues(&IssueQuery {
            assignee_id: Some(7),
            status: Some("open".into()),
            priority: Some("high".into()),
            page: Some(2),
            per_page: Some(25),
        })
        .await
        .unwrap();
    assert_eq!((page.total, page.pages, page.items.len()), (2, 1, 2));
    assert_eq!(page.items[0].assignee_id, Some(7));
    assert_eq!(page.items[1].status, "open");
    let reqs = server.received_requests().await.unwrap();
    let query = reqs[0].url.query().unwrap_or_default().to_string();
    assert!(!query.contains("tenant"), "{query}");
}

#[tokio::test]
async fn unfiltered_issue_list_sends_no_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues"))
        .respond_with(ResponseTemplate::new(200).set_body_json(paginated(vec![])))
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(session("a", "r")));
    let page = client.list_issues(&IssueQuery::default()).await.unwrap();
    assert!(page.items.is_empty());
    assert_eq!(
        server.received_requests().await.unwrap()[0].url.query(),
        None
    );
}

#[tokio::test]
async fn get_issue_decodes_and_reports_404_and_403() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(5, 7)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/6"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"error": "Issue not found"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/7"))
        .respond_with(
            ResponseTemplate::new(403).set_body_json(json!({"error": "Insufficient scope"})),
        )
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(session("a", "r")));
    assert_eq!(client.get_issue(5).await.unwrap().title, "Issue 5");
    match client.get_issue(6).await.unwrap_err() {
        ElderError::Status { status: 404, body } => assert_eq!(body.to_string(), "Issue not found"),
        other => panic!("{other}"),
    }
    // 403 is a scope problem: no refresh attempt, surfaced as Auth.
    assert!(matches!(
        client.get_issue(7).await.unwrap_err(),
        ElderError::Auth { status: 403, .. }
    ));
}

#[tokio::test]
async fn a_401_refreshes_once_then_retries_with_the_rotated_token() {
    let server = MockServer::start().await;
    let old = session("old", "old-r");
    let new_access = portal_access("new", 3600);
    let new_refresh = portal_refresh("new-r");
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .and(header(
            "authorization",
            format!("Bearer {}", old.access_token).as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "Authentication required"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/portal-auth/refresh"))
        .and(body_json(json!({"refresh_token": old.refresh_token})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": new_access, "refresh_token": new_refresh,
            "token_type": "Bearer", "expires_in": 3600
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .and(header(
            "authorization",
            format!("Bearer {new_access}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(5, 7)))
        .expect(1)
        .mount(&server)
        .await;
    let (client, store) = client_with(&server, Some(old));
    assert_eq!(client.get_issue(5).await.unwrap().id, 5);
    let saved = store.tokens.lock().unwrap().clone().unwrap();
    assert_eq!(
        (saved.access_token, saved.refresh_token),
        (new_access, new_refresh),
        "rotated pair persisted"
    );
}

#[tokio::test]
async fn an_expiring_token_is_refreshed_before_the_call() {
    let server = MockServer::start().await;
    let expiring = Tokens {
        access_token: portal_access("exp", 10),
        refresh_token: portal_refresh("r"),
        expires_at: Some(now() + 10),
    };
    let new_access = portal_access("fresh", 3600);
    Mock::given(method("POST"))
        .and(path("/api/v1/portal-auth/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": new_access, "refresh_token": portal_refresh("r2"), "expires_in": 3600
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Only the fresh token is served: using the stale one would 404.
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .and(header(
            "authorization",
            format!("Bearer {new_access}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(5, 7)))
        .expect(1)
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(expiring));
    assert_eq!(client.get_issue(5).await.unwrap().id, 5);
}

#[tokio::test]
async fn refresh_failure_fails_loud_clears_the_dead_session_and_does_not_retry() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "Authentication required"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/portal-auth/refresh"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"error": "Invalid or expired refresh token"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let (client, store) = client_with(&server, Some(session("a", "r")));
    let err = client.get_issue(5).await.unwrap_err();
    match &err {
        ElderError::SessionExpired { reason } => assert!(reason.contains("401"), "{reason}"),
        other => panic!("{other}"),
    }
    assert!(err.to_string().contains("login"), "{err}");
    assert!(
        store.tokens.lock().unwrap().is_none(),
        "dead session cleared"
    );
    assert!(matches!(
        client.get_issue(5).await,
        Err(ElderError::NotLoggedIn)
    ));
}

#[tokio::test]
async fn transient_refresh_failure_keeps_the_session_but_still_fails_loud() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "Authentication required"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/portal-auth/refresh"))
        .respond_with(ResponseTemplate::new(503).set_body_string("<html>down</html>"))
        .expect(1)
        .mount(&server)
        .await;
    let (client, store) = client_with(&server, Some(session("a", "r")));
    let err = client.get_issue(5).await.unwrap_err();
    assert!(matches!(err, ElderError::SessionExpired { .. }), "{err}");
    assert!(
        store.tokens.lock().unwrap().is_some(),
        "transient failure keeps the session"
    );
}

#[tokio::test]
async fn a_second_401_after_refresh_is_an_auth_error_with_no_further_refresh() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "Authentication required"})),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/portal-auth/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": portal_access("n", 3600), "refresh_token": portal_refresh("n"), "expires_in": 3600
        })))
        .expect(1)
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(session("a", "r")));
    let err = client.get_issue(5).await.unwrap_err();
    assert!(matches!(err, ElderError::Auth { status: 401, .. }), "{err}");
}

#[tokio::test]
async fn concurrent_calls_share_one_refresh() {
    let server = MockServer::start().await;
    let expired = Tokens {
        access_token: portal_access("old", -5),
        refresh_token: portal_refresh("r"),
        expires_at: Some(now() - 5),
    };
    let new_access = portal_access("fresh", 3600);
    Mock::given(method("POST"))
        .and(path("/api/v1/portal-auth/refresh"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(100))
                .set_body_json(json!({
                    "access_token": new_access, "refresh_token": portal_refresh("r2"), "expires_in": 3600
                })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .and(header(
            "authorization",
            format!("Bearer {new_access}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(5, 7)))
        .expect(3)
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(expired));
    let client = Arc::new(client);
    let mut handles = Vec::new();
    for _ in 0..3 {
        let c = client.clone();
        handles.push(tokio::spawn(async move { c.get_issue(5).await }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap().unwrap().id, 5);
    }
}

#[tokio::test]
async fn identity_sessions_refresh_at_auth_refresh_and_keep_the_old_refresh_token() {
    let server = MockServer::start().await;
    let refresh = fixture_token(&json!({"type": "refresh", "sub": "12", "exp": now() + 9999}));
    let old = Tokens {
        access_token: fixture_token(&json!({"type": "access", "sub": "12", "exp": now() + 5})),
        refresh_token: refresh.clone(),
        expires_at: Some(now() + 5),
    };
    let new_access = fixture_token(&json!({"type": "access", "sub": "12", "exp": now() + 3600}));
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/refresh"))
        .and(body_json(json!({"refresh_token": refresh})))
        // /auth/refresh answers only {access_token, token_type}.
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": new_access, "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .and(header(
            "authorization",
            format!("Bearer {new_access}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(5, 12)))
        .mount(&server)
        .await;
    let (client, store) = client_with(&server, Some(old));
    client.get_issue(5).await.unwrap();
    assert_eq!(
        store.tokens.lock().unwrap().clone().unwrap().refresh_token,
        refresh
    );
}

#[tokio::test]
async fn tokens_never_appear_in_errors_or_debug_output() {
    let server = MockServer::start().await;
    let tokens = session("leakcheck", "leakcheck-r");
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/9"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({"error": "boom"})))
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(tokens.clone()));
    let err = client.get_issue(9).await.unwrap_err();
    for shown in [format!("{err}"), format!("{err:?}"), format!("{tokens:?}")] {
        assert!(
            !shown.contains(&tokens.access_token) && !shown.contains(&tokens.refresh_token),
            "{shown}"
        );
    }
    // Transport failures name the problem, not the credential.
    let dead_store = Arc::new(MemStore::default());
    *dead_store.tokens.lock().unwrap() = Some(tokens.clone());
    let dead = ElderClient::new(
        Config {
            base_url: "http://127.0.0.1:1".into(),
            ..Config::default()
        },
        dead_store,
    )
    .expect("client");
    let err = dead.get_issue(1).await.unwrap_err();
    assert!(matches!(err, ElderError::Transport(_)), "{err}");
    assert!(!err.to_string().contains(&tokens.access_token));
}

#[tokio::test]
async fn the_authorization_header_is_only_ever_sent_to_authenticated_calls() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(|req: &Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "status": "operational", "service": "elder", "version": "1", "environment": "t",
                "saw_auth": req.headers.contains_key("authorization")
            }))
        })
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(session("a", "r")));
    client.status().await.unwrap();
    assert!(
        !server.received_requests().await.unwrap()[0]
            .headers
            .contains_key("authorization")
    );
}

#[tokio::test]
async fn redirects_are_never_followed_so_secrets_are_not_replayed() {
    let target = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&target)
        .await;
    let server = MockServer::start().await;
    let location = format!("{}/captured", target.uri());
    for code in [307u16, 308] {
        Mock::given(method("POST"))
            .and(path("/api/v1/portal-auth/refresh"))
            .respond_with(ResponseTemplate::new(code).insert_header("location", location.as_str()))
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/api/v1/sso/oidc/callback"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", location.as_str()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "Authentication required"})),
        )
        .mount(&server)
        .await;
    let (client, _) = client_with(&server, Some(session("a", "r")));
    // 401 -> refresh answers 307: refresh fails loud, body not replayed.
    let err = client.get_issue(5).await.unwrap_err();
    assert!(matches!(err, ElderError::SessionExpired { .. }), "{err}");
    // The OIDC callback (code in the query) answering 307 is an error too.
    let err = client
        .oidc_complete(3, "SECRET-CODE", "r")
        .await
        .unwrap_err();
    assert!(
        matches!(err, ElderError::Status { status: 307, .. }),
        "{err}"
    );
    assert!(
        target.received_requests().await.unwrap().is_empty(),
        "redirect was followed"
    );
}
