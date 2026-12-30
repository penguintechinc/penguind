//! `penguin_sdk::Module` implementation for `elder`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use elder_client::{Config as ClientConfig, ElderClient, ElderError};
use penguin_client_opts::{CF_ACCESS_FLAG, ConnectOptions};
use penguin_sdk::{
    CommandResult, CommandSpec, HealthLevel, HealthReport, HostServices, Module, ModuleError,
    ModuleInfo, ModuleState, Status,
};

use crate::commands;
use crate::core::ModuleConfig;
use crate::login::LoginShared;
use crate::metrics::ElderMetrics;
use crate::store::SecretTokenStore;

/// PostHog flag gating the whole elder module; default OFF (unseen = off).
pub const ELDER_FLAG: &str = "penguind.elder";

/// Fail-loud refusal used when [`ELDER_FLAG`] is off.
fn flag_off_error() -> ModuleError {
    ModuleError::new(format!(
        "elder is disabled: feature flag '{ELDER_FLAG}' is off"
    ))
}

const PROBE_CACHE_TTL: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Whether the Elder API answered the most recent unauthenticated probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Operational,
    Unreachable,
}

impl Reach {
    /// Stable lowercase label for status output.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Operational => "operational",
            Self::Unreachable => "unreachable",
        }
    }
}

/// A probe result plus the time it was taken, cached so health checks do not
/// hammer Elder.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Probe {
    pub(crate) reach: Reach,
    pub(crate) checked_at: SystemTime,
}

/// Shared interior state of an `ElderModule`, set once at `init`.
struct Inner {
    host: OnceLock<Arc<dyn HostServices>>,
    config: OnceLock<ModuleConfig>,
    client: OnceLock<Arc<ElderClient>>,
    metrics: OnceLock<ElderMetrics>,
    login: Arc<LoginShared>,
    running: AtomicBool,
    last_probe: StdMutex<Option<Probe>>,
}

impl Inner {
    const UNINITIALISED: &'static str = "elder module used before init";

    /// Builds an un-initialised module; `init` populates the rest.
    fn new() -> Self {
        Self {
            host: OnceLock::new(),
            config: OnceLock::new(),
            client: OnceLock::new(),
            metrics: OnceLock::new(),
            login: Arc::new(LoginShared::default()),
            running: AtomicBool::new(false),
            last_probe: StdMutex::new(None),
        }
    }
}

/// Standalone `elder` module wrapping [`elder_client::ElderClient`].
#[derive(Clone)]
pub struct ElderModule {
    inner: Arc<Inner>,
}

impl Default for ElderModule {
    /// An un-initialised module, same as [`ElderModule::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl ElderModule {
    /// Constructs a fresh, un-initialised [`ElderModule`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner::new()),
        }
    }

    /// The host services handle. Panics before `init`.
    pub(crate) fn host(&self) -> &Arc<dyn HostServices> {
        self.inner.host.get().expect(Inner::UNINITIALISED)
    }

    /// The parsed module config. Panics before `init`.
    pub(crate) fn config(&self) -> &ModuleConfig {
        self.inner.config.get().expect(Inner::UNINITIALISED)
    }

    /// The shared Elder client. Panics before `init`.
    pub(crate) fn client(&self) -> &Arc<ElderClient> {
        self.inner.client.get().expect(Inner::UNINITIALISED)
    }

    /// The registered metric handles. Panics before `init`.
    pub(crate) fn metrics(&self) -> &ElderMetrics {
        self.inner.metrics.get().expect(Inner::UNINITIALISED)
    }

    /// The shared login state.
    pub(crate) fn login(&self) -> &Arc<LoginShared> {
        &self.inner.login
    }

    /// Runs `fut`, counting it in `elder_api_requests_total` and, on error,
    /// `elder_api_errors_total`.
    pub(crate) async fn call<T>(
        &self,
        fut: impl std::future::Future<Output = Result<T, ElderError>>,
    ) -> Result<T, ElderError> {
        self.metrics().api_requests_total.inc();
        let result = fut.await;
        if result.is_err() {
            self.metrics().api_errors_total.inc();
        }
        result
    }

    /// Cached unauthenticated reachability probe shared by `health()`.
    pub(crate) async fn probe(&self) -> Probe {
        {
            let cached = self.inner.last_probe.lock().expect("probe mutex poisoned");
            if let Some(probe) = *cached
                && let Ok(age) = SystemTime::now().duration_since(probe.checked_at)
                && age < PROBE_CACHE_TTL
            {
                return probe;
            }
        }
        let attempt = self.call(self.client().status());
        let reach = match tokio::time::timeout(PROBE_TIMEOUT, attempt).await {
            Ok(Ok(status)) if status.status == "operational" => Reach::Operational,
            _ => Reach::Unreachable,
        };
        let probe = Probe {
            reach,
            checked_at: SystemTime::now(),
        };
        *self.inner.last_probe.lock().expect("probe mutex poisoned") = Some(probe);
        probe
    }
}

/// [`penguin_sdk::Factory`] for the built-in `"elder"` module.
pub fn factory() -> Box<dyn Module> {
    Box::new(ElderModule::new())
}

#[async_trait]
impl Module for ElderModule {
    /// Returns static module identity metadata.
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "elder".to_string(),
            version: "1.0.0".to_string(),
            description: "Elder platform CLI: OIDC login, profile and assigned issues".to_string(),
            license_feature: String::new(),
        }
    }

    /// Checks the flag, parses config, builds the client over the secret-store
    /// token store, and registers metrics. Fails if already initialised.
    async fn init(&self, host: Arc<dyn HostServices>) -> Result<(), ModuleError> {
        if self.inner.client.get().is_some() {
            return Err(ModuleError::new("elder module already initialised"));
        }
        if !host.license().feature_enabled(ELDER_FLAG) {
            host.logger().warn(
                "elder refused to initialise: feature flag is off",
                &[("flag", ELDER_FLAG)],
            );
            return Err(flag_off_error());
        }
        let raw = host.config();
        let cfg: ModuleConfig = if raw.is_empty() {
            ModuleConfig::default()
        } else {
            serde_norway::from_slice(&raw)
                .map_err(|err| ModuleError::new(format!("parse elder config: {err}")))?
        };
        crate::config::validate(&cfg)
            .map_err(|err| ModuleError::new(format!("invalid elder config: {err}")))?;

        let store = Arc::new(SecretTokenStore::new(host.secrets()));
        let options = ConnectOptions::for_flag(host.license().feature_enabled(CF_ACCESS_FLAG))
            .map_err(|err| ModuleError::new(format!("cloudflare access: {err}")))?;
        let client = ElderClient::new_with_options(
            ClientConfig {
                base_url: cfg.base_url.clone(),
                timeout: Duration::from_secs(cfg.timeout_secs),
                ..ClientConfig::default()
            },
            store,
            options,
        )
        .map_err(|err| ModuleError::new(format!("create elder client: {err}")))?;
        let metrics = ElderMetrics::register(host.metrics().as_ref())
            .map_err(|err| ModuleError::new(format!("register elder metrics: {err}")))?;

        host.logger().info(
            "elder module initialized",
            &[("base_url", crate::core::redact_url(&cfg.base_url).as_str())],
        );
        let _ = self.inner.client.set(Arc::new(client));
        let _ = self.inner.host.set(host);
        let _ = self.inner.config.set(cfg);
        let _ = self.inner.metrics.set(metrics);
        Ok(())
    }

    /// Marks the module running; idempotent.
    async fn start(&self) -> Result<(), ModuleError> {
        if self.inner.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.metrics().up.set(1.0);
        self.host().logger().info("elder module started", &[]);
        Ok(())
    }

    /// Marks the module stopped and cancels any pending login; idempotent.
    async fn stop(&self) -> Result<(), ModuleError> {
        self.inner.login.cancel();
        if !self.inner.running.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        self.metrics().up.set(0.0);
        self.host().logger().info("elder module stopped", &[]);
        Ok(())
    }

    /// Reports run state plus non-secret detail (config view, session, login).
    async fn status(&self) -> Result<Status, ModuleError> {
        let state = if self.inner.running.load(Ordering::SeqCst) {
            ModuleState::Running
        } else {
            ModuleState::Stopped
        };
        let probe = self.probe().await;
        let mut detail = HashMap::new();
        detail.insert("base_url".to_string(), self.config().view().base_url);
        detail.insert("server".to_string(), probe.reach.as_str().to_string());
        detail.insert(
            "login".to_string(),
            self.inner.login.phase().label().to_string(),
        );
        let session = self
            .client()
            .session()
            .await
            .map_err(|err| ModuleError::new(err.to_string()))?;
        detail.insert("logged_in".to_string(), session.is_some().to_string());
        Ok(Status { state, detail })
    }

    /// Reports health from a cached unauthenticated reachability probe.
    async fn health(&self) -> HealthReport {
        let probe = self.probe().await;
        let (level, message) = match probe.reach {
            Reach::Operational => (HealthLevel::Healthy, "OK".to_string()),
            Reach::Unreachable => (HealthLevel::Degraded, "Elder unreachable".to_string()),
        };
        HealthReport {
            level,
            message,
            checked_at: probe.checked_at,
        }
    }

    /// Returns the elder command tree.
    fn commands(&self) -> Vec<CommandSpec> {
        commands::command_tree()
    }

    /// Routes a command invocation to its handler, refusing when the flag is off.
    async fn dispatch(
        &self,
        path: &[String],
        flags: &HashMap<String, String>,
        args: &[String],
    ) -> Result<CommandResult, ModuleError> {
        let host = self
            .inner
            .host
            .get()
            .ok_or_else(|| ModuleError::new(Inner::UNINITIALISED))?;
        if !host.license().feature_enabled(ELDER_FLAG) {
            return Err(flag_off_error());
        }
        commands::dispatch(self, path, flags, args).await
    }

    /// Returns the JSON schema for the module config.
    fn config_schema(&self) -> Option<Vec<u8>> {
        Some(crate::config::CONFIG_SCHEMA.as_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::LoginPhase;
    use crate::testutil::FakeHost;
    use elder_client::Tokens;
    use elder_client::jwt::fixture_token;
    use penguin_sdk::SecretStore;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// An unsigned portal access JWT expiring `secs` from now (negative = past).
    fn portal_access(tag: &str, secs: i64) -> String {
        fixture_token(
            &json!({"type":"portal_user","sub":"7","tag":tag,"exp":(now() as i64 + secs) as u64}),
        )
    }

    /// A portal refresh JWT.
    fn portal_refresh(tag: &str) -> String {
        fixture_token(&json!({"type":"portal_refresh","sub":"7","tag":tag,"exp":now()+86_400}))
    }

    /// An identity (password-login) access JWT.
    fn identity_access(secs: i64) -> String {
        fixture_token(&json!({"type":"access","sub":"12","exp":(now() as i64 + secs) as u64}))
    }

    /// Seeds the host's secret store with a stored session.
    async fn seed(host: &FakeHost, tokens: &Tokens) {
        host.secrets
            .set("session", &serde_json::to_vec(tokens).unwrap())
            .await
            .unwrap();
    }

    /// A healthy portal session expiring in an hour.
    fn portal_session() -> Tokens {
        Tokens {
            access_token: portal_access("good", 3600),
            refresh_token: portal_refresh("good-r"),
            expires_at: Some(now() + 3600),
        }
    }

    /// Initialises a module against `base_url` with `extra` config keys merged.
    async fn module_for(
        base_url: &str,
        extra: Value,
        session: Option<Tokens>,
    ) -> (
        ElderModule,
        Arc<crate::testutil::RecordingLogger>,
        Arc<crate::testutil::InMemorySecretStore>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut host = FakeHost::new(dir.path().to_path_buf());
        let mut cfg = json!({"base_url": base_url, "timeout_secs": 5});
        cfg.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        host.config = serde_json::to_vec(&cfg).unwrap();
        if let Some(tokens) = &session {
            seed(&host, tokens).await;
        }
        let (logger, secrets) = (host.logger.clone(), host.secrets.clone());
        let module = ElderModule::new();
        module.init(Arc::new(host)).await.expect("init");
        module.start().await.expect("start");
        (module, logger, secrets, dir)
    }

    /// Dispatches `path` with `flags`/`args` against `module`.
    async fn run(
        module: &ElderModule,
        path: &[&str],
        flags: &[(&str, &str)],
        args: &[&str],
    ) -> Result<CommandResult, ModuleError> {
        let path: Vec<String> = path.iter().map(|s| s.to_string()).collect();
        let flags: HashMap<String, String> = flags
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        module.dispatch(&path, &flags, &args).await
    }

    fn issue(id: i64, assignee: i64) -> Value {
        json!({"id":id,"title":format!("Issue {id}"),"description":"details","status":"open",
               "priority":"high","issue_type":"support","reporter_id":1,"assignee_id":assignee,
               "created_at":"Wed, 02 Dec 2026 10:00:00 GMT","updated_at":"Wed, 02 Dec 2026 10:00:00 GMT"})
    }

    fn page(items: Vec<Value>) -> Value {
        let total = items.len();
        json!({"items":items,"total":total,"page":1,"per_page":50,"pages":1})
    }

    /// Asserts no secret appears in the outputs, errors or log lines.
    fn assert_no_leak(secrets: &[&str], haystacks: &[String]) {
        for h in haystacks {
            for s in secrets {
                assert!(!h.contains(s), "secret leaked: {h}");
            }
        }
    }

    #[tokio::test]
    async fn second_init_fails_loudly_and_keeps_first_state() {
        let dir = tempfile::tempdir().unwrap();
        let module = ElderModule::new();
        module
            .init(Arc::new(FakeHost::new(dir.path().to_path_buf())))
            .await
            .expect("first init");
        let err = module
            .init(Arc::new(FakeHost::new(dir.path().to_path_buf())))
            .await
            .expect_err("second init must fail");
        assert!(err.to_string().contains("already initialised"));
    }

    #[tokio::test]
    async fn init_and_dispatch_are_refused_when_the_flag_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let module = ElderModule::new();
        let err = module
            .init(Arc::new(
                FakeHost::new(dir.path().to_path_buf()).with_flags(false),
            ))
            .await
            .expect_err("flag off must refuse init");
        assert!(
            err.to_string().contains("penguind.elder") && err.to_string().contains("off"),
            "{err}"
        );

        // Flag flips off after a successful init: dispatch refuses too.
        let flipped = ElderModule::new();
        let _ = flipped.inner.host.set(Arc::new(
            FakeHost::new(dir.path().to_path_buf()).with_flags(false),
        ));
        let err = run(&flipped, &["status"], &[], &[])
            .await
            .expect_err("refused");
        assert!(err.to_string().contains("penguind.elder"), "{err}");

        // Dispatch before init is an error, never a panic.
        let err = run(&ElderModule::new(), &["status"], &[], &[])
            .await
            .expect_err("uninit");
        assert!(err.to_string().contains("before init"), "{err}");
    }

    #[tokio::test]
    async fn invalid_and_secret_bearing_config_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for cfg in [
            json!({"client_secret": "x"}),
            json!({"token": "x"}),
            json!({"base_url": "ftp://nope"}),
            json!({"timeout_secs": 0}),
        ] {
            let mut host = FakeHost::new(dir.path().to_path_buf());
            host.config = serde_json::to_vec(&cfg).unwrap();
            let err = ElderModule::new()
                .init(Arc::new(host))
                .await
                .expect_err("refused");
            assert!(!err.to_string().contains("\"x\""), "{err}");
        }
    }

    #[test]
    fn client_default_origin_matches_the_core_constant() {
        assert_eq!(
            elder_client::DEFAULT_BASE_URL,
            crate::core::DEFAULT_BASE_URL
        );
        assert_eq!(
            elder_client::config::DEFAULT_TIMEOUT.as_secs(),
            crate::core::DEFAULT_TIMEOUT_SECS
        );
    }

    #[tokio::test]
    async fn whoami_reads_the_portal_profile_and_never_leaks_tokens() {
        let server = MockServer::start().await;
        let tokens = portal_session();
        Mock::given(method("GET"))
            .and(path("/api/v1/portal-auth/me"))
            .and(header(
                "authorization",
                format!("Bearer {}", tokens.access_token).as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id":7,"username":"ann@x.io","email":"ann@x.io","full_name":"Ann","tenant_id":1,
                "tenant_role":"admin","global_role":null,"is_active":true})))
            .expect(1)
            .mount(&server)
            .await;
        let (module, logger, _s, _d) =
            module_for(&server.uri(), json!({}), Some(tokens.clone())).await;
        let out = run(&module, &["whoami"], &[], &[]).await.expect("whoami");
        assert!(
            out.output.contains("principal: portal_user") && out.output.contains("ann@x.io"),
            "{}",
            out.output
        );
        let json: Value = serde_json::from_slice(&out.json).unwrap();
        assert_eq!(
            (json["id"].as_i64(), json["principal"].as_str()),
            (Some(7), Some("portal_user"))
        );
        assert_no_leak(
            &[&tokens.access_token, &tokens.refresh_token],
            &[
                out.output,
                String::from_utf8_lossy(&out.json).into_owned(),
                logger.lines().join("\n"),
            ],
        );
        assert_eq!(module.metrics().api_requests_total.get(), 1.0);
    }

    #[tokio::test]
    async fn not_logged_in_commands_fail_loud() {
        let server = MockServer::start().await;
        let (module, _l, _s, _d) = module_for(&server.uri(), json!({}), None).await;
        for (path, args) in [
            (vec!["whoami"], vec![]),
            (vec!["issues"], vec![]),
            (vec!["issue"], vec!["3"]),
        ] {
            let err = run(&module, &path, &[("all", "true")], &args)
                .await
                .expect_err("must fail");
            assert!(err.to_string().contains("not logged in"), "{err}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        assert_eq!(module.metrics().api_errors_total.get(), 3.0);
    }

    #[tokio::test]
    async fn issues_for_a_portal_session_needs_an_explicit_scope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/portal-auth/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":7})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/issues"))
            .and(query_param("assignee_id", "12"))
            .and(query_param("status", "open"))
            .and(query_param("priority", "high"))
            .and(query_param("page", "1"))
            .and(query_param("per_page", "25"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(vec![issue(1, 12)])))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/issues"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(page(vec![issue(1, 12), issue(2, 9)])),
            )
            .mount(&server)
            .await;
        let (module, ..) = module_for(&server.uri(), json!({}), Some(portal_session())).await;
        // "mine" is unresolvable for a portal user: fails loud, no issues call.
        let err = run(&module, &["issues"], &[], &[])
            .await
            .expect_err("portal 'mine'");
        assert!(
            err.to_string().contains("--assignee-id") && err.to_string().contains("--all"),
            "{err}"
        );
        // Explicit assignee + filters + paging are forwarded exactly.
        let out = run(
            &module,
            &["issues"],
            &[
                ("assignee-id", "12"),
                ("status", "open"),
                ("priority", "high"),
                ("page", "1"),
                ("per-page", "25"),
            ],
            &[],
        )
        .await
        .expect("filtered");
        assert!(
            out.output.contains("#1 [open/high] Issue 1 (assignee 12)"),
            "{}",
            out.output
        );
        assert!(out.output.contains("page 1/1 (1 total"), "{}", out.output);
        // --all drops the assignee filter.
        let all = run(&module, &["issues"], &[("all", "true")], &[])
            .await
            .expect("all");
        assert!(all.output.contains("Issue 2"), "{}", all.output);
        let json: Value = serde_json::from_slice(&all.json).unwrap();
        assert_eq!(json["total"], 2);
    }

    #[tokio::test]
    async fn issues_for_an_identity_session_default_to_my_id() {
        let server = MockServer::start().await;
        let tokens = Tokens {
            access_token: identity_access(3600),
            refresh_token: fixture_token(&json!({"type":"refresh","sub":"12","exp":now()+9999})),
            expires_at: Some(now() + 3600),
        };
        Mock::given(method("GET"))
            .and(path("/api/v1/profile/me"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id":12,"username":"jdoe","is_superuser":false})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/issues"))
            .and(query_param("assignee_id", "12"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(vec![issue(4, 12)])))
            .expect(1)
            .mount(&server)
            .await;
        let (module, ..) = module_for(&server.uri(), json!({}), Some(tokens)).await;
        let out = run(&module, &["issues"], &[], &[]).await.expect("mine");
        assert!(out.output.contains("#4"), "{}", out.output);
    }

    #[tokio::test]
    async fn bad_issue_arguments_are_refused_before_any_request() {
        let server = MockServer::start().await;
        let (module, ..) = module_for(&server.uri(), json!({}), Some(portal_session())).await;
        for flags in [
            vec![("all", "true"), ("per-page", "0")],
            vec![("all", "true"), ("per-page", "1001")],
            vec![("all", "true"), ("page", "0")],
            vec![("all", "true"), ("page", "x")],
            vec![("assignee-id", "0")],
            vec![("assignee-id", "abc")],
        ] {
            run(&module, &["issues"], &flags, &[])
                .await
                .expect_err(&format!("{flags:?}"));
        }
        for arg in ["abc", "0", "-3"] {
            run(&module, &["issue"], &[], &[arg]).await.expect_err(arg);
        }
        run(&module, &["issue"], &[], &[])
            .await
            .expect_err("missing id");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn issue_shows_one_issue_and_reports_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/issues/5"))
            .respond_with(ResponseTemplate::new(200).set_body_json(issue(5, 7)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/issues/6"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({"error":"Issue not found"})),
            )
            .mount(&server)
            .await;
        let (module, ..) = module_for(&server.uri(), json!({}), Some(portal_session())).await;
        let out = run(&module, &["issue"], &[], &["5"]).await.expect("issue");
        assert!(
            out.output.contains("#5 [open/high] Issue 5") && out.output.contains("details"),
            "{}",
            out.output
        );
        let err = run(&module, &["issue"], &[], &["6"])
            .await
            .expect_err("404");
        assert!(
            err.to_string().contains("404") && err.to_string().contains("Issue not found"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_expired_session_refreshes_and_persists_the_rotated_pair() {
        let server = MockServer::start().await;
        let expired = Tokens {
            access_token: portal_access("old", -30),
            refresh_token: portal_refresh("old-r"),
            expires_at: Some(now() - 30),
        };
        let (new_access, new_refresh) = (portal_access("new", 3600), portal_refresh("new-r"));
        Mock::given(method("POST"))
            .and(path("/api/v1/portal-auth/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": new_access, "refresh_token": new_refresh, "token_type":"Bearer","expires_in":3600})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/issues/5"))
            .and(header(
                "authorization",
                format!("Bearer {new_access}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(issue(5, 7)))
            .expect(1)
            .mount(&server)
            .await;
        let (module, logger, secrets, _d) =
            module_for(&server.uri(), json!({}), Some(expired.clone())).await;
        let out = run(&module, &["issue"], &[], &["5"])
            .await
            .expect("issue after refresh");
        let stored: Tokens =
            serde_json::from_slice(&secrets.get("session").await.unwrap()).unwrap();
        assert_eq!(
            (stored.access_token.clone(), stored.refresh_token.clone()),
            (new_access.clone(), new_refresh.clone())
        );
        assert_no_leak(
            &[
                &expired.access_token,
                &expired.refresh_token,
                &new_access,
                &new_refresh,
            ],
            &[out.output, logger.lines().join("\n")],
        );
    }

    #[tokio::test]
    async fn refresh_failure_surfaces_a_login_prompt_and_clears_the_session() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/issues/5"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(json!({"error":"Authentication required"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/portal-auth/refresh"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(json!({"error":"Invalid or expired refresh token"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let (module, _l, secrets, _d) =
            module_for(&server.uri(), json!({}), Some(portal_session())).await;
        let err = run(&module, &["issue"], &[], &["5"])
            .await
            .expect_err("fails loud");
        assert!(
            err.to_string().contains("refresh failed") && err.to_string().contains("login"),
            "{err}"
        );
        assert!(
            secrets.get("session").await.is_err(),
            "dead session removed from the secret store"
        );
    }

    #[tokio::test]
    async fn status_reports_server_session_and_login_without_secrets() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status":"operational","service":"elder","version":"4.0.1","environment":"alpha"})))
            .mount(&server)
            .await;
        let tokens = portal_session();
        let (module, ..) = module_for(&server.uri(), json!({}), Some(tokens.clone())).await;
        let out = run(&module, &["status"], &[], &[]).await.expect("status");
        assert_eq!(out.exit_code, 0);
        assert!(
            out.output.contains("server: operational (v4.0.1, alpha)"),
            "{}",
            out.output
        );
        assert!(
            out.output.contains("session: logged in (portal_user)"),
            "{}",
            out.output
        );
        let json: Value = serde_json::from_slice(&out.json).unwrap();
        assert_eq!(json["session"]["logged_in"], true);
        assert_eq!(json["login"]["phase"], "idle");
        assert!(json["config"].get("base_url").is_some());
        assert_no_leak(
            &[&tokens.access_token, &tokens.refresh_token],
            &[out.output, String::from_utf8_lossy(&out.json).into_owned()],
        );

        let st = module.status().await.expect("module status");
        assert_eq!(st.state, ModuleState::Running);
        assert_eq!(
            st.detail.get("server").map(String::as_str),
            Some("operational")
        );
        assert_eq!(st.detail.get("logged_in").map(String::as_str), Some("true"));
        assert_eq!(module.health().await.level, HealthLevel::Healthy);
        module.stop().await.expect("stop");
        assert_eq!(module.metrics().up.get(), 0.0);
    }

    #[tokio::test]
    async fn status_degrades_loudly_when_elder_is_unreachable() {
        let (module, ..) = module_for("http://127.0.0.1:1", json!({}), None).await;
        let out = run(&module, &["status"], &[], &[])
            .await
            .expect("status still renders");
        assert_eq!(out.exit_code, 1, "{}", out.output);
        assert!(
            out.output.contains("server: unreachable")
                && out.output.contains("session: not logged in"),
            "{}",
            out.output
        );
        let health = module.health().await;
        assert_eq!(health.level, HealthLevel::Degraded);
        assert!(health.message.contains("unreachable"));
    }

    /// Plays the browser: GETs `target` from the loopback listener behind
    /// `redirect_uri` and returns the raw response.
    async fn browser(redirect_uri: &str, query: &str) -> String {
        let addr = redirect_uri
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap()
            .to_string();
        let mut stream = tokio::net::TcpStream::connect(&addr)
            .await
            .expect("connect loopback");
        let req = format!("GET /callback{query} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    /// Waits until the login phase leaves `Pending` (bounded).
    async fn settled(module: &ElderModule) -> LoginPhase {
        for _ in 0..100 {
            let phase = module.login().phase();
            if phase != LoginPhase::Pending {
                return phase;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("login never settled");
    }

    /// Mounts Elder's authorize endpoint returning `state`.
    async fn mount_authorize(server: &MockServer, state: &str) {
        Mock::given(method("GET"))
            .and(path("/api/v1/sso/oidc/authorize/3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "authorization_url": format!("https://idp.example/auth?state={state}"), "state": state})))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn oidc_login_round_trip_stores_the_session_in_the_secret_store() {
        let server = MockServer::start().await;
        mount_authorize(&server, "STATE1").await;
        let (access, refresh) = (portal_access("login", 900), portal_refresh("login-r"));
        Mock::given(method("GET"))
            .and(path("/api/v1/sso/oidc/callback"))
            .and(query_param("code", "CODE-1"))
            .and(query_param("idp_id", "3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "user":{"id":7},"access_token":access,"refresh_token":refresh,"token_type":"Bearer","expires_in":900})))
            .expect(1)
            .mount(&server)
            .await;
        let (module, logger, secrets, _d) = module_for(&server.uri(), json!({}), None).await;
        let out = run(
            &module,
            &["login"],
            &[("idp-id", "3"), ("json", "true")],
            &[],
        )
        .await
        .expect("login starts");
        let started: Value = serde_json::from_slice(&out.json).unwrap();
        assert_eq!(
            started["authorization_url"],
            "https://idp.example/auth?state=STATE1"
        );
        let redirect = started["redirect_uri"].as_str().unwrap().to_string();
        assert!(
            redirect.starts_with("http://127.0.0.1:") && redirect.ends_with("/callback"),
            "{redirect}"
        );
        assert_eq!(module.login().phase(), LoginPhase::Pending);

        // A probe with the wrong state and a stray path must not complete it.
        assert!(
            browser(&redirect, "?code=EVIL&state=WRONG")
                .await
                .starts_with("HTTP/1.1 400")
        );
        assert_eq!(module.login().phase(), LoginPhase::Pending);
        // The real redirect completes it.
        let page = browser(&redirect, "?code=CODE-1&state=STATE1").await;
        assert!(
            page.starts_with("HTTP/1.1 200") && page.contains("Login complete"),
            "{page}"
        );
        assert_eq!(settled(&module).await, LoginPhase::Succeeded);

        let stored: Tokens =
            serde_json::from_slice(&secrets.get("session").await.unwrap()).unwrap();
        assert_eq!(
            (stored.access_token.as_str(), stored.refresh_token.as_str()),
            (access.as_str(), refresh.as_str())
        );
        let status = run(&module, &["status"], &[], &[]).await.expect("status");
        assert!(
            status.output.contains("login: succeeded")
                && status.output.contains("session: logged in"),
            "{}",
            status.output
        );
        assert_no_leak(
            &[&access, &refresh, "CODE-1", "EVIL"],
            &[out.output, logger.lines().join("\n"), status.output],
        );
    }

    #[tokio::test]
    async fn an_idp_error_redirect_fails_the_login_without_a_session() {
        let server = MockServer::start().await;
        mount_authorize(&server, "S2").await;
        let (module, _l, secrets, _d) = module_for(&server.uri(), json!({"idp_id": 3}), None).await;
        let out = run(&module, &["login"], &[], &[])
            .await
            .expect("idp_id from config");
        let redirect = out
            .output
            .split("will return to ")
            .nth(1)
            .or_else(|| out.output.split("return to ").nth(1))
            .unwrap();
        let redirect = redirect.split(';').next().unwrap().trim().to_string();
        let page = browser(&redirect, "?error=access_denied&state=S2").await;
        assert!(page.starts_with("HTTP/1.1 400"), "{page}");
        match settled(&module).await {
            LoginPhase::Failed(reason) => assert!(reason.contains("access_denied"), "{reason}"),
            other => panic!("{other:?}"),
        }
        assert!(secrets.get("session").await.is_err());
        let status = run(&module, &["status"], &[], &[]).await.expect("status");
        assert!(status.output.contains("login: failed"), "{}", status.output);
    }

    #[tokio::test]
    async fn a_failed_code_exchange_leaves_no_half_logged_in_state() {
        let server = MockServer::start().await;
        mount_authorize(&server, "S3").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/sso/oidc/callback"))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(json!({"error":"invalid_grant"})),
            )
            .mount(&server)
            .await;
        let (module, _l, secrets, _d) = module_for(&server.uri(), json!({}), None).await;
        let out = run(
            &module,
            &["login"],
            &[("idp-id", "3"), ("json", "true")],
            &[],
        )
        .await
        .expect("starts");
        let started: Value = serde_json::from_slice(&out.json).unwrap();
        let page = browser(
            started["redirect_uri"].as_str().unwrap(),
            "?code=BAD&state=S3",
        )
        .await;
        assert!(page.starts_with("HTTP/1.1 502"), "{page}");
        assert!(
            matches!(settled(&module).await, LoginPhase::Failed(r) if r.contains("invalid_grant"))
        );
        assert!(secrets.get("session").await.is_err());
    }

    #[tokio::test]
    async fn login_requires_an_idp_and_surfaces_elder_errors() {
        let server = MockServer::start().await;
        let (module, ..) = module_for(&server.uri(), json!({}), None).await;
        let err = run(&module, &["login"], &[], &[])
            .await
            .expect_err("no idp");
        assert!(err.to_string().contains("--idp-id"), "{err}");
        run(&module, &["login"], &[("idp-id", "0")], &[])
            .await
            .expect_err("idp < 1");
        run(&module, &["login"], &[("idp-id", "x")], &[])
            .await
            .expect_err("idp NaN");
        // Elder cannot build the URL (IdP misconfigured): loud error, no listener left pending.
        Mock::given(method("GET"))
            .and(path("/api/v1/sso/oidc/authorize/9"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error":"IdP configuration not found"})),
            )
            .mount(&server)
            .await;
        let err = run(&module, &["login"], &[("idp-id", "9")], &[])
            .await
            .expect_err("elder 400");
        assert!(
            err.to_string().contains("IdP configuration not found"),
            "{err}"
        );
        assert_eq!(module.login().phase(), LoginPhase::Idle);
    }

    #[tokio::test]
    async fn stop_cancels_a_pending_login() {
        let server = MockServer::start().await;
        mount_authorize(&server, "S4").await;
        let (module, ..) = module_for(&server.uri(), json!({}), None).await;
        run(&module, &["login"], &[("idp-id", "3")], &[])
            .await
            .expect("starts");
        assert_eq!(module.login().phase(), LoginPhase::Pending);
        module.stop().await.expect("stop");
        assert!(matches!(module.login().phase(), LoginPhase::Failed(r) if r == "cancelled"));
    }

    #[tokio::test]
    async fn login_can_be_retried_on_a_fixed_port_while_the_first_is_pending() {
        let server = MockServer::start().await;
        mount_authorize(&server, "S5").await;
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let (module, ..) = module_for(&server.uri(), json!({"login_port": port}), None).await;
        for _ in 0..2 {
            let out = run(
                &module,
                &["login"],
                &[("idp-id", "3"), ("json", "true")],
                &[],
            )
            .await
            .expect("login (retry) must rebind the fixed port");
            let v: Value = serde_json::from_slice(&out.json).unwrap();
            assert_eq!(
                v["redirect_uri"],
                format!("http://127.0.0.1:{port}/callback")
            );
        }
        assert_eq!(module.login().phase(), LoginPhase::Pending);
    }

    #[tokio::test]
    async fn plain_http_to_a_remote_host_is_refused_at_init() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = FakeHost::new(dir.path().to_path_buf());
        host.config = serde_json::to_vec(&json!({"base_url": "http://elder.example"})).unwrap();
        let err = ElderModule::new()
            .init(Arc::new(host))
            .await
            .expect_err("refused");
        assert!(err.to_string().contains("https"), "{err}");
    }

    #[tokio::test]
    async fn unknown_commands_are_refused() {
        let server = MockServer::start().await;
        let (module, ..) = module_for(&server.uri(), json!({}), None).await;
        let err = run(&module, &["bogus"], &[], &[])
            .await
            .expect_err("unknown");
        assert!(err.to_string().contains("unknown elder command"), "{err}");
    }
}
