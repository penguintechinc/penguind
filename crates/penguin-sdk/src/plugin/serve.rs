//! The plugin-side entry point: [`serve`] is what a Rust plugin binary's
//! `main()` calls, mirroring the Go SDK's `sdk.Serve(module)`.
//!
//! ## Startup sequence (why the ordering is what it is)
//!
//! 1. [`crate::plugin::handshake::require_magic_cookie_or_exit`] — cheapest
//!    possible failure path, runs before a tokio runtime even exists.
//! 2. Generate our AutoMTLS identity and read the host's certificate from
//!    `PLUGIN_CLIENT_CERT`. Either failing is fatal: without them there is no
//!    way to complete the handshake at all.
//! 3. Create a short-path private socket directory and bind the unix
//!    listener. Binding (not accepting) is enough for the OS to start
//!    queuing the host's connection attempt.
//! 4. Print the handshake line and flush. From this instant the host may
//!    connect at any time.
//! 5. Start serving `ModuleService`, `grpc.health.v1.Health`,
//!    `GRPCController`, `GRPCStdio`, and `GRPCBroker` — and mark the health
//!    service `SERVING` immediately, matching go-plugin's own convention
//!    that a passing health check proves the gRPC server exists, not that
//!    the module behind it has finished initialising (see
//!    `penguin-goplugin-host::client`'s doc comment on the same point from
//!    the host's side). The single health check `PluginProcess::launch`
//!    performs would otherwise race step 6 below and could fail spuriously.
//! 6. Concurrently: dial the host's `HostService` over the broker's id=1
//!    leg and call [`Module::init`] with it. If that leg cannot be reached
//!    within a bounded timeout, `init` is not called and `start` fails. Either
//!    way, once this step finishes the readiness gate opens and
//!    `ModuleServiceImpl`'s `start`/`stop`/`status`/`health`/`dispatch`
//!    handlers — which were blocked waiting for it — proceed. This is the
//!    ordering guarantee: `Module::init` always completes before the module is
//!    usable, without delaying the health check that proves the plugin started
//!    at all.
//! 7. Wait for `GRPCController.Shutdown` (or the server future ending on its
//!    own) and exit.

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rand::Rng as _;
use rustls::pki_types::CertificateDer;
use tokio::net::UnixListener;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use tonic::transport::{Channel, Server};

use penguin_proto::goplugin;
use penguin_proto::sdk::v1::module_service_server::ModuleServiceServer;

use crate::host::HostServices;
use crate::module::Module;
use crate::plugin::broker::{self, BrokerService, BrokerState, HOST_SERVICE_BROKER_ID};
use crate::plugin::error::PluginError;
use crate::plugin::handshake;
use crate::plugin::hostservices::RemoteHostServices;
use crate::plugin::log_bridge;
use crate::plugin::mtls::{self, PluginIdentity};
use crate::plugin::services::{ControllerImpl, ModuleServiceImpl, StdioImpl};
use crate::plugin::tls_incoming::TlsIncoming;

/// Overall budget for "dial broker id 1, complete TLS, prefetch cached
/// `HostServices` state" before failing. Generous enough for a real host under
/// load, short enough that a plugin loaded by a host that never serves this leg
/// reports it quickly.
const HOST_SERVICES_TIMEOUT: Duration = Duration::from_secs(8);

/// The go-plugin server (plugin-process) entry point: builds a private
/// tokio runtime, serves `module` until the host tells us to stop, then
/// exits the process. Never returns.
///
/// Call this — and nothing else — from `main()`:
///
/// ```ignore
/// fn main() {
///     penguin_sdk::plugin::serve(Box::new(MyModule::default()));
/// }
/// ```
pub fn serve(module: Box<dyn Module>) -> ! {
    handshake::require_magic_cookie_or_exit();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("penguin-sdk: failed to start tokio runtime: {e}");
            std::process::exit(1);
        }
    };

    let module: Arc<dyn Module> = Arc::from(module);
    runtime.block_on(serve_async(module));
    std::process::exit(0);
}

/// The async body of [`serve`], split out so the fatal-vs-recoverable error
/// handling described in the module doc comment reads as a straight line.
async fn serve_async(module: Arc<dyn Module>) {
    mtls::ensure_crypto_provider_installed();

    let identity = generate_identity_or_exit();
    let host_cert = read_host_cert_or_exit();
    let (listener, socket_path) = bind_listener_or_exit();

    let handshake_line = handshake::build_line(&socket_path, identity.cert_der.as_ref());
    if let Err(e) = handshake::print_and_flush(&handshake_line) {
        eprintln!("penguin-sdk: failed to print handshake line: {e}");
        std::process::exit(1);
    }

    let server_tls = match mtls::build_server_tls_config(&identity, host_cert.clone()) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("penguin-sdk: failed to build server TLS config: {e}");
            std::process::exit(1);
        }
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
    let incoming = TlsIncoming { listener, acceptor };

    let (health_reporter, health_service) = tonic_health::server::health_reporter();
    // go-plugin convention: SERVING reflects "the gRPC server is up", not
    // "the module finished initialising" — see the module doc comment.
    health_reporter
        .set_service_status("plugin", tonic_health::ServingStatus::Serving)
        .await;

    let (ready_tx, ready_rx) = watch::channel(false);
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let broker_state = BrokerState::new();

    let host_error = Arc::new(OnceLock::new());
    let module_service = ModuleServiceImpl {
        module: Arc::clone(&module),
        ready: ready_rx,
        host_error: Arc::clone(&host_error),
    };
    let controller_service = ControllerImpl::new(shutdown_tx);
    let broker_service = BrokerService(Arc::clone(&broker_state));

    let router = Server::builder()
        .add_service(ModuleServiceServer::new(module_service))
        .add_service(health_service)
        .add_service(goplugin::grpc_controller_server::GrpcControllerServer::new(
            controller_service,
        ))
        .add_service(goplugin::grpc_stdio_server::GrpcStdioServer::new(StdioImpl))
        .add_service(goplugin::grpc_broker_server::GrpcBrokerServer::new(
            broker_service,
        ));

    let shutdown_signal = async {
        let _ = shutdown_rx.await;
    };
    let server_handle =
        tokio::spawn(router.serve_with_incoming_shutdown(incoming, shutdown_signal));

    // Step 6: run concurrently with the server above so the health check in
    // step 5 is never delayed by it.
    tokio::spawn(run_init_sequence(
        module,
        broker_state,
        identity,
        host_cert,
        ready_tx,
        host_error,
    ));

    let _ = server_handle.await;
}

/// Calls [`Module::init`]. A module whose init fails is still served, so it can
/// report its state, and `start` fails with the cause.
async fn init_module(
    module: &dyn Module,
    host: Arc<dyn HostServices>,
    host_error: &OnceLock<String>,
) {
    // First, so that what `init` itself reports reaches the host.
    log_bridge::install(host.logger());
    if let Err(e) = module.init(host).await {
        tracing::error!(error = %e, "Module::init failed");
        // The only writer, so the cell cannot already be set.
        let _ = host_error.set(format!("module init failed: {e}"));
    }
}

/// Dials the host's `HostService`, calls [`Module::init`], and opens the
/// readiness gate every `ModuleServiceImpl` handler but
/// `info`/`commands`/`config_schema` is waiting on. When the host cannot be
/// reached, or does not deliver the config and data directory, `init` is not
/// called and `host_error` makes `start` fail.
async fn run_init_sequence(
    module: Arc<dyn Module>,
    broker_state: Arc<BrokerState>,
    identity: PluginIdentity,
    host_cert: CertificateDer<'static>,
    ready_tx: watch::Sender<bool>,
    host_error: Arc<OnceLock<String>>,
) {
    let flags = module.feature_flags();
    match build_host_services(broker_state, &identity, host_cert, flags).await {
        Ok(host_services) => {
            init_module(module.as_ref(), host_services, &host_error).await;
        }
        Err(e) => {
            tracing::error!(error = %e, "module not initialised");
            // The only writer, so the cell cannot already be set.
            let _ = host_error.set(e.to_string());
        }
    }
    let _ = ready_tx.send(true);
}

/// Attempts the broker id=1 dial and TLS connect and prefetches over it,
/// within [`HOST_SERVICES_TIMEOUT`]. A host that cannot be reached is an
/// error: running on empty config and a temporary data directory would replace
/// the operator's settings, and the module's recorded state, with defaults.
async fn build_host_services(
    broker_state: Arc<BrokerState>,
    identity: &PluginIdentity,
    host_cert: CertificateDer<'static>,
    flags: &'static [&'static str],
) -> Result<Arc<dyn HostServices>, PluginError> {
    let deadline = Instant::now() + HOST_SERVICES_TIMEOUT;
    let attempt = connect_host(broker_state, identity, host_cert);
    host_services_over(attempt, deadline, flags).await
}

async fn host_services_over(
    attempt: impl Future<Output = Result<Channel, PluginError>>,
    deadline: Instant,
    flags: &'static [&'static str],
) -> Result<Arc<dyn HostServices>, PluginError> {
    let channel = tokio::time::timeout_at(deadline, attempt)
        .await
        .map_err(|_| PluginError::HostConnect("timed out".to_string()))??;
    remote_host_services(channel, deadline, flags).await
}

async fn connect_host(
    broker_state: Arc<BrokerState>,
    identity: &PluginIdentity,
    host_cert: CertificateDer<'static>,
) -> Result<Channel, PluginError> {
    let socket_path = broker_state.dial(HOST_SERVICE_BROKER_ID).await?;
    let connect = broker::connect_host_channel(socket_path, identity, host_cert);
    tokio::time::timeout(broker::CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| PluginError::HostConnect("TLS connect to HostService timed out".to_string()))?
}

/// Prefetches over a connected `channel`; failing or running past `deadline`
/// is an error. `flags` get whatever time is left; one that does not answer
/// is only unknown.
async fn remote_host_services(
    channel: Channel,
    deadline: Instant,
    flags: &'static [&'static str],
) -> Result<Arc<dyn HostServices>, PluginError> {
    let remote = tokio::time::timeout_at(deadline, RemoteHostServices::connect(channel))
        .await
        .map_err(|_| PluginError::HostConfig("timed out".to_string()))??;
    remote.prefetch_flags(flags, deadline).await;
    Ok(Arc::new(remote))
}

/// Generates the plugin's AutoMTLS identity, exiting the process on failure
/// — there is no degraded mode for "cannot generate our own certificate".
fn generate_identity_or_exit() -> PluginIdentity {
    match mtls::generate_plugin_identity() {
        Ok(identity) => identity,
        Err(e) => {
            eprintln!("penguin-sdk: failed to generate plugin identity: {e}");
            std::process::exit(1);
        }
    }
}

/// Reads and parses the host's certificate from `PLUGIN_CLIENT_CERT`,
/// exiting the process on failure — without it neither TLS role can be
/// configured.
fn read_host_cert_or_exit() -> CertificateDer<'static> {
    match mtls::read_host_cert_from_env() {
        Ok(cert) => cert,
        Err(e) => {
            eprintln!("penguin-sdk: {e}");
            std::process::exit(1);
        }
    }
}

/// Creates a private (mode 0700) temp directory and binds a unix listener
/// inside it at a deliberately short path — the `sun_path` limit is well
/// under 103 bytes on the platforms this SDK targets, so the directory name
/// itself must stay short too.
fn bind_listener_or_exit() -> (UnixListener, PathBuf) {
    match make_socket_dir() {
        Ok(dir) => {
            let socket_path = dir.join("s");
            match UnixListener::bind(&socket_path) {
                Ok(listener) => (listener, socket_path),
                Err(e) => {
                    eprintln!("penguin-sdk: failed to bind plugin listener: {e}");
                    std::process::exit(1);
                }
            }
        }
        Err(e) => {
            eprintln!("penguin-sdk: {e}");
            std::process::exit(1);
        }
    }
}

/// Creates a private, short-path temp directory under the platform temp dir
/// (mode 0700) to hold this plugin's listening socket.
fn make_socket_dir() -> Result<PathBuf, PluginError> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    let mut last_error: Option<std::io::Error> = None;
    for _attempt in 0..5 {
        let suffix: u16 = rand::rng().random();
        let dir = base.join(format!("pgp-{pid:x}-{suffix:x}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                set_private_permissions(&dir)?;
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(e);
                continue;
            }
            Err(e) => return Err(PluginError::Listener(e.to_string())),
        }
    }
    let message = last_error.map(|e| e.to_string()).unwrap_or_default();
    Err(PluginError::Listener(format!(
        "could not create a unique socket directory under {}: {message}",
        base.display()
    )))
}

/// Restricts `dir` to owner-only access (mode 0700), matching go-plugin's
/// own `ioutil.TempDir` + `os.Chmod` convention for the socket directory.
fn set_private_permissions(dir: &std::path::Path) -> Result<(), PluginError> {
    use std::os::unix::fs::PermissionsExt as _;
    let permissions = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir, permissions).map_err(|e| PluginError::Listener(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A module whose `init` fails; nothing else of it is used.
    struct Broken;

    #[async_trait::async_trait]
    impl Module for Broken {
        fn info(&self) -> crate::ModuleInfo {
            unimplemented!("not used")
        }
        async fn init(&self, _: Arc<dyn HostServices>) -> Result<(), crate::ModuleError> {
            Err(crate::ModuleError::new("the policy file is missing"))
        }
        async fn start(&self) -> Result<(), crate::ModuleError> {
            unimplemented!("not used")
        }
        async fn stop(&self) -> Result<(), crate::ModuleError> {
            unimplemented!("not used")
        }
        async fn status(&self) -> Result<crate::Status, crate::ModuleError> {
            unimplemented!("not used")
        }
        async fn health(&self) -> crate::HealthReport {
            unimplemented!("not used")
        }
        fn commands(&self) -> Vec<crate::CommandSpec> {
            unimplemented!("not used")
        }
        async fn dispatch(
            &self,
            _: &[String],
            _: &std::collections::HashMap<String, String>,
            _: &[String],
        ) -> Result<crate::CommandResult, crate::ModuleError> {
            unimplemented!("not used")
        }
        fn config_schema(&self) -> Option<Vec<u8>> {
            unimplemented!("not used")
        }
    }

    #[tokio::test]
    async fn an_unreachable_host_service_is_an_error_not_a_no_op_host() {
        let refused = async { Err(PluginError::HostConnect("refused".to_string())) };
        let deadline = Instant::now() + Duration::from_secs(5);
        let res = host_services_over(refused, deadline, &[]).await;
        assert!(matches!(res, Err(PluginError::HostConnect(_))));

        let deadline = Instant::now() + Duration::from_millis(50);
        let res = host_services_over(std::future::pending(), deadline, &[]).await;
        assert!(matches!(res, Err(PluginError::HostConnect(_))));
    }

    #[tokio::test]
    async fn a_failed_config_fetch_is_an_error_not_an_empty_config() {
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let deadline = Instant::now() + Duration::from_secs(5);
        let res = remote_host_services(channel, deadline, &[]).await;
        assert!(matches!(res, Err(PluginError::HostConfig(_))));
    }

    #[tokio::test]
    async fn the_modules_flags_are_known_when_init_runs() {
        use crate::plugin::hostservices::fake_host::{Flags, serve};
        let flags = Flags::default();
        flags.on.store(true, std::sync::atomic::Ordering::SeqCst);
        let channel = serve(flags).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        let host = remote_host_services(channel, deadline, &["x.disable-a"])
            .await
            .unwrap();
        assert_eq!(host.license().cached_feature("x.disable-a"), Some(true));
    }

    #[tokio::test]
    async fn a_failed_init_keeps_its_cause_for_start() {
        use crate::plugin::hostservices::fake_host::{Flags, serve};
        let fake = Flags::default();
        let channel = serve(fake.clone()).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        let host = remote_host_services(channel, deadline, &[]).await.unwrap();
        let cause = OnceLock::new();
        init_module(&Broken, host, &cause).await;
        let said = cause.get().expect("no cause recorded");
        assert!(said.contains("the policy file is missing"), "{said}");
        // And the event reaches the host's log, which is sent in the background.
        let logged = || fake.logged.lock().unwrap().clone();
        for _ in 0..200 {
            if logged().iter().any(|line| line == "Module::init failed") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the host logged {:?}", logged());
    }

    #[tokio::test]
    async fn a_hung_config_fetch_is_an_error_not_a_no_op_host() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let channel = tonic::transport::Endpoint::from_shared(url)
            .unwrap()
            .connect_lazy();
        let deadline = Instant::now() + Duration::from_millis(100);
        let res = remote_host_services(channel, deadline, &[]).await;
        assert!(matches!(res, Err(PluginError::HostConfig(_))));
    }
}
