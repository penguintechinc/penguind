//! Loopback OIDC authorization-code login (RFC 8252 style).
//!
//! `login` asks Elder for the IdP URL, binds `127.0.0.1:<port>` as the
//! redirect target, hands the URL back to the user at once, and a background
//! task waits for the browser to arrive with `?code=&state=`. The task
//! verifies `state`, has Elder exchange the code (which stores the JWT pair
//! through the secret store), and records the outcome for `status`. The
//! listener is single-use and bounded by a timeout; the code and tokens are
//! never logged and the pages it serves never reflect request data.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use elder_client::ElderClient;
use penguin_sdk::{Logger, ModuleError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Largest request head read from the browser.
const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// How long one browser connection may take to send its request line.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the most recent `login` stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoginPhase {
    /// No login attempted since the module started.
    Idle,
    /// The listener is waiting for the IdP redirect.
    Pending,
    /// The code was exchanged and the session stored.
    Succeeded,
    /// The attempt ended without a session (reason has no secrets).
    Failed(String),
}

impl LoginPhase {
    /// Stable lowercase label for status output.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            LoginPhase::Idle => "idle",
            LoginPhase::Pending => "pending",
            LoginPhase::Succeeded => "succeeded",
            LoginPhase::Failed(_) => "failed",
        }
    }
}

/// Login state shared between the command handlers and the listener task.
#[derive(Default)]
pub(crate) struct LoginShared {
    phase: Mutex<Option<LoginPhase>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl LoginShared {
    /// The current phase (`Idle` before any login).
    pub(crate) fn phase(&self) -> LoginPhase {
        self.phase
            .lock()
            .expect("login phase mutex poisoned")
            .clone()
            .unwrap_or(LoginPhase::Idle)
    }

    /// Records a phase.
    fn set_phase(&self, phase: LoginPhase) {
        *self.phase.lock().expect("login phase mutex poisoned") = Some(phase);
    }

    /// Aborts a running listener, if any, and marks it failed.
    pub(crate) fn cancel(&self) {
        drop(self.take_and_abort());
    }

    /// Like [`LoginShared::cancel`], but waits until the aborted task has
    /// dropped its listener, so a fixed port can be re-bound immediately.
    pub(crate) async fn cancel_and_wait(&self) {
        if let Some(task) = self.take_and_abort() {
            let _ = task.await;
        }
    }

    /// Takes the running task (if any), aborts it, and marks a pending
    /// attempt cancelled.
    fn take_and_abort(&self) -> Option<JoinHandle<()>> {
        let task = self
            .task
            .lock()
            .expect("login task mutex poisoned")
            .take()?;
        task.abort();
        if self.phase() == LoginPhase::Pending {
            self.set_phase(LoginPhase::Failed("cancelled".to_string()));
        }
        Some(task)
    }
}

/// What `login` hands back to the user immediately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoginStarted {
    /// The IdP URL to open in a browser.
    pub(crate) authorization_url: String,
    /// The loopback redirect URI registered with Elder for this attempt.
    pub(crate) redirect_uri: String,
    /// How long the listener waits, seconds.
    pub(crate) expires_in_secs: u64,
}

/// Inputs for [`begin`].
pub(crate) struct LoginParams {
    pub(crate) idp_id: i64,
    pub(crate) port: u16,
    pub(crate) timeout: Duration,
}

/// Starts a login: binds the loopback listener, obtains the IdP URL, replaces
/// any earlier attempt, and spawns the redirect waiter.
pub(crate) async fn begin(
    client: Arc<ElderClient>,
    shared: Arc<LoginShared>,
    logger: Arc<dyn Logger>,
    params: LoginParams,
) -> Result<LoginStarted, ModuleError> {
    // Free a fixed port held by an earlier, still-pending attempt first.
    shared.cancel_and_wait().await;
    let listener = TcpListener::bind(("127.0.0.1", params.port))
        .await
        .map_err(|err| ModuleError::new(format!("bind loopback login listener: {err}")))?;
    let port = listener
        .local_addr()
        .map_err(|err| ModuleError::new(format!("loopback listener address: {err}")))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let auth = client
        .oidc_authorize(params.idp_id, &redirect_uri)
        .await
        .map_err(|err| ModuleError::new(format!("start OIDC login: {err}")))?;

    shared.set_phase(LoginPhase::Pending);
    let task = tokio::spawn(wait_for_redirect(
        listener,
        client,
        shared.clone(),
        logger.clone(),
        Attempt {
            idp_id: params.idp_id,
            redirect_uri: redirect_uri.clone(),
            expected_state: auth.state,
            timeout: params.timeout,
        },
    ));
    *shared.task.lock().expect("login task mutex poisoned") = Some(task);
    logger.info(
        "elder login started",
        &[("loopback_port", &port.to_string())],
    );
    Ok(LoginStarted {
        authorization_url: auth.authorization_url,
        redirect_uri,
        expires_in_secs: params.timeout.as_secs(),
    })
}

/// One login attempt's fixed inputs.
struct Attempt {
    idp_id: i64,
    redirect_uri: String,
    expected_state: String,
    timeout: Duration,
}

/// What a browser request resolved to.
enum Redirect {
    /// A usable `code` with the matching `state`.
    Code(String),
    /// The IdP reported an error (code only; descriptions are not echoed).
    IdpError(String),
    /// Not the redirect (favicon, wrong state, missing code): keep waiting.
    Ignore,
}

/// Waits (bounded) for the browser redirect, completes the exchange, and
/// records the outcome. Runs until success, an IdP error, or the timeout.
async fn wait_for_redirect(
    listener: TcpListener,
    client: Arc<ElderClient>,
    shared: Arc<LoginShared>,
    logger: Arc<dyn Logger>,
    attempt: Attempt,
) {
    let deadline = Instant::now() + attempt.timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let accepted = tokio::time::timeout(remaining, listener.accept()).await;
        let Ok(Ok((mut stream, _peer))) = accepted else {
            let reason = "timed out waiting for the IdP redirect";
            logger.warn("elder login ended", &[("reason", reason)]);
            shared.set_phase(LoginPhase::Failed(reason.to_string()));
            return;
        };
        match read_redirect(&mut stream, &attempt.expected_state).await {
            Redirect::Ignore => {}
            Redirect::IdpError(code) => {
                respond(&mut stream, 400, PAGE_FAILED).await;
                let reason = format!("the IdP returned error '{code}'");
                logger.warn("elder login ended", &[("reason", &reason)]);
                shared.set_phase(LoginPhase::Failed(reason));
                return;
            }
            Redirect::Code(code) => {
                let outcome = client
                    .oidc_complete(attempt.idp_id, &code, &attempt.redirect_uri)
                    .await;
                match outcome {
                    Ok(_) => {
                        respond(&mut stream, 200, PAGE_OK).await;
                        logger.info("elder login completed", &[]);
                        shared.set_phase(LoginPhase::Succeeded);
                    }
                    Err(err) => {
                        respond(&mut stream, 502, PAGE_FAILED).await;
                        let reason = format!("code exchange failed: {err}");
                        logger.warn("elder login ended", &[("reason", &reason)]);
                        shared.set_phase(LoginPhase::Failed(reason));
                    }
                }
                return;
            }
        }
    }
}

/// Reads one request and classifies it. Anything that is not a `GET
/// /callback` carrying the expected `state` is ignored (and answered 404/400)
/// so a stray local probe can neither complete nor abort the login.
async fn read_redirect(stream: &mut TcpStream, expected_state: &str) -> Redirect {
    let Some(target) = read_request_target(stream).await else {
        respond(stream, 400, PAGE_BAD_REQUEST).await;
        return Redirect::Ignore;
    };
    let Ok(url) = url::Url::parse(&format!("http://127.0.0.1{target}")) else {
        respond(stream, 400, PAGE_BAD_REQUEST).await;
        return Redirect::Ignore;
    };
    if url.path() != "/callback" {
        respond(stream, 404, PAGE_BAD_REQUEST).await;
        return Redirect::Ignore;
    }
    let (mut code, mut state, mut error) = (None, None, None);
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            "error" => error = Some(value.into_owned()),
            _ => {}
        }
    }
    if state.as_deref() != Some(expected_state) {
        respond(stream, 400, PAGE_BAD_REQUEST).await;
        return Redirect::Ignore;
    }
    if let Some(error) = error {
        return Redirect::IdpError(error.chars().take(64).collect());
    }
    match code.filter(|c| !c.is_empty()) {
        Some(code) => Redirect::Code(code),
        None => {
            respond(stream, 400, PAGE_BAD_REQUEST).await;
            Redirect::Ignore
        }
    }
}

/// Reads the request line of a `GET` and returns its target, bounded in size
/// and time; `None` for anything malformed.
async fn read_request_target(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let read = async {
        while buf.len() < MAX_REQUEST_BYTES && !buf.windows(2).any(|w| w == b"\r\n") {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    };
    tokio::time::timeout(READ_TIMEOUT, read).await.ok()?;
    let line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&buf[..line_end]).ok()?;
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    (method == "GET" && version.starts_with("HTTP/") && target.starts_with('/'))
        .then(|| target.to_string())
}

/// Writes a minimal HTML response; failures are ignored (the browser went away).
async fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "Bad Request",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

const PAGE_OK: &str =
    "<!doctype html><title>Elder</title><p>Login complete. You can close this window.</p>";
const PAGE_FAILED: &str =
    "<!doctype html><title>Elder</title><p>Login failed. Return to the terminal for details.</p>";
const PAGE_BAD_REQUEST: &str = "<!doctype html><title>Elder</title><p>Unexpected request.</p>";
