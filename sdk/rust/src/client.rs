//! The client: its settings, its calls, and the one request loop every call goes through.

use std::fmt;
use std::time::{Duration, Instant, SystemTime};

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
use reqwest::{Method, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{ApiError, Error, Result};
use crate::redact::{REDACTED, Secret, scrub};
use crate::types::{
    CreateSandbox, Exec, ExecOutput, FileWritten, ListSandboxes, Sandbox, SandboxPage,
};

/// The hosted BlinkVM API, which a client calls unless a base URL is set.
pub const DEFAULT_BASE_URL: &str = "https://api.blinkvm.dev";
/// The environment variable [`Client::from_env`] reads the API key from.
pub const API_KEY_ENV: &str = "BLINK_SANDBOX_API_KEY";
/// The environment variable that sets the base URL (a self-hosted deployment) when the builder sets none.
pub const BASE_URL_ENV: &str = "BLINK_SANDBOX_URL";
/// How many times a call that is safe to send again is resent after a 429, 502, 503 or 504 or a failed connection.
/// Waiting out a planned restart of the sandbox's host (up to 3 minutes) or of the controller (up to 1 minute) does
/// not count against it.
pub const DEFAULT_RETRIES: u32 = 4;

const USER_AGENT: &str = concat!("blinkvm-rust/", env!("CARGO_PKG_VERSION"));
/// The longest wait a `Retry-After` gets, as in the TypeScript and Python SDKs.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);
/// How long a call waits out a planned restart of its sandbox's host (503 `host_stopping`).
const HOST_STOP_BUDGET: Duration = Duration::from_secs(180);
/// How long a call waits out a controller restart (502 or 503 `session_reset` or `agent_disconnected`).
const RESET_BUDGET: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The most of a non-JSON error answer (a proxy's page) an error keeps.
const MAX_ERROR_TEXT: usize = 300;

/// An async client for the BlinkVM sandbox API.
///
/// Make one with [`Client::from_env`], [`Client::new`] or [`Client::builder`], then call it from any number of
/// tasks: it is cheap to clone, and clones share one connection pool. Its calls need a Tokio runtime with timers on,
/// which `#[tokio::main]` starts.
///
/// Its `Debug` shows the base URL and settings, never the API key.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    key: Secret,
    auth: HeaderValue,
    retries: u32,
    timeout: Option<Duration>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base)
            .field("api_key", &REDACTED)
            .field("retries", &self.retries)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Settings for a [`Client`]: the API key, the base URL, retries and a timeout.
///
/// Its `Debug` never shows the API key.
#[derive(Clone, Debug, Default)]
pub struct ClientBuilder {
    api_key: Option<Secret>,
    base_url: Option<String>,
    retries: Option<u32>,
    timeout: Option<Duration>,
}

impl ClientBuilder {
    /// The API key. Without one, [`ClientBuilder::build`] reads `BLINK_SANDBOX_API_KEY`.
    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(Secret::new(key.into()));
        self
    }

    /// The API's base URL. Without one, `build` reads `BLINK_SANDBOX_URL`, else uses [`DEFAULT_BASE_URL`].
    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = Some(url.into());
        self
    }

    /// How many times a call that is safe to send again is resent (default [`DEFAULT_RETRIES`]); 0 turns resending
    /// off, the restart waits too. `exec` is never resent, since a command may have run.
    pub fn retries(mut self, retries: u32) -> Self {
        self.retries = Some(retries);
        self
    }

    /// The longest each HTTP request may take, from sending it to reading its whole answer. Default: no limit, since
    /// a create waits until its sandbox runs and a command runs as long as it runs.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Makes the client: [`Error::MissingApiKey`] when no key was set and `BLINK_SANDBOX_API_KEY` is empty or unset,
    /// [`Error::InvalidArgument`] for a base URL that is not an `http` or `https` URL.
    pub fn build(self) -> Result<Client> {
        self.build_with(|name| std::env::var(name).ok())
    }

    fn build_with(self, env: impl Fn(&str) -> Option<String>) -> Result<Client> {
        let set = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
        let key = match self.api_key {
            Some(k) => k.expose().trim().to_owned(),
            None => set(env(API_KEY_ENV)).unwrap_or_default().trim().to_owned(),
        };
        if key.is_empty() {
            return Err(Error::MissingApiKey);
        }
        let mut auth = HeaderValue::from_str(&format!("Bearer {key}")).map_err(|_| {
            Error::InvalidArgument(
                "the API key holds a character an HTTP header cannot carry".into(),
            )
        })?;
        auth.set_sensitive(true);
        let raw = set(self.base_url).or_else(|| set(env(BASE_URL_ENV)));
        let base = raw
            .as_deref()
            .unwrap_or(DEFAULT_BASE_URL)
            .trim()
            .trim_end_matches('/')
            .to_owned();
        // The URL itself stays out of the message: it may hold a password.
        let invalid = |why: &str| Error::InvalidArgument(format!("the base URL {why}"));
        let parsed = Url::parse(&base).map_err(|_| invalid("is not a URL"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(invalid("must start with http:// or https://"));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(invalid("must not carry a user name or password"));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(invalid("must not carry a query or a fragment"));
        }
        // No redirects: a 307 or 308 would send a command or a file's bytes again, maybe to another host.
        let http = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::Transport {
                message: scrub(
                    &format!("the HTTP client could not start: {}", chain(&e)),
                    Some(&key),
                ),
                timeout: false,
            })?;
        Ok(Client {
            http,
            base,
            key: Secret::new(key),
            auth,
            retries: self.retries.unwrap_or(DEFAULT_RETRIES),
            timeout: self.timeout,
        })
    }
}

impl Client {
    /// A client with this API key, for `BLINK_SANDBOX_URL` if it is set, else the hosted API.
    pub fn new(api_key: impl Into<String>) -> Result<Self> {
        Self::builder().api_key(api_key).build()
    }

    /// A client with the key in `BLINK_SANDBOX_API_KEY`, for `BLINK_SANDBOX_URL` if it is set, else the hosted API.
    pub fn from_env() -> Result<Self> {
        Self::builder().build()
    }

    /// Settings for a client, to set the key, base URL, retries or timeout in code.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    /// The base URL this client calls, such as `https://api.blinkvm.dev`.
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// Creates a sandbox and waits until it runs (`POST /v1/sandboxes`).
    ///
    /// The create carries an `Idempotency-Key`, so on the hosted API its resends after a 429, a 5xx or a cut connection
    /// never start a second sandbox (see [`CreateSandbox::idempotency_key`] for how long a deployment keeps a key).
    pub async fn create(&self, options: CreateSandbox) -> Result<Sandbox> {
        let key = match &options.idempotency_key {
            Some(key) => idempotency_key(key)?,
            None => new_idempotency_key(),
        };
        let call = Call::new(Method::POST, "/v1/sandboxes".into())
            .json(&options.body())?
            .idempotency_key(key)
            .retries(self.retries);
        self.json(&call).await
    }

    /// One sandbox by its ID (`GET /v1/sandboxes/{id}`).
    pub async fn get(&self, id: &str) -> Result<Sandbox> {
        let call = Call::new(Method::GET, format!("/v1/sandboxes/{}", sandbox_id(id)?))
            .retries(self.retries);
        self.json(&call).await
    }

    /// One page of the team's sandboxes, newest first (`GET /v1/sandboxes`). Pass the page's
    /// [`next`](SandboxPage::next) to [`ListSandboxes::after`] for the page after it.
    ///
    /// ```no_run
    /// # async fn run(client: blinkvm::Client) -> Result<(), blinkvm::Error> {
    /// let mut filter = blinkvm::ListSandboxes::new().label("app", "grader");
    /// loop {
    ///     let page = client.list(filter.clone()).await?;
    ///     for sandbox in &page.sandboxes {
    ///         println!("{} {}", sandbox.id, sandbox.status);
    ///     }
    ///     match page.next {
    ///         Some(next) => filter = filter.after(next),
    ///         None => break,
    ///     }
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn list(&self, filter: ListSandboxes) -> Result<SandboxPage> {
        let mut call = Call::new(Method::GET, "/v1/sandboxes".into()).retries(self.retries);
        for (k, v) in &filter.labels {
            call.query.push(("label", format!("{k}:{v}")));
        }
        if let Some(status) = filter.status {
            call.query.push(("status", status));
        }
        if let Some(live) = filter.live {
            call.query.push(("live", live.to_string()));
        }
        if let Some(limit) = filter.limit {
            call.query.push(("limit", limit.to_string()));
        }
        if let Some(after) = filter.after {
            call.query.push(("after", after));
        }
        self.json(&call).await
    }

    /// Runs a command in a sandbox and waits for it to end (`POST /v1/sandboxes/{id}/exec`): its exit code, standard
    /// output and standard error. A string runs in a shell (`/bin/sh -c` on a microVM host); see [`Exec`] for which
    /// shell, and for a program with arguments, a working directory, environment variables, a user, a timeout or
    /// standard input.
    ///
    /// A command that exits with a code other than 0 is an `Ok` answer. The call is never resent, since the command
    /// may have run.
    pub async fn exec(&self, id: &str, command: impl Into<Exec>) -> Result<ExecOutput> {
        let command = command.into();
        let call = Call::new(
            Method::POST,
            format!("/v1/sandboxes/{}/exec", sandbox_id(id)?),
        )
        .json(&command.body())?;
        self.json(&call).await
    }

    /// Writes a file in a sandbox, replacing any file at that path and making its parent folders
    /// (`PUT /v1/sandboxes/{id}/files`). A relative path is relative to the sandbox's working directory.
    pub async fn write_file(
        &self,
        id: &str,
        path: &str,
        contents: impl Into<Vec<u8>>,
    ) -> Result<FileWritten> {
        let call = Call::new(
            Method::PUT,
            format!("/v1/sandboxes/{}/files", sandbox_id(id)?),
        )
        .query("path", file_path(path)?)
        .bytes(contents.into())
        .retries(self.retries);
        self.json(&call).await
    }

    /// Reads a whole file from a sandbox (`GET /v1/sandboxes/{id}/files`). A file that does not exist is an
    /// [`Error::Api`] with status 404 ([`Error::is_not_found`]).
    pub async fn read_file(&self, id: &str, path: &str) -> Result<Vec<u8>> {
        let call = Call::new(
            Method::GET,
            format!("/v1/sandboxes/{}/files", sandbox_id(id)?),
        )
        .query("path", file_path(path)?)
        .retries(self.retries);
        Ok(self.send(&call).await?.body)
    }

    /// Deletes a sandbox by its ID (`DELETE /v1/sandboxes/{id}`): `Ok(true)` once it is deleted, `Ok(false)` when the
    /// API answered 404 because no sandbox has that ID.
    pub async fn delete(&self, id: &str) -> Result<bool> {
        let call = Call::new(Method::DELETE, format!("/v1/sandboxes/{}", sandbox_id(id)?))
            .retries(self.retries);
        match self.send(&call).await {
            Ok(_) => Ok(true),
            Err(e) if e.is_not_found() => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The same call as [`Client::delete`], by the name the TypeScript and Python SDKs give it.
    pub async fn kill(&self, id: &str) -> Result<bool> {
        self.delete(id).await
    }

    async fn json<T: DeserializeOwned>(&self, call: &Call) -> Result<T> {
        let answer = self.send(call).await?;
        serde_json::from_slice(&answer.body).map_err(|e| Error::Decode {
            status: answer.status.as_u16(),
            message: scrub(&e.to_string(), Some(self.key.expose())),
        })
    }

    /// Sends a call, resending it as its `retries` allow and waiting out a host's planned restart; answers a 2xx, or
    /// the error of the last try.
    async fn send(&self, call: &Call) -> Result<Answer> {
        let url = self.url(call)?;
        let mut left = call.retries;
        let mut retried = 0u32;
        let mut sent = 0u32;
        // Each kind of planned restart has its own budget, as in the TypeScript SDK.
        let mut host_stop: Option<Outage> = None;
        let mut reset: Option<Outage> = None;
        loop {
            sent += 1;
            let tried = async {
                let res = self.request(call, &url, sent).send().await?;
                let status = res.status();
                let headers = res.headers().clone();
                let body = res.bytes().await?;
                Ok::<_, reqwest::Error>((status, headers, body))
            }
            .await;
            let (status, headers, body) = match tried {
                Ok(answer) => answer,
                Err(e) => {
                    // A host between its daemon's stop and restart refuses connections: the same planned restart.
                    if call.retries > 0 {
                        if let Some(wait) = host_stop.as_mut().and_then(|o| o.next_wait(None)) {
                            tokio::time::sleep(wait).await;
                            continue;
                        }
                    }
                    // A request that could not be built fails the same way every time.
                    if left > 0 && !e.is_builder() {
                        left -= 1;
                        retried += 1;
                        tokio::time::sleep(backoff(retried)).await;
                        continue;
                    }
                    return Err(self.transport_error(call, e));
                }
            };
            if status.is_success() {
                return Ok(Answer {
                    status,
                    body: body.into(),
                });
            }
            let (error, explicit_no) = self.api_error(status, &headers, &body);
            let api = error.api().expect("api_error makes an API error");
            if call.retries > 0 {
                if let Some(kind) = OutageKind::of(status, &api.code) {
                    let budget = match kind {
                        OutageKind::HostStop => &mut host_stop,
                        OutageKind::Reset => &mut reset,
                    };
                    let o = budget.get_or_insert_with(|| Outage::new(kind));
                    if let Some(wait) = o.next_wait(api.retry_after) {
                        tokio::time::sleep(wait).await;
                        continue;
                    }
                    if kind == OutageKind::HostStop {
                        return Err(error);
                    }
                }
            }
            // A team that needs a card or credits gets the same answer until a person acts.
            let payment = matches!(error, Error::PaymentRequired { .. });
            if left > 0 && !payment && resend_helps(status, api, explicit_no) {
                left -= 1;
                retried += 1;
                let wait = match api.retry_after {
                    Some(ra) if !ra.is_zero() => ra.min(MAX_RETRY_AFTER),
                    _ => backoff(retried),
                };
                tokio::time::sleep(wait).await;
                continue;
            }
            return Err(error);
        }
    }

    fn url(&self, call: &Call) -> Result<Url> {
        let mut url = Url::parse(&format!("{}{}", self.base, call.path)).map_err(|_| {
            Error::InvalidArgument("the call's URL could not be built from the base URL".into())
        })?;
        if !call.query.is_empty() {
            let mut q = url.query_pairs_mut();
            for (k, v) in &call.query {
                q.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn request(&self, call: &Call, url: &Url, sent: u32) -> reqwest::RequestBuilder {
        let mut req = self
            .http
            .request(call.method.clone(), url.clone())
            .header(AUTHORIZATION, self.auth.clone());
        if let Some(timeout) = self.timeout {
            req = req.timeout(timeout);
        }
        if let Some(key) = &call.idempotency_key {
            req = req.header("Idempotency-Key", key.as_str());
            // A resend says which try it is, so the API fences duplicates across routes and regions.
            if sent >= 2 {
                req = req.header("Idempotency-Attempt", sent.to_string());
            }
        }
        match &call.body {
            Body::None => req,
            Body::Json(b) => req.header(CONTENT_TYPE, "application/json").body(b.clone()),
            Body::Bytes(b) => req
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(b.clone()),
        }
    }

    /// A transport failure as an error that names the method and path, never the URL: its query holds file paths and
    /// label values.
    fn transport_error(&self, call: &Call, e: reqwest::Error) -> Error {
        let timeout = e.is_timeout();
        let e = e.without_url();
        Error::Transport {
            message: scrub(
                &format!("{} {}: {}", call.method, call.path, chain(&e)),
                Some(self.key.expose()),
            ),
            timeout,
        }
    }

    /// The error of a refused call, and whether the answer said outright not to send it again.
    fn api_error(&self, status: StatusCode, headers: &HeaderMap, body: &[u8]) -> (Error, bool) {
        let own = Some(self.key.expose());
        let root = serde_json::from_slice::<Value>(body).ok();
        let fields = root.as_ref().and_then(|v| v.get("error")).cloned();
        let text = |key: &str| {
            fields
                .as_ref()
                .and_then(|f| f.get(key))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let top = |key: &str| {
            root.as_ref()
                .and_then(|r| r.get(key))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        // A host answers `{"error": "<code>: <message>"}`, sometimes with `code` and `fix` beside it; the code is the
        // prefix when nothing else names it, as in the TypeScript and Python SDKs.
        let (code, message, fix) = match fields.as_ref() {
            Some(Value::String(m)) => (
                top("code").or_else(|| code_prefix(m)),
                Some(m.clone()),
                top("fix"),
            ),
            _ => (text("code"), text("message"), text("fix")),
        };
        let code = code.unwrap_or_else(|| "error".into());
        let message = message.unwrap_or_else(|| {
            // Scrubbed before it is cut, so no cut can leave part of a key that no longer matches a key form.
            let raw = scrub(String::from_utf8_lossy(body).trim(), own);
            let raw = raw.as_str();
            match raw.char_indices().nth(MAX_ERROR_TEXT) {
                Some((cut, _)) => format!("{}…", &raw[..cut]),
                None if raw.is_empty() => status
                    .canonical_reason()
                    .unwrap_or("no answer body")
                    .to_owned(),
                None => raw.to_owned(),
            }
        });
        let body_flag = fields
            .as_ref()
            .and_then(|f| f.get("retryable"))
            .and_then(Value::as_bool);
        let header_flag = headers
            .get("x-retryable")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            });
        let explicit_no = body_flag == Some(false) || header_flag == Some(false);
        let retryable = !explicit_no
            && body_flag
                .or(header_flag)
                .unwrap_or(status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error());
        let mut error = ApiError {
            status: status.as_u16(),
            code: scrub(&code, own),
            message: scrub(&message, own),
            fix: fix.map(|f| scrub(&f, own)),
            retryable,
            retry_after: headers
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after),
        };
        // The API names the console's billing page (`billingUrl`) on every refusal that money decides: no card, no
        // credit, a spent free credit, a spending cap.
        let billing_url = text("billingUrl").map(|u| scrub(&u, own));
        let error = if status == StatusCode::PAYMENT_REQUIRED
            || error.code == "payment_method_required"
            || billing_url.is_some()
        {
            // The same call gets the same answer until a person acts.
            error.retryable = false;
            Error::PaymentRequired { billing_url, error }
        } else {
            Error::Api(error)
        };
        (error, explicit_no)
    }
}

/// The code a host's string error starts with (`host_stopping: ...`): lower-case letters, digits and `_`, starting
/// with a letter, then `: `.
fn code_prefix(message: &str) -> Option<String> {
    let (code, _) = message.split_once(": ")?;
    let mut bytes = code.bytes();
    let first = bytes.next()?;
    (first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
    .then(|| code.to_owned())
}

/// Whether sending the call again can get another answer: a 429, 502, 503 or 504 (or a create whose first send is
/// still running), unless the answer said not to resend it.
fn resend_helps(status: StatusCode, api: &ApiError, explicit_no: bool) -> bool {
    let status_helps = matches!(status.as_u16(), 429 | 502 | 503 | 504)
        || (status == StatusCode::CONFLICT && api.code == "idempotency_in_progress");
    // no_warm_capacity is a create's `failFast` answer; policy_unavailable tells the caller to change its route.
    status_helps
        && !explicit_no
        && !matches!(api.code.as_str(), "no_warm_capacity" | "policy_unavailable")
}

/// `Retry-After` as seconds (a number, decimals too) or an HTTP date.
pub(crate) fn parse_retry_after(raw: &str) -> Option<Duration> {
    let raw = raw.trim();
    if let Ok(secs) = raw.parse::<f64>() {
        return (secs.is_finite() && secs >= 0.0).then(|| Duration::from_secs_f64(secs.min(1e9)));
    }
    let at = httpdate::parse_http_date(raw).ok()?;
    Some(
        at.duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO),
    )
}

/// The wait before resend `n` (1 for the first) with no `Retry-After`: 0.25 s doubled per resend, at most 8 s, times
/// a random 0.5 to 1.5, as in the TypeScript and Python SDKs.
pub(crate) fn backoff(n: u32) -> Duration {
    let base = 0.25 * 2f64.powi(n.min(16) as i32);
    Duration::from_secs_f64(base.min(8.0) * (0.5 + random_unit()))
}

/// A planned restart a call waits out apart from its retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutageKind {
    /// 503 `host_stopping`: the sandbox's host restarts its daemon and serves the sandbox again within about 130 s.
    HostStop,
    /// 502 or 503 `session_reset` or `agent_disconnected`: the controller restarted.
    Reset,
}

impl OutageKind {
    fn of(status: StatusCode, code: &str) -> Option<Self> {
        match (status.as_u16(), code) {
            (503, "host_stopping") => Some(OutageKind::HostStop),
            (502 | 503, "session_reset" | "agent_disconnected") => Some(OutageKind::Reset),
            _ => None,
        }
    }
}

struct Outage {
    kind: OutageKind,
    until: Instant,
    tries: u32,
}

impl Outage {
    fn new(kind: OutageKind) -> Self {
        let budget = match kind {
            OutageKind::HostStop => HOST_STOP_BUDGET,
            OutageKind::Reset => RESET_BUDGET,
        };
        Outage {
            kind,
            until: Instant::now() + budget,
            tries: 0,
        }
    }

    /// The wait before the next try, or None once the outage's budget is spent. A host stop waits its `Retry-After`
    /// (at most 30 s), else 1, 2, 4 and 8 s, then 10 s; a controller restart 0.25 s doubled per try up to 4 s.
    fn next_wait(&mut self, retry_after: Option<Duration>) -> Option<Duration> {
        let left = self
            .until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())?;
        let n = self.tries.min(16);
        self.tries += 1;
        let wait = match (self.kind, retry_after) {
            (OutageKind::HostStop, Some(ra)) if !ra.is_zero() => ra.min(MAX_RETRY_AFTER),
            (OutageKind::HostStop, _) => Duration::from_secs((1u64 << n).min(10)),
            (OutageKind::Reset, _) => Duration::from_secs_f64(
                (0.25 * 2f64.powi(n as i32)).min(4.0) * (0.8 + 0.4 * random_unit()),
            ),
        };
        Some(wait.min(left))
    }
}

/// A random number in [0, 1).
fn random_unit() -> f64 {
    let mut b = [0u8; 8];
    // Jitter only spreads resends out: a fixed midpoint is fine where the OS has no random source.
    if getrandom::fill(&mut b).is_err() {
        return 0.5;
    }
    (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

/// A random UUID (version 4) for a create's `Idempotency-Key`.
fn new_idempotency_key() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the operating system's random source failed");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// The error and each error that caused it, joined by ": ", with no URL.
fn chain(e: &reqwest::Error) -> String {
    let mut out = e.to_string();
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        out.push_str(": ");
        out.push_str(&s.to_string());
        source = s.source();
    }
    out
}

/// A sandbox ID as the API takes it in a path: 1 to 128 letters, digits, `.`, `_` or `-`.
fn sandbox_id(id: &str) -> Result<&str> {
    let ok = (1..=128).contains(&id.len())
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(id)
    } else {
        Err(Error::InvalidArgument(
            "a sandbox ID is 1 to 128 letters, digits, '.', '_' or '-'".into(),
        ))
    }
}

/// A caller's `Idempotency-Key` as the API takes it: printable ASCII, 1 to 255 characters once trimmed. A blank key
/// would make the create unkeyed, so its resends could start a second sandbox.
fn idempotency_key(key: &str) -> Result<String> {
    let trimmed = key.trim();
    let printable = key.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if printable && (1..=255).contains(&trimmed.len()) {
        Ok(trimmed.to_owned())
    } else {
        Err(Error::InvalidArgument(
            "an idempotency key is 1 to 255 printable ASCII characters".into(),
        ))
    }
}

fn file_path(path: &str) -> Result<String> {
    if path.is_empty() {
        return Err(Error::InvalidArgument("a file path is empty".into()));
    }
    Ok(path.to_owned())
}

/// One API call: what to send, and how many times it may be resent.
struct Call {
    method: Method,
    path: String,
    query: Vec<(&'static str, String)>,
    body: Body,
    idempotency_key: Option<String>,
    retries: u32,
}

enum Body {
    None,
    Json(Vec<u8>),
    Bytes(Vec<u8>),
}

impl Call {
    fn new(method: Method, path: String) -> Self {
        Call {
            method,
            path,
            query: Vec::new(),
            body: Body::None,
            idempotency_key: None,
            retries: 0,
        }
    }

    fn json(mut self, body: &impl serde::Serialize) -> Result<Self> {
        let bytes = serde_json::to_vec(body).map_err(|e| {
            Error::InvalidArgument(format!(
                "the request body could not be written as JSON: {e}"
            ))
        })?;
        self.body = Body::Json(bytes);
        Ok(self)
    }

    fn bytes(mut self, body: Vec<u8>) -> Self {
        self.body = Body::Bytes(body);
        self
    }

    fn query(mut self, key: &'static str, value: String) -> Self {
        self.query.push((key, value));
        self
    }

    fn idempotency_key(mut self, key: String) -> Self {
        self.idempotency_key = Some(key);
        self
    }

    fn retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }
}

/// A 2xx answer.
struct Answer {
    status: StatusCode,
    body: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn reads_the_key_and_base_url_from_the_environment() {
        let c = Client::builder()
            .build_with(env(&[
                (API_KEY_ENV, " odr_test \n"),
                (BASE_URL_ENV, "http://localhost:8080/"),
            ]))
            .unwrap();
        assert_eq!(c.base_url(), "http://localhost:8080");
        assert_eq!(c.key.expose(), "odr_test");
        let c = Client::builder()
            .build_with(env(&[(API_KEY_ENV, "odr_test")]))
            .unwrap();
        assert_eq!(c.base_url(), DEFAULT_BASE_URL);
    }

    #[test]
    fn settings_in_code_win_over_the_environment() {
        let c = Client::builder()
            .api_key("odr_code")
            .base_url("https://example.test")
            .build_with(env(&[
                (API_KEY_ENV, "odr_env"),
                (BASE_URL_ENV, "http://env.test"),
            ]))
            .unwrap();
        assert_eq!(
            (c.key.expose(), c.base_url()),
            ("odr_code", "https://example.test")
        );
    }

    #[test]
    fn no_key_anywhere_is_missing_api_key() {
        for vars in [&[][..], &[(API_KEY_ENV, "  ")][..]] {
            let err = Client::builder().build_with(env(vars)).unwrap_err();
            assert!(matches!(err, Error::MissingApiKey), "{err:?}");
            assert!(err.to_string().contains("BLINK_SANDBOX_API_KEY"));
            assert!(
                err.fix()
                    .unwrap()
                    .contains("https://app.blinkvm.dev/app/keys")
            );
        }
    }

    #[test]
    fn refuses_base_urls_it_cannot_call() {
        for bad in [
            "ftp://example.test",
            "not a url",
            "https://user:pw@example.test",
            "https://example.test/?a=1",
        ] {
            let err = Client::builder()
                .api_key("odr_x")
                .base_url(bad)
                .build_with(env(&[]))
                .unwrap_err();
            assert!(matches!(err, Error::InvalidArgument(_)), "{bad}: {err:?}");
        }
    }

    #[test]
    fn retry_after_takes_seconds_or_a_date() {
        assert_eq!(parse_retry_after("5"), Some(Duration::from_secs(5)));
        assert_eq!(
            parse_retry_after(" 1.5 "),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(parse_retry_after("-1"), None);
        assert_eq!(parse_retry_after("soon"), None);
        let at = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(120));
        let d = parse_retry_after(&at).unwrap();
        assert!(
            d > Duration::from_secs(110) && d <= Duration::from_secs(120),
            "{d:?}"
        );
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn backoff_doubles_to_eight_seconds_with_jitter() {
        for _ in 0..50 {
            let first = backoff(1);
            assert!(
                first >= Duration::from_millis(250) && first <= Duration::from_millis(750),
                "{first:?}"
            );
            let late = backoff(10);
            assert!(
                late >= Duration::from_secs(4) && late <= Duration::from_secs(12),
                "{late:?}"
            );
        }
    }

    #[test]
    fn a_host_stop_waits_its_retry_after_up_to_30_s_and_ends_with_its_budget() {
        let mut o = Outage::new(OutageKind::HostStop);
        assert_eq!(
            o.next_wait(Some(Duration::from_secs(5))),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            o.next_wait(Some(Duration::from_secs(90))),
            Some(Duration::from_secs(30))
        );
        assert_eq!(o.next_wait(None), Some(Duration::from_secs(4)));
        o.until = Instant::now();
        assert_eq!(o.next_wait(Some(Duration::from_secs(5))), None);
    }

    #[test]
    fn resends_only_what_can_get_another_answer() {
        let api = |status: u16, code: &str| ApiError {
            status,
            code: code.into(),
            message: String::new(),
            fix: None,
            retryable: true,
            retry_after: None,
        };
        let s = |n| StatusCode::from_u16(n).unwrap();
        assert!(resend_helps(s(503), &api(503, "capacity"), false));
        assert!(resend_helps(s(429), &api(429, "rate_limited"), false));
        assert!(resend_helps(
            s(409),
            &api(409, "idempotency_in_progress"),
            false
        ));
        assert!(!resend_helps(s(409), &api(409, "conflict"), false));
        assert!(!resend_helps(s(503), &api(503, "capacity"), true));
        assert!(!resend_helps(s(503), &api(503, "no_warm_capacity"), false));
        assert!(!resend_helps(s(500), &api(500, "internal"), false));
        assert!(!resend_helps(s(404), &api(404, "not_found"), false));
    }

    #[test]
    fn idempotency_keys_are_random_uuids() {
        let (a, b) = (new_idempotency_key(), new_idempotency_key());
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "4");
        assert!(a.bytes().all(|c| c == b'-' || c.is_ascii_hexdigit()));
    }

    #[test]
    fn a_string_errors_code_is_its_prefix() {
        assert_eq!(
            code_prefix("host_stopping: the host restarts").as_deref(),
            Some("host_stopping")
        );
        assert_eq!(
            code_prefix("disk_full2: no room: try later").as_deref(),
            Some("disk_full2")
        );
        for none in [
            "Host stopping: x",
            "no prefix here",
            "_x: y",
            "two words: x",
            ": x",
        ] {
            assert_eq!(code_prefix(none), None, "{none}");
        }
    }

    #[test]
    fn a_callers_idempotency_key_is_printable_and_never_blank() {
        assert_eq!(idempotency_key(" job-42 ").unwrap(), "job-42");
        assert!(idempotency_key(&"k".repeat(255)).is_ok());
        for bad in ["", "   ", "tab\tkey", "clé", &"k".repeat(256)] {
            assert!(
                matches!(idempotency_key(bad), Err(Error::InvalidArgument(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn sandbox_ids_stay_one_path_segment() {
        for ok in ["h-1a2b", "sbx_abc", "a.b-c_D9"] {
            assert!(sandbox_id(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a?b",
            "a b",
            "../v1/teams",
            &"x".repeat(129),
        ] {
            assert!(
                matches!(sandbox_id(bad), Err(Error::InvalidArgument(_))),
                "{bad}"
            );
        }
    }
}
