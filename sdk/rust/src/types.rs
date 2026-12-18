//! What the calls send and what they answer.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

use crate::redact::{REDACTED, scrub};

/// The lifetime, in seconds, of a sandbox created without [`CreateSandbox::ttl_seconds`]: 5 minutes, as in the
/// TypeScript and Python SDKs.
pub const DEFAULT_TTL_SECONDS: u64 = 300;

/// The options of [`Client::create`](crate::Client::create): a template, a size, a lifetime, environment variables and
/// labels. Every option is optional; `CreateSandbox::new()` starts the default image at the default size for
/// [`DEFAULT_TTL_SECONDS`].
///
/// Its `Debug` shows the names of environment variables, never their values.
#[derive(Clone, Default)]
pub struct CreateSandbox {
    pub(crate) template: Option<String>,
    pub(crate) size: Option<String>,
    pub(crate) ttl_seconds: Option<u64>,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) idempotency_key: Option<String>,
}

impl CreateSandbox {
    /// Options with nothing set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts from a template: one of the team's, a public one such as `code-interpreter-v1`, or another team's
    /// published template as `<team>/<name>`. `<name>:<version or tag>` picks a build.
    pub fn template(mut self, template: impl Into<String>) -> Self {
        self.template = Some(template.into());
        self
    }

    /// The sandbox's size, by its public name such as `small-x64` (`GET /v1/sizes` lists them). Without one the
    /// sandbox gets the deployment's default size.
    pub fn size(mut self, size: impl Into<String>) -> Self {
        self.size = Some(size.into());
        self
    }

    /// How long the sandbox lives, in seconds from its start; it is deleted after. Default [`DEFAULT_TTL_SECONDS`].
    pub fn ttl_seconds(mut self, seconds: u64) -> Self {
        self.ttl_seconds = Some(seconds);
        self
    }

    /// The same as [`CreateSandbox::ttl_seconds`], rounded up to whole seconds.
    pub fn ttl(self, ttl: Duration) -> Self {
        let secs = ttl.as_secs() + u64::from(ttl.subsec_nanos() > 0);
        self.ttl_seconds(secs)
    }

    /// Sets an environment variable for every command in the sandbox.
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(name.into(), value.into());
        self
    }

    /// Sets a label, which [`ListSandboxes::label`] filters by.
    pub fn label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.insert(key.into(), value.into());
        self
    }

    /// The create's `Idempotency-Key` (1 to 255 printable ASCII characters): a create sent again with the same key
    /// answers the sandbox the first one made instead of starting another. The hosted API keeps a key for 24 hours; a
    /// self-hosted `odr-hostd serve-local` host keeps it for 10 minutes, and fewer when it holds 4,096 keys. Without
    /// one, each call to `create` makes a random key, which its own resends reuse.
    pub fn idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    pub(crate) fn body(&self) -> CreateBody<'_> {
        CreateBody {
            template: self.template.as_deref(),
            size: self.size.as_deref(),
            ttl_seconds: self.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS),
            env: &self.env,
            labels: &self.labels,
        }
    }
}

impl fmt::Debug for CreateSandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateSandbox")
            .field("template", &self.template)
            .field("size", &self.size)
            .field("ttl_seconds", &self.ttl_seconds)
            .field(
                "env",
                &self
                    .env
                    .keys()
                    .map(|k| (k, REDACTED))
                    .collect::<BTreeMap<_, _>>(),
            )
            .field("labels", &self.labels)
            .field("idempotency_key", &self.idempotency_key)
            .finish()
    }
}

/// The JSON body of `POST /v1/sandboxes`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    template: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<&'a str>,
    ttl_seconds: u64,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    labels: &'a BTreeMap<String, String>,
}

/// A sandbox, as `create`, `get` and `list` answer it.
///
/// It holds only the fields below: the answer's data-plane tokens are never read, so no `Sandbox` holds a secret.
/// Rows from [`Client::list`](crate::Client::list) carry fewer fields than `get` answers.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Sandbox {
    /// Its ID: `<host>-<hex>` on a microVM host, `sbx_<base32>` on a machine.
    pub id: String,
    /// Its state: `starting`, `running`, `pausing`, `paused`, `resuming`, `interrupted`, `stopping`, `deleted`,
    /// `failed` or `ended`.
    pub status: String,
    /// Its size, by its public name such as `small-x64`.
    #[serde(default)]
    pub size: Option<String>,
    /// The vCPUs a microVM host sandbox runs with.
    #[serde(default)]
    pub vcpus: Option<u32>,
    /// The memory, in MiB, a microVM host sandbox runs with.
    #[serde(default, rename = "memoryMB")]
    pub memory_mb: Option<u32>,
    /// The image it started from.
    #[serde(default)]
    pub image: Option<String>,
    /// Its labels.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// When it was created (RFC 3339).
    #[serde(default)]
    pub created_at: Option<String>,
    /// When it started running (RFC 3339).
    #[serde(default)]
    pub ready_at: Option<String>,
    /// When its lifetime ends (RFC 3339).
    #[serde(default)]
    pub expires_at: Option<String>,
    /// What the end of its lifetime does: `delete` or `pause`.
    #[serde(default)]
    pub on_timeout: Option<String>,
    /// The names of its environment variables (never their values).
    #[serde(default)]
    pub env_names: Vec<String>,
    /// Why it failed, when it did.
    #[serde(default)]
    pub error: Option<String>,
    /// Why it is in its state, when the API says.
    #[serde(default)]
    pub state_reason: Option<String>,
}

impl Sandbox {
    /// True while its status is `running`.
    pub fn is_running(&self) -> bool {
        self.status == "running"
    }
}

/// The filter of [`Client::list`](crate::Client::list). Every part is optional; `ListSandboxes::new()` lists the
/// newest 100 sandboxes of the team.
#[derive(Clone, Debug, Default)]
pub struct ListSandboxes {
    pub(crate) labels: Vec<(String, String)>,
    pub(crate) status: Option<String>,
    pub(crate) live: Option<bool>,
    pub(crate) limit: Option<u32>,
    pub(crate) after: Option<String>,
}

impl ListSandboxes {
    /// A filter with nothing set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Only sandboxes with this label; several labels must all match.
    pub fn label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.push((key.into(), value.into()));
        self
    }

    /// Only sandboxes in this state, such as `running` or `paused`.
    pub fn status(mut self, status: impl Into<String>) -> Self {
        self.status = Some(status.into());
        self
    }

    /// With `true`, leaves out failed and deleted sandboxes, and interrupted ones no automatic recovery is bringing
    /// back.
    pub fn live(mut self, live: bool) -> Self {
        self.live = Some(live);
        self
    }

    /// At most this many sandboxes on the page, 1 to 1,000 (the API's default is 100).
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The page after this cursor: the [`SandboxPage::next`] of the page before.
    pub fn after(mut self, cursor: impl Into<String>) -> Self {
        self.after = Some(cursor.into());
        self
    }
}

/// One page of [`Client::list`](crate::Client::list), newest first.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct SandboxPage {
    /// The sandboxes on this page.
    #[serde(default)]
    pub sandboxes: Vec<Sandbox>,
    /// Present when more sandboxes follow: pass it to [`ListSandboxes::after`].
    #[serde(default)]
    pub next: Option<String>,
}

/// A command for [`Client::exec`](crate::Client::exec).
///
/// A string runs in a shell: `/bin/sh -c` on a microVM host (dash on Debian images), and `bash -c` (`sh -c` where
/// the image has no bash) on a machine. For bash features everywhere, run `Exec::argv(["bash", "-c", script])`.
/// [`Exec::argv`] runs a program with its arguments
/// and no shell. `&str` and `String` convert into a shell command, so `client.exec(id, "echo 2")` works. Its `Debug`
/// shows the names of environment variables and the size of standard input, never their contents, and shows the
/// command with every BlinkVM key form, bearer token and `access_token` value replaced by `[REDACTED]`.
#[derive(Clone)]
pub struct Exec {
    pub(crate) cmd: Cmd,
    pub(crate) cwd: Option<String>,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) user: Option<String>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) stdin: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum Cmd {
    Shell(String),
    Argv(Vec<String>),
}

impl Exec {
    /// A shell command: `/bin/sh -c` runs it on a microVM host, `bash -c` (else `sh -c`) on a machine.
    pub fn new(command: impl Into<String>) -> Self {
        Self::with(Cmd::Shell(command.into()))
    }

    /// A program and its arguments, run as they are with no shell.
    pub fn argv<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::with(Cmd::Argv(args.into_iter().map(Into::into).collect()))
    }

    fn with(cmd: Cmd) -> Self {
        Self {
            cmd,
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            timeout_ms: None,
            stdin: None,
        }
    }

    /// The working directory.
    pub fn cwd(mut self, dir: impl Into<String>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Sets an environment variable for this command.
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(name.into(), value.into());
        self
    }

    /// The user it runs as.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    /// Kills the command's whole process group this long after it starts, rounded up to whole milliseconds (the API
    /// takes milliseconds, and 0 means none). `Duration::ZERO` sets no timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        let nanos = timeout.as_nanos();
        self.timeout_ms =
            (nanos > 0).then(|| u64::try_from(nanos.div_ceil(1_000_000)).unwrap_or(u64::MAX));
        self
    }

    /// Text written to the command's standard input.
    pub fn stdin(mut self, input: impl Into<String>) -> Self {
        self.stdin = Some(input.into());
        self
    }

    pub(crate) fn body(&self) -> ExecBody<'_> {
        ExecBody {
            cmd: &self.cmd,
            cwd: self.cwd.as_deref(),
            env: &self.env,
            user: self.user.as_deref(),
            timeout_ms: self.timeout_ms,
            stdin: self.stdin.as_deref(),
        }
    }
}

impl fmt::Debug for Exec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cmd = match &self.cmd {
            Cmd::Shell(s) => Cmd::Shell(scrub(s, None)),
            Cmd::Argv(args) => Cmd::Argv(args.iter().map(|a| scrub(a, None)).collect()),
        };
        f.debug_struct("Exec")
            .field("cmd", &cmd)
            .field("cwd", &self.cwd)
            .field(
                "env",
                &self
                    .env
                    .keys()
                    .map(|k| (k, REDACTED))
                    .collect::<BTreeMap<_, _>>(),
            )
            .field("user", &self.user)
            .field("timeout_ms", &self.timeout_ms)
            .field("stdin_bytes", &self.stdin.as_ref().map(String::len))
            .finish()
    }
}

impl From<&str> for Exec {
    fn from(command: &str) -> Self {
        Exec::new(command)
    }
}

impl From<String> for Exec {
    fn from(command: String) -> Self {
        Exec::new(command)
    }
}

impl From<&String> for Exec {
    fn from(command: &String) -> Self {
        Exec::new(command.as_str())
    }
}

/// The JSON body of `POST /v1/sandboxes/{id}/exec`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExecBody<'a> {
    cmd: &'a Cmd,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin: Option<&'a str>,
}

/// What a command did: its exit code and output. A command that exits with a code other than 0 is still an `Ok`
/// answer; check [`ExecOutput::success`].
///
/// The fields hold the output as the command printed it. Its `Debug` shows the output with every BlinkVM key form,
/// bearer token and `access_token` value replaced by `[REDACTED]`.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ExecOutput {
    /// The exit code; -1 when a signal ended the command (the API answers -1 or `null` then).
    #[serde(deserialize_with = "exit_code")]
    pub exit_code: i32,
    /// Everything the command printed to standard output.
    #[serde(default)]
    pub stdout: String,
    /// Everything the command printed to standard error.
    #[serde(default)]
    pub stderr: String,
    /// The process ID it ran as.
    #[serde(default)]
    pub pid: Option<u32>,
    /// How long it ran, in milliseconds.
    #[serde(default)]
    pub duration_ms: Option<u64>,
    /// The signal that ended it, as the API names it: a number such as `9` from a microVM host, or a name such as
    /// `SIGKILL`.
    #[serde(default, deserialize_with = "signal")]
    pub signal: Option<String>,
    /// True when the API cut the output short.
    #[serde(default)]
    pub truncated: bool,
}

impl ExecOutput {
    /// True when the command exited with code 0.
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

/// `exitCode` as a number, or -1 when it is `null` (a command a signal ended). A missing field stays an error, so no
/// answer without one reads as a success.
fn exit_code<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    match Option::<i64>::deserialize(d)? {
        Some(code) => i32::try_from(code).map_err(serde::de::Error::custom),
        None => Ok(-1),
    }
}

/// `signal` as the API sends it: a number (a microVM host) or a name.
fn signal<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::String(name)) => Some(name),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        _ => None,
    })
}

impl fmt::Debug for ExecOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecOutput")
            .field("exit_code", &self.exit_code)
            .field("stdout", &scrub(&self.stdout, None))
            .field("stderr", &scrub(&self.stderr, None))
            .field("pid", &self.pid)
            .field("duration_ms", &self.duration_ms)
            .field("signal", &self.signal)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// What [`Client::write_file`](crate::Client::write_file) answers: where the file is and its size.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileWritten {
    /// The file's path in the sandbox, as the API answers it.
    pub path: String,
    /// Its size in bytes.
    pub size: u64,
}
