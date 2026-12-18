//! # BlinkVM (blinkvm.dev) Rust client
//!
//! `blinkvm` is an async client for the [BlinkVM](https://blinkvm.dev) sandbox REST API
//! ([reference](https://blinkvm.dev/docs/api/)). It creates sandboxes, runs commands in them, writes and reads
//! their files, and deletes them:
//!
//! ```no_run
//! use blinkvm::{Client, CreateSandbox};
//!
//! # async fn run() -> Result<(), blinkvm::Error> {
//! let client = Client::from_env()?; // reads BLINK_SANDBOX_API_KEY
//! let sandbox = client.create(CreateSandbox::new().ttl_seconds(600).label("job", "build-42")).await?;
//! client.write_file(&sandbox.id, "/tmp/hello.py", "print(2)").await?;
//! let out = client.exec(&sandbox.id, "python3 /tmp/hello.py").await?;
//! assert_eq!(out.stdout, "2\n");
//! client.delete(&sandbox.id).await?;
//! # Ok(()) }
//! ```
//!
//! ## What it covers
//!
//! | Call | REST API |
//! | --- | --- |
//! | [`Client::create`]: a template, a size such as `small-x64`, a lifetime, environment variables and labels | `POST /v1/sandboxes` |
//! | [`Client::get`] | `GET /v1/sandboxes/{id}` |
//! | [`Client::list`]: by label or status, a page at a time | `GET /v1/sandboxes` |
//! | [`Client::exec`]: exit code, standard output and standard error | `POST /v1/sandboxes/{id}/exec` |
//! | [`Client::write_file`], [`Client::read_file`] | `PUT` and `GET /v1/sandboxes/{id}/files` |
//! | [`Client::delete`] (also named [`Client::kill`]) | `DELETE /v1/sandboxes/{id}` |
//!
//! Streaming output, background processes, terminals, pause and resume, templates, ports and preview URLs are in the
//! TypeScript and Python SDKs and the REST API ([SDKs](https://blinkvm.dev/docs/sdks/)).
//!
//! ## Keys, errors and retries
//!
//! The API key comes from `BLINK_SANDBOX_API_KEY` ([`Client::from_env`]) or is passed in ([`Client::new`]); create
//! one at <https://app.blinkvm.dev/app/keys>. Calls go to `https://api.blinkvm.dev` unless `BLINK_SANDBOX_URL` or
//! [`ClientBuilder::base_url`] names another deployment.
//!
//! Every failure is an [`Error`]. A refusal carries the API's `code`, `message` and `fix` ([`ApiError`]); a refusal
//! that money decides (no card, no credit, a spending cap) is [`Error::PaymentRequired`], with the billing page's URL.
//! Calls that are safe to send again (create, with its idempotency key, get, list, file reads and writes, delete) are
//! resent after a 429, 502, 503 or 504 or a failed connection, up to [`DEFAULT_RETRIES`] times, waiting what the API's
//! `Retry-After` asks (at most 30 s). Apart from those, they wait out a planned restart of the sandbox's host for up to
//! 3 minutes and a controller restart for up to 1 minute. [`Client::exec`] is never resent, and no call follows a
//! redirect.
//!
//! The `Debug` of the client and its settings prints `[REDACTED]` in place of the API key. An error, in `Debug` and
//! `Display`, replaces the client's key and every BlinkVM key form, bearer token and `access_token` value with
//! `[REDACTED]`, and the `Debug` of a command ([`Exec`]) and of its output ([`ExecOutput`]) replaces key forms and
//! tokens the same way.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod client;
mod error;
mod redact;
mod types;

pub use client::{
    API_KEY_ENV, BASE_URL_ENV, Client, ClientBuilder, DEFAULT_BASE_URL, DEFAULT_RETRIES,
};
pub use error::{ApiError, Error, Result};
pub use types::{
    CreateSandbox, DEFAULT_TTL_SECONDS, Exec, ExecOutput, FileWritten, ListSandboxes, Sandbox,
    SandboxPage,
};
