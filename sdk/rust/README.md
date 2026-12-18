# BlinkVM (blinkvm.dev) Rust client

```rust
use blinkvm::{Client, CreateSandbox};
#[tokio::main]
async fn main() -> Result<(), blinkvm::Error> {
    let client = Client::from_env()?; // reads BLINK_SANDBOX_API_KEY
    let sandbox = client.create(CreateSandbox::new()).await?;
    let out = client.exec(&sandbox.id, "echo 2").await;
    client.delete(&sandbox.id).await?;
    print!("{}", out?.stdout);
    Ok(())
}
```

It prints `2`, and deletes the sandbox even when `exec` fails. Add the crate and a Tokio runtime with
`cargo add blinkvm` and `cargo add tokio --features macros,rt-multi-thread`, create an API key at
https://app.blinkvm.dev/app/keys, set it as `BLINK_SANDBOX_API_KEY`, and `cargo run`.

`blinkvm` is the Rust client for [BlinkVM](https://blinkvm.dev) sandboxes: an async client (Tokio, reqwest with
rustls) for the [sandbox REST API](https://blinkvm.dev/docs/api/). Guide: https://blinkvm.dev/docs/sdks/rust/.

## What it covers

| Call                                                                           | REST API                                 |
| ------------------------------------------------------------------------------ | ---------------------------------------- |
| `create`: a template, a size such as `small-x64`, a lifetime, env vars, labels | `POST /v1/sandboxes`                     |
| `get`                                                                          | `GET /v1/sandboxes/{id}`                 |
| `list`: by label or status, a page at a time                                   | `GET /v1/sandboxes`                      |
| `exec`: exit code, standard output and standard error                          | `POST /v1/sandboxes/{id}/exec`           |
| `write_file`, `read_file`                                                      | `PUT` and `GET /v1/sandboxes/{id}/files` |
| `delete` (also named `kill`)                                                   | `DELETE /v1/sandboxes/{id}`              |

Streaming output, background processes, terminals, pause and resume, templates, ports and preview URLs are in the
TypeScript and Python SDKs and the REST API: https://blinkvm.dev/docs/sdks/.

## Errors and retries

Every failure is a `blinkvm::Error`. A refusal carries the API's `code`, `message` and `fix`; a refusal that money
decides (no card, no credit, a spending cap) is `Error::PaymentRequired`, with the billing page's URL. Create (with
its idempotency key), get, list, file reads and writes and delete are resent after a 429, 502, 503 or 504 or a failed
connection, up to 4 times, waiting what the API's `Retry-After` asks (at most 30 s). Apart from those, they wait out a
planned restart of the sandbox's host for up to 3 minutes and a controller restart for up to 1 minute. `exec` is
never resent, since its command may have run, and no call follows a redirect.

The `Debug` of the client and its settings prints `[REDACTED]` in place of the API key. An error, in `Debug` and
`Display`, replaces the client's key and every BlinkVM key form, bearer token and `access_token` value with
`[REDACTED]`, and the `Debug` of a command and of its output replaces key forms and tokens the same way.

## Settings

```rust
let client = blinkvm::Client::builder()
    .api_key(key)                              // default: BLINK_SANDBOX_API_KEY
    .base_url("https://api.blinkvm.dev")       // default: BLINK_SANDBOX_URL, else the hosted API
    .retries(4)                                // resends of calls that are safe to send again
    .timeout(std::time::Duration::from_secs(120)) // per HTTP request; default none
    .build()?;
```

The crate needs Rust 1.85 or newer and runs on a Tokio runtime with timers on, which `#[tokio::main]` starts.

## Tests

`cargo test` runs every call and error path against a local mock server. `cargo test --test live -- --ignored`
creates a real sandbox with the key in `BLINK_SANDBOX_API_KEY`, runs `echo 2` in it and deletes it.

## License

Apache-2.0.
