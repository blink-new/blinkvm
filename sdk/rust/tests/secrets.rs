//! No `Debug`, `Display` or error message of the crate shows an API key.

use blinkvm::{Client, CreateSandbox, Error, Exec, ListSandboxes};
use serde_json::json;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "odr_live_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e";
const OTHER_KEY: &str = "odr_sk_0123456789abcdef0123456789abcdef0123";

fn hex_key() -> String {
    format!("e2b_{}", "ab12".repeat(10))
}

/// Fails when `text` holds any key or token the test planted.
fn assert_clean(what: &str, text: &str) {
    for secret in [
        KEY,
        OTHER_KEY,
        &hex_key(),
        "tok-abc123",
        "s3cret-value",
        "pw-in-url",
    ] {
        assert!(!text.contains(secret), "{what} shows {secret}: {text}");
    }
}

fn shown(err: &Error) -> String {
    format!(
        "{err} | {err:?} | {:?} | {:?}",
        err.fix(),
        err.billing_url()
    )
}

#[test]
fn the_client_and_its_builder_never_show_the_key() {
    let builder = Client::builder()
        .api_key(KEY)
        .base_url("https://api.blinkvm.dev");
    assert_clean("ClientBuilder Debug", &format!("{builder:?}"));
    assert!(format!("{builder:?}").contains("[REDACTED]"));
    let client = builder.build().unwrap();
    let debug = format!("{client:?} {client:#?}");
    assert_clean("Client Debug", &debug);
    assert!(
        debug.contains("[REDACTED]") && debug.contains("https://api.blinkvm.dev"),
        "{debug}"
    );
}

#[tokio::test]
async fn api_errors_that_echo_keys_never_show_them() {
    let server = MockServer::start().await;
    let hex = hex_key();
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"error": {
            "code": format!("unauthorized {KEY}"),
            "message": format!("the key {KEY} was revoked; sandbox key {OTHER_KEY} and {hex} too"),
            "fix": format!("Send Authorization: Bearer tok-abc123 or Bearer {KEY}, not ?access_token=tok-abc123"),
            "retryable": false
        }})))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .build()
        .unwrap();
    let err = client.get("h-1").await.unwrap_err();
    let text = shown(&err);
    assert_clean("an API error", &text);
    assert!(text.contains("[REDACTED]"), "{text}");
    assert_eq!(err.status(), Some(401));
}

#[tokio::test]
async fn a_payment_refusal_never_shows_a_key_in_its_billing_url() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(402).set_body_json(json!({"error": {
            "code": "payment_method_required",
            "message": format!("no card for the team of {KEY}"),
            "billingUrl": "https://app.blinkvm.dev/app/billing?team=t1&access_token=tok-abc123",
        }})))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .build()
        .unwrap();
    let err = client.create(CreateSandbox::new()).await.unwrap_err();
    assert!(matches!(err, Error::PaymentRequired { .. }));
    assert_clean("a payment refusal", &shown(&err));
    assert_eq!(
        err.billing_url(),
        Some("https://app.blinkvm.dev/app/billing?team=t1&access_token=[REDACTED]")
    );
}

#[tokio::test]
async fn a_self_hosted_key_of_any_form_is_removed_verbatim() {
    let custom = "my-own-deployment-key-77";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({"error": {
            "code": "forbidden", "message": format!("key {custom} may not read this sandbox")
        }})))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_key(custom)
        .base_url(server.uri())
        .build()
        .unwrap();
    let err = client.get("h-1").await.unwrap_err();
    assert!(!shown(&err).contains(custom), "{}", shown(&err));
    assert!(!format!("{client:?}").contains(custom));
}

#[tokio::test]
async fn transport_and_decode_errors_never_show_the_key() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let client = Client::builder()
        .api_key(KEY)
        .base_url(format!("http://127.0.0.1:{port}"))
        .retries(0)
        .build()
        .unwrap();
    let err = client.exec("h-1", "echo 2").await.unwrap_err();
    assert!(matches!(err, Error::Transport { .. }), "{err:?}");
    assert_clean("a transport error", &shown(&err));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": KEY, "status": 7})))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .build()
        .unwrap();
    let err = client.get("h-1").await.unwrap_err();
    assert!(matches!(err, Error::Decode { .. }), "{err:?}");
    assert_clean("a decode error", &shown(&err));
}

#[test]
fn a_key_a_header_cannot_carry_is_refused_without_showing_it() {
    let bad = format!("{KEY}\nX-Evil: 1");
    let err = Client::new(bad).unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
    assert_clean("a refused key", &shown(&err));
}

#[test]
fn a_base_url_with_a_password_is_refused_without_showing_it() {
    let err = Client::builder()
        .api_key(KEY)
        .base_url("https://user:pw-in-url@api.blinkvm.dev")
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
    assert_clean("a refused base URL", &shown(&err));
}

#[test]
fn options_show_variable_names_never_values() {
    let create = CreateSandbox::new()
        .env("API_TOKEN", "s3cret-value")
        .label("job", "j1");
    let debug = format!("{create:?}");
    assert_clean("CreateSandbox Debug", &debug);
    assert!(
        debug.contains("API_TOKEN") && debug.contains("j1"),
        "{debug}"
    );
    let exec = Exec::new("env")
        .env("API_TOKEN", "s3cret-value")
        .stdin("s3cret-value");
    let debug = format!("{exec:?}");
    assert_clean("Exec Debug", &debug);
    assert!(
        debug.contains("API_TOKEN") && debug.contains("stdin_bytes: Some(12)"),
        "{debug}"
    );
}

#[tokio::test]
async fn transport_errors_never_show_the_query_of_the_url() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let client = Client::builder()
        .api_key(KEY)
        .base_url(format!("http://127.0.0.1:{port}"))
        .retries(0)
        .build()
        .unwrap();
    let err = client
        .list(ListSandboxes::new().label("team", "label-secret-xyz"))
        .await
        .unwrap_err();
    let err2 = client
        .read_file("h-1", "/home/user/path-secret-xyz")
        .await
        .unwrap_err();
    for e in [&err, &err2] {
        let text = shown(e);
        assert!(matches!(e, Error::Transport { .. }), "{e:?}");
        assert!(
            !text.contains("secret-xyz") && !text.contains('?') && !text.contains("127.0.0.1"),
            "{text}"
        );
    }
    assert!(err.to_string().starts_with("GET /v1/sandboxes: "), "{err}");
}

#[tokio::test]
async fn a_cut_error_page_never_shows_part_of_a_key() {
    let server = MockServer::start().await;
    // The key starts 10 characters before the cut at 300, so a cut before scrubbing would leave "odr_live_9".
    let page = format!("{}{KEY} and more", "x".repeat(290));
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500).set_body_string(page))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .retries(0)
        .build()
        .unwrap();
    let err = client.get("h-1").await.unwrap_err();
    assert!(!shown(&err).contains("odr_live"), "{}", shown(&err));
}

#[tokio::test]
async fn commands_and_their_output_never_show_keys_or_tokens_in_debug() {
    let shell = Exec::new(format!(
        "curl -H 'Authorization: Bearer tok-abc123' -H 'X-Key: {KEY}' https://x" // gitleaks:allow (test fixture, not a credential)
    ));
    let argv = Exec::argv([
        "curl",
        "-H",
        &format!("Authorization: Bearer {OTHER_KEY}"),
        "https://x",
    ]);
    for exec in [&shell, &argv] {
        assert_clean("Exec Debug", &format!("{exec:?}"));
    }
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "exitCode": 0, "stdout": format!("BLINK_SANDBOX_API_KEY={KEY}\n"), "stderr": format!("Bearer tok-abc123 {}", hex_key())
        })))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .build()
        .unwrap();
    let out = client.exec("h-1", "env").await.unwrap();
    assert_clean("ExecOutput Debug", &format!("{out:?}"));
    // The fields keep what the command printed.
    assert!(out.stdout.contains(KEY));
}

#[tokio::test]
async fn an_oauth_answer_in_command_output_never_shows_its_token_in_debug() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "exitCode": 0,
            "stdout": r#"{"access_token":"s3cret-value","token_type":"bearer"}"#,
            "stderr": "ACCESS_TOKEN=s3cret-value"
        })))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .build()
        .unwrap();
    let out = client
        .exec("h-1", "curl -s https://auth.example/token")
        .await
        .unwrap();
    assert_clean("ExecOutput Debug", &format!("{out:?}"));
    let exec = Exec::new("curl -d 'access_token=s3cret-value' https://x");
    assert_clean("Exec Debug", &format!("{exec:?}"));
}
