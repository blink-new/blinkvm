//! Every call and error path against a local mock of the BlinkVM API.

use std::time::{Duration, Instant};

use blinkvm::{Client, CreateSandbox, Error, Exec, ListSandboxes};
use serde_json::json;
use wiremock::matchers::{body_bytes, body_json, header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const KEY: &str = "odr_test_key_0123456789abcdefghijklmnopqrstuvwxyz";
const ID: &str = "h-1a2b3c4d-9f8e7d6c";

fn client(server: &MockServer) -> Client {
    Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .build()
        .unwrap()
}

fn sandbox_json() -> serde_json::Value {
    json!({
        "id": ID,
        "status": "running",
        "size": "small-x64",
        "vcpus": 2,
        "memoryMB": 2048,
        "image": "default",
        "labels": {"job": "j1"},
        "createdAt": "2026-12-18T14:00:00.000Z",
        "readyAt": "2026-12-18T14:00:00.600Z",
        "expiresAt": "2026-12-18T14:10:00.000Z",
        "onTimeout": "delete",
        "envNames": ["A"],
        "dataPlane": {"url": "https://10.0.0.1:9000", "token": "dp-secret-token"},
        "edgeDataPlane": {"url": "https://edge.example", "token": "edge-secret-token"}
    })
}

fn error_json(code: &str, message: &str, retryable: bool) -> serde_json::Value {
    json!({"error": {"code": code, "message": message, "retryable": retryable}})
}

async fn requests(server: &MockServer) -> Vec<Request> {
    server.received_requests().await.unwrap()
}

#[tokio::test]
async fn create_sends_its_options_and_reads_the_sandbox() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/sandboxes"))
        .and(header("authorization", format!("Bearer {KEY}").as_str()))
        .and(header("content-type", "application/json"))
        .and(header_exists("idempotency-key"))
        .and(body_json(json!({
            "template": "code-interpreter-v1",
            "size": "small-x64",
            "ttlSeconds": 600,
            "env": {"A": "1"},
            "labels": {"job": "j1"}
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(sandbox_json()))
        .expect(1)
        .mount(&server)
        .await;
    let options = CreateSandbox::new()
        .template("code-interpreter-v1")
        .size("small-x64")
        .ttl(Duration::from_millis(599_001))
        .env("A", "1")
        .label("job", "j1");
    let sandbox = client(&server).create(options).await.unwrap();
    assert_eq!(sandbox.id, ID);
    assert!(sandbox.is_running());
    assert_eq!(sandbox.size.as_deref(), Some("small-x64"));
    assert_eq!((sandbox.vcpus, sandbox.memory_mb), (Some(2), Some(2048)));
    assert_eq!(sandbox.labels["job"], "j1");
    assert_eq!(sandbox.env_names, ["A"]);
    assert_eq!(
        sandbox.expires_at.as_deref(),
        Some("2026-12-18T14:10:00.000Z")
    );
    // The answer's data-plane tokens are never read, so nothing shows them.
    let shown = format!("{sandbox:?}");
    assert!(!shown.contains("secret-token"), "{shown}");
    let sent = requests(&server).await;
    let key = sent[0]
        .headers
        .get("idempotency-key")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(key.len(), 36, "a UUID: {key}");
    assert!(sent[0].headers.get("idempotency-attempt").is_none());
    let agent = sent[0].headers.get("user-agent").unwrap().to_str().unwrap();
    assert!(agent.starts_with("blinkvm-rust/"), "{agent}");
}

#[tokio::test]
async fn create_without_options_asks_for_a_five_minute_lifetime() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/sandboxes"))
        .and(body_json(json!({"ttlSeconds": 300})))
        .respond_with(ResponseTemplate::new(201).set_body_json(sandbox_json()))
        .expect(1)
        .mount(&server)
        .await;
    client(&server).create(CreateSandbox::new()).await.unwrap();
}

#[tokio::test]
async fn create_is_resent_with_its_key_after_the_retry_after_the_api_asks_for() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/sandboxes"))
        .respond_with(
            ResponseTemplate::new(503)
                .insert_header("retry-after", "1")
                .set_body_json(error_json("capacity", "no host has room", true)),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(sandbox_json()))
        .mount(&server)
        .await;
    let started = Instant::now();
    let options = CreateSandbox::new().idempotency_key("my-key-1");
    assert_eq!(client(&server).create(options).await.unwrap().id, ID);
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "waited {:?}",
        started.elapsed()
    );
    let sent = requests(&server).await;
    assert_eq!(sent.len(), 2);
    for r in &sent {
        assert_eq!(r.headers.get("idempotency-key").unwrap(), "my-key-1");
    }
    assert!(sent[0].headers.get("idempotency-attempt").is_none());
    assert_eq!(sent[1].headers.get("idempotency-attempt").unwrap(), "2");
}

#[tokio::test]
async fn a_create_whose_first_send_still_runs_is_sent_again() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({"error": {
            "code": "idempotency_in_progress", "message": "the first request with this key is still running"
        }})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201).set_body_json(sandbox_json()))
        .mount(&server)
        .await;
    client(&server).create(CreateSandbox::new()).await.unwrap();
    assert_eq!(requests(&server).await.len(), 2);
}

#[tokio::test]
async fn an_answer_that_says_not_to_resend_is_sent_once() {
    for (status, body, header_flag) in [
        (
            503,
            error_json("no_warm_capacity", "no warm machine is ready", false),
            None,
        ),
        (
            429,
            json!({"error": {"code": "rate_limited", "message": "slow down"}}),
            Some("false"),
        ),
    ] {
        let server = MockServer::start().await;
        let mut answer = ResponseTemplate::new(status).set_body_json(body);
        if let Some(flag) = header_flag {
            answer = answer.insert_header("x-retryable", flag);
        }
        Mock::given(method("POST"))
            .respond_with(answer)
            .mount(&server)
            .await;
        let err = client(&server)
            .create(CreateSandbox::new())
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(status));
        assert!(!err.is_retryable(), "{err}");
        assert_eq!(requests(&server).await.len(), 1, "{err}");
    }
}

#[tokio::test]
async fn retries_run_out_and_the_last_answer_is_the_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(429).set_body_json(error_json(
            "rate_limited",
            "too many calls",
            true,
        )))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .retries(2)
        .build()
        .unwrap();
    let err = client.get(ID).await.unwrap_err();
    assert_eq!(
        (err.status(), err.code()),
        (Some(429), Some("rate_limited"))
    );
    assert!(err.is_retryable());
    assert_eq!(requests(&server).await.len(), 3);
}

#[tokio::test]
async fn payment_method_required_is_its_own_error_with_the_billing_url() {
    let billing = "https://app.blinkvm.dev/app/billing?team=t1&card=add";
    let fix = format!(
        "Add a card at {billing} (you won't be charged now). Sandboxes and CI jobs start within seconds of saving it."
    );
    let message = "this team needs a card on file to start sandboxes and CI jobs";
    for status in [402, 403] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(json!({"error": {
                    "code": "payment_method_required", "message": message, "fix": fix,
                    "billingUrl": billing, "retryable": false
                }})),
            )
            .mount(&server)
            .await;
        let err = client(&server)
            .create(CreateSandbox::new())
            .await
            .unwrap_err();
        let Error::PaymentRequired { error, billing_url } = &err else {
            panic!("{err:?}")
        };
        assert_eq!(billing_url.as_deref(), Some(billing));
        assert_eq!(
            (error.status, error.code.as_str()),
            (status, "payment_method_required")
        );
        assert_eq!(
            (error.message.as_str(), error.fix.as_deref()),
            (message, Some(fix.as_str()))
        );
        assert_eq!(err.billing_url(), Some(billing));
        // The fix leads, so the first words say what to do.
        assert_eq!(
            err.to_string(),
            format!("{fix} ({status} payment_method_required: {message})")
        );
        assert_eq!(requests(&server).await.len(), 1);
    }
}

#[tokio::test]
async fn any_402_is_a_payment_refusal() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(402).set_body_json(json!({"error": {
            "code": "insufficient_credits", "message": "this team's credit balance is $0.00",
            "fix": "Add credits on the Billing page.", "billingUrl": "https://app.blinkvm.dev/app/billing?team=t1"
        }})))
        .mount(&server)
        .await;
    let err = client(&server)
        .create(CreateSandbox::new())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PaymentRequired { .. }), "{err:?}");
    assert_eq!(err.code(), Some("insufficient_credits"));
    assert!(
        err.to_string()
            .ends_with("Billing page: https://app.blinkvm.dev/app/billing?team=t1"),
        "{err}"
    );
}

#[tokio::test]
async fn get_reads_one_sandbox() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/sandboxes/{ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(sandbox_json()))
        .expect(1)
        .mount(&server)
        .await;
    let sandbox = client(&server).get(ID).await.unwrap();
    assert_eq!(
        (sandbox.id.as_str(), sandbox.status.as_str()),
        (ID, "running")
    );
}

#[tokio::test]
async fn a_missing_sandbox_is_not_found_with_the_apis_code_message_and_fix() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"error": {
            "code": "not_found", "message": "sandbox h-x not found", "fix": "List sandboxes with GET /v1/sandboxes.",
            "retryable": false
        }})))
        .mount(&server)
        .await;
    let err = client(&server).get("h-x").await.unwrap_err();
    assert!(err.is_not_found());
    let api = err.api().unwrap();
    assert_eq!(
        (api.code.as_str(), api.message.as_str()),
        ("not_found", "sandbox h-x not found")
    );
    assert_eq!(err.fix(), Some("List sandboxes with GET /v1/sandboxes."));
    assert_eq!(
        err.to_string(),
        "404 not_found: sandbox h-x not found Fix: List sandboxes with GET /v1/sandboxes."
    );
    assert_eq!(requests(&server).await.len(), 1, "a 404 is never resent");
}

#[tokio::test]
async fn ids_that_are_not_one_path_segment_are_refused_before_any_request() {
    let server = MockServer::start().await;
    let c = client(&server);
    for bad in ["", "..", "a/b", "../v1/teams", "a?b=c"] {
        assert!(
            matches!(c.get(bad).await, Err(Error::InvalidArgument(_))),
            "{bad}"
        );
        assert!(
            matches!(c.exec(bad, "true").await, Err(Error::InvalidArgument(_))),
            "{bad}"
        );
        assert!(
            matches!(c.delete(bad).await, Err(Error::InvalidArgument(_))),
            "{bad}"
        );
        assert!(
            matches!(c.read_file(bad, "/a").await, Err(Error::InvalidArgument(_))),
            "{bad}"
        );
    }
    assert!(matches!(
        c.write_file(ID, "", "x").await,
        Err(Error::InvalidArgument(_))
    ));
    assert!(requests(&server).await.is_empty());
}

#[tokio::test]
async fn list_sends_its_filter_and_reads_the_page() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/sandboxes"))
        .and(query_param("status", "running"))
        .and(query_param("live", "true"))
        .and(query_param("limit", "2"))
        .and(query_param("after", "c1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sandboxes": [
                {"id": "h-1", "status": "running", "labels": {"app": "grader"}, "createdAt": "2026-12-18T14:00:00Z"},
                {"id": "sbx_2", "status": "running"}
            ],
            "next": "c2"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let filter = ListSandboxes::new()
        .label("app", "grader")
        .label("team", "a b")
        .status("running")
        .live(true)
        .limit(2)
        .after("c1");
    let page = client(&server).list(filter).await.unwrap();
    let ids: Vec<_> = page.sandboxes.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["h-1", "sbx_2"]);
    assert_eq!(page.next.as_deref(), Some("c2"));
    let url = &requests(&server).await[0].url;
    let labels: Vec<_> = url
        .query_pairs()
        .filter(|(k, _)| k == "label")
        .map(|(_, v)| v.into_owned())
        .collect();
    assert_eq!(labels, ["app:grader", "team:a b"]);
}

#[tokio::test]
async fn the_last_page_has_no_next() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sandboxes": []})))
        .mount(&server)
        .await;
    let page = client(&server).list(ListSandboxes::new()).await.unwrap();
    assert!(page.sandboxes.is_empty() && page.next.is_none());
    assert_eq!(requests(&server).await[0].url.query(), None);
}

#[tokio::test]
async fn exec_runs_a_shell_command_and_reads_its_output() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/sandboxes/{ID}/exec")))
        .and(body_json(json!({"cmd": "echo 2"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "pid": 7, "exitCode": 0, "stdout": "2\n", "stderr": "", "durationMs": 3
        })))
        .expect(1)
        .mount(&server)
        .await;
    let out = client(&server).exec(ID, "echo 2").await.unwrap();
    assert!(out.success());
    assert_eq!((out.stdout.as_str(), out.stderr.as_str()), ("2\n", ""));
    assert_eq!(
        (out.pid, out.duration_ms, out.truncated),
        (Some(7), Some(3), false)
    );
}

#[tokio::test]
async fn exec_sends_a_program_with_its_arguments_and_options() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_json(json!({
            "cmd": ["python3", "-c", "print(1)"],
            "cwd": "/tmp",
            "env": {"A": "1"},
            "user": "root",
            "timeoutMs": 5000,
            "stdin": "x"
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"exitCode": 0, "stdout": "1\n"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let command = Exec::argv(["python3", "-c", "print(1)"])
        .cwd("/tmp")
        .env("A", "1")
        .user("root")
        .timeout(Duration::from_secs(5))
        .stdin("x");
    assert_eq!(
        client(&server).exec(ID, command).await.unwrap().stdout,
        "1\n"
    );
}

#[tokio::test]
async fn a_failing_command_is_an_ok_answer_with_its_exit_code() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "exitCode": 137, "stdout": "", "stderr": "killed", "signal": "SIGKILL"
        })))
        .mount(&server)
        .await;
    let out = client(&server)
        .exec(ID, String::from("sleep 99"))
        .await
        .unwrap();
    assert!(!out.success());
    assert_eq!(
        (out.exit_code, out.stderr.as_str(), out.signal.as_deref()),
        (137, "killed", Some("SIGKILL"))
    );
}

#[tokio::test]
async fn exec_is_never_resent() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(503).set_body_json(error_json("capacity", "busy", true)),
        )
        .mount(&server)
        .await;
    let err = client(&server).exec(ID, "echo 2").await.unwrap_err();
    assert!(err.is_retryable());
    assert_eq!(requests(&server).await.len(), 1);
}

#[tokio::test]
async fn an_exec_answer_with_no_exit_code_is_a_decode_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"pid": 9})))
        .mount(&server)
        .await;
    let err = client(&server).exec(ID, "sleep 1 &").await.unwrap_err();
    assert!(matches!(err, Error::Decode { status: 200, .. }), "{err:?}");
}

#[tokio::test]
async fn write_file_puts_the_bytes_at_the_path() {
    let server = MockServer::start().await;
    let bytes = b"\x00\xffhi".to_vec();
    Mock::given(method("PUT"))
        .and(path(format!("/v1/sandboxes/{ID}/files")))
        .and(query_param("path", "/tmp/a b.txt"))
        .and(header("content-type", "application/octet-stream"))
        .and(body_bytes(bytes.clone()))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"path": "/tmp/a b.txt", "size": 4})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let written = client(&server)
        .write_file(ID, "/tmp/a b.txt", bytes)
        .await
        .unwrap();
    assert_eq!((written.path.as_str(), written.size), ("/tmp/a b.txt", 4));
}

#[tokio::test]
async fn read_file_gets_the_bytes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/sandboxes/{ID}/files")))
        .and(query_param("path", "/etc/hostname"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"\x01\x02\xfe".to_vec()))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        client(&server)
            .read_file(ID, "/etc/hostname")
            .await
            .unwrap(),
        b"\x01\x02\xfe"
    );
}

#[tokio::test]
async fn reading_a_missing_file_is_not_found() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_body_json(error_json(
            "not_found",
            "no such file",
            false,
        )))
        .mount(&server)
        .await;
    let err = client(&server).read_file(ID, "/nope").await.unwrap_err();
    assert!(err.is_not_found());
    assert_eq!(err.message(), Some("no such file"));
}

#[tokio::test]
async fn delete_answers_true_then_false_once_the_sandbox_is_gone() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/sandboxes/{ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": ID, "status": "deleted", "usage": {"seconds": 12, "costUsd": 0.0004}
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(404).set_body_json(error_json(
            "not_found",
            "sandbox not found",
            false,
        )))
        .mount(&server)
        .await;
    let c = client(&server);
    assert!(c.delete(ID).await.unwrap());
    assert!(!c.kill(ID).await.unwrap());
}

#[tokio::test]
async fn a_gateway_page_is_resent_and_reads_as_an_error_with_its_text() {
    let server = MockServer::start().await;
    let page = format!("<html><body>{}</body></html>", "Bad gateway. ".repeat(40));
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(502).set_body_string(page.clone()))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"id": ID, "status": "deleted"})),
        )
        .mount(&server)
        .await;
    assert!(client(&server).delete(ID).await.unwrap());
    assert_eq!(requests(&server).await.len(), 2);

    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(502).set_body_string(page))
        .mount(&server)
        .await;
    let c = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .retries(0)
        .build()
        .unwrap();
    let err = c.delete(ID).await.unwrap_err();
    let api = err.api().unwrap();
    assert_eq!(
        (api.status, api.code.as_str(), api.retryable),
        (502, "error", true)
    );
    assert!(
        api.message.starts_with("<html><body>Bad gateway.") && api.message.ends_with('…'),
        "{err}"
    );
    assert!(api.message.chars().count() <= 301);
}

#[tokio::test]
async fn a_host_restart_is_waited_out_without_using_up_retries() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(503)
                .insert_header("retry-after", "1")
                .set_body_json(error_json(
                    "host_stopping",
                    "the sandbox's host is stopping",
                    true,
                )),
        )
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sandbox_json()))
        .mount(&server)
        .await;
    let c = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .retries(1)
        .build()
        .unwrap();
    let started = Instant::now();
    assert_eq!(c.get(ID).await.unwrap().id, ID);
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "waited {:?}",
        started.elapsed()
    );
    assert_eq!(requests(&server).await.len(), 3);
}

#[tokio::test]
async fn a_refused_connection_is_resent_then_reported_as_a_transport_error() {
    // A port nothing listens on: bind one, then close it.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let c = Client::builder()
        .api_key(KEY)
        .base_url(format!("http://127.0.0.1:{port}"))
        .retries(1)
        .build()
        .unwrap();
    let err = c.get(ID).await.unwrap_err();
    let Error::Transport { message, timeout } = &err else {
        panic!("{err:?}")
    };
    assert!(!timeout);
    assert!(
        message.starts_with(&format!("GET /v1/sandboxes/{ID}: ")),
        "{message}"
    );
    assert!(err.is_retryable());
}

#[tokio::test]
async fn the_clients_timeout_ends_a_slow_call() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_json(json!({"exitCode": 0})),
        )
        .mount(&server)
        .await;
    let c = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    let err = c.exec(ID, "sleep 3").await.unwrap_err();
    assert!(
        matches!(err, Error::Transport { timeout: true, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_success_that_is_not_json_is_a_decode_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>sign in</html>"))
        .mount(&server)
        .await;
    let err = client(&server).get(ID).await.unwrap_err();
    assert!(matches!(err, Error::Decode { status: 200, .. }), "{err:?}");
    assert_eq!(err.status(), Some(200));
}

#[tokio::test]
async fn a_base_url_with_a_path_keeps_it() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/sandboxes/{ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(sandbox_json()))
        .expect(1)
        .mount(&server)
        .await;
    let c = Client::builder()
        .api_key(KEY)
        .base_url(format!("{}/api/", server.uri()))
        .build()
        .unwrap();
    assert_eq!(c.base_url(), format!("{}/api", server.uri()));
    c.get(ID).await.unwrap();
}

#[tokio::test]
async fn no_call_follows_a_redirect() {
    let server = MockServer::start().await;
    Mock::given(path("/elsewhere"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"exitCode": 0})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/sandboxes/{ID}/exec")))
        .respond_with(ResponseTemplate::new(307).insert_header("location", "/elsewhere"))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(308).insert_header("location", "/elsewhere"))
        .mount(&server)
        .await;
    let c = client(&server);
    let err = c.exec(ID, "echo 2").await.unwrap_err();
    assert_eq!(err.status(), Some(307), "{err:?}");
    let err = c
        .write_file(ID, "/tmp/a", "secret bytes")
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(308), "{err:?}");
    let paths: Vec<_> = requests(&server)
        .await
        .iter()
        .map(|r| r.url.path().to_owned())
        .collect();
    assert!(!paths.iter().any(|p| p == "/elsewhere"), "{paths:?}");
    assert_eq!(paths.len(), 2);
}

#[tokio::test]
async fn a_blank_or_unprintable_idempotency_key_is_refused_before_any_request() {
    let server = MockServer::start().await;
    let c = client(&server);
    for bad in ["", "   ", "line\nbreak", "clé"] {
        let err = c
            .create(CreateSandbox::new().idempotency_key(bad))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{bad:?}: {err:?}");
    }
    assert!(requests(&server).await.is_empty());
}

#[tokio::test]
async fn every_refusal_money_decides_is_a_payment_refusal_and_is_never_resent() {
    let billing = "https://app.blinkvm.dev/app/billing?team=t1";
    for (status, code, retryable) in [
        (403, "insufficient_credits", Some(false)),
        (429, "monthly_cap_reached", None),
        (403, "starter_credit_locked", Some(false)),
    ] {
        let server = MockServer::start().await;
        let mut body = json!({"error": {"code": code, "message": "no credit", "fix": "Add credits.",
            "billingUrl": billing}});
        if let Some(r) = retryable {
            body["error"]["retryable"] = json!(r);
        }
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&server)
            .await;
        let err = client(&server)
            .create(CreateSandbox::new())
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::PaymentRequired { .. }),
            "{code}: {err:?}"
        );
        assert_eq!((err.code(), err.billing_url()), (Some(code), Some(billing)));
        assert!(!err.is_retryable(), "{code} is not retryable");
        assert_eq!(requests(&server).await.len(), 1, "{code} is never resent");
    }
    // A refusal with no billing page (the concurrency limit names an upgrade page instead) stays an API error.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(429).set_body_json(json!({"error": {
            "code": "quota_sandboxes", "message": "at the limit", "retryable": false,
            "upgradeUrl": "https://app.blinkvm.dev/app/billing?team=t1#concurrency"
        }})))
        .mount(&server)
        .await;
    let err = client(&server)
        .create(CreateSandbox::new())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api(_)), "{err:?}");
}

#[tokio::test]
async fn a_host_restart_after_a_controller_restart_gets_its_own_wait() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(502).set_body_json(error_json(
            "session_reset",
            "the controller restarted",
            true,
        )))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(503)
                .insert_header("retry-after", "1")
                .set_body_json(error_json(
                    "host_stopping",
                    "the sandbox's host is stopping",
                    true,
                )),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sandbox_json()))
        .mount(&server)
        .await;
    let c = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .retries(1)
        .build()
        .unwrap();
    let started = Instant::now();
    c.get(ID).await.unwrap();
    // The host stop waits its own Retry-After (1 s), not the controller restart's short backoff.
    assert!(
        started.elapsed() >= Duration::from_millis(1150),
        "waited {:?}",
        started.elapsed()
    );
    assert_eq!(requests(&server).await.len(), 3);
}

#[tokio::test]
async fn a_command_a_signal_ended_keeps_its_output_whatever_form_the_signal_takes() {
    for (answer, signal) in [
        (
            json!({"exitCode": -1, "signal": 9, "stdout": "partial", "durationMs": 5000}),
            "9",
        ),
        (
            json!({"exitCode": null, "signal": "SIGKILL", "stdout": "partial"}),
            "SIGKILL",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .mount(&server)
            .await;
        let out = client(&server).exec(ID, "sleep 99").await.unwrap();
        assert_eq!(
            (out.exit_code, out.signal.as_deref(), out.stdout.as_str()),
            (-1, Some(signal), "partial")
        );
        assert!(!out.success());
    }
}

#[tokio::test]
async fn a_hosts_string_error_keeps_its_code_and_a_restart_is_waited_out() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(503)
                .insert_header("retry-after", "1")
                .set_body_json(json!({"error": "host_stopping: the host is restarting"})),
        )
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sandbox_json()))
        .mount(&server)
        .await;
    let c = Client::builder()
        .api_key(KEY)
        .base_url(server.uri())
        .retries(1)
        .build()
        .unwrap();
    c.get(ID).await.unwrap();
    assert_eq!(
        requests(&server).await.len(),
        3,
        "both host_stopping answers were waited out"
    );

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": "sandbox id taken", "code": "id_taken", "fix": "Create again without an id."
        })))
        .mount(&server)
        .await;
    let err = client(&server)
        .create(CreateSandbox::new())
        .await
        .unwrap_err();
    assert_eq!(
        (err.code(), err.message(), err.fix()),
        (
            Some("id_taken"),
            Some("sandbox id taken"),
            Some("Create again without an id.")
        )
    );
}

#[tokio::test]
async fn a_timeout_under_a_millisecond_is_sent_as_one_millisecond_and_zero_as_none() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_json(json!({"cmd": "true", "timeoutMs": 1})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"exitCode": 0})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_json(json!({"cmd": "false"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"exitCode": 1})))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server);
    c.exec(ID, Exec::new("true").timeout(Duration::from_micros(500)))
        .await
        .unwrap();
    c.exec(ID, Exec::new("false").timeout(Duration::ZERO))
        .await
        .unwrap();
}
