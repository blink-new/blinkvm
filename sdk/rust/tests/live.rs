//! Against the real API: creates one sandbox with the key in `BLINK_SANDBOX_API_KEY`, runs `echo 2` in it, reads it
//! back by ID, lists it by its own label, writes and reads a file, and deletes it by its own ID, also when a check
//! fails. Ignored by default; run it with `cargo test --test live -- --ignored`.

use std::time::{SystemTime, UNIX_EPOCH};

use blinkvm::{Client, CreateSandbox, ListSandboxes};

const LABEL: &str = "blinkvm-rust-live-test";

#[tokio::test]
#[ignore = "creates a real sandbox; needs BLINK_SANDBOX_API_KEY"]
async fn create_exec_and_delete_a_real_sandbox() {
    let client = Client::from_env().expect("set BLINK_SANDBOX_API_KEY");
    let run = format!(
        "{:x}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let sandbox = client
        .create(
            CreateSandbox::new()
                .ttl_seconds(120)
                .label(LABEL, run.as_str()),
        )
        .await
        .expect("create");
    // Every check returns its failure instead of panicking, so the delete below always runs.
    let checks: Result<(), String> = async {
        let err = |e: blinkvm::Error| e.to_string();
        let out = client.exec(&sandbox.id, "echo 2").await.map_err(err)?;
        if (out.exit_code, out.stdout.as_str()) != (0, "2\n") {
            return Err(format!("echo 2 answered {out:?}"));
        }
        let fetched = client.get(&sandbox.id).await.map_err(err)?;
        if fetched.id != sandbox.id {
            return Err(format!("get answered {}", fetched.id));
        }
        let page = client
            .list(ListSandboxes::new().label(LABEL, run.as_str()))
            .await
            .map_err(err)?;
        let ids: Vec<_> = page.sandboxes.iter().map(|s| s.id.as_str()).collect();
        if ids != [sandbox.id.as_str()] {
            return Err(format!("list by label answered {ids:?}"));
        }
        let written = client
            .write_file(&sandbox.id, "/tmp/blinkvm-rust.txt", "two\n")
            .await
            .map_err(err)?;
        let read = client
            .read_file(&sandbox.id, "/tmp/blinkvm-rust.txt")
            .await
            .map_err(err)?;
        if written.size != 4 || read != b"two\n" {
            return Err(format!("wrote {written:?}, read {read:?}"));
        }
        Ok(())
    }
    .await;
    let deleted = client.delete(&sandbox.id).await;
    checks.unwrap();
    assert!(
        deleted.expect("delete"),
        "the sandbox existed until this delete"
    );
    println!("live test passed on sandbox {}", sandbox.id);
}
