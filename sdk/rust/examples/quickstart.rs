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
