//! A scripted DIDComm v2 wallet for trying did-com-o-tron by hand:
//!
//! ```text
//! cargo run -p didcomm_agent --bin test-agent -- '<invitation-url>' [--ws] [--listen SECS]
//! ```
//!
//! It accepts the invitation, sends a trust ping (over HTTP with
//! `return_route: all`, or over a WebSocket with `--ws`) and prints the
//! response. With `--ws --listen N` it keeps the socket open for N seconds
//! and prints anything did-com-o-tron pushes.

use std::time::Duration;

use anyhow::{bail, Result};
use didcomm_agent::client::WalletClient;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(url) = args.iter().find(|a| !a.starts_with("--") && a.contains("_oob=")) else {
        bail!("usage: test-agent '<invitation-url>' [--ws] [--listen SECS]");
    };
    let ws = args.iter().any(|a| a == "--ws");
    let listen = args.iter().position(|a| a == "--listen").and_then(|i| args.get(i + 1)).and_then(|s| s.parse::<u64>().ok());

    let wallet = WalletClient::new();
    let inviter = wallet.accept(url)?;
    println!("wallet DID:   {}", short(wallet.did()));
    println!("inviter DID:  {}", short(&inviter.did));
    println!("goal:         {}", inviter.invitation.body["goal_code"].as_str().unwrap_or("?"));

    if ws {
        let mut session = wallet.connect_ws(&inviter).await?;
        let response = session.ping().await?;
        println!("ws ping   →   {} (thid {})", response.type_, response.thid.unwrap_or_default());
        if let Some(secs) = listen {
            println!("listening for {secs}s…");
            let _ = tokio::time::timeout(Duration::from_secs(secs), async {
                loop {
                    match session.recv().await {
                        Ok(msg) => println!("received     {} {}", msg.type_, msg.body),
                        Err(e) => {
                            println!("closed: {e}");
                            break;
                        }
                    }
                }
            })
            .await;
        }
    } else {
        let response = wallet.ping_http(&inviter).await?;
        println!("http ping →   {} (thid {})", response.type_, response.thid.unwrap_or_default());
    }
    Ok(())
}

fn short(did: &str) -> String {
    if did.len() > 48 {
        format!("{}…{}", &did[..32], &did[did.len() - 8..])
    } else {
        did.to_string()
    }
}
