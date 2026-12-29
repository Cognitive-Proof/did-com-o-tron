//! A scripted DIDComm v2 wallet for trying did-com-o-tron by hand:
//!
//! ```text
//! cargo run -p didcomm_agent --bin test-agent -- '<invitation-url>' [--ws] [--listen SECS]
//! cargo run -p didcomm_agent --bin test-agent -- '<invitation-url>' --sign [--pki DIR] [--as NAME] [--decline]
//!         [--listen SECS] [--revoke-after SECS]
//! ```
//!
//! By default it accepts the invitation, sends a trust ping (over HTTP with
//! `return_route: all`, or over a WebSocket with `--ws`) and prints the
//! response. With `--ws --listen N` it keeps the socket open for N seconds
//! and prints anything did-com-o-tron pushes.
//!
//! With `--sign` it plays the person's wallet in CAWG Sign-off `direct`
//! mode (flow 1), holding the test PKI's participant certificate
//! (`participant.key`, `participant.chain.pem`, `cawg-root.pem` in `--pki`,
//! default `pki`). It approves the request (or declines with `--decline`),
//! sends a signed `consent` (cosigning the consent credential, if the
//! request carries one), checks the `sign-request` and signs.
//!
//! The same `--sign` answers a `delegate` request (flow 2) with a `grant`.
//! It then stays connected (for `--listen` seconds, default until closed),
//! printing each `notice` of an asset signed under the grant, and with
//! `--revoke-after N` revokes the grant itself after N seconds.
//!
//! `--as remote-agent` holds the PKI's remote agent certificate instead
//! (`remote-agent.key`, `remote-agent.chain.pem`) and plays an agent wallet
//! (flow 3). On the agent's invitation it accepts the delegation that a
//! person granted it (`accept` mode); then in `delegated` mode it signs under the person's delegation that
//! did-com-o-tron relays. `--as NAME` takes any `NAME.key` / `NAME.chain.pem`.

use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use didcomm_agent::{
    client::WalletClient,
    signoff_wallet::{GrantEvent, Outcome, SignoffWallet},
};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(url) = args.iter().find(|a| !a.starts_with("--") && a.contains("_oob=")) else {
        bail!("usage: test-agent '<invitation-url>' [--ws] [--listen SECS] | [--sign [--pki DIR] [--decline]]");
    };
    let flag = |name: &str| args.iter().any(|a| a == name);
    let value = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let listen = value("--listen").and_then(|s| s.parse::<u64>().ok());

    let wallet = WalletClient::new();
    let inviter = wallet.accept(url)?;
    println!("wallet DID:   {}", short(wallet.did()));
    println!("inviter DID:  {}", short(&inviter.did));
    println!("goal:         {}", inviter.invitation.goal_code.as_deref().unwrap_or("?"));

    if flag("--sign") {
        let dir = std::path::PathBuf::from(value("--pki").unwrap_or_else(|| "pki".into()));
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).with_context(|| format!("{} (run scripts/make-pki.sh)", dir.join(name).display()));
        let who = value("--as").unwrap_or_else(|| "participant".into());
        let key = SigningKey::from_pkcs8_pem(&read(&format!("{who}.key"))?).map_err(|e| anyhow::anyhow!("{who}.key: {e}"))?;
        let chain = signer::x509::pem_chain_to_der(&read(&format!("{who}.chain.pem"))?)?;
        let root = signer::x509::pem_chain_to_der(&read("cawg-root.pem")?)?.into_iter().next();
        let signoff = SignoffWallet::new(key, chain, root);
        println!("signer key:   {}", short(signoff.did_key()));

        let mut session = wallet.connect_ws(&inviter).await?;
        let response = session.ping().await?;
        println!("ws ping   →   {}", response.type_);
        let decline = flag("--decline");
        let outcome = signoff
            .run(
                &mut session,
                |req| {
                    println!("request:      {}", req.body.purpose);
                    println!("  from        {}", req.body.requester_did);
                    if let Some(asset) = &req.body.asset {
                        println!("  asset       {} (sha256 {})", asset.format, asset.sha256);
                    }
                    if let Some(d) = &req.body.delegation {
                        if let Some(principal) = &d.principal {
                            println!("  on behalf   {principal} (delegation {})", req.delegation.as_ref().and_then(|v| v["id"].as_str()).unwrap_or("?"));
                        }
                        println!("  delegate to {}", d.agent);
                        println!("  scope       {} / {} / uses {}", d.scope.domain, d.scope.production, d.scope.uses.join(", "));
                        println!("  window      {} → {}", d.valid_from, d.valid_until);
                    }
                    println!("  thumbnail   {}", req.thumbnail.as_ref().map_or("none".into(), |(t, b)| format!("{t}, {} bytes", b.len())));
                    for a in &req.body.assertions {
                        println!("  covers      {}: {}", a.label, a.summary);
                    }
                    println!("  roles       {}", req.body.role.join(", "));
                    if let Some(c) = &req.consent {
                        println!("  consent     {} → {}", c["issuer"].as_str().unwrap_or("?"), c["credentialSubject"]["id"].as_str().unwrap_or("?"));
                        println!("  terms       {}", c["credentialSubject"]["consent"]);
                    }
                    if let Some(text) = req.agreement.as_ref().and_then(|a| a["agreement"]["text"].as_str()) {
                        println!("  agreement   {}", text.lines().find(|l| !l.trim().is_empty()).unwrap_or_default());
                    }
                    println!("  → {}", if decline { "declining" } else { "approving" });
                    !decline
                },
                |event: &str| println!("· {event}"),
            )
            .await?;
        match outcome {
            Outcome::Signed(ack) => println!(
                "signed:       manifest {} (asset sha256 {})",
                ack.manifest_label.unwrap_or_default(),
                ack.asset_sha256.unwrap_or_default()
            ),
            Outcome::Declined => println!("declined"),
            Outcome::Accepted { grant_id, credential } => println!("accepted:     {grant_id} from {}", credential["credentialSubject"]["principal"].as_str().unwrap_or("?")),
            Outcome::Granted { grant_id, credential } => {
                println!("granted:      {grant_id} (valid until {})", credential["validUntil"].as_str().unwrap_or("?"));
                let revoke_after = value("--revoke-after").and_then(|s| s.parse::<u64>().ok()).map(Duration::from_secs);
                let started = tokio::time::Instant::now();
                let end = listen.map(|s| started + Duration::from_secs(s));
                let mut revoked = false;
                loop {
                    let revoke_at = revoke_after.filter(|_| !revoked).map(|d| started + d);
                    let wake = [end, revoke_at].into_iter().flatten().min();
                    let next = async {
                        match wake {
                            Some(t) => tokio::time::timeout_at(t, signoff.next_event(&mut session)).await.ok(),
                            None => Some(signoff.next_event(&mut session).await),
                        }
                    };
                    match next.await {
                        Some(Ok(GrantEvent::Notice(n))) => println!("notice:       signed {} (sha256 {}) at {}", n.manifest_label, n.asset_sha256, n.signed_at),
                        Some(Ok(GrantEvent::Revoked(r, _))) => {
                            println!("revoked by did-com-o-tron: {}", r.reason.unwrap_or_default());
                            break;
                        }
                        Some(Err(e)) => {
                            println!("closed: {e}");
                            break;
                        }
                        None if revoke_at.is_some_and(|t| tokio::time::Instant::now() >= t) => {
                            signoff.revoke(&mut session, &grant_id, Some("revoked from the test wallet")).await?;
                            println!("revoked:      {grant_id}");
                            revoked = true;
                        }
                        None => break,
                    }
                }
            }
        }
    } else if flag("--ws") {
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
