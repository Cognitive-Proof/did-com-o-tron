//! Verifies a signed asset: C2PA, CAWG identity, consent and delegation.
//!
//! ```text
//! cargo run -p api --bin verify -- <signed.jpg> [--status <list.json>] [--status-did <did.json>] [--offline] [--agreement <file>]
//!     [--pki DIR] [--root DIR]
//! ```
//!
//! Without `--offline` it reads the delegation status list from `--status`
//! or `status-list.json` next to the asset (standing in for fetching its
//! `statusListCredential`), and the DID document of who signs it from
//! `--status-did` or `status-did.json` there (for its `statusListIssuer`).
//! Without both, the status is unchecked. Prints one line per check and exits 1 unless the
//! asset verifies (2 on errors).

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context as _, Result};
use api::verify::{render, verify, Status};
use serde_json::Value;

fn main() {
    match run() {
        Ok(valid) => std::process::exit(if valid { 0 } else { 1 }),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(2);
        }
    }
}

fn run() -> Result<bool> {
    let mut it = std::env::args().skip(1);
    let asset = PathBuf::from(it.next().ok_or_else(|| anyhow!("usage: verify <signed.jpg> [options]"))?);
    let dir = asset.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut status = Some(dir.join("status-list.json"));
    let mut status_did = dir.join("status-did.json");
    let (mut agreement, mut pki, mut root) = (None, PathBuf::from("pki"), PathBuf::from("."));
    while let Some(flag) = it.next() {
        let mut value = || it.next().map(PathBuf::from).ok_or_else(|| anyhow!("{flag} needs a value"));
        match flag.as_str() {
            "--offline" => status = None,
            "--status" => status = Some(value()?),
            "--status-did" => status_did = value()?,
            "--agreement" => agreement = Some(value()?),
            "--pki" => pki = value()?,
            "--root" => root = value()?,
            _ => bail!("unknown option {flag}"),
        }
    }
    let engine = signer::Engine::new(&signer::Pki::load(&pki).context("PKI (run scripts/make-pki.sh)")?, None)?;
    let read = match &status {
        Some(p) if p.exists() && status_did.exists() => Some((read_json(p)?, read_json(&status_did)?)),
        _ => None,
    };
    let status = read.as_ref().map_or(Status::Unchecked, |(list, authority)| Status::List { list, authority });
    let format = signer::SUPPORTED_FORMATS
        .iter()
        .find(|(_, ext)| asset.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case(ext) || (*ext == "jpg" && e.eq_ignore_ascii_case("jpeg"))))
        .map(|(m, _)| *m)
        .unwrap_or("image/jpeg");
    let report = verify(&engine, &root, format, &std::fs::read(&asset)?, status, agreement.as_deref().map(read_json).transpose()?)?;
    print!("{}", render(&report));
    Ok(report.valid)
}

fn read_json(path: &Path) -> Result<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?).with_context(|| format!("parsing {}", path.display()))
}
