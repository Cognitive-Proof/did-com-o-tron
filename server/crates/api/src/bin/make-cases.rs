//! Writes the verifier's test cases: one directory per case under the
//! output directory (default `out/cases`), each with `signed.jpg`,
//! `status-list.json` and `status-did.json` (who signs it), the credentials, and `expect` (the code the verifier
//! must report and `valid`/`invalid`). `scripts/run-cases.sh` checks them.
//!
//! ```text
//! cargo run -p api --bin make-cases -- [OUT] [--root DIR]
//! ```

use std::path::PathBuf;

use anyhow::{bail, Result};
use api::casekit::{catalogue, Kit};

fn main() -> Result<()> {
    let mut it = std::env::args().skip(1);
    let (mut out, mut root) = (PathBuf::from("out/cases"), PathBuf::from("."));
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => root = it.next().map(PathBuf::from).unwrap_or(root),
            a if a.starts_with("--") => bail!("unknown option {a}"),
            a => out = PathBuf::from(a),
        }
    }
    let kit = Kit::new(&root)?;
    for (name, case, code, valid) in catalogue() {
        let dir = out.join(name);
        std::fs::create_dir_all(&dir)?;
        let built = kit.build(&case)?;
        std::fs::write(dir.join("signed.jpg"), &built.signed)?;
        std::fs::write(dir.join("status-list.json"), serde_json::to_string_pretty(&built.status_list)?)?;
        std::fs::write(dir.join("status-did.json"), serde_json::to_string_pretty(&built.status_did)?)?;
        if let Some(d) = &built.delegation {
            std::fs::write(dir.join("delegation.json"), serde_json::to_string_pretty(d)?)?;
        }
        if let Some(c) = &built.consent {
            std::fs::write(dir.join("consent.json"), serde_json::to_string_pretty(c)?)?;
        }
        std::fs::write(dir.join("expect"), format!("{code}\n{}\n", if valid { "valid" } else { "invalid" }))?;
        println!("{name}");
    }
    Ok(())
}
