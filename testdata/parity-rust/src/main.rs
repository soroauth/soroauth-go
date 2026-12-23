//! Command-line entry point for the Rust stellar-xdr parity harness.
//!
//! Reads every golden vector, recomputes its preimage and payload with the
//! stellar-xdr crate, and compares. Exit status is 0 only when at least one
//! vector was checked and none disagreed; 1 for a mismatch or a vacuous run;
//! 2 for a usage error or a build against the wrong stellar-xdr version.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use soroauth_parity_rust::{exit_code, report, require_pinned, run, Status, STELLAR_XDR_VERSION};

fn default_vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors")
}

const USAGE: &str = "\
usage: parity [--vectors <dir>] [--json]

Recomputes the golden vectors' preimages and payloads with the Rust
stellar-xdr crate and compares them against the recorded values.

  --vectors <dir>  directory holding the golden vector JSON files
                   (default: testdata/vectors, resolved from this crate)
  --json           emit machine-readable JSON results (including each
                   computed preimage and payload) for the three-way oracle
";

fn main() -> ExitCode {
    let mut vectors_dir = default_vectors_dir();
    let mut json_output = false;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json_output = true,
            "--vectors" => match args.next() {
                Some(value) => vectors_dir = PathBuf::from(value),
                None => {
                    eprintln!("parity harness: --vectors needs a directory");
                    return ExitCode::from(2);
                }
            },
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("parity harness: unknown argument {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }

    if let Err(error) = require_pinned() {
        eprintln!("parity harness: {error}");
        return ExitCode::from(2);
    }

    if !json_output {
        println!("Rust stellar-xdr {STELLAR_XDR_VERSION} parity harness");
        println!("vectors: {}", vectors_dir.display());
    }

    let results = match run(&vectors_dir) {
        Ok(results) => results,
        Err(error) => {
            eprintln!("parity harness: {error}");
            return ExitCode::from(2);
        }
    };

    if json_output {
        let entries: Vec<serde_json::Value> = results
            .iter()
            .map(|result| {
                let status = match result.status {
                    Status::Match => "match",
                    Status::Skip => "skip",
                    Status::Mismatch => "mismatch",
                };
                serde_json::json!({
                    "name": result.name,
                    "status": status,
                    "credential_type": result.credential_type,
                    "preimage_xdr": result.preimage_xdr,
                    "payload_hex": result.payload_hex,
                    "detail": result.detail,
                })
            })
            .collect();
        let document = serde_json::json!({
            "reference": format!("stellar-xdr=={STELLAR_XDR_VERSION}"),
            "sdk_version": STELLAR_XDR_VERSION,
            "vectors": vectors_dir.display().to_string(),
            "results": entries,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        );
        return ExitCode::from(u8::try_from(exit_code(&results)).unwrap_or(1));
    }

    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let code = report(&results, &mut out, &mut err);
    let _ = out.flush();
    let _ = err.flush();
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
