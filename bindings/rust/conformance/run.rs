//! Cross-language conformance runner for the native Rust crate.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stellar_xdr::{Limits, ReadXdr, SorobanAuthorizationEntry, WriteXdr};

use soroauth::{authorize, payload, preimage, AuthorizeOptions, KeySigner};

fn seed_for_label(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

fn vector_inputs(vector: &Value) -> HashMap<String, Value> {
    let mut inputs = HashMap::new();
    inputs.insert(
        "entry_xdr_b64".into(),
        Value::String(vector["unsigned_entry_xdr"].as_str().unwrap_or("").into()),
    );
    inputs.insert(
        "valid_until_ledger".into(),
        Value::from(vector["valid_until_ledger"].as_u64().unwrap_or(0)),
    );
    inputs.insert(
        "network_passphrase".into(),
        Value::String(vector["network_passphrase"].as_str().unwrap_or("").into()),
    );
    inputs.insert(
        "preimage_xdr_b64".into(),
        Value::String(vector["preimage_xdr"].as_str().unwrap_or("").into()),
    );
    if let Some(step) = vector["steps"].as_array().and_then(|s| s.first()) {
        if let Some(label) = step["signer_label"].as_str() {
            inputs.insert(
                "seed_hex".into(),
                Value::String(hex::encode(seed_for_label(label))),
            );
        }
    }
    inputs
}

fn merge(inputs: &mut HashMap<String, Value>, object: Option<&Value>) {
    if let Some(object) = object.and_then(Value::as_object) {
        for (key, value) in object {
            inputs.insert(key.clone(), value.clone());
        }
    }
}

fn err_row(id: &str, err: impl ToString) -> Value {
    json!({"id": id, "ok": false, "kind": "ERROR", "error": err.to_string()})
}

fn run_case(case: &Value, vectors_dir: &Path) -> Value {
    let id = case["id"].as_str().unwrap_or("");
    let mut inputs = HashMap::new();
    if let Some(name) = case["vector"].as_str() {
        let path = vectors_dir.join(format!("{name}.json"));
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) => return err_row(id, err),
        };
        let vector: Value = match serde_json::from_str(&text) {
            Ok(vector) => vector,
            Err(err) => return err_row(id, err),
        };
        inputs = vector_inputs(&vector);
    }
    merge(&mut inputs, case.get("input"));
    merge(&mut inputs, case.get("override"));

    let op = case["op"].as_str().unwrap_or("");
    match op {
        "preimage" => {
            let entry_b64 = inputs["entry_xdr_b64"].as_str().unwrap_or("");
            let passphrase = inputs["network_passphrase"].as_str().unwrap_or("");
            let valid = inputs["valid_until_ledger"].as_u64().unwrap_or(0) as u32;
            let entry = match SorobanAuthorizationEntry::from_xdr_base64(entry_b64, Limits::none())
            {
                Ok(entry) => entry,
                Err(err) => return err_row(id, err),
            };
            match preimage(&entry, valid, passphrase) {
                Ok(p) => {
                    let preimage_xdr = p.to_xdr_base64(Limits::none()).unwrap_or_default();
                    let payload_hex = payload(&p).map(hex::encode).unwrap_or_default();
                    json!({"id": id, "ok": true, "preimage_xdr": preimage_xdr, "payload_hex": payload_hex})
                }
                Err(err) => err_row(id, err),
            }
        }
        "payload" => {
            let b64 = inputs["preimage_xdr_b64"].as_str().unwrap_or("");
            match stellar_xdr::HashIdPreimage::from_xdr_base64(b64, Limits::none()) {
                Ok(p) => match payload(&p) {
                    Ok(bytes) => json!({"id": id, "ok": true, "payload_hex": hex::encode(bytes)}),
                    Err(err) => err_row(id, err),
                },
                Err(err) => err_row(id, err),
            }
        }
        "authorize_with_seed" => {
            let entry_b64 = inputs["entry_xdr_b64"].as_str().unwrap_or("");
            let passphrase = inputs["network_passphrase"].as_str().unwrap_or("");
            let valid = inputs["valid_until_ledger"].as_u64().unwrap_or(0) as u32;
            let seed_hex = inputs["seed_hex"].as_str().unwrap_or("");
            let seed = match hex::decode(seed_hex) {
                Ok(bytes) if bytes.len() == 32 => bytes,
                Ok(bytes) => {
                    return err_row(id, format!("seed must be 32 bytes, got {}", bytes.len()))
                }
                Err(err) => return err_row(id, err),
            };
            let mut key = [0u8; 32];
            key.copy_from_slice(&seed);
            let entry = match SorobanAuthorizationEntry::from_xdr_base64(entry_b64, Limits::none())
            {
                Ok(entry) => entry,
                Err(err) => return err_row(id, err),
            };
            let signer_key = ed25519_dalek::SigningKey::from_bytes(&key);
            let signer = KeySigner::Single(signer_key);
            let target = inputs
                .get("for_address")
                .and_then(Value::as_str)
                .map(str::to_string);
            let options = AuthorizeOptions {
                target,
                allow_resign: false,
            };
            match authorize(&entry, &signer, valid, passphrase, &options) {
                Ok(signed) => json!({
                    "id": id,
                    "ok": true,
                    "signed_entry_xdr": signed.to_xdr_base64(Limits::none()).unwrap_or_default()
                }),
                Err(err) => err_row(id, err),
            }
        }
        _ => err_row(id, format!("unknown op {op}")),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if !(2..=3).contains(&args.len()) {
        eprintln!("usage: soroauth-conformance <cases.json> [vectors-dir]");
        std::process::exit(2);
    }
    let cases_path = PathBuf::from(&args[1]);
    let vectors_dir = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| cases_path.parent().unwrap().join("..").join("vectors"));
    let text = match fs::read_to_string(&cases_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    let cases: Value = match serde_json::from_str(&text) {
        Ok(cases) => cases,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    if cases["schema_version"].as_u64() != Some(1) {
        eprintln!("unknown schema_version");
        std::process::exit(1);
    }
    for case in cases["cases"].as_array().unwrap_or(&Vec::new()) {
        println!(
            "{}",
            serde_json::to_string(&run_case(case, &vectors_dir)).unwrap()
        );
    }
}
