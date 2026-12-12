//! `interop-tool`: helpers for `run.sh`.
//!
//! `interop-tool split CONFIG OUTDIR` splits a runner config into one
//! config per script. `interop-tool summary RESULTS PAIRING...`
//! summarizes the runner's results that `run.sh` wrote to
//! `RESULTS/<pairing>/<config>/<script>.json`.
//!
//! For a pairing of emls with another client, only the runs in which both
//! take part count: the runner also runs scripts with every actor on one
//! client, and in cipher suites only one of them offers. For each config
//! and script it prints the passing and total counted runs, then each
//! distinct error with the number of runs it ended.
#![warn(clippy::missing_docs_in_private_items)]

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

/// The name emls's client reports.
const EMLS: &str = "emls";

/// The configs, in the order `run.sh` runs them.
const CONFIGS: [&str; 8] = [
    "welcome_join",
    "application",
    "commit",
    "external_join",
    "external_proposals",
    "reinit",
    "branch",
    "deep_random",
];

/// The cipher suites emls's client offers.
const EMLS_SUITES: [u64; 7] = [1, 2, 3, 4, 5, 6, 7];

/// Whether a run in `suite` with `actors` (actor to client name) counts
/// for `pairing`: only runs in a suite emls offers, and for a pair only
/// those where emls and another client both act.
///
/// The suite check matters because the runner (mls-implementations
/// 2034fe7, `ScriptMatrix`) indexes the list of all clients with indices
/// into the list of the clients that support the suite, so in a suite
/// only the second client offers it assigns every actor to the first.
fn counts(pairing: &str, suite: u64, actors: &serde_json::Map<String, Value>) -> bool {
    if !EMLS_SUITES.contains(&suite) {
        return false;
    }
    if pairing == EMLS {
        return true;
    }
    let names: Vec<&str> = actors.values().filter_map(Value::as_str).collect();
    names.contains(&EMLS) && names.iter().any(|n| *n != EMLS)
}

/// Shortens a runner error to its gRPC description.
fn short(error: &str) -> String {
    let text = error.split("desc = ").last().unwrap_or(error);
    text.chars().take(240).collect()
}

/// Summarizes one config's results.
fn summarize(pairing: &str, config: &str, results: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(scripts) = results["scripts"].as_object() else {
        return vec![format!("  {config}: no results")];
    };
    for (script, runs) in scripts {
        let mut total = 0;
        let mut passed = 0;
        let mut errors: BTreeMap<String, usize> = BTreeMap::new();
        for run in runs.as_array().into_iter().flatten() {
            let Some(actors) = run["actors"].as_object() else {
                continue;
            };
            let suite = run["cipher_suite"].as_u64().unwrap_or_default();
            if !counts(pairing, suite, actors) {
                continue;
            }
            total += 1;
            match run["error"].as_str() {
                None => passed += 1,
                Some(e) => {
                    let step: Value = run["failed_step_json"]
                        .as_str()
                        .and_then(|s| serde_json::from_str(s).ok())
                        .unwrap_or(Value::Null);
                    let action = step["action"].as_str().unwrap_or("?");
                    *errors.entry(format!("{action}: {}", short(e))).or_default() += 1;
                }
            }
        }
        lines.push(format!("  {config}/{script}: {passed}/{total} pass"));
        for (error, n) in errors {
            lines.push(format!("      {n} x {error}"));
        }
    }
    lines
}

/// Reads the results of `config` for `pairing` under `dir`: the runner's
/// output for each script, `<config>/<script>.json`, merged with a whole
/// config's output, `<config>.json`, when there is one. Unreadable files
/// count as missing.
fn read_results(dir: &Path, pairing: &str, config: &str) -> Value {
    let mut scripts = serde_json::Map::new();
    let base = dir.join(pairing);
    let mut files: Vec<_> = std::fs::read_dir(base.join(config))
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    files.sort();
    files.push(base.join(format!("{config}.json")));
    for file in files {
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        if let Ok(Value::Object(mut out)) = serde_json::from_slice::<Value>(&bytes)
            && let Some(Value::Object(found)) = out.remove("scripts")
        {
            scripts.extend(found);
        }
    }
    serde_json::json!({ "scripts": scripts })
}

/// `split CONFIG OUTDIR`: writes each script of the runner config CONFIG
/// as a config of its own, `OUTDIR/<script>.json`, and prints the script
/// names, so that a client that fails badly in one script (a peer that
/// panics and stays broken, say) cannot spoil the others.
///
/// # Errors
///
/// Returns an error if CONFIG cannot be read or parsed or OUTDIR written.
fn split(config: &Path, out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let parsed: Value = serde_json::from_slice(&std::fs::read(config)?)?;
    let scripts = parsed["scripts"]
        .as_object()
        .ok_or("a config has a \"scripts\" object")?;
    std::fs::create_dir_all(out)?;
    for (name, script) in scripts {
        let one = serde_json::json!({ "scripts": { name: script } });
        std::fs::write(out.join(format!("{name}.json")), serde_json::to_vec(&one)?)?;
        println!("{name}");
    }
    Ok(())
}

/// The usage message.
const USAGE: &str =
    "usage: interop-tool split CONFIG OUTDIR | interop-tool summary RESULTS PAIRING...";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("split") => {
            let config = args.next().ok_or(USAGE)?;
            let out = args.next().ok_or(USAGE)?;
            split(Path::new(&config), Path::new(&out))
        }
        Some("summary") => {
            let dir = args.next().ok_or(USAGE)?;
            for pairing in args {
                println!("{pairing}");
                for config in CONFIGS {
                    let results = read_results(Path::new(&dir), &pairing, config);
                    for line in summarize(&pairing, config, &results) {
                        println!("{line}");
                    }
                }
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}
