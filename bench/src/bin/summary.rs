//! Turns criterion's estimates, the memory TSV and, if given, the
//! instruction-count TSV into Markdown tables.
//!
//! Usage: `summary <criterion dir> <memory tsv> [<instructions tsv>]`; the
//! tables go to stdout.

use std::fmt::Write as _;
use std::path::Path;

use emls_bench::{Op, sizes};

/// The implementations timed and counted, in column order.
const IMPLS: [&str; 5] = [
    "emls-core",
    "emls-driver",
    "openmls",
    "mls-rs",
    "mls-rs-awslc",
];

/// The implementations whose memory is measured, in column order:
/// AWS-LC's allocations bypass the counting allocator.
const MEMORY_IMPLS: [&str; 4] = ["emls-core", "emls-driver", "openmls", "mls-rs"];

/// The median time in nanoseconds of one benchmark, if it ran.
fn median_ns(criterion: &Path, op: Op, imp: &str, n: usize) -> Option<f64> {
    let path = criterion
        .join(op.name())
        .join(imp)
        .join(n.to_string())
        .join("new/estimates.json");
    let text = std::fs::read_to_string(path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v["median"]["point_estimate"].as_f64()
}

/// Formats nanoseconds with a readable unit.
fn time(ns: f64) -> String {
    if ns >= 1e6 {
        format!("{:.2} ms", ns / 1e6)
    } else {
        format!("{:.1} µs", ns / 1e3)
    }
}

/// Formats an instruction count in millions.
fn mega(x: f64) -> String {
    if x >= 1e7 {
        format!("{:.0} M", x / 1e6)
    } else {
        format!("{:.2} M", x / 1e6)
    }
}

/// Formats the ratio of `x` to `base`.
fn ratio(x: Option<f64>, base: Option<f64>) -> String {
    match (x, base) {
        (Some(x), Some(b)) if b > 0.0 => format!("{:.2}", x / b),
        _ => "-".into(),
    }
}

/// Formats a byte count with a readable unit.
fn bytes(s: &str) -> String {
    match s.parse::<f64>() {
        Ok(b) if b >= 1e6 => format!("{:.2} MB", b / 1e6),
        Ok(b) if b >= 1e3 => format!("{:.1} kB", b / 1e3),
        Ok(b) => format!("{b} B"),
        Err(_) => s.into(),
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let criterion = args.next().expect("the criterion directory");
    let tsv = args.next().expect("the memory TSV");
    let criterion = Path::new(&criterion);
    let mut out = String::new();

    out.push_str("### Time (median)\n\n");
    out.push_str(
        "| op | n | emls core | emls driver | OpenMLS | mls-rs | mls-rs (AWS-LC) | driver / OpenMLS | driver / mls-rs |\n",
    );
    out.push_str("|---|---|---|---|---|---|---|---|---|\n");
    for op in Op::ALL {
        for n in sizes() {
            let t: Vec<Option<f64>> = IMPLS
                .iter()
                .map(|i| median_ns(criterion, op, i, n))
                .collect();
            if t.iter().all(Option::is_none) {
                continue;
            }
            let cells: Vec<String> = t
                .iter()
                .map(|x| x.map_or_else(|| "-".into(), time))
                .collect();
            let _ = writeln!(
                out,
                "| {} | {n} | {} | {} | {} |",
                op.name(),
                cells.join(" | "),
                ratio(t[1], t[2]),
                ratio(t[1], t[3]),
            );
        }
    }

    if let Some(path) = args.next() {
        let text = std::fs::read_to_string(path).expect("reads the instructions TSV");
        let rows: Vec<Vec<&str>> = text.lines().map(|l| l.split('\t').collect()).collect();
        let count = |imp: &str, n: usize, op: &str| {
            rows.iter()
                .find(|r| r[0] == imp && r[1] == n.to_string() && r[2] == op)
                .and_then(|r| r[3].parse::<f64>().ok())
        };
        out.push_str(
            "\n### Instructions per operation (callgrind, millions)\n\n\
             | op | n | emls core | emls driver | OpenMLS | mls-rs | mls-rs (AWS-LC) | driver / OpenMLS | driver / mls-rs |\n\
             |---|---|---|---|---|---|---|---|---|\n",
        );
        for op in Op::ALL {
            for n in sizes() {
                let c: Vec<Option<f64>> = IMPLS.iter().map(|i| count(i, n, op.name())).collect();
                if c.iter().all(Option::is_none) {
                    continue;
                }
                let cells: Vec<String> = c
                    .iter()
                    .map(|x| x.map_or_else(|| "-".into(), mega))
                    .collect();
                let _ = writeln!(
                    out,
                    "| {} | {n} | {} | {} | {} |",
                    op.name(),
                    cells.join(" | "),
                    ratio(c[1], c[2]),
                    ratio(c[1], c[3]),
                );
            }
        }
    }

    let text = std::fs::read_to_string(tsv).expect("reads the memory TSV");
    let rows: Vec<Vec<&str>> = text.lines().map(|l| l.split('\t').collect()).collect();
    let find = |imp: &str, n: usize, op: &str| {
        rows.iter()
            .find(|r| r[0] == imp && r[1] == n.to_string() && r[2] == op)
            .cloned()
    };

    for (title, col) in [
        ("Bytes allocated per operation", 3),
        ("Peak live heap above the start of the operation", 5),
    ] {
        let _ = write!(
            out,
            "\n### {title}\n\n| op | n | emls core | emls driver | OpenMLS | mls-rs |\n|---|---|---|---|---|---|\n"
        );
        for op in Op::ALL {
            for n in sizes() {
                let cells: Vec<String> = MEMORY_IMPLS
                    .iter()
                    .map(|i| find(i, n, op.name()).map_or_else(|| "-".into(), |r| bytes(r[col])))
                    .collect();
                let _ = writeln!(out, "| {} | {n} | {} |", op.name(), cells.join(" | "));
            }
        }
    }

    out.push_str(
        "\n### Bytes written to storage per operation\n\n\
         The store's own count of value bytes put (emls `MemoryStore`, the mls-rs side's \
         counting store), and the value bytes new or changed between snapshots before and after \
         the operation (every store; a lower bound on what was written).\n\n\
         | op | n | emls driver, counted | emls driver, changed | OpenMLS, changed | mls-rs, counted | mls-rs, changed |\n|---|---|---|---|---|---|---|\n",
    );
    for op in Op::ALL {
        for n in sizes() {
            let d = find("emls-driver", n, op.name());
            let o = find("openmls", n, op.name());
            let m = find("mls-rs", n, op.name());
            let cell = |r: &Option<Vec<&str>>, i: usize| {
                r.as_ref().map_or_else(|| "-".into(), |r| bytes(r[i]))
            };
            let _ = writeln!(
                out,
                "| {} | {n} | {} | {} | {} | {} | {} |",
                op.name(),
                cell(&d, 6),
                cell(&d, 7),
                cell(&o, 7),
                cell(&m, 6),
                cell(&m, 7),
            );
        }
    }

    out.push_str(
        "\n### One member's group at rest\n\n\
         Heap: B's group loaded from storage (emls driver, OpenMLS, mls-rs) or cloned (emls \
         core). Persisted: keys plus values in B's store.\n\n\
         | n | emls heap | emls driver heap | OpenMLS heap | mls-rs heap | emls persisted | OpenMLS persisted | mls-rs persisted | emls entries | OpenMLS entries | mls-rs entries |\n\
         |---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for n in sizes() {
        let c = find("emls-core", n, "state");
        let d = find("emls-driver", n, "state");
        let o = find("openmls", n, "state");
        let m = find("mls-rs", n, "state");
        let get = |r: &Option<Vec<&str>>, i: usize| {
            r.as_ref().map_or_else(|| "-".into(), |r| r[i].to_string())
        };
        let _ = writeln!(
            out,
            "| {n} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            bytes(&get(&c, 3)),
            bytes(&get(&d, 3)),
            bytes(&get(&o, 3)),
            bytes(&get(&m, 3)),
            bytes(&get(&d, 4)),
            bytes(&get(&o, 4)),
            bytes(&get(&m, 4)),
            get(&d, 5),
            get(&o, 5),
            get(&m, 5),
        );
    }

    #[expect(clippy::print_stdout, reason = "the tables are the output")]
    {
        print!("{out}");
    }
}
