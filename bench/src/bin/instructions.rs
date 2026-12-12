//! Instruction counts of every side's operations, for callgrind.
//!
//! Wall-clock time is noisy on a shared machine; the number of
//! instructions an operation retires is not. This binary builds a group
//! of `n` members on one side, runs one unmeasured warm-up round of the
//! operation, then `rounds` rounds in which only the operation itself
//! runs inside [`measured`]. Run it under callgrind, collecting inside
//! that function only:
//!
//! ```sh
//! valgrind --tool=callgrind --collect-atstart=no \
//!     --toggle-collect='*instructions*measured*' \
//!     target/release/instructions emls-core encrypt 1000 20
//! ```
//!
//! and divide the total `Ir` callgrind reports by `rounds`
//! (`instructions.sh` does this for every side, operation and size).
//! Arguments: the side (`emls-core`, `emls-driver`, `openmls`, `mls-rs`,
//! `mls-rs-awslc`), the operation (`encrypt`, `decrypt`, `commit`,
//! `process_commit`, `add_member`, `join_welcome`), the group size and the
//! number of measured rounds.
//!
//! Every side runs on this one thread: mls-rs is built without rayon, and
//! OpenMLS's rayon pool is this thread (see `main`).

use emls_bench::Side;
use emls_bench::emls_core::EmlsCore;
use emls_bench::emls_driver::EmlsDriver;
use emls_bench::mls_rs_side::MlsRs;
use emls_bench::openmls_side::Openmls;
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use mls_rs_crypto_rustcrypto::RustCryptoProvider;

/// Runs `f`, the measured part of a round. It is never inlined, so that
/// callgrind can collect inside it and nowhere else.
#[inline(never)]
fn measured<T>(f: impl FnOnce() -> T) -> T {
    std::hint::black_box(f())
}

/// Runs one round of `op` on `side`, measuring only the operation when
/// `measure` is set, and leaves both live members in the same epoch and
/// the group at the same size, as `emls_bench::round` does.
///
/// # Panics
///
/// Panics for an operation this binary does not know.
fn round<S: Side>(side: &mut S, op: &str, measure: bool) {
    fn run<T>(measure: bool, f: impl FnOnce() -> T) -> T {
        if measure { measured(f) } else { f() }
    }
    match op {
        "encrypt" => {
            let m = run(measure, || side.encrypt());
            side.decrypt(&m);
        }
        "decrypt" => {
            let m = side.encrypt();
            run(measure, || side.decrypt(&m));
        }
        "commit" => {
            let c = run(measure, || side.commit());
            side.process(&c);
        }
        "process_commit" => {
            let c = side.commit();
            run(measure, || side.process(&c));
        }
        "add_member" => {
            let (kp, _joiner) = side.new_joiner();
            let (c, _welcome) = run(measure, || side.add(&kp));
            side.process(&c);
            let r = side.remove_last();
            side.process(&r);
        }
        "join_welcome" => {
            let (kp, joiner) = side.new_joiner();
            let (c, welcome) = side.add(&kp);
            side.process(&c);
            let joined = run(measure, || side.join(joiner, &welcome));
            drop(joined);
            let r = side.remove_last();
            side.process(&r);
        }
        _ => panic!(
            "unknown operation {op}: encrypt, decrypt, commit, process_commit, add_member or join_welcome"
        ),
    }
}

/// Builds side `S` at size `n` and runs one warm-up and `rounds`
/// measured rounds of `op`.
fn measure<S: Side>(op: &str, n: usize, rounds: usize) {
    let mut side = S::build(n);
    round(&mut side, op, false);
    for _ in 0..rounds {
        round(&mut side, op, true);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, side, op, n, rounds] = args.as_slice() else {
        panic!("usage: instructions <side> <op> <members> <rounds>");
    };
    let n: usize = n.parse().expect("the group size is an integer");
    let rounds: usize = rounds.parse().expect("the round count is an integer");
    // OpenMLS runs parts of its operations on rayon's pool. Callgrind
    // collects only on the thread inside `measured`, so the pool is one
    // thread, this one, and the parallel work runs where it is counted.
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .use_current_thread()
        .build_global()
        .expect("the global pool is built once");
    match side.as_str() {
        "emls-core" => measure::<EmlsCore>(op, n, rounds),
        "emls-driver" => measure::<EmlsDriver>(op, n, rounds),
        "openmls" => measure::<Openmls>(op, n, rounds),
        "mls-rs" => measure::<MlsRs<RustCryptoProvider>>(op, n, rounds),
        "mls-rs-awslc" => measure::<MlsRs<AwsLcCryptoProvider>>(op, n, rounds),
        _ => panic!("unknown side {side}: emls-core, emls-driver, openmls, mls-rs or mls-rs-awslc"),
    }
}
