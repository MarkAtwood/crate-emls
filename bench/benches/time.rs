//! Wall-clock time per operation, for emls (core and driver), OpenMLS and
//! mls-rs (RustCrypto and AWS-LC).
//!
//! This is the one place in the project that reads a clock. Each
//! benchmark times only the operation inside [`round`]; the work that
//! keeps the two live members in step runs between the clock reads.

use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, SamplingMode, criterion_group, criterion_main};
use emls_bench::emls_core::EmlsCore;
use emls_bench::emls_driver::EmlsDriver;
use emls_bench::mls_rs_side::MlsRs;
use emls_bench::openmls_side::Openmls;
use emls_bench::{Meter, Op, Side, StoreView, round, sizes};
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use mls_rs_crypto_rustcrypto::RustCryptoProvider;

/// A [`Meter`] that sums the time between `start` and `stop`.
#[derive(Default)]
struct TimeMeter {
    /// When the current operation started.
    started: Option<Instant>,
    /// The time measured so far.
    total: Duration,
}

impl Meter for TimeMeter {
    #[expect(
        clippy::disallowed_methods,
        reason = "timing benchmarks are the one place the project reads a clock"
    )]
    fn start(&mut self, _view: &dyn Fn() -> Option<StoreView>) {
        self.started = Some(Instant::now());
    }

    fn stop(&mut self, _view: &dyn Fn() -> Option<StoreView>) {
        let started = self.started.take().expect("started");
        self.total += started.elapsed();
    }
}

/// Benchmarks every operation of side `S` at group size `n`.
fn bench_side<S: Side>(c: &mut Criterion, n: usize) {
    let mut side = S::build(n);
    for op in Op::ALL {
        let mut group = c.benchmark_group(op.name());
        if n >= 100 {
            // Each iteration is slow and its unmeasured setup slower; few
            // flat samples keep the run short.
            group.sampling_mode(SamplingMode::Flat);
            group.sample_size(10);
        } else {
            group.sample_size(30);
        }
        group.bench_function(BenchmarkId::new(S::NAME, n), |b| {
            b.iter_custom(|iters| {
                let mut meter = TimeMeter::default();
                for _ in 0..iters {
                    round(&mut side, op, &mut meter);
                }
                meter.total
            });
        });
        group.finish();
    }
}

/// Benchmarks every side at every size.
fn benches(c: &mut Criterion) {
    for n in sizes() {
        bench_side::<EmlsCore>(c, n);
        bench_side::<EmlsDriver>(c, n);
        bench_side::<Openmls>(c, n);
        bench_side::<MlsRs<RustCryptoProvider>>(c, n);
        bench_side::<MlsRs<AwsLcCryptoProvider>>(c, n);
    }
}

criterion_group!(time, benches);
criterion_main!(time);
