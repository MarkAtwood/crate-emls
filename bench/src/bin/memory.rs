//! Deterministic memory measurements: heap allocated and peak live heap
//! per operation, the heap one member's group holds, its persisted size,
//! and the bytes each operation writes to storage.
//!
//! A counting global allocator wraps the system allocator; nothing here
//! reads a clock. Results go to stdout as Markdown and, as tab-separated
//! rows, to the file named by the first argument, if any.
//!
//! mls-rs is measured with its RustCrypto provider only: AWS-LC allocates
//! through C's `malloc`, which the counting allocator does not see.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use emls_bench::emls_core::EmlsCore;
use emls_bench::emls_driver::EmlsDriver;
use emls_bench::mls_rs_side::MlsRs;
use emls_bench::openmls_side::Openmls;
use emls_bench::{Meter, Op, Side, StoreView, Who, round, sizes};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;

/// Bytes allocated so far; a reallocation counts as a new block of its
/// new size.
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
/// Allocations so far, reallocations included.
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
/// Bytes live now.
static LIVE: AtomicUsize = AtomicUsize::new(0);
/// The most bytes live since the last reset.
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// The system allocator, counting.
struct Counting;

impl Counting {
    /// Records `size` new bytes in a block.
    fn grow(size: usize) {
        ALLOCATED.fetch_add(size, Relaxed);
        ALLOCATIONS.fetch_add(1, Relaxed);
        let live = LIVE.fetch_add(size, Relaxed) + size;
        PEAK.fetch_max(live, Relaxed);
    }
}

// SAFETY: every method forwards its arguments unchanged to `System`, which
// upholds the `GlobalAlloc` contract; the counters are only atomics and
// never allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantees about `layout` are passed on.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            Self::grow(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantees about `layout` are passed on.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            Self::grow(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller guarantees `ptr` came from this allocator,
        // that is from `System`, with `layout`.
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees `ptr` came from `System` with
        // `layout` and that `new_size` is valid for it.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            LIVE.fetch_sub(layout.size(), Relaxed);
            Self::grow(new_size);
        }
        p
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The counters at one moment.
#[derive(Clone, Copy)]
struct Counters {
    /// [`ALLOCATED`].
    allocated: usize,
    /// [`ALLOCATIONS`].
    allocations: usize,
    /// [`LIVE`].
    live: usize,
}

impl Counters {
    /// Reads the counters.
    fn now() -> Self {
        Self {
            allocated: ALLOCATED.load(Relaxed),
            allocations: ALLOCATIONS.load(Relaxed),
            live: LIVE.load(Relaxed),
        }
    }
}

/// What one measured operation cost.
#[derive(Clone, Copy, Default)]
struct Sample {
    /// Bytes allocated.
    allocated: usize,
    /// Allocations made.
    allocations: usize,
    /// The peak live heap above the live heap at the start.
    peak: usize,
    /// Value bytes written, by the store's own count.
    written: Option<usize>,
    /// Value bytes new or changed in the store.
    changed: Option<usize>,
}

/// A [`Meter`] that reads the counters around the operation.
#[derive(Default)]
struct MemoryMeter {
    /// The counters at the start.
    start: Option<Counters>,
    /// The store at the start.
    before: Option<StoreView>,
    /// The last sample.
    sample: Sample,
}

impl Meter for MemoryMeter {
    fn start(&mut self, view: &dyn Fn() -> Option<StoreView>) {
        // The view allocates, so it is taken before the counters are.
        self.before = view();
        let c = Counters::now();
        PEAK.store(c.live, Relaxed);
        self.start = Some(c);
    }

    fn stop(&mut self, view: &dyn Fn() -> Option<StoreView>) {
        let end = Counters::now();
        let peak = PEAK.load(Relaxed);
        let start = self.start.take().expect("started");
        let after = view();
        let (written, changed) = match (&self.before, &after) {
            (Some(b), Some(a)) => (
                a.bytes_written.zip(b.bytes_written).map(|(a, b)| a - b),
                Some(a.changed_since(b)),
            ),
            _ => (None, None),
        };
        self.sample = Sample {
            allocated: end.allocated - start.allocated,
            allocations: end.allocations - start.allocations,
            peak: peak - start.live,
            written,
            changed,
        };
    }
}

/// How many measured rounds to average at group size `n`.
fn rounds(n: usize) -> usize {
    match n {
        0..=10 => 10,
        11..=100 => 5,
        _ => 3,
    }
}

/// The mean of `xs`, rounded.
fn mean(xs: impl Iterator<Item = usize>) -> usize {
    let (sum, count) = xs.fold((0, 0), |(s, c), x| (s + x, c + 1));
    (sum + count / 2).checked_div(count).unwrap_or(0)
}

/// Formats an optional byte count.
fn opt(x: Option<usize>) -> String {
    x.map_or_else(|| "-".into(), |x| x.to_string())
}

/// Measures every operation of side `S` at size `n`; appends Markdown
/// rows to `md` and tab-separated rows to `tsv`.
fn measure<S: Side>(n: usize, md: &mut String, tsv: &mut String) {
    let mut side = S::build(n);

    // The heap one member's group holds, and its persisted size.
    let before = LIVE.load(Relaxed);
    let group = side.load_b();
    let heap = LIVE.load(Relaxed) - before;
    drop(group);
    let persisted = side.view(Who::B).map(|v| (v.size(), v.entries.len()));
    let _ = writeln!(
        md,
        "| {} | {n} | state | {heap} | {} | {} |",
        S::NAME,
        opt(persisted.map(|p| p.0)),
        opt(persisted.map(|p| p.1)),
    );
    let _ = writeln!(
        tsv,
        "{}\t{n}\tstate\t{heap}\t{}\t{}",
        S::NAME,
        opt(persisted.map(|p| p.0)),
        opt(persisted.map(|p| p.1)),
    );

    for op in Op::ALL {
        let mut meter = MemoryMeter::default();
        // One unmeasured round warms caches such as a fresh epoch's
        // secret tree path.
        round(&mut side, op, &mut meter);
        let samples: Vec<Sample> = (0..rounds(n))
            .map(|_| {
                round(&mut side, op, &mut meter);
                meter.sample
            })
            .collect();
        let allocated = mean(samples.iter().map(|s| s.allocated));
        let allocations = mean(samples.iter().map(|s| s.allocations));
        let peak = mean(samples.iter().map(|s| s.peak));
        let written = samples[0]
            .written
            .map(|_| mean(samples.iter().filter_map(|s| s.written)));
        let changed = samples[0]
            .changed
            .map(|_| mean(samples.iter().filter_map(|s| s.changed)));
        let _ = writeln!(
            md,
            "| {} | {n} | {} | {allocated} | {allocations} | {peak} | {} | {} |",
            S::NAME,
            op.name(),
            opt(written),
            opt(changed),
        );
        let _ = writeln!(
            tsv,
            "{}\t{n}\t{}\t{allocated}\t{allocations}\t{peak}\t{}\t{}",
            S::NAME,
            op.name(),
            opt(written),
            opt(changed),
        );
    }
}

fn main() {
    let out = std::env::args().nth(1);
    let mut ops_md = String::from(
        "| impl | n | op | bytes allocated | allocations | peak live above start | bytes written (store count) | bytes new or changed in store |\n|---|---|---|---|---|---|---|---|\n",
    );
    let mut tsv = String::new();
    let mut state_md = String::new();
    for n in sizes() {
        let mut md = String::new();
        measure::<EmlsCore>(n, &mut md, &mut tsv);
        measure::<EmlsDriver>(n, &mut md, &mut tsv);
        measure::<Openmls>(n, &mut md, &mut tsv);
        measure::<MlsRs<RustCryptoProvider>>(n, &mut md, &mut tsv);
        for line in md.lines() {
            if line.contains("| state |") {
                state_md.push_str(line);
                state_md.push('\n');
            } else {
                ops_md.push_str(line);
                ops_md.push('\n');
            }
        }
        eprintln!("memory: n = {n} done");
    }
    let report = format!(
        "### Per operation (mean of several rounds)\n\n{ops_md}\n### Steady state of B's group\n\n| impl | n | - | heap held (bytes) | persisted (key + value bytes) | stored entries |\n|---|---|---|---|---|---|\n{state_md}"
    );
    #[expect(clippy::print_stdout, reason = "the report is the output")]
    {
        println!("{report}");
    }
    if let Some(path) = out {
        std::fs::write(path, tsv).expect("writes the TSV");
    }
}
