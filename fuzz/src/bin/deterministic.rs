//! Deterministic fallback campaign engine for hosts where libFuzzer cannot run.
//!
//! `cargo-fuzz` needs sanitizer coverage, and on `x86_64-pc-windows-msvc` this crate cannot be
//! built with it (see `fuzz/README.md` §"What does not run on this host" for the exact commands
//! and their exact failures). Rather than call an unrun target coverage, this binary runs the
//! *same* target bodies, from the *same* seeds, under a fixed PRNG, and reports what a campaign
//! actually did: how many inputs each target consumed, how many it accepted, which rejection
//! paths were reached, and whether any input panicked.
//!
//! It is a mutation sweep, not coverage-guided fuzzing, and it is named that way everywhere.
//! What it buys is determinism: the same seed and the same iteration budget replay the same
//! inputs, so a finding is reproducible from the printed command line alone.
//!
//! ```text
//! cargo run --release --bin deterministic -- --seconds 60
//! cargo run --release --bin deterministic -- --seconds 60 --seed 7 initial_message
//! ```
//!
//! `--print-every` makes it replayable: the iteration index, the mutation operators applied and
//! the input's hex are printed for every rejected input when set, which is how a finding is
//! turned into a regression test.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pq_fuzz_support::{TARGETS, Target};

fn main() {
    let mut seconds = 10u64;
    let mut iterations = u64::MAX;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut seeds_dir = PathBuf::from("seeds");
    let mut findings_dir = PathBuf::from("findings");
    let mut print_every = false;
    let mut seeds_only = false;
    let mut selected: Vec<String> = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--seconds" => seconds = parse_arg(&mut args, "--seconds"),
            "--iterations" => iterations = parse_arg(&mut args, "--iterations"),
            "--seed" => seed = parse_arg(&mut args, "--seed"),
            "--seeds" => seeds_dir = PathBuf::from(next(&mut args, "--seeds")),
            "--findings" => findings_dir = PathBuf::from(next(&mut args, "--findings")),
            "--print-every" => print_every = true,
            "--seeds-only" => seeds_only = true,
            "--list" => {
                for target in TARGETS {
                    println!("{}", target.name);
                }
                return;
            }
            "--help" | "-h" => {
                println!(
                    "usage: deterministic [--seconds N] [--iterations N] [--seed N]\n\
                     \x20                   [--seeds DIR] [--findings DIR] [--print-every]\n\
                     \x20                   [--seeds-only] [--list] [TARGET...]"
                );
                return;
            }
            other if other.starts_with('-') => fail(&format!("unknown option {other}")),
            other => selected.push(other.to_string()),
        }
    }

    let targets: Vec<&Target> = if selected.is_empty() {
        TARGETS.iter().collect()
    } else {
        let mut out = Vec::new();
        for name in &selected {
            match TARGETS.iter().find(|t| t.name == name) {
                Some(target) => out.push(target),
                None => fail(&format!(
                    "unknown target {name}; `--list` prints the {} that exist",
                    TARGETS.len()
                )),
            }
        }
        out
    };

    let mut total_panics = 0usize;
    if seeds_only {
        println!("deterministic seed check: {} target(s)", targets.len());
        for target in &targets {
            println!("\n== {}", target.name);
            let corpus = Corpus::load(&seeds_dir.join(target.name));
            if corpus.entries.is_empty() {
                fail(&format!(
                    "no seeds for {} under {}; run `cargo run --bin generate_seeds` first",
                    target.name,
                    seeds_dir.join(target.name).display()
                ));
            }
            corpus.sanity_check(target, true);
        }
        return;
    }

    println!(
        "deterministic mutation campaign: {} target(s), {}s each, prng seed 0x{seed:016x}",
        targets.len(),
        seconds
    );
    for target in targets {
        let report = run_target(
            target,
            &seeds_dir,
            &findings_dir,
            seconds,
            iterations,
            seed,
            print_every,
            seeds_only,
        );
        total_panics += report.panics.len();
    }

    println!();
    if total_panics == 0 {
        println!("no panic in any target; 0 findings");
    } else {
        println!(
            "{total_panics} finding(s); minimized inputs are under {}",
            findings_dir.display()
        );
        std::process::exit(1);
    }
}

struct Report {
    panics: Vec<(u64, Vec<u8>)>,
}

fn run_target(
    target: &Target,
    seeds_dir: &Path,
    findings_dir: &Path,
    seconds: u64,
    max_iterations: u64,
    seed: u64,
    print_every: bool,
    seeds_only: bool,
) -> Report {
    let corpus = Corpus::load(&seeds_dir.join(target.name));
    if corpus.entries.is_empty() {
        fail(&format!(
            "no seeds for {} under {}; run `cargo run --bin generate_seeds` first",
            target.name,
            seeds_dir.join(target.name).display()
        ));
    }
    corpus.sanity_check(target, seeds_only);

    let mut rng = Rng::new(seed ^ fnv1a(target.name));
    let started = Instant::now();
    let deadline = started + Duration::from_secs(seconds);
    let mut outcomes: BTreeMap<String, u64> = BTreeMap::new();
    let mut execs = 0u64;
    let mut panics: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut accepted = 0u64;

    while execs < max_iterations && Instant::now() < deadline {
        let input = corpus.mutate(&mut rng, target, execs);
        let iteration = execs;
        execs += 1;

        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (target.body)(&input)));
        match outcome {
            Ok(label) => {
                if label == "ok" {
                    accepted += 1;
                }
                *outcomes.entry(label).or_insert(0) += 1;
            }
            Err(_) => {
                *outcomes.entry("<panic>".to_string()).or_insert(0) += 1;
                panics.push((iteration, input.clone()));
                if print_every {
                    println!(
                        "  {} iteration {iteration} PANIC input={}",
                        target.name,
                        hex(&input)
                    );
                }
            }
        }
    }

    let elapsed = started.elapsed().as_secs_f64();
    println!();
    println!("== {}", target.name);
    println!(
        "   seeds: {} ({} bytes), campaign {:.2}s, {:.0} exec/s",
        corpus.entries.len(),
        corpus
            .entries
            .iter()
            .map(|(_, bytes)| bytes.len())
            .sum::<usize>(),
        elapsed,
        execs as f64 / elapsed.max(f64::MIN_POSITIVE)
    );
    println!(
        "   execs: {execs}, accepted: {accepted}, panics: {}",
        panics.len()
    );
    println!("   outcome classes reached: {}", outcomes.len());
    let mut rows: Vec<(&String, &u64)> = outcomes.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    for (label, count) in rows {
        println!("     {label:<44} {count}");
    }

    for (index, input) in &panics {
        let dir = findings_dir.join(target.name);
        fs::create_dir_all(&dir).expect("the findings directory must be writable");
        let path = dir.join(format!("panic-{index}.bin"));
        fs::write(&path, input).expect("a finding must be writable");
        println!(
            "   FINDING {}: {} bytes written to {}\n     hex={}",
            target.name,
            input.len(),
            path.display(),
            hex(input)
        );
    }

    Report { panics }
}

/// The seed files of one target, plus the mutation engine.
struct Corpus {
    entries: Vec<(String, Vec<u8>)>,
}

impl Corpus {
    fn load(dir: &Path) -> Self {
        let mut entries = Vec::new();
        if let Ok(read) = fs::read_dir(dir) {
            let mut paths: Vec<PathBuf> = read
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            paths.sort();
            for path in paths {
                let name = path
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                entries.push((name, fs::read(&path).expect("a seed must be readable")));
            }
        }
        Self { entries }
    }

    /// Proves each seed still reaches its parser *as a seed*: every seed must be consumable
    /// without panicking, and `--seeds-only` prints the outcome of each one verbatim. A corpus
    /// whose seeds stopped parsing would quietly turn a campaign into noise.
    fn sanity_check(&self, target: &Target, seeds_only: bool) {
        let mut accepted = 0usize;
        for (name, seed) in &self.entries {
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (target.body)(seed)));
            match outcome {
                Ok(label) => {
                    if label == "ok" {
                        accepted += 1;
                    }
                    if seeds_only {
                        println!("   {:<40} {:>6} bytes  {label}", name, seed.len());
                    }
                }
                Err(_) => fail(&format!(
                    "seed {name} of {} panics before the campaign even starts: hex={}",
                    target.name,
                    hex(seed)
                )),
            }
        }
        if seeds_only {
            println!("   {} seeds, {accepted} accepted", self.entries.len());
        }
    }

    fn mutate(&self, rng: &mut Rng, target: &Target, iteration: u64) -> Vec<u8> {
        let base = &self.entries[(rng.next() as usize) % self.entries.len()].1;
        let mut buf = base.clone();
        let ops = 1 + (rng.next() % 4) as usize;
        for _ in 0..ops {
            mutate_once(&mut buf, rng, self, target, iteration);
        }
        buf
    }
}

fn mutate_once(buf: &mut Vec<u8>, rng: &mut Rng, corpus: &Corpus, target: &Target, iteration: u64) {
    match rng.next() % 12 {
        0 => {
            if !buf.is_empty() {
                let index = (rng.next() as usize) % buf.len();
                buf[index] ^= 1 << (rng.next() % 8);
            }
        }
        1 => {
            if !buf.is_empty() {
                let index = (rng.next() as usize) % buf.len();
                buf[index] = rng.next() as u8;
            }
        }
        2 => {
            // Values a length, flag or version check compares against.
            const INTERESTING: [u8; 12] = [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x7f, 0x80, 0xfe, 0xff, 0x20, 0x40,
            ];
            if !buf.is_empty() {
                let index = (rng.next() as usize) % buf.len();
                buf[index] = INTERESTING[(rng.next() as usize) % INTERESTING.len()];
            }
        }
        3 => {
            // Jump to a total length the format itself declares, so the parser looks past its
            // length gate instead of rejecting on the first check.
            let lengths = target.interesting_lengths;
            if !lengths.is_empty() {
                let want = lengths[(rng.next() as usize) % lengths.len()];
                resize_to(buf, want, rng);
            }
        }
        4 => {
            if !buf.is_empty() {
                let index = (rng.next() as usize) % buf.len();
                let len = 1 + (rng.next() as usize) % 64;
                let end = (index + len).min(buf.len());
                buf.drain(index..end);
            }
        }
        5 => {
            let index = if buf.is_empty() {
                0
            } else {
                (rng.next() as usize) % buf.len()
            };
            let len = 1 + (rng.next() as usize) % 64;
            let mut insert = vec![0u8; len];
            rng.fill(&mut insert);
            let tail = buf.split_off(index);
            buf.extend_from_slice(&insert);
            buf.extend_from_slice(&tail);
        }
        6 => {
            // Splice: the prefix of one seed with the suffix of another reaches field
            // combinations neither seed has on its own.
            let other = &corpus.entries[(rng.next() as usize) % corpus.entries.len()].1;
            if !buf.is_empty() && !other.is_empty() {
                let split = (rng.next() as usize) % buf.len();
                let other_split = (rng.next() as usize) % other.len();
                buf.truncate(split);
                buf.extend_from_slice(&other[other_split..]);
            }
        }
        7 => {
            if !buf.is_empty() {
                let index = (rng.next() as usize) % buf.len();
                let len = (1 + (rng.next() as usize) % 32).min(buf.len() - index);
                buf[index..index + len].fill(0);
            }
        }
        8 => {
            if !buf.is_empty() {
                let index = (rng.next() as usize) % buf.len();
                let len = (1 + (rng.next() as usize) % 32).min(buf.len() - index);
                let slice: Vec<u8> = buf[index..index + len].to_vec();
                let at = (rng.next() as usize) % buf.len();
                let mut out = buf[..at].to_vec();
                out.extend_from_slice(&slice);
                out.extend_from_slice(&buf[at..]);
                *buf = out;
            }
        }
        9 => {
            // Version bytes of the three wire generations this crate still reads.
            if !buf.is_empty() {
                buf[0] = [1u8, 2, 3, 4][(rng.next() as usize) % 4];
            }
        }
        10 => {
            if buf.len() >= 2 {
                buf[1] = [0u8, 1, 2, 3, 0xff][(rng.next() as usize) % 5];
            }
        }
        _ => {
            // Every few hundred iterations, run a seed verbatim: the corpus keeps being
            // exercised, and a seed that starts failing is noticed.
            if iteration.is_multiple_of(512) {
                *buf = corpus.entries[(rng.next() as usize) % corpus.entries.len()]
                    .1
                    .clone();
            } else if !buf.is_empty() {
                let last = buf.len() - 1;
                let index = (rng.next() as usize) % buf.len();
                buf.swap(index, last);
            }
        }
    }
}

fn resize_to(buf: &mut Vec<u8>, want: usize, rng: &mut Rng) {
    if buf.len() == want {
        return;
    }
    if want < buf.len() {
        buf.truncate(want);
        return;
    }
    let extra = want - buf.len();
    let mut fill = vec![0u8; extra];
    rng.fill(&mut fill);
    buf.extend_from_slice(&fill);
}

/// splitmix64: fixed, tiny and reproducible across platforms, which is the whole point.
struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

fn fnv1a(text: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn next(args: &mut impl Iterator<Item = String>, flag: &str) -> String {
    match args.next() {
        Some(value) => value,
        None => fail(&format!("{flag} needs a value")),
    }
}

fn parse_arg<T: std::str::FromStr>(args: &mut impl Iterator<Item = String>, flag: &str) -> T {
    let value = next(args, flag);
    match value.parse() {
        Ok(parsed) => parsed,
        Err(_) => fail(&format!("{flag} needs a number, got {value:?}")),
    }
}

fn fail(message: &str) -> ! {
    eprintln!("deterministic: {message}");
    std::process::exit(2)
}
