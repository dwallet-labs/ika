// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

//! Stress harness for the 2026-11-24 epoch-start hang on mainnet.
//!
//! There, a tokio worker calling `ValidatorMPCSecrets::from_seed` blocked
//! forever in rayon's `in_worker_cold` (`LockLatch::wait_and_reset`) while
//! every worker of the global pool slept idle in its main loop: the job the
//! call injected was never picked up. This harness repeats that call pattern,
//! a blocking rayon call from a tokio worker into an idle pool, and on the
//! first call that outlives `--hang-secs` it captures evidence before it
//! touches the pool again:
//!
//! 1. `/proc` task state (`wchan`, `syscall`) of every thread;
//! 2. `gdb` backtraces of every thread and a core file;
//! 3. a probe: one more job injected into the stuck pool. If the stuck call
//!    then completes, its job was still queued and only the wakeup was lost.
//!    If the probe runs but the call stays stuck, the job itself was lost.
//!    If the probe never runs, the pool is dead.
//!
//! Each pool has exactly one injecting thread, as in production, so nothing
//! else can rescue a lost wakeup: it shows up as a hang, not as a slow call.
//! Pool 0 is the global pool (built like `IkaRuntimes::new` builds it); with
//! `--pools N` the rest are separate pools entered through `install`, which
//! takes the same `in_worker_cold` path, to run N trials at once.
//!
//! Modes:
//! * `synthetic`: nested `par_iter`s after a random idle gap of up to
//!   `--idle-max-ms`, so injections land on a pool that is asleep, falling
//!   asleep, or waking. Thousands of trials per second.
//! * `from-seed`: the production call itself, after an idle gap long enough
//!   for the whole pool to fall asleep, as at an epoch boundary.
//! * `self-test`: one deliberately stuck call, to check the capture path.
//!
//! gdb capture: a process may only be ptraced by its ancestors under the
//! usual `kernel.yama.ptrace_scope = 1`, so run the harness under gdb and set
//! `RAYON_HANG_GDB_ACK` to a file path. On a hang the harness sends itself
//! SIGUSR2; the gdb command line must then dump, `shell touch` the ack file
//! and resume with `signal 0`. See `.github/workflows/rayon-hang-repro.yaml`.
//! Without the variable the harness tries `gdb -p` on itself (works when
//! ptrace is unrestricted) and carries on if that fails.
//!
//! Exit codes: 0 no hang within `--duration-secs`, 3 hang captured.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dwallet_classgroups_types::ValidatorMPCSecrets;
use dwallet_rng::RootSeed;
use rayon::prelude::*;

const SIXTEEN_MEGA_BYTES: usize = 16 * 1024 * 1024;
const HANG_EXIT_CODE: i32 = 3;
/// A stuck call that completes this soon after the probe was released by it.
const PROBE_ATTRIBUTION: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Synthetic,
    FromSeed,
    SelfTest,
}

#[derive(Debug)]
struct Config {
    mode: Mode,
    pools: usize,
    rayon_threads: usize,
    duration: Duration,
    hang: Duration,
    idle_max: Duration,
    dump_dir: PathBuf,
}

impl Config {
    fn from_args() -> Self {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut mode = Mode::Synthetic;
        let mut pools = None;
        let mut rayon_threads = 44;
        let mut duration = Duration::from_secs(600);
        let mut hang = None;
        let mut idle_max = None;
        let mut dump_dir = PathBuf::from("rayon-hang-dump");
        for pair in args.chunks(2) {
            let [flag, value] = pair else {
                panic!("every flag takes a value: {args:?}");
            };
            let secs = || Duration::from_secs(value.parse().expect("a whole number of seconds"));
            match flag.as_str() {
                "--mode" => {
                    mode = match value.as_str() {
                        "synthetic" => Mode::Synthetic,
                        "from-seed" => Mode::FromSeed,
                        "self-test" => Mode::SelfTest,
                        other => panic!("unknown mode {other}"),
                    }
                }
                "--pools" => pools = Some(value.parse().expect("a pool count")),
                "--rayon-threads" => rayon_threads = value.parse().expect("a thread count"),
                "--duration-secs" => duration = secs(),
                "--hang-secs" => hang = Some(secs()),
                "--idle-max-ms" => {
                    idle_max = Some(Duration::from_millis(value.parse().expect("milliseconds")))
                }
                "--dump-dir" => dump_dir = PathBuf::from(value),
                other => panic!("unknown flag {other}"),
            }
        }
        // Production derivations take ~12 s on 44 threads; a CPU-capped
        // runner can be several times slower, so they get the node's 600 s
        // watchdog bound. Synthetic calls take well under a millisecond.
        let (default_pools, default_hang, default_idle) = match mode {
            Mode::Synthetic => (4, Duration::from_secs(30), Duration::from_millis(5)),
            Mode::FromSeed => (1, Duration::from_secs(600), Duration::from_millis(2_000)),
            Mode::SelfTest => (1, Duration::from_secs(3), Duration::from_millis(1)),
        };
        Config {
            mode,
            pools: pools.unwrap_or(default_pools),
            rayon_threads,
            duration,
            hang: hang.unwrap_or(default_hang),
            idle_max: idle_max.unwrap_or(default_idle),
            dump_dir,
        }
    }
}

/// One pool and its single injecting thread's progress.
struct Trial {
    /// `None` for pool 0, the global pool.
    pool: Option<Arc<rayon::ThreadPool>>,
    /// Monotonic ns when the in-flight call started; 0 while idle.
    started_ns: AtomicU64,
    calls: AtomicU64,
    total_ns: AtomicU64,
    max_ns: AtomicU64,
}

impl Trial {
    fn run<R: Send>(&self, op: impl FnOnce() -> R + Send) -> R {
        match &self.pool {
            Some(pool) => pool.install(op),
            None => op(),
        }
    }

    fn spawn(&self, op: impl FnOnce() + Send + 'static) {
        match &self.pool {
            Some(pool) => pool.spawn(op),
            None => rayon::spawn(op),
        }
    }
}

/// Monotonic clock; never returns 0, which marks an idle trial.
#[derive(Clone, Copy)]
struct Clock(Instant);

impl Clock {
    fn now_ns(self) -> u64 {
        self.0.elapsed().as_nanos() as u64 + 1
    }
}

fn pool_builder(index: usize, threads: usize) -> rayon::ThreadPoolBuilder {
    // Same settings as `IkaRuntimes::new`; the names only label the stacks.
    rayon::ThreadPoolBuilder::new()
        .panic_handler(|err| eprintln!("Rayon thread pool task panicked: {err:?}"))
        .stack_size(SIXTEEN_MEGA_BYTES)
        .num_threads(threads)
        .thread_name(move |worker| format!("pool{index}-w{worker}"))
}

fn main() {
    let config = Arc::new(Config::from_args());
    eprintln!(
        "rayon hang stress: {config:?}, available_parallelism={:?}, pid={}",
        std::thread::available_parallelism(),
        std::process::id()
    );

    pool_builder(0, config.rayon_threads)
        .build_global()
        .expect("build the global rayon pool");
    let trials: Arc<Vec<Trial>> = Arc::new(
        (0..config.pools)
            .map(|index| Trial {
                pool: (index > 0).then(|| {
                    Arc::new(
                        pool_builder(index, config.rayon_threads)
                            .build()
                            .expect("build a rayon pool"),
                    )
                }),
                started_ns: AtomicU64::new(0),
                calls: AtomicU64::new(0),
                total_ns: AtomicU64::new(0),
                max_ns: AtomicU64::new(0),
            })
            .collect(),
    );

    let clock = Clock(Instant::now());
    let deadline = Instant::now() + config.duration;
    let done = Arc::new(AtomicBool::new(false));
    let watchdog = {
        let (config, trials, done) = (config.clone(), trials.clone(), done.clone());
        std::thread::Builder::new()
            .name("hang-watchdog".into())
            .spawn(move || watch(&config, &trials, clock, &done))
            .expect("spawn the watchdog")
    };

    // Like the ika-node runtime; one spare worker beyond the injectors.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_name("ika-node-runtime")
        .thread_stack_size(SIXTEEN_MEGA_BYTES)
        .worker_threads(config.pools + 1)
        .enable_all()
        .build()
        .expect("build the tokio runtime");
    runtime.block_on(async {
        let injectors: Vec<_> = (0..config.pools)
            .map(|index| {
                let (config, trials) = (config.clone(), trials.clone());
                tokio::spawn(async move {
                    inject(index, &config, &trials[index], clock, deadline).await
                })
            })
            .collect();
        for injector in injectors {
            injector.await.expect("injector task");
        }
    });

    done.store(true, Ordering::SeqCst);
    watchdog.join().expect("watchdog thread");
    let result = format!("NO HANG: {}\n", stats(&trials, clock.0.elapsed()));
    eprint!("{result}");
    // Tells a wrapper a clean finish from a crash when it cannot see the
    // exit code (gdb's own exit status does not carry it reliably).
    let _ = std::fs::create_dir_all(&config.dump_dir);
    write(&config.dump_dir, "no-hang.txt", &result);
}

/// One trial's loop. The rayon call blocks this tokio worker thread, exactly
/// as `verify_validator_keys` blocks an ika-node runtime worker.
async fn inject(index: usize, config: &Config, trial: &Trial, clock: Clock, deadline: Instant) {
    let mut rng =
        0x9E37_79B9_7F4A_7C15_u64 ^ (index as u64 + 1).wrapping_mul(0xD1B5_4A32_D192_ED03);
    let idle_max_ns = config.idle_max.as_nanos() as u64;
    let mut call: u64 = 0;
    while Instant::now() < deadline {
        rng = splitmix(rng);
        let idle = Duration::from_nanos(rng % (idle_max_ns + 1));
        // tokio's timer rounds up to whole milliseconds; sub-millisecond gaps
        // are where the pool is mid-way to sleep, so take them exactly.
        if idle < Duration::from_millis(2) {
            std::thread::sleep(idle);
        } else {
            tokio::time::sleep(idle).await;
        }

        let started = clock.now_ns();
        trial.started_ns.store(started, Ordering::SeqCst);
        match config.mode {
            Mode::Synthetic => {
                std::hint::black_box(trial.run(|| nested_work(call)));
            }
            Mode::FromSeed => {
                let mut seed = [0u8; RootSeed::SEED_LENGTH];
                seed[..8].copy_from_slice(&call.to_le_bytes());
                seed[8..16].copy_from_slice(&(index as u64).to_le_bytes());
                let seed = RootSeed::new(seed);
                std::hint::black_box(trial.run(|| ValidatorMPCSecrets::from_seed(&seed)));
            }
            Mode::SelfTest => {
                if call == 3 {
                    // A stand-in hang that holds no rayon job and outlasts
                    // the probe window, so the expected verdict is LOST JOB.
                    std::thread::sleep(Duration::from_secs(3_600));
                }
                std::hint::black_box(trial.run(|| nested_work(call)));
            }
        }
        let took = clock.now_ns() - started;
        trial.started_ns.store(0, Ordering::SeqCst);
        trial.calls.fetch_add(1, Ordering::Relaxed);
        trial.total_ns.fetch_add(took, Ordering::Relaxed);
        trial.max_ns.fetch_max(took, Ordering::Relaxed);
        call += 1;
    }
}

/// An outer parallel map whose items fan out again, like the per-CRT-prime
/// proofs in `generate_class_groups_keypair`: the injected job spawns nested
/// jobs that sleeping workers must wake up to steal.
fn nested_work(call: u64) -> u64 {
    let outer = 1 + call % 96;
    (0..outer)
        .into_par_iter()
        .map(|i| {
            (0..16u64)
                .into_par_iter()
                .map(|j| spin(call ^ (i << 8) ^ j))
                .reduce(|| 0, u64::wrapping_add)
        })
        .reduce(|| 0, u64::wrapping_add)
}

fn spin(mut x: u64) -> u64 {
    for _ in 0..200 {
        x = splitmix(x);
    }
    x
}

fn splitmix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn stats(trials: &[Trial], elapsed: Duration) -> String {
    let mut line = String::new();
    let mut all = 0;
    for (index, trial) in trials.iter().enumerate() {
        let calls = trial.calls.load(Ordering::Relaxed);
        all += calls;
        let mean_ms = trial.total_ns.load(Ordering::Relaxed) as f64 / calls.max(1) as f64 / 1e6;
        let max_ms = trial.max_ns.load(Ordering::Relaxed) as f64 / 1e6;
        let _ = write!(
            line,
            "pool{index}: {calls} calls, mean {mean_ms:.2} ms, max {max_ms:.1} ms; "
        );
    }
    let _ = write!(
        line,
        "total {all} calls in {:.0} s ({:.0}/s)",
        elapsed.as_secs_f64(),
        all as f64 / elapsed.as_secs_f64().max(1.0)
    );
    line
}

fn watch(config: &Config, trials: &[Trial], clock: Clock, done: &AtomicBool) {
    let start = Instant::now();
    let mut last_report = Instant::now();
    let hang_ns = config.hang.as_nanos() as u64;
    while !done.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        for (index, trial) in trials.iter().enumerate() {
            let started = trial.started_ns.load(Ordering::SeqCst);
            if started != 0 && clock.now_ns().saturating_sub(started) > hang_ns {
                capture_hang(config, trials, index, clock, start.elapsed());
            }
        }
        if last_report.elapsed() >= Duration::from_secs(60) {
            last_report = Instant::now();
            eprintln!("progress: {}", stats(trials, start.elapsed()));
        }
    }
}

fn capture_hang(
    config: &Config,
    trials: &[Trial],
    stuck: usize,
    clock: Clock,
    elapsed: Duration,
) -> ! {
    let trial = &trials[stuck];
    let started = trial.started_ns.load(Ordering::SeqCst);
    let stuck_for = Duration::from_nanos(clock.now_ns() - started);
    let dir = &config.dump_dir;
    std::fs::create_dir_all(dir).expect("create the dump dir");
    let summary = format!(
        "HANG DETECTED: pool{stuck} has been inside one rayon call for {:.1} s \
         (call #{} of that pool)\nconfig: {config:?}\nstats: {}\n",
        stuck_for.as_secs_f64(),
        trial.calls.load(Ordering::Relaxed),
        stats(trials, elapsed),
    );
    eprint!("{summary}");
    write(dir, "summary.txt", &summary);
    write(dir, "proc-tasks.txt", &proc_tasks());

    // Everything above only read memory; the probe below changes the pool.
    capture_stacks_and_core(dir);

    let probe_ran = Arc::new(AtomicBool::new(false));
    let flag = probe_ran.clone();
    trial.spawn(move || flag.store(true, Ordering::SeqCst));
    let probe_sent = Instant::now();
    let mut probe_ran_after = None;
    let mut call_done_after = None;
    while probe_sent.elapsed() < Duration::from_secs(60)
        && (probe_ran_after.is_none() || call_done_after.is_none())
    {
        if probe_ran_after.is_none() && probe_ran.load(Ordering::SeqCst) {
            probe_ran_after = Some(probe_sent.elapsed());
        }
        if call_done_after.is_none() && trial.started_ns.load(Ordering::SeqCst) != started {
            call_done_after = Some(probe_sent.elapsed());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let verdict = match (probe_ran_after, call_done_after) {
        (_, Some(after)) if after <= PROBE_ATTRIBUTION => format!(
            "LOST WAKEUP: the stuck call completed {after:?} after one more job was injected, \
             so its job was still queued and no worker had been woken for it"
        ),
        (probe, Some(after)) => format!(
            "SLOW, NOT STUCK: the call completed on its own {after:?} after the probe, too late \
             to credit the probe (probe ran after {probe:?})"
        ),
        (Some(after), None) => format!(
            "LOST JOB: the probe job ran {after:?} after injection but the stuck call never \
             completed, so the pool is alive and the stuck call's job is gone"
        ),
        (None, None) => "POOL DEAD: neither the probe job nor the stuck call ran within 60 s \
                         of injecting the probe"
            .to_string(),
    };
    let verdict = if config.mode == Mode::SelfTest {
        format!("SELF-TEST (expected LOST JOB, the stand-in hang holds no job): {verdict}\n")
    } else {
        format!("{verdict}\n")
    };
    eprint!("{verdict}");
    write(dir, "verdict.txt", &verdict);
    write(dir, "proc-tasks-after-probe.txt", &proc_tasks());
    std::process::exit(HANG_EXIT_CODE);
}

/// Each thread's name, scheduler state, kernel wait channel and current
/// syscall: a thread asleep in rayon shows a futex wait, so a stuck pool
/// whose threads are not all in futex waits points away from rayon.
fn proc_tasks() -> String {
    let mut out = String::new();
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return "no /proc/self/task on this platform\n".to_string();
    };
    let mut tids: Vec<_> = tasks.filter_map(|t| t.ok()).map(|t| t.path()).collect();
    tids.sort();
    for task in tids {
        let read = |name: &str| {
            std::fs::read_to_string(task.join(name))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|e| format!("<{e}>"))
        };
        let stat = read("stat");
        // Field 3 of stat, after the parenthesised comm.
        let state = stat
            .rsplit_once(") ")
            .map(|(_, rest)| rest.split(' ').next().unwrap_or("?").to_string())
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{} comm={} state={state} wchan={} syscall={}",
            task.display(),
            read("comm"),
            read("wchan"),
            read("syscall"),
        );
    }
    out
}

fn capture_stacks_and_core(dir: &Path) {
    let pid = std::process::id().to_string();
    if let Ok(ack) = std::env::var("RAYON_HANG_GDB_ACK") {
        // Running under gdb: stop ourselves and wait until gdb has dumped
        // and resumed us. A large core can take minutes to write.
        let ack = PathBuf::from(ack);
        let _ = std::fs::remove_file(&ack);
        eprintln!("signalling gdb (SIGUSR2) and waiting for {}", ack.display());
        let _ = Command::new("kill").args(["-USR2", &pid]).status();
        let waiting = Instant::now();
        while !ack.exists() && waiting.elapsed() < Duration::from_secs(1_800) {
            std::thread::sleep(Duration::from_millis(200));
        }
        eprintln!("gdb ack present: {}", ack.exists());
        return;
    }
    let core = dir.join("core");
    let output = Command::new("gdb")
        .args(["-p", &pid, "-batch", "-ex", "set pagination off"])
        .args(["-ex", "info threads", "-ex", "thread apply all bt"])
        .arg("-ex")
        .arg(format!("generate-core-file {}", core.display()))
        .output();
    let text = match output {
        Ok(output) => format!(
            "{}\n--- stderr\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(err) => format!("could not run gdb: {err}\n"),
    };
    write(dir, "stacks.txt", &text);
}

fn write(dir: &Path, name: &str, contents: &str) {
    if let Err(err) = std::fs::write(dir.join(name), contents) {
        eprintln!("could not write {name}: {err}");
    }
}
