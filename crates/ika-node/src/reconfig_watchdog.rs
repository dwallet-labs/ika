// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

//! Bounded watchdog over the epoch-reconfiguration critical section.
//!
//! Between tearing down the outgoing epoch's services and creating the new
//! epoch store, `monitor_reconfiguration` crosses several unbounded awaits:
//! joining the aborted checkpoint services, `ConsensusManager::shutdown`,
//! and — inside `AuthorityState::reconfigure` — the `execution_lock` write
//! acquisition and the `epoch_terminated` barrier. A validator that parks
//! on any of them has already torn down its consensus subscriptions, so it
//! emerges consensus-dead with no retry and no crash: the #1864 zombie,
//! observed live twice (testnet 356→357, mainnet 372→373), both times
//! parked for days until an operator restarted the process — and both
//! times the restart recovered it.
//!
//! The watchdog makes that recovery automatic: if the covered window does
//! not complete within the bound, the node exits so its supervisor
//! restarts it. While armed, the current sub-phase is exported on the
//! `ika_reconfig_phase` gauge, so if a node ever breaches (or wedges with
//! the watchdog disabled) the hanging await is attributable from metrics
//! alone — external operators' nodes included, where logs are never
//! available to us.
//!
//! ## The epoch key derivation
//!
//! [`KeyDerivationWatchdog`] bounds a second window with the same bound and
//! the same exit: the synchronous derivation of the entering epoch's MPC
//! key material from the root seed, at the per-epoch component start. See
//! its docs for the wedge it exists for and why its timer is an OS thread.

use prometheus::IntGauge;
use std::sync::mpsc;
use std::time::Duration;
use tokio::sync::oneshot;
use tracing::{error, warn};

/// Values exported on `ika_reconfig_phase` while the watchdog is armed.
pub(crate) mod phase {
    /// Not inside the watchdog-covered reconfiguration window.
    pub(crate) const IDLE: i64 = 0;
    /// Aborting + joining the outgoing epoch's checkpoint services and
    /// signalling the MPC service to exit.
    pub(crate) const SERVICE_TEARDOWN: i64 = 1;
    /// Awaiting `ConsensusManager::shutdown`.
    pub(crate) const CONSENSUS_SHUTDOWN: i64 = 2;
    /// Inside `reconfigure_state`: `execution_lock` write acquisition, the
    /// `epoch_terminated` barrier, and new epoch store creation.
    pub(crate) const RECONFIGURE_STATE: i64 = 3;
    /// Pruning the outgoing epoch's consensus stores.
    pub(crate) const CONSENSUS_STORE_PRUNE: i64 = 4;
    /// Deriving the entering epoch's MPC key material from the root seed
    /// (`verify_validator_keys` through `DWalletMPCService::new`), at boot
    /// as well as at a boundary. Set by [`super::KeyDerivationWatchdog`],
    /// not by the reconfiguration watchdog.
    pub(crate) const KEY_DERIVATION: i64 = 5;
}

/// Generous by an order of magnitude: the covered window normally
/// completes in seconds, and the wedges this exists for sat in it for
/// days. Deliberately excludes the prepare-then-start handoff barrier,
/// which can legitimately block for minutes and has its own gauge, retry
/// counter, and alert.
const DEFAULT_BOUND: Duration = Duration::from_secs(600);

/// Environment override for the bound, in seconds. `0` disables the
/// watchdog entirely — an operator escape hatch if a slow host ever
/// breaches on a legitimate transition.
const BOUND_ENV_VAR: &str = "IKA_RECONFIG_WATCHDOG_SECS";

fn resolve_bound() -> Option<Duration> {
    parse_bound(std::env::var(BOUND_ENV_VAR).ok().as_deref())
}

fn parse_bound(raw: Option<&str>) -> Option<Duration> {
    match raw {
        None => Some(DEFAULT_BOUND),
        Some(raw) => match raw.trim().parse::<u64>() {
            Ok(0) => None,
            Ok(secs) => Some(Duration::from_secs(secs)),
            Err(_) => {
                warn!(
                    value = raw,
                    default_secs = DEFAULT_BOUND.as_secs(),
                    "unparseable {BOUND_ENV_VAR}; using the default bound"
                );
                Some(DEFAULT_BOUND)
            }
        },
    }
}

fn default_breach_action() {
    #[cfg(not(msim))]
    std::process::exit(1);

    #[cfg(msim)]
    sui_simulator::task::shutdown_current_node();
}

/// RAII guard for the covered window: arming starts the timer and sets the
/// phase gauge; dropping (or `disarm`) cancels the timer and returns the
/// gauge to `IDLE`, so every exit path — including `?` and panic unwinds —
/// disarms.
pub(crate) struct ReconfigWatchdog {
    cancel: Option<oneshot::Sender<()>>,
    phase_gauge: IntGauge,
}

impl ReconfigWatchdog {
    /// Arms the watchdog for the transition into `next_epoch`. On breach
    /// the node exits (real nodes) or shuts down the simulated node
    /// (simtests) so the supervisor restarts it.
    pub(crate) fn arm(phase_gauge: IntGauge, next_epoch: u64) -> Self {
        Self::arm_with(
            phase_gauge,
            next_epoch,
            resolve_bound(),
            default_breach_action,
        )
    }

    fn arm_with(
        phase_gauge: IntGauge,
        next_epoch: u64,
        bound: Option<Duration>,
        breach_action: impl FnOnce() + Send + 'static,
    ) -> Self {
        phase_gauge.set(phase::SERVICE_TEARDOWN);
        let cancel = bound.map(|bound| {
            let (cancel_tx, cancel_rx) = oneshot::channel();
            let gauge = phase_gauge.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(bound) => {
                        error!(
                            next_epoch,
                            phase = gauge.get(),
                            bound_secs = bound.as_secs(),
                            "the epoch transition's teardown-to-restart window exceeded the \
                             watchdog bound; the node is presumed wedged (#1864) and a process \
                             restart is the demonstrated recovery — exiting so the supervisor \
                             restarts us"
                        );
                        breach_action();
                    }
                    _ = cancel_rx => {}
                }
            });
            cancel_tx
        });
        Self {
            cancel,
            phase_gauge,
        }
    }

    /// Records progress into a sub-phase of the covered window.
    pub(crate) fn phase(&self, phase: i64) {
        self.phase_gauge.set(phase);
    }

    /// Marks the covered window complete. (Equivalent to dropping the
    /// guard; named so the completion point is visible in the caller.)
    pub(crate) fn disarm(self) {}
}

impl Drop for ReconfigWatchdog {
    fn drop(&mut self) {
        self.phase_gauge.set(phase::IDLE);
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }
}

/// RAII guard over the epoch's MPC key derivation.
///
/// At every epoch start, at boot and at a boundary alike,
/// `start_epoch_specific_validator_components` derives this validator's
/// MPC key material from its root seed before it starts MPC or consensus:
/// once in `DWalletMPCService::verify_validator_keys`, which resolves the
/// epoch's seed, and again in `DWalletMPCManager::new`. Both derivations
/// are synchronous, run on the async worker that drives the epoch start,
/// and fan out over the global rayon pool. They normally take seconds.
///
/// mainnet, 2026-11-24, at the 479→480 boundary: one validator never
/// finished the first derivation. A thread dump taken 2.7 days later had
/// the epoch-start thread parked in rayon's `in_worker_cold`, waiting on a
/// job it had handed to the global pool from
/// `ValidatorMPCSecrets::from_seed`, while every worker of that pool was
/// idle. So the job was never picked up, or its wake-up was lost. The node
/// used no CPU from then on, never started consensus or MPC, and missed
/// two epochs. Its pod stayed `Running` with no restarts. A process
/// restart re-derived the keys in seconds.
///
/// Neither existing watchdog could see it:
/// - [`ReconfigWatchdog`] disarms before the prepare-then-start handoff
///   barrier, and the derivation runs after that barrier. At boot there is
///   no reconfiguration at all.
/// - The commit-liveness watchdog is held from the epoch-boundary teardown
///   until consensus starts again, and consensus starts after this window.
///
/// This guard closes that gap. It uses the reconfiguration watchdog's bound
/// and environment override, and exits the same way on breach.
///
/// The timer is a dedicated OS thread, not a runtime task. The derivation
/// blocks the async worker it runs on, so a timer task spawned just before
/// it would depend on that worker or the runtime's scheduler to run at
/// all. A plain thread blocked in `recv_timeout` fires whatever the runtime
/// is doing.
///
/// While armed, `ika_reconfig_phase` reads [`phase::KEY_DERIVATION`], so a
/// node wedged here (or one running with the watchdog disabled) is
/// attributable from metrics alone.
pub(crate) struct KeyDerivationWatchdog {
    cancel: Option<mpsc::Sender<()>>,
    phase_gauge: IntGauge,
}

impl KeyDerivationWatchdog {
    /// Arms the watchdog for the derivation of `epoch`'s key material. On
    /// breach the node exits so the supervisor restarts it.
    pub(crate) fn arm(phase_gauge: IntGauge, epoch: u64) -> Self {
        // The simulator runs every node on one deterministic thread and can
        // only stop a node from inside it, never from a foreign OS thread.
        // The hang this bounds is not reproducible there anyway, so simtests
        // get the gauge but no timer.
        let bound = if cfg!(msim) { None } else { resolve_bound() };
        Self::arm_with(phase_gauge, epoch, bound, default_breach_action)
    }

    fn arm_with(
        phase_gauge: IntGauge,
        epoch: u64,
        bound: Option<Duration>,
        breach_action: impl FnOnce() + Send + 'static,
    ) -> Self {
        phase_gauge.set(phase::KEY_DERIVATION);
        let cancel = bound.and_then(|bound| {
            let (cancel_tx, cancel_rx) = mpsc::channel::<()>();
            let spawned = std::thread::Builder::new()
                .name("key-derive-wdog".to_string())
                .spawn(move || {
                    // `Disconnected` (or a send) means the guard was dropped:
                    // the derivation finished, or its thread unwound.
                    if let Err(mpsc::RecvTimeoutError::Timeout) = cancel_rx.recv_timeout(bound) {
                        error!(
                            epoch,
                            phase = phase::KEY_DERIVATION,
                            bound_secs = bound.as_secs(),
                            "deriving this epoch's MPC key material from the root seed exceeded \
                             the watchdog bound; it normally takes seconds, so the node is \
                             presumed wedged and a process restart is the demonstrated \
                             recovery — exiting so the supervisor restarts us"
                        );
                        breach_action();
                    }
                });
            match spawned {
                Ok(_) => Some(cancel_tx),
                Err(error) => {
                    warn!(
                        ?error,
                        epoch,
                        "failed to spawn the key-derivation watchdog thread; this epoch's key \
                         derivation runs unbounded"
                    );
                    None
                }
            }
        });
        Self {
            cancel,
            phase_gauge,
        }
    }

    /// Marks the derivation complete. (Equivalent to dropping the guard;
    /// named so the completion point is visible in the caller.)
    pub(crate) fn disarm(self) {}
}

impl Drop for KeyDerivationWatchdog {
    fn drop(&mut self) {
        self.phase_gauge.set(phase::IDLE);
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn gauge() -> IntGauge {
        IntGauge::new("test_reconfig_phase", "test gauge").unwrap()
    }

    fn flag() -> (Arc<AtomicBool>, impl FnOnce() + Send + 'static) {
        let fired = Arc::new(AtomicBool::new(false));
        let setter = {
            let fired = fired.clone();
            move || fired.store(true, Ordering::SeqCst)
        };
        (fired, setter)
    }

    #[tokio::test(start_paused = true)]
    async fn breach_fires_when_the_window_never_completes() {
        let (fired, on_breach) = flag();
        let gauge = gauge();
        let watchdog = ReconfigWatchdog::arm_with(
            gauge.clone(),
            373,
            Some(Duration::from_secs(600)),
            on_breach,
        );
        watchdog.phase(phase::RECONFIGURE_STATE);
        assert_eq!(gauge.get(), phase::RECONFIGURE_STATE);

        tokio::time::sleep(Duration::from_secs(601)).await;
        assert!(
            fired.load(Ordering::SeqCst),
            "an armed watchdog must fire once the bound elapses"
        );
        drop(watchdog);
    }

    #[tokio::test(start_paused = true)]
    async fn disarm_before_the_bound_never_fires() {
        let (fired, on_breach) = flag();
        let gauge = gauge();
        let watchdog = ReconfigWatchdog::arm_with(
            gauge.clone(),
            373,
            Some(Duration::from_secs(600)),
            on_breach,
        );
        assert_eq!(gauge.get(), phase::SERVICE_TEARDOWN);
        watchdog.disarm();
        assert_eq!(gauge.get(), phase::IDLE);

        tokio::time::sleep(Duration::from_secs(10_000)).await;
        assert!(
            !fired.load(Ordering::SeqCst),
            "a disarmed watchdog must never fire"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_guard_disarms() {
        let (fired, on_breach) = flag();
        let gauge = gauge();
        {
            let _watchdog = ReconfigWatchdog::arm_with(
                gauge.clone(),
                373,
                Some(Duration::from_secs(600)),
                on_breach,
            );
        }
        assert_eq!(gauge.get(), phase::IDLE);

        tokio::time::sleep(Duration::from_secs(10_000)).await;
        assert!(
            !fired.load(Ordering::SeqCst),
            "dropping the guard must disarm the watchdog"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_watchdog_never_fires() {
        let (fired, on_breach) = flag();
        let watchdog = ReconfigWatchdog::arm_with(gauge(), 373, None, on_breach);

        tokio::time::sleep(Duration::from_secs(10_000)).await;
        assert!(
            !fired.load(Ordering::SeqCst),
            "a disabled watchdog must never fire"
        );
        drop(watchdog);
    }

    /// Waits up to `limit` of real time for `fired` to be set; the key-
    /// derivation watchdog runs on an OS thread, so tokio's paused clock
    /// does not drive it.
    fn wait_for(fired: &AtomicBool, limit: Duration) -> bool {
        let deadline = std::time::Instant::now() + limit;
        while std::time::Instant::now() < deadline {
            if fired.load(Ordering::SeqCst) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        fired.load(Ordering::SeqCst)
    }

    #[test]
    fn key_derivation_breach_fires_when_the_derivation_never_completes() {
        let (fired, on_breach) = flag();
        let gauge = gauge();
        let watchdog = KeyDerivationWatchdog::arm_with(
            gauge.clone(),
            480,
            Some(Duration::from_millis(50)),
            on_breach,
        );
        assert_eq!(gauge.get(), phase::KEY_DERIVATION);
        assert!(
            wait_for(&fired, Duration::from_secs(10)),
            "an armed key-derivation watchdog must fire once the bound elapses"
        );
        drop(watchdog);
        assert_eq!(gauge.get(), phase::IDLE);
    }

    #[test]
    fn key_derivation_breach_fires_while_the_arming_thread_is_blocked() {
        // The wedge this exists for: the thread that armed the guard is
        // itself stuck and never returns to drop it.
        let (fired, on_breach) = flag();
        let gauge = gauge();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let stuck = std::thread::spawn(move || {
            let _watchdog = KeyDerivationWatchdog::arm_with(
                gauge,
                480,
                Some(Duration::from_millis(50)),
                on_breach,
            );
            let _ = release_rx.recv();
        });
        assert!(
            wait_for(&fired, Duration::from_secs(10)),
            "the watchdog must fire without any help from the blocked thread"
        );
        release_tx.send(()).unwrap();
        stuck.join().unwrap();
    }

    #[test]
    fn key_derivation_disarm_before_the_bound_never_fires() {
        let (fired, on_breach) = flag();
        let gauge = gauge();
        let watchdog = KeyDerivationWatchdog::arm_with(
            gauge.clone(),
            480,
            Some(Duration::from_millis(100)),
            on_breach,
        );
        watchdog.disarm();
        assert_eq!(gauge.get(), phase::IDLE);
        assert!(
            !wait_for(&fired, Duration::from_millis(500)),
            "a disarmed key-derivation watchdog must never fire"
        );
    }

    #[test]
    fn key_derivation_guard_disarms_when_its_thread_unwinds() {
        let (fired, on_breach) = flag();
        let gauge = gauge();
        let unwound = {
            let gauge = gauge.clone();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _watchdog = KeyDerivationWatchdog::arm_with(
                    gauge,
                    480,
                    Some(Duration::from_millis(100)),
                    on_breach,
                );
                panic!("Failed to verify validator keys");
            }))
        };
        assert!(unwound.is_err());
        assert_eq!(gauge.get(), phase::IDLE);
        assert!(
            !wait_for(&fired, Duration::from_millis(500)),
            "a guard dropped by an unwind must not fire"
        );
    }

    #[test]
    fn key_derivation_disabled_watchdog_never_fires() {
        let (fired, on_breach) = flag();
        let gauge = gauge();
        let watchdog = KeyDerivationWatchdog::arm_with(gauge.clone(), 480, None, on_breach);
        assert_eq!(gauge.get(), phase::KEY_DERIVATION);
        assert!(
            !wait_for(&fired, Duration::from_millis(300)),
            "a disabled key-derivation watchdog must never fire"
        );
        drop(watchdog);
        assert_eq!(gauge.get(), phase::IDLE);
    }

    #[test]
    fn bound_parsing() {
        assert_eq!(parse_bound(None), Some(DEFAULT_BOUND));
        assert_eq!(parse_bound(Some("0")), None);
        assert_eq!(parse_bound(Some("120")), Some(Duration::from_secs(120)));
        assert_eq!(parse_bound(Some(" 45 ")), Some(Duration::from_secs(45)));
        assert_eq!(parse_bound(Some("not-a-number")), Some(DEFAULT_BOUND));
    }
}
