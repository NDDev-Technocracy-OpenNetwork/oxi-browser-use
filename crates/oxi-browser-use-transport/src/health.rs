//! Per-device circuit breaker that turns repeated route failures into fast refusals.
//!
//! A device starts [`CircuitState::Closed`]. After `failure_threshold` consecutive route
//! failures its circuit opens, and calls are refused without touching the transport. Once
//! the backoff has elapsed, exactly one caller is admitted as a half-open probe: success
//! closes the circuit, failure opens it again with a doubled, capped backoff.
//!
//! The tracker performs no I/O and spawns no tasks. It is driven only by its callers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use oxi_browser_use_contract::Refusal;

use crate::OfflineDiagnostic;

/// Default number of consecutive route failures that opens a device circuit.
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Default wait before the first half-open probe.
pub const DEFAULT_BASE_BACKOFF: Duration = Duration::from_secs(1);

/// Default upper bound of the wait between half-open probes.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Thresholds and backoff bounds applied to every device of a [`DeviceHealthTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Consecutive route failures that open the circuit (clamped to at least `1`).
    pub failure_threshold: u32,
    /// Wait after the circuit first opens. It doubles with every failed probe.
    pub base_backoff: Duration,
    /// Upper bound of the wait (clamped to at least `base_backoff`).
    pub max_backoff: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            base_backoff: DEFAULT_BASE_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
        }
    }
}

impl CircuitBreakerConfig {
    fn normalized(self) -> Self {
        Self {
            failure_threshold: self.failure_threshold.max(1),
            base_backoff: self.base_backoff,
            max_backoff: self.max_backoff.max(self.base_backoff),
        }
    }

    /// Wait before the next probe after the circuit opened `opens` times in a row.
    fn backoff(self, opens: u32) -> Duration {
        let factor = 2u32.saturating_pow(opens.saturating_sub(1));
        self.base_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }
}

/// Observable circuit state of one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Calls are forwarded normally.
    Closed,
    /// Calls are refused until the backoff elapses.
    Open,
    /// One probe is in flight, all other calls are refused.
    HalfOpen,
}

/// Fast refusal returned while a device circuit is not closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitOpen {
    /// Diagnostic of the failure that opened the circuit.
    pub diagnostic: OfflineDiagnostic,
    /// Time until the next probe is admitted, or zero while a probe is in flight.
    pub retry_after: Duration,
}

impl CircuitOpen {
    /// Map this fast refusal to a contract [`Refusal`] for `device`.
    #[must_use]
    pub fn to_refusal(self, device: &str) -> Refusal {
        let detail = format!("circuit open, retry in {}ms", self.retry_after.as_millis());
        self.diagnostic.to_refusal(device, &detail)
    }
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    Closed {
        failures: u32,
    },
    Open {
        since: Instant,
        wait: Duration,
        opens: u32,
        diagnostic: OfflineDiagnostic,
    },
    HalfOpen {
        opens: u32,
        diagnostic: OfflineDiagnostic,
    },
}

#[derive(Debug)]
struct DeviceHealth {
    phase: Phase,
    /// Advances with every phase change, so results of calls admitted earlier are ignored.
    epoch: u64,
}

impl Default for DeviceHealth {
    fn default() -> Self {
        Self {
            phase: Phase::Closed { failures: 0 },
            epoch: 0,
        }
    }
}

impl DeviceHealth {
    fn enter(&mut self, phase: Phase) {
        self.phase = phase;
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// Return `Ok(true)` when the next admission would be a probe.
    fn gate(&self, now: Instant) -> Result<bool, CircuitOpen> {
        match self.phase {
            Phase::Closed { .. } => Ok(false),
            Phase::Open {
                since,
                wait,
                diagnostic,
                ..
            } => {
                let retry_after = wait.saturating_sub(now.saturating_duration_since(since));
                if retry_after.is_zero() {
                    Ok(true)
                } else {
                    Err(CircuitOpen {
                        diagnostic,
                        retry_after,
                    })
                }
            }
            Phase::HalfOpen { diagnostic, .. } => Err(CircuitOpen {
                diagnostic,
                retry_after: Duration::ZERO,
            }),
        }
    }
}

#[derive(Debug, Default)]
struct Shared {
    config: CircuitBreakerConfig,
    devices: Mutex<HashMap<String, DeviceHealth>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, DeviceHealth>> {
        self.devices.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Shared per-device circuit breakers. Clones observe and update the same state.
///
/// One small entry is kept per admitted device identifier, so callers must only pass
/// identifiers of configured devices.
#[derive(Debug, Clone, Default)]
pub struct DeviceHealthTracker {
    shared: Arc<Shared>,
}

impl DeviceHealthTracker {
    /// Create a tracker with every device circuit closed.
    #[must_use]
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            shared: Arc::new(Shared {
                config: config.normalized(),
                devices: Mutex::default(),
            }),
        }
    }

    /// Return the effective configuration after clamping.
    #[must_use]
    pub fn config(&self) -> CircuitBreakerConfig {
        self.shared.config
    }

    /// Return the circuit state of `device`.
    #[must_use]
    pub fn state(&self, device: &str) -> CircuitState {
        match self.shared.lock().get(device).map(|health| health.phase) {
            None | Some(Phase::Closed { .. }) => CircuitState::Closed,
            Some(Phase::Open { .. }) => CircuitState::Open,
            Some(Phase::HalfOpen { .. }) => CircuitState::HalfOpen,
        }
    }

    /// Check whether a call would be admitted now, without claiming the probe slot.
    pub fn check(&self, device: &str) -> Result<(), CircuitOpen> {
        self.shared
            .lock()
            .get(device)
            .map_or(Ok(()), |health| health.gate(Instant::now()).map(|_| ()))
    }

    /// Admit a call to `device`, claiming the single probe slot once the backoff elapsed.
    pub fn admit(&self, device: &str) -> Result<DeviceAdmission, CircuitOpen> {
        self.admit_at(device, Instant::now())
    }

    /// [`Self::admit`] evaluated at an explicit instant.
    pub fn admit_at(&self, device: &str, now: Instant) -> Result<DeviceAdmission, CircuitOpen> {
        let mut devices = self.shared.lock();
        let health = devices.entry(device.to_owned()).or_default();
        let probe = health.gate(now)?;
        if probe
            && let Phase::Open {
                opens, diagnostic, ..
            } = health.phase
        {
            health.enter(Phase::HalfOpen { opens, diagnostic });
        }
        Ok(self.admission(device, health.epoch, probe))
    }

    /// Admit a call regardless of the circuit state.
    ///
    /// For safety-critical calls such as revocation, which must reach a device that has
    /// just recovered. Success closes the circuit, failure never extends the backoff.
    pub fn admit_unconditionally(&self, device: &str) -> DeviceAdmission {
        let mut devices = self.shared.lock();
        let epoch = devices.entry(device.to_owned()).or_default().epoch;
        self.admission(device, epoch, false)
    }

    /// Manually close the circuit of `device` and forget its failures.
    ///
    /// Results of calls that are still in flight no longer count.
    pub fn reset_device(&self, device: &str) {
        if let Some(health) = self.shared.lock().get_mut(device) {
            health.enter(Phase::Closed { failures: 0 });
        }
    }

    fn admission(&self, device: &str, epoch: u64, probe: bool) -> DeviceAdmission {
        DeviceAdmission {
            shared: Arc::clone(&self.shared),
            device: device.to_owned(),
            epoch,
            probe,
        }
    }
}

/// Permission for one call to a device, consumed by reporting its result.
///
/// Dropping it reports nothing. A dropped probe hands its slot to the next caller, so a
/// cancelled call can never leave a circuit stuck half-open.
#[derive(Debug)]
#[must_use = "report the call result with `succeed` or `fail`"]
pub struct DeviceAdmission {
    shared: Arc<Shared>,
    device: String,
    epoch: u64,
    probe: bool,
}

impl DeviceAdmission {
    /// Whether this call is the half-open probe.
    #[must_use]
    pub const fn is_probe(&self) -> bool {
        self.probe
    }

    /// Report that the device answered.
    pub fn succeed(mut self) {
        self.probe = false;
        self.update(|health, _| match &mut health.phase {
            Phase::Closed { failures } => *failures = 0,
            Phase::Open { .. } | Phase::HalfOpen { .. } => {
                health.enter(Phase::Closed { failures: 0 });
            }
        });
    }

    /// Report that the device could not be reached.
    pub fn fail(self, diagnostic: OfflineDiagnostic) {
        self.fail_at(diagnostic, Instant::now());
    }

    /// [`Self::fail`] evaluated at an explicit instant.
    pub fn fail_at(mut self, diagnostic: OfflineDiagnostic, now: Instant) {
        let probe = std::mem::take(&mut self.probe);
        self.update(|health, config| {
            let opens = match &mut health.phase {
                Phase::Closed { failures } => {
                    *failures = failures.saturating_add(1);
                    if *failures < config.failure_threshold {
                        return;
                    }
                    1
                }
                Phase::HalfOpen { opens, .. } if probe => opens.saturating_add(1),
                Phase::Open { .. } | Phase::HalfOpen { .. } => return,
            };
            health.enter(Phase::Open {
                since: now,
                wait: config.backoff(opens),
                opens,
                diagnostic,
            });
        });
    }

    /// Apply `change` unless the circuit has moved on since this call was admitted.
    fn update(&self, change: impl FnOnce(&mut DeviceHealth, CircuitBreakerConfig)) {
        if let Some(health) = self.shared.lock().get_mut(&self.device)
            && health.epoch == self.epoch
        {
            change(health, self.shared.config);
        }
    }
}

impl Drop for DeviceAdmission {
    fn drop(&mut self) {
        if !self.probe {
            return;
        }
        self.update(|health, _| {
            if let Phase::HalfOpen { opens, diagnostic } = health.phase {
                health.enter(Phase::Open {
                    since: Instant::now(),
                    wait: Duration::ZERO,
                    opens,
                    diagnostic,
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: &str = "spoke-a";
    const BASE: Duration = Duration::from_millis(100);

    fn tracker(failure_threshold: u32) -> DeviceHealthTracker {
        DeviceHealthTracker::new(CircuitBreakerConfig {
            failure_threshold,
            base_backoff: BASE,
            max_backoff: BASE * 3,
        })
    }

    fn fail(tracker: &DeviceHealthTracker, now: Instant) {
        tracker
            .admit_at(DEVICE, now)
            .expect("admitted")
            .fail_at(OfflineDiagnostic::TunnelUnreachable, now);
    }

    #[test]
    fn opens_after_consecutive_failures_only() {
        let tracker = tracker(2);
        let now = Instant::now();
        fail(&tracker, now);
        tracker.admit_at(DEVICE, now).expect("admitted").succeed();
        fail(&tracker, now);
        assert_eq!(tracker.state(DEVICE), CircuitState::Closed);
        fail(&tracker, now);
        assert_eq!(tracker.state(DEVICE), CircuitState::Open);
        assert_eq!(tracker.state("spoke-b"), CircuitState::Closed);

        let refused = tracker.admit_at(DEVICE, now).expect_err("circuit open");
        assert_eq!(refused.diagnostic, OfflineDiagnostic::TunnelUnreachable);
        assert_eq!(refused.retry_after, BASE);
    }

    #[test]
    fn failed_probes_double_the_backoff_up_to_the_cap() {
        let tracker = tracker(1);
        let mut now = Instant::now();
        fail(&tracker, now);
        for wait in [BASE, BASE * 2, BASE * 3, BASE * 3] {
            let refused = tracker.admit_at(DEVICE, now).expect_err("circuit open");
            assert_eq!(refused.retry_after, wait);
            now += wait;
            fail(&tracker, now);
        }
    }

    #[test]
    fn half_open_admits_a_single_probe_and_success_closes() {
        let tracker = tracker(1);
        let now = Instant::now();
        fail(&tracker, now);
        let probe = tracker.admit_at(DEVICE, now + BASE).expect("probe");
        assert!(probe.is_probe());
        assert_eq!(tracker.state(DEVICE), CircuitState::HalfOpen);
        assert!(tracker.admit_at(DEVICE, now + BASE * 9).is_err());
        probe.succeed();
        assert_eq!(tracker.state(DEVICE), CircuitState::Closed);
    }

    #[test]
    fn dropped_probe_releases_the_slot() {
        let tracker = tracker(1);
        let now = Instant::now();
        fail(&tracker, now);
        drop(tracker.admit_at(DEVICE, now + BASE).expect("probe"));
        assert_eq!(tracker.state(DEVICE), CircuitState::Open);
        assert!(tracker.admit(DEVICE).expect("next probe").is_probe());
    }

    #[test]
    fn results_from_before_a_transition_are_ignored() {
        let tracker = tracker(1);
        let now = Instant::now();
        let slow_success = tracker.admit_at(DEVICE, now).expect("admitted");
        let slow_failure = tracker.admit_at(DEVICE, now).expect("admitted");
        fail(&tracker, now);
        slow_success.succeed();
        assert_eq!(tracker.state(DEVICE), CircuitState::Open);
        tracker.reset_device(DEVICE);
        slow_failure.fail_at(OfflineDiagnostic::DaemonStopped, now);
        assert_eq!(tracker.state(DEVICE), CircuitState::Closed);
    }

    #[test]
    fn unconditional_admission_can_close_but_never_extends() {
        let tracker = tracker(1);
        let now = Instant::now();
        fail(&tracker, now);
        tracker
            .admit_unconditionally(DEVICE)
            .fail_at(OfflineDiagnostic::DaemonStopped, now + BASE / 2);
        let refused = tracker.admit_at(DEVICE, now).expect_err("circuit open");
        assert_eq!(refused.retry_after, BASE);
        tracker.admit_unconditionally(DEVICE).succeed();
        assert_eq!(tracker.state(DEVICE), CircuitState::Closed);
    }
}
