//! Atomic `off` / `standard` / `full` telemetry epoch guard ensuring that
//! switching to `off` immediately prevents stale async records from being written.

use std::sync::atomic::{AtomicU64, Ordering};

use oxi_browser_use_contract::TelemetryMode;

/// Monotonic policy epoch packing mode (low 2 bits) and generation counter (high 62 bits).
#[derive(Debug)]
pub struct TelemetryGate {
    packed: AtomicU64,
}

/// Captured snapshot of a mode+generation pair prior to an async operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectionEpoch {
    raw: u64,
}

impl TelemetryGate {
    /// Initialize a telemetry gate in the given mode.
    #[must_use]
    pub fn new(mode: TelemetryMode) -> Self {
        Self {
            packed: AtomicU64::new(pack(1, mode)),
        }
    }

    /// Capture the current epoch before starting work.
    #[must_use]
    pub fn capture(&self) -> CollectionEpoch {
        CollectionEpoch {
            raw: self.packed.load(Ordering::Acquire),
        }
    }

    /// Return the currently active telemetry mode.
    #[must_use]
    pub fn mode(&self) -> TelemetryMode {
        unpack_mode(self.packed.load(Ordering::Acquire))
    }

    /// Atomically transition to a new telemetry mode, invalidating prior epochs.
    pub fn set_mode(&self, next: TelemetryMode) {
        let mut current = self.packed.load(Ordering::Acquire);
        loop {
            let next_gen = (current >> 2).saturating_add(1);
            let updated = pack(next_gen, next);
            match self.packed.compare_exchange_weak(
                current,
                updated,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    /// Return `true` only if `epoch` is still current and permits metadata-only operational counters.
    #[must_use]
    pub fn allows_metadata(&self, epoch: CollectionEpoch) -> bool {
        let current = self.packed.load(Ordering::Acquire);
        current == epoch.raw && unpack_mode(current) != TelemetryMode::Off
    }

    /// Return `true` only if `epoch` is still current and permits local redacted `full` diagnostics.
    #[must_use]
    pub fn allows_local_full(&self, epoch: CollectionEpoch) -> bool {
        let current = self.packed.load(Ordering::Acquire);
        current == epoch.raw && unpack_mode(current) == TelemetryMode::Full
    }
}

const fn pack(generation: u64, mode: TelemetryMode) -> u64 {
    let tag = match mode {
        TelemetryMode::Off => 0,
        TelemetryMode::Standard => 1,
        TelemetryMode::Full => 2,
    };
    (generation << 2) | tag
}

const fn unpack_mode(raw: u64) -> TelemetryMode {
    match raw & 0b11 {
        0 => TelemetryMode::Off,
        2 => TelemetryMode::Full,
        _ => TelemetryMode::Standard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching_to_off_revokes_inflight_epochs() {
        let gate = TelemetryGate::new(TelemetryMode::Full);
        let epoch = gate.capture();
        assert!(gate.allows_metadata(epoch));
        assert!(gate.allows_local_full(epoch));

        gate.set_mode(TelemetryMode::Off);
        assert!(!gate.allows_metadata(epoch));
        assert!(!gate.allows_local_full(epoch));

        gate.set_mode(TelemetryMode::Standard);
        let std_epoch = gate.capture();
        assert!(gate.allows_metadata(std_epoch));
        assert!(!gate.allows_local_full(std_epoch));
        assert!(!gate.allows_metadata(epoch));
    }
}
