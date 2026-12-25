//! Serializes updates with session admission and detects a replaced host binary.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use oxi_browser_use_contract::{BrowserChannel, Refusal};
use tokio::sync::Notify;

/// Unique identity of one connected browser profile.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RegistrationKey {
    /// Browser channel.
    pub browser: BrowserChannel,
    /// Profile key.
    pub profile: String,
    /// Extension installation identifier, which separates equal profile keys.
    pub install_id: String,
}

/// What an update handoff has to drain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffScope {
    /// One profile, for an extension reload or browser update.
    Profile(RegistrationKey),
    /// The whole daemon, for a restart.
    Host,
}

impl HandoffScope {
    fn covers(&self, key: &RegistrationKey) -> bool {
        match self {
            Self::Profile(own) => own == key,
            Self::Host => true,
        }
    }
}

#[derive(Debug, Default)]
struct GateState {
    active: HashMap<RegistrationKey, usize>,
    in_progress: Option<HandoffScope>,
    shut: bool,
}

impl GateState {
    fn active_in(&self, scope: &HandoffScope) -> usize {
        self.active
            .iter()
            .filter(|(key, _)| scope.covers(key))
            .map(|(_, count)| count)
            .sum()
    }
}

/// Admission gate: sessions hold permits, and one handoff at a time drains them.
#[derive(Debug, Default)]
pub struct HandoffGate {
    state: Mutex<GateState>,
    changed: Notify,
}

impl HandoffGate {
    fn state(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Admit one session, or refuse while a handoff covers its profile.
    pub fn admit(self: &Arc<Self>, key: &RegistrationKey) -> Result<AdmissionPermit, Refusal> {
        let mut state = self.state();
        let covered = state
            .in_progress
            .as_ref()
            .is_some_and(|scope| scope.covers(key));
        if state.shut || covered {
            return Err(Refusal::HandoffInProgress);
        }
        *state.active.entry(key.clone()).or_default() += 1;
        Ok(AdmissionPermit {
            gate: Arc::clone(self),
            key: key.clone(),
        })
    }

    /// Refuse every further session for the remaining lifetime of the process.
    pub fn shut(&self) {
        self.state().shut = true;
    }

    /// Close admission for `scope`, then wait until its sessions are gone.
    ///
    /// A second handoff is refused. On timeout admission reopens and nothing was interrupted.
    pub async fn begin(
        self: &Arc<Self>,
        scope: HandoffScope,
        drain_timeout: Duration,
    ) -> Result<HandoffGuard, Refusal> {
        {
            let mut state = self.state();
            if state.in_progress.is_some() {
                return Err(Refusal::HandoffInProgress);
            }
            state.in_progress = Some(scope.clone());
        }
        let guard = HandoffGuard {
            gate: Arc::clone(self),
        };
        let drained = async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                // Register before checking so a permit released in between is not missed.
                changed.as_mut().enable();
                if self.state().active_in(&scope) == 0 {
                    return;
                }
                changed.await;
            }
        };
        tokio::time::timeout(drain_timeout, drained)
            .await
            .map_err(|_| Refusal::Timeout {
                timeout_ms: u32::try_from(drain_timeout.as_millis()).unwrap_or(u32::MAX),
            })?;
        Ok(guard)
    }

    /// Start a host handoff only if nothing is active, without ever blocking sessions.
    pub fn begin_if_idle(self: &Arc<Self>) -> Option<HandoffGuard> {
        let mut state = self.state();
        if state.in_progress.is_some() || state.active_in(&HandoffScope::Host) > 0 {
            return None;
        }
        state.in_progress = Some(HandoffScope::Host);
        Some(HandoffGuard {
            gate: Arc::clone(self),
        })
    }
}

/// Proof that a session was admitted; dropping it lets a handoff proceed.
#[derive(Debug)]
pub struct AdmissionPermit {
    gate: Arc<HandoffGate>,
    key: RegistrationKey,
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        let mut state = self.gate.state();
        if let Some(count) = state.active.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                state.active.remove(&self.key);
            }
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }
}

/// Exclusive handoff; dropping it reopens admission.
#[derive(Debug)]
pub struct HandoffGuard {
    gate: Arc<HandoffGate>,
}

impl Drop for HandoffGuard {
    fn drop(&mut self) {
        self.gate.state().in_progress = None;
    }
}

/// Identity of the host binary at startup, compared by `(dev, ino)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryWatch {
    path: PathBuf,
    identity: (u64, u64),
}

impl BinaryWatch {
    /// Record the current identity of `path`.
    pub fn new(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            identity: identity(path)?,
        })
    }

    /// Watched path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether another file now lives at the path. A missing file is not a completed swap.
    #[must_use]
    pub fn replaced(&self) -> bool {
        identity(&self.path).is_ok_and(|current| current != self.identity)
    }
}

fn identity(path: &Path) -> std::io::Result<(u64, u64)> {
    let meta = std::fs::metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(profile: &str) -> RegistrationKey {
        RegistrationKey {
            browser: BrowserChannel::Chrome,
            profile: profile.to_owned(),
            install_id: "install".to_owned(),
        }
    }

    #[tokio::test]
    async fn handoff_waits_for_sessions_and_blocks_new_ones() {
        let gate = Arc::new(HandoffGate::default());
        let permit = gate.admit(&key("a")).expect("admitted");
        let waiting = tokio::spawn({
            let gate = Arc::clone(&gate);
            async move {
                gate.begin(HandoffScope::Profile(key("a")), Duration::from_secs(5))
                    .await
            }
        });
        tokio::task::yield_now().await;
        while gate.admit(&key("a")).is_ok() {
            tokio::task::yield_now().await;
        }
        // Another profile keeps working, but a second handoff does not start.
        assert!(gate.admit(&key("b")).is_ok());
        assert!(matches!(
            gate.begin(HandoffScope::Host, Duration::from_millis(5))
                .await,
            Err(Refusal::HandoffInProgress)
        ));
        assert!(!waiting.is_finished());
        drop(permit);
        let guard = waiting.await.expect("join").expect("drained");
        assert_eq!(
            gate.admit(&key("a")).err(),
            Some(Refusal::HandoffInProgress)
        );
        drop(guard);
        assert!(gate.admit(&key("a")).is_ok());
    }

    #[tokio::test]
    async fn timed_out_handoff_reopens_admission() {
        let gate = Arc::new(HandoffGate::default());
        let _permit = gate.admit(&key("a")).expect("admitted");
        assert!(gate.begin_if_idle().is_none());
        let refused = gate
            .begin(HandoffScope::Host, Duration::from_millis(5))
            .await;
        assert!(matches!(refused, Err(Refusal::Timeout { timeout_ms: 5 })));
        assert!(gate.admit(&key("a")).is_ok());
    }

    #[test]
    fn binary_swap_is_detected_by_inode() {
        let path = std::env::temp_dir().join(format!("oxi-swap-{}", std::process::id()));
        let staged = path.with_extension("new");
        std::fs::write(&path, b"one").expect("write");
        let watch = BinaryWatch::new(&path).expect("watch");
        assert!(!watch.replaced());
        std::fs::write(&staged, b"two").expect("write");
        std::fs::rename(&staged, &path).expect("rename");
        assert!(watch.replaced());
        std::fs::remove_file(&path).expect("remove");
        assert!(!watch.replaced());
    }
}
