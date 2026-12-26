//! Tab ownership ledger and verified session cleanup.
//!
//! A session counts as closed only after a second, read-only query of the live tab list shows
//! that no verified tab is left. Tabs of the user and groups without creation-time proof are
//! reported, never closed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::time::Duration;

use oxi_browser_use_contract::{CleanupReport, Refusal, recovery_digest_hex};

use crate::error::HostError;
use crate::paths::random_hex;
use crate::wire::{CloseReason, ExtensionCleanupReport, OwnerReviewGroup, TabInfo};

/// Creation-time proof of a session: the secret generation and its public digest.
#[derive(Clone, PartialEq, Eq)]
pub struct Generation {
    secret: String,
    digest: String,
}

impl Generation {
    /// Generate a new random generation.
    pub fn generate() -> Result<Self, HostError> {
        let secret = random_hex(32)?;
        let digest = recovery_digest_hex(secret.as_bytes());
        Ok(Self { secret, digest })
    }

    /// Reference a session of an earlier daemon by digest only.
    #[must_use]
    pub fn from_digest(digest: &str) -> Self {
        Self {
            secret: String::new(),
            digest: digest.to_owned(),
        }
    }

    /// Raw generation sent to the extension; empty when only the digest is known.
    #[must_use]
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// SHA-256 reclaim digest.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Check a digest presented by a caller.
    #[must_use]
    pub fn proves(&self, presented: &str) -> bool {
        constant_time_eq(self.digest.as_bytes(), presented.as_bytes())
    }
}

impl fmt::Debug for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Generation([redacted])")
    }
}

/// Compare two byte strings without revealing where they differ.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Lifecycle phase of an owned session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPhase {
    /// Usable by an executor.
    Active,
    /// Cleanup is running.
    Closing,
    /// Cleanup could not be verified yet and will be retried.
    CleanupPending,
}

impl SessionPhase {
    /// Stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Closing => "closing",
            Self::CleanupPending => "cleanup_pending",
        }
    }
}

/// Ownership ledger of one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedSession {
    /// Session identifier.
    pub session_id: String,
    /// Creation-time proof.
    pub generation: Generation,
    /// Lifecycle phase.
    pub phase: SessionPhase,
    owned: BTreeMap<i64, TabInfo>,
    shared: BTreeMap<i64, TabInfo>,
}

impl OwnedSession {
    /// Start an empty ledger.
    #[must_use]
    pub fn new(session_id: &str, generation: Generation) -> Self {
        Self {
            session_id: session_id.to_owned(),
            generation,
            phase: SessionPhase::Active,
            owned: BTreeMap::new(),
            shared: BTreeMap::new(),
        }
    }

    /// Record a tab created by the agent. A tab shared by the owner never becomes agent-owned.
    pub fn record_owned(&mut self, tab: TabInfo) {
        if self.shared.contains_key(&tab.tab_id) || self.owned.contains_key(&tab.tab_id) {
            self.update(tab);
        } else {
            self.owned.insert(tab.tab_id, tab);
            self.prune_openers();
        }
    }

    /// Record a tab the owner explicitly shared.
    ///
    /// The grant wins over an earlier `tab_event` for the same tab, because the two messages may
    /// arrive in either order and a tab of the owner must never be closed.
    pub fn record_shared(&mut self, tab: TabInfo) {
        let mut known = self.owned.remove(&tab.tab_id).unwrap_or(tab);
        known.opener_target_id = None;
        self.shared.entry(known.tab_id).or_insert(known);
        self.prune_openers();
    }

    /// Update URL and title of a known tab.
    pub fn update(&mut self, mut tab: TabInfo) {
        let Some(known) = self
            .owned
            .get_mut(&tab.tab_id)
            .or_else(|| self.shared.get_mut(&tab.tab_id))
        else {
            return;
        };
        if tab.target_id.is_empty() {
            tab.target_id.clone_from(&known.target_id);
        }
        tab.opener_target_id = None;
        if known.target_id.is_empty() || known.target_id == tab.target_id {
            tab.opener_target_id = known.opener_target_id.take();
            if tab.url.is_empty() {
                tab.url.clone_from(&known.url);
            }
        }
        *known = tab;
        self.prune_openers();
    }

    /// An executor can reconnect after an opener disappeared or its ID was reused.
    /// Discard lost or ambiguous links at the transition, not only at snapshot time.
    fn prune_openers(&mut self) {
        let mut invalid = Vec::new();
        for child in self.owned.values() {
            let Some(id) = &child.opener_target_id else {
                continue;
            };
            if id.is_empty()
                || *id == child.target_id
                || self.owned.values().filter(|t| t.target_id == *id).count() != 1
                || self.shared.values().any(|t| t.target_id == *id)
            {
                invalid.push(child.tab_id);
            }
        }
        for id in invalid {
            if let Some(tab) = self.owned.get_mut(&id) {
                tab.opener_target_id = None;
            }
        }
    }

    /// Forget a tab that was closed or withdrawn.
    pub fn forget(&mut self, tab_id: i64) {
        self.owned.remove(&tab_id);
        self.shared.remove(&tab_id);
        self.prune_openers();
    }

    /// Agent-owned tabs.
    pub fn owned_tabs(&self) -> impl Iterator<Item = &TabInfo> {
        self.owned.values()
    }

    /// Tabs shared by the owner.
    pub fn shared_tabs(&self) -> impl Iterator<Item = &TabInfo> {
        self.shared.values()
    }

    /// Number of agent-owned tabs.
    #[must_use]
    pub fn owned_count(&self) -> usize {
        self.owned.len()
    }
}

/// Browser side of a cleanup.
pub trait CleanupBackend {
    /// Close (or release) the verified tabs of a session.
    fn close(
        &self,
        session: &OwnedSession,
        reason: CloseReason,
        keep_tabs: bool,
    ) -> impl Future<Output = Result<ExtensionCleanupReport, Refusal>> + Send;

    /// Read back the live tabs of a session without changing anything.
    fn read_back(
        &self,
        session: &OwnedSession,
    ) -> impl Future<Output = Result<ExtensionCleanupReport, Refusal>> + Send;
}

/// Retry behavior of a cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupPolicy {
    /// Close-and-verify rounds before giving up.
    pub attempts: u32,
    /// Pause between rounds.
    pub retry_delay: Duration,
}

impl Default for CleanupPolicy {
    fn default() -> Self {
        Self {
            attempts: 3,
            retry_delay: Duration::from_millis(250),
        }
    }
}

/// Result of a cleanup together with the groups left for the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupVerdict {
    /// Confirmed report, or a fail-closed refusal.
    pub outcome: Result<CleanupReport, Refusal>,
    /// Groups without proof; `None` when the browser gave no answer.
    pub owner_review: Option<Vec<OwnerReviewGroup>>,
}

/// Close a session and verify the result against the live tab list.
pub async fn verified_cleanup<B: CleanupBackend>(
    backend: &B,
    session: &OwnedSession,
    reason: CloseReason,
    keep_tabs: bool,
    policy: CleanupPolicy,
) -> CleanupVerdict {
    let shared: BTreeSet<i64> = session.shared.keys().copied().collect();
    let mut closed: BTreeSet<i64> = BTreeSet::new();
    let mut owner_review = None;
    let mut surviving = session.owned.len();

    for attempt in 0..policy.attempts.max(1) {
        if attempt > 0 {
            tokio::time::sleep(policy.retry_delay).await;
        }
        let close = backend
            .close(session, reason, keep_tabs)
            .await
            .and_then(|report| validate_proof(session, report));
        if let Ok(report) = &close {
            closed.extend(report.closed_tabs.iter().filter(|id| !shared.contains(id)));
            owner_review = Some(review_groups(report));
        }
        if keep_tabs {
            // Released tabs belong to the user from here on, so there is nothing to read back.
            if close.is_ok() {
                return CleanupVerdict {
                    outcome: Ok(CleanupReport {
                        session_id: session.session_id.clone(),
                        closed_tabs: 0,
                        surviving_tabs: 0,
                        preserved_tabs: session.owned.len()
                            + preserved_tabs(&shared, owner_review.as_deref()),
                    }),
                    owner_review,
                };
            }
            continue;
        }
        // The close report alone is a claim; only the separate read-back confirms it. It also
        // runs after a failed close, because the close may have worked and lost its answer.
        let Ok(report) = backend
            .read_back(session)
            .await
            .and_then(|report| validate_proof(session, report))
        else {
            continue;
        };
        owner_review = Some(review_groups(&report));
        surviving = report
            .surviving_tabs
            .iter()
            .filter(|id| !shared.contains(id))
            .count();
        if surviving == 0 {
            return CleanupVerdict {
                outcome: Ok(CleanupReport {
                    session_id: session.session_id.clone(),
                    closed_tabs: closed.len(),
                    surviving_tabs: 0,
                    preserved_tabs: preserved_tabs(&shared, owner_review.as_deref()),
                }),
                owner_review,
            };
        }
    }
    CleanupVerdict {
        outcome: Err(Refusal::CleanupUnconfirmed {
            // Without any answer the count is unknown, and zero would read as success.
            surviving_tabs: surviving.max(1),
        }),
        owner_review,
    }
}

fn review_groups(report: &ExtensionCleanupReport) -> Vec<OwnerReviewGroup> {
    report
        .owner_review_groups
        .iter()
        .map(OwnerReviewGroup::from_wire)
        .collect()
}

fn preserved_tabs(shared: &BTreeSet<i64>, groups: Option<&[OwnerReviewGroup]>) -> usize {
    let in_groups: usize = groups
        .unwrap_or_default()
        .iter()
        .map(|group| group.tab_count)
        .sum();
    shared.len() + in_groups
}

/// Accept evidence only for this session and this generation.
fn validate_proof(
    session: &OwnedSession,
    report: ExtensionCleanupReport,
) -> Result<ExtensionCleanupReport, Refusal> {
    let digest_matches = session.generation.proves(&report.reclaim_digest);
    let generation_matches = match report.generation.as_deref() {
        None | Some("") => true,
        Some(secret) => session
            .generation
            .proves(&recovery_digest_hex(secret.as_bytes())),
    };
    if report.session_id == session.session_id && digest_matches && generation_matches {
        Ok(report)
    } else {
        Err(Refusal::CleanupUnconfirmed {
            surviving_tabs: session.owned.len().max(1),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    /// Simulated browser holding live tabs of one session.
    struct FakeBrowser {
        live: Mutex<BTreeSet<i64>>,
        stubborn: BTreeSet<i64>,
        forged_digest: Option<String>,
        closes: Mutex<u32>,
        lose_close_answer: bool,
    }

    impl FakeBrowser {
        fn with_tabs(tabs: &[i64]) -> Self {
            Self {
                live: Mutex::new(tabs.iter().copied().collect()),
                stubborn: BTreeSet::new(),
                forged_digest: None,
                closes: Mutex::new(0),
                lose_close_answer: false,
            }
        }

        fn report(&self, session: &OwnedSession, closed: Vec<i64>) -> ExtensionCleanupReport {
            ExtensionCleanupReport {
                session_id: session.session_id.clone(),
                generation: Some(session.generation.secret().to_owned()),
                reclaim_digest: self
                    .forged_digest
                    .clone()
                    .unwrap_or_else(|| session.generation.digest().to_owned()),
                closed_tabs: closed,
                surviving_tabs: self.live.lock().expect("live").iter().copied().collect(),
                owner_review_groups: vec![json!({"group_id": 77, "tab_count": 2})],
            }
        }
    }

    impl CleanupBackend for FakeBrowser {
        async fn close(
            &self,
            session: &OwnedSession,
            _reason: CloseReason,
            keep_tabs: bool,
        ) -> Result<ExtensionCleanupReport, Refusal> {
            *self.closes.lock().expect("closes") += 1;
            let mut closed = Vec::new();
            if !keep_tabs {
                let shared: Vec<i64> = session.shared_tabs().map(|tab| tab.tab_id).collect();
                self.live.lock().expect("live").retain(|id| {
                    let keep = self.stubborn.contains(id) || shared.contains(id);
                    if !keep {
                        closed.push(*id);
                    }
                    keep
                });
            }
            if self.lose_close_answer {
                return Err(Refusal::Timeout { timeout_ms: 1 });
            }
            Ok(self.report(session, closed))
        }

        async fn read_back(
            &self,
            session: &OwnedSession,
        ) -> Result<ExtensionCleanupReport, Refusal> {
            Ok(self.report(session, Vec::new()))
        }
    }

    fn session(owned: &[i64], shared: &[i64]) -> OwnedSession {
        let mut session = OwnedSession::new("s1", Generation::generate().expect("generation"));
        let tab = |id: &i64| TabInfo {
            tab_id: *id,
            ..TabInfo::default()
        };
        shared
            .iter()
            .map(tab)
            .for_each(|t| session.record_shared(t));
        owned.iter().map(tab).for_each(|t| session.record_owned(t));
        session
    }

    const POLICY: CleanupPolicy = CleanupPolicy {
        attempts: 2,
        retry_delay: Duration::from_millis(1),
    };

    #[tokio::test]
    async fn confirms_only_after_live_read_back_and_preserves_user_tabs() {
        let browser = FakeBrowser::with_tabs(&[1, 2, 9]);
        let owned = session(&[1, 2], &[9]);
        let verdict = verified_cleanup(&browser, &owned, CloseReason::Normal, false, POLICY).await;
        let report = verdict.outcome.expect("confirmed");
        assert_eq!((report.closed_tabs, report.surviving_tabs), (2, 0));
        // One shared tab plus an unverified group of two.
        assert_eq!(report.preserved_tabs, 3);
        assert_eq!(verdict.owner_review.expect("groups")[0].group_id, "77");
        assert!(browser.live.lock().expect("live").contains(&9));

        // A caller that missed the first receipt may repeat the same close.
        let retry = verified_cleanup(&browser, &owned, CloseReason::Normal, false, POLICY)
            .await
            .outcome
            .expect("repeat verified");
        assert_eq!((retry.closed_tabs, retry.surviving_tabs), (0, 0));
        assert_eq!(retry.preserved_tabs, report.preserved_tabs);
        assert_eq!(*browser.live.lock().expect("live"), BTreeSet::from([9]));
    }

    #[tokio::test]
    async fn surviving_tab_is_refused_after_all_attempts() {
        let mut browser = FakeBrowser::with_tabs(&[1, 2]);
        browser.stubborn.insert(2);
        let verdict = verified_cleanup(
            &browser,
            &session(&[1, 2], &[]),
            CloseReason::Idle,
            false,
            POLICY,
        )
        .await;
        assert_eq!(
            verdict.outcome,
            Err(Refusal::CleanupUnconfirmed { surviving_tabs: 1 })
        );
        assert_eq!(*browser.closes.lock().expect("closes"), 2);
    }

    #[tokio::test]
    async fn lost_close_answer_is_settled_by_read_back() {
        let mut browser = FakeBrowser::with_tabs(&[1]);
        browser.lose_close_answer = true;
        let verdict = verified_cleanup(
            &browser,
            &session(&[1], &[]),
            CloseReason::Crash,
            false,
            POLICY,
        )
        .await;
        assert_eq!(verdict.outcome.map(|report| report.surviving_tabs), Ok(0));
    }

    #[tokio::test]
    async fn evidence_for_another_generation_is_not_accepted() {
        let mut browser = FakeBrowser::with_tabs(&[]);
        browser.forged_digest = Some(recovery_digest_hex(b"other"));
        let verdict = verified_cleanup(
            &browser,
            &session(&[], &[]),
            CloseReason::Normal,
            false,
            POLICY,
        )
        .await;
        assert_eq!(
            verdict.outcome,
            Err(Refusal::CleanupUnconfirmed { surviving_tabs: 1 })
        );
        assert_eq!(verdict.owner_review, None);
    }

    #[tokio::test]
    async fn keep_tabs_releases_without_closing() {
        let browser = FakeBrowser::with_tabs(&[1, 2]);
        let verdict = verified_cleanup(
            &browser,
            &session(&[1, 2], &[]),
            CloseReason::Normal,
            true,
            POLICY,
        )
        .await;
        let report = verdict.outcome.expect("released");
        assert_eq!((report.closed_tabs, report.preserved_tabs), (0, 4));
        assert_eq!(browser.live.lock().expect("live").len(), 2);
    }

    #[test]
    fn opener_snapshot_survives_sparse_updates_but_not_identity_loss() {
        let parent = TabInfo {
            tab_id: 1,
            target_id: "parent".into(),
            ..TabInfo::default()
        };
        let child = TabInfo {
            tab_id: 2,
            target_id: "popup".into(),
            opener_target_id: Some("parent".into()),
            url: "about:blank".into(),
            ..TabInfo::default()
        };
        let mut ledger = session(&[], &[]);
        ledger.record_owned(parent.clone());
        ledger.record_owned(child.clone());
        ledger.update(TabInfo {
            tab_id: 2,
            ..TabInfo::default()
        });
        assert_eq!(ledger.owned.get(&2), Some(&child));
        for shared in [true, false] {
            let mut snapshot = ledger.clone();
            if shared {
                snapshot.record_shared(TabInfo {
                    tab_id: 9,
                    ..parent.clone()
                });
                snapshot.forget(9);
            } else {
                snapshot.forget(1);
                snapshot.record_owned(parent.clone());
            }
            assert_eq!(snapshot.owned[&2].opener_target_id, None);
        }
    }

    #[test]
    fn shared_tab_never_becomes_agent_owned() {
        let mut ledger = session(&[1], &[9]);
        ledger.record_owned(TabInfo {
            tab_id: 9,
            url: "https://a.example/".into(),
            ..TabInfo::default()
        });
        assert_eq!(ledger.owned_count(), 1);
        assert_eq!(ledger.shared_tabs().count(), 1);
        // The tab event may also arrive before the grant.
        let late = TabInfo {
            tab_id: 10,
            ..TabInfo::default()
        };
        ledger.record_owned(late.clone());
        ledger.record_shared(late);
        assert_eq!(ledger.owned_count(), 1);
        assert_eq!(ledger.shared_tabs().count(), 2);
        assert!(!format!("{ledger:?}").contains(ledger.generation.secret()));
    }
}
