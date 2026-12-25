# Failure Modes, Diagnostics & Recovery Matrix

`oxi-browser-use` is engineered to fail closed across every operational boundary: user-owned tabs
are never closed or silently attached, unverified browser-restored groups are quarantined rather
than deleted, unreadable policies halt automation immediately, and every session close requires a
live browser read-back before reporting confirmation.

## Complete Failure-Mode Matrix

| Scenario | Trigger / Cause | System Behavior | Wire Refusal / State Code | Operator Recovery / Action |
|---|---|---|---|---|
| **Normal session close** | `oxi-browser-use session close` (`CloseReason::Normal`) | Ungroups verified agent tabs before removing the last tab (prevents Chrome Saved Tab Group ghosts), removes tabs, then performs a separate read-back (`tabs.query`) up to 3 attempts (`250ms` retry). `--keep-tabs` releases tabs to the owner without closing them. | `Reply::SessionClosed` (`surviving_tabs == 0`) or fail-closed `Refusal::CleanupUnconfirmed` | If `CleanupUnconfirmed` is returned (e.g., Chrome rejected tab strip mutation while dragging), retry `session close` or inspect live tabs in Chrome; user tabs remain untouched. |
| **Command timeout / abort / cancel** | Single CDP command exceeds `command_timeout_ms` (default `30s`), caller disconnects mid-open, or daemon receives `SIGTERM`/`SIGINT` | Timed-out CDP command fails cleanly without hanging the relay. Caller disconnect during `session_open` triggers immediate `CloseReason::Cancel` cleanup. Daemon shutdown closes admission (`handoff.shut()`) and drains active sessions within `shutdown_timeout` (`15s`). | `Refusal::Timeout { timeout_ms }` | Inspect slow target page or increase `command_timeout_ms` in `config.toml`; verify closed sessions with `oxi-browser-use session list`. |
| **Executor crash or slow executor** | Executor process dies, drops its CDP WebSocket abnormally (`RelayEnd::Crashed`), or falls behind the `8192`-event relay buffer | Daemon detects abnormal disconnect or queue overflow, drops the relay immediately (never silently dropping CDP events), and executes `CloseReason::Crash` verified tab cleanup automatically. | Automatic cleanup; if daemon also crashed, caller holds `(session_id, recovery_digest)` | If the daemon process itself crashed, reclaim orphaned verified tabs using `oxi-browser-use session reclaim <session_id> --digest <recovery_digest> --browser <ch> --profile <prof>`. |
| **Idle session expiry** | No CDP activity or owner handoff keepalive for `idle_timeout_ms` (default `300000` ms / 5 min) | Daemon maintenance sweep (every `5s`) triggers `CloseReason::Idle` verified cleanup and removes the session socket directory. Active human handoffs touch activity every `1s` (capped at `MAX_OWNER_HANDOFF = 3600s`) so waiting on a person does not cause false idle expiry. | Automatic `CloseReason::Idle` cleanup | Re-open a fresh session (`session new`) when work resumes, or adjust `idle_timeout_ms` in `config.toml`. |
| **Extension SW restart / disconnect / reconnect** | Chrome suspends an idle MV3 service worker, extension reloads, or Native Messaging pipe closes | Daemon marks active sessions `CleanupPending`, stops executors, and releases admission permits so host updates cannot deadlock. Extension wakes via `reconnect` alarm (`0.5 min`) + exponential backoff (`1s`..`30s`), reloads live proofs from `storage.session`, and reconnects. Daemon `reconcile()` automatically runs verified cleanup on `CleanupPending` sessions. | `state: "browser_closed"` while disconnected; extension popup shows `host_unavailable` while retrying | Automatic self-healing on reconnect. Verify daemon health with `oxi-browser-use doctor` if the extension stays in `host_unavailable`. |
| **Debugger detached mid-session** | Chrome detaches `chrome.debugger` due to navigation/renderer crash or owner clicking **Cancel** in Chrome's debugging infobar | `DebuggerSupervisor` automatically reattaches up to 5 times per 5s window (`MAX_REATTACHES = 5`, `REATTACH_WINDOW_MS = 5000`) and replays recorded setup commands (up to 256 commands / 1 MiB) if the journal has not overflowed. If `reason === "canceled_by_user"`, reattach is skipped immediately and the tab is marked stopped. | `Inspector.detached` event; subsequent commands return `browser_unavailable` | Respect user cancellation (close session or open a new one). If setup journal overflowed, keep page init scripts bounded. |
| **Browser restart (`owner_review` quarantine)** | Chrome restarts or restores a closed window containing a prior agent tab group | Chrome clears `chrome.storage.session` on browser exit while `groupAnchors` remain in `chrome.storage.local`. Without creation-time session proof, the extension **never** auto-deletes restored groups; it quarantines them in `ownerReview` and surfaces the count in `TargetStatus.owner_review_groups` and the extension popup. | `Refusal::OwnerReviewRequired { group_id }` on `reclaim`; `owner_review_groups > 0` in `status` | Owner inspects quarantined tab groups in Chrome, manually closes unneeded tabs, and clicks **Mark as reviewed** in the extension popup. |
| **Sleeping / intermittent device** | Laptop lid closed, workstation asleep, or fleet device marked `sleeping = true` | `SshStdioTransport` / `ForwardedUnixTransport` with `intermittent = true` maps SSH exit `255`, unreachable stderr hints, EOF, and timeouts deterministically to sleeping state without hanging callers. | `Refusal::DeviceSleeping { device }`; `TargetStatus.state = "device_sleeping"` | Wake the target device or route the task to an online target. No manual host cleanup required. |
| **Dropped SSH tunnel / always-on host unreachable** | Network drop, SSH auth failure (`exit 255`), or remote daemon stopped on a device with `intermittent = false` | Distinguishes transport failure (`TunnelUnreachable`) from remote daemon not running (`DaemonStopped`). Fails closed promptly within `connect_timeout_secs` (default `10s`) and device `timeout_ms` (default `20s`). | `Refusal::BrowserUnavailable` (`tunnel_unreachable` / `daemon_stopped`) | Check `ssh -T -o BatchMode=yes <alias> true`, verify remote `oxi-browser-use doctor`, and confirm remote `daemon.sock` (`0700`/`0600`) ownership. |
| **Unreadable Linux policy directory (`0700` -> `0755`)** | `/etc/opt/chrome/policies/managed` (or parent dir) created with root-only `0700` permissions | Chrome cannot read managed policy JSON; `chrome.storage.managed.get(null)` fails and the extension enters fail-closed `policy_unreadable`, disconnecting native host and detaching all debuggers. `oxi-browser-use doctor` reports `[error] policy_unreadable`. | Extension state `policy_unreadable`; `Refusal::PolicyUnreadable` | Fix directory and file modes: `sudo chmod 0755 /etc/opt/chrome /etc/opt/chrome/policies /etc/opt/chrome/policies/managed && sudo chmod 0644 /etc/opt/chrome/policies/managed/oxi-browser-use.json` (or re-run `deploy/scripts/install-host.sh --install-policy`). |
| **Revocation (CLI, owner pause, or CI grant)** | Owner runs `oxi-browser-use revoke`, flips popup kill-switch off, sets managed `enabled: false`, or router calls `revoke_ci_task` | CLI `revoke` runs immediate `CloseReason::Revoke` verified cleanup on every active session for the target. Popup kill-switch stops native connection immediately (`paused`), revokes any shared personal tab, and detaches all debuggers. Router `revoke_ci_task` invalidates future CI calls immediately. | `Reply::Revoked { drained_sessions }` (or `CleanupUnconfirmed`); extension state `paused` | Re-enable in extension popup or managed policy when ready; verify zero surviving sessions via `oxi-browser-use session list`. |
| **Protected domain or blocked CDP method** | Agent attempts navigation/inspection on a protected domain, `chrome-extension://` URL, or profile-wide cookie/cache CDP method (`Network.getAllCookies`, `Storage.getCookies`, `Browser.close`, foreign `Target.*`) | Blocked fail-closed in both the Rust CDP relay (`security.rs`, `cdp_relay.rs`) and the extension (`policy.ts`, `background.ts`). Protected child frames and `Page.navigateToHistoryEntry` targets are checked before execution; shared personal tabs are auto-revoked if navigated to a protected site. | `Refusal::ProtectedDomain` or `Refusal::CookiePolicyBlocked { method }` | Expected security boundary — never bypass. If a legitimate site was mislisted in owner `protectedDomains`, remove it from the extension popup (managed domains remain locked by policy). |
| **Mismatched `config.toml` `device` or loose `fleet.toml` permissions** | Spoke `config.toml` omits `device = "<device_id>"` matching `fleet.toml`, or `config.toml` / `fleet.toml` has group/world permissions (`!= 0600`) or is a symlink | `load_fleet` / `HostConfig::load` refuses non-`0600` or symlinked files fail-closed before reading. A spoke whose `config.toml` `device` disagrees with `fleet.toml` refuses forwarded sessions with `unknown_device`. | `HostError::UnsafePath` (`must have mode 0600`) or `Refusal::TargetNotFound` (`unknown_device`) | Set `chmod 0600` on `config.toml` and `fleet.toml` inside the `0700` config dir, and align `device = "<device_id>"` in each spoke's `config.toml` with its `[[fleet.devices]]` `device_id`. |
| **Borrowed/shared owner-tab termination or lease expiry** | `session_close`, `Target.closeTarget`, `Page.close`, timeout, crash, idle/lease expiry, protected-domain navigation, or `revoke` occurs on an explicitly authorized/shared existing user tab (`owner_borrowed`) | Strictly **detaches `chrome.debugger` only** and records a bounded metadata-only local audit entry; **never** calls `chrome.tabs.remove` on any owner-owned tab. | Detach-only (`preserved_tabs` / audit entry); `Refusal::ProtectedDomain` if navigated onto a protected site | No recovery needed — the user's tab stays open and untouched. Re-share or issue a fresh scoped grant only if further work is required. |
| **Unauthorized cross-device caller** | Untrusted CI job, denied host, unlisted caller device, missing/wrong `ScopedCiGrant` token, or mismatched `recovery_digest` | `CallerPolicy::authorize` rejects the request fail-closed at `HubRouter` before opening any SSH connection; any embedded `:token` suffix is stripped before forwarding authorized requests. | `Refusal::UnauthorizedCaller { reason }` | Verify `caller_policy` (`owned_hosts`, `scoped_ci_grants`, `allowed_callers`) and confirm the presented task token matches `token_sha256`. |
| **Update handoff in progress** | `oxi-browser-use update` or extension `onUpdateAvailable` is draining active sessions | New `session_open` requests are refused while existing sessions finish gracefully; if drain times out, admission reopens automatically with zero sessions interrupted. | `Refusal::HandoffInProgress` (or `Refusal::Timeout` to the updater) | Retry `session new` after the short extension reload or daemon `exec()` completes (`state` returns to `"ready"`). |
| **Protocol / version mismatch** | Host binary and extension disagree on `PROTOCOL_VERSION` | Extension disconnects and sets `version_mismatch`; `oxi-browser-use doctor` reports `daemon_protocol_mismatch`. | `version_mismatch` / `daemon_protocol_mismatch` | Upgrade host (`oxi-browser-use update`) or wait for Omaha extension update so both sides match protocol v1. |
| **Oversized Native Messaging frame** | Extension emits payload above `1 MiB` (up to `32 MiB`) or host emits payload above `500 KiB` | Host-to-extension messages over `500 KiB` are split into base64 `part` frames and reassembled cleanly. Extension-to-host frames exceeding the limit (up to `32 MiB`) are drained without tearing down the port and return `frame_too_large` for that single command. | `frame_too_large` CDP error | Narrow DOM/screenshot scope or clip capture region; the session and native port remain healthy. |

## Detailed Recovery Playbooks

### Playbook A: Fixing Unreadable Linux Managed Policies (`0700` -> `0755`)

Symptoms:
- Extension popup displays *"Browser policy cannot be read. Agent sessions are off."*
- `oxi-browser-use doctor` exits non-zero with `[error] policy_unreadable`.

Resolution (zero Chrome restarts required):

```sh
# 1. Inspect current permissions
stat -c '%a %U:%G %n' \
  /etc/opt/chrome \
  /etc/opt/chrome/policies \
  /etc/opt/chrome/policies/managed \
  /etc/opt/chrome/policies/managed/oxi-browser-use.json

# 2. Restore required 0755/0644 permissions
sudo chmod 0755 /etc/opt/chrome /etc/opt/chrome/policies /etc/opt/chrome/policies/managed
sudo chmod 0644 /etc/opt/chrome/policies/managed/oxi-browser-use.json

# 3. Validate JSON syntax and host diagnostics
oxi-browser-use doctor
```

Then click **Reload policies** on `chrome://policy` (or wait up to 30 seconds for the extension's
`reconnect` alarm to reload `chrome.storage.managed`).

### Playbook B: Reclaiming Orphaned Sessions After a Host/Daemon Crash

If the local daemon process terminated abruptly while an agent session was active:
1. Restart or let the browser extension reconnect to the daemon (`oxi-browser-use status`).
2. If the browser did **not** restart, creation-time proof still lives in `chrome.storage.session`.
   Reclaim the session using the `session_id` and `recovery_digest` captured at `session new`:
   ```sh
   oxi-browser-use session reclaim "<session_id>" \
     --digest "<recovery_digest>" \
     --browser chrome-beta \
     --profile Default
   ```
3. If the browser **did** restart, `chrome.storage.session` was cleared and `reclaim` returns
   `OwnerReviewRequired { group_id }`. The restored group is preserved untouched for manual owner
   review in Chrome rather than being closed blindly.

### Playbook C: Emergency Fleet Revocation

To immediately terminate all active agent sessions on a specific profile or host (local or via
`--fleet`):

```sh
oxi-browser-use --fleet ~/.config/oxi-browser-use/fleet.toml \
  revoke \
  --device workstation-linux \
  --browser chrome-beta \
  --profile Default \
  --reason "incident-containment"
```

If immediate user-side containment is needed in the browser itself, click the `Oxi Browser Use`
toolbar icon and toggle **Allow agent sessions** off — this disconnects the native host, revokes
any shared personal tab, and detaches every `chrome.debugger` session immediately regardless of
managed `enabled: true`.
