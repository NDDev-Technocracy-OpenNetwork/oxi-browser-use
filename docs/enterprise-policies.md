# Enterprise Policies & Non-Disruptive Updates

`oxi-browser-use` uses only official browser management mechanisms on Linux and macOS, enforces
strict fail-closed policy precedence, and updates host binaries and extensions without force-closing
active user browser sessions.

## Official Distribution & Extension Identity

`oxi-browser-use` publishes signed release artifacts **exclusively to GitHub Releases** (signed
CRX3, Omaha v2 `update.xml`, `SHA256SUMS`, and SLSA build provenance) and performs **zero external
Chrome Web Store or third-party package registry publishing until verified fleet rollout
completes**:

- **Permanent deterministic Chrome CRX3 Extension ID:** `ncglmljpkcjkpdcbhnhdajcbagigoble`
- **Public X.509 `SubjectPublicKeyInfo` (SPKI) DER SHA-256:**
  `d26bcb9fa29af3217d7309210686e1b476a2a82bd4e151910773018e9a465a0a`

## Official Managed Channels

### Linux: Official APT & Managed JSON Policies

1. **Browser binary updates:** Install Google Chrome Beta (or Stable) from the official Google APT
   repository (`google-chrome-beta` / `google-chrome-stable`). Standard OS package upgrades update
   on-disk binaries cleanly without killing running browser processes.
2. **Managed policy directory:** Place `oxi-browser-use.json` inside the browser's official managed
   policy directory:
   - Chrome / Chrome Beta / Chrome Dev / Chrome Canary: `/etc/opt/chrome/policies/managed/`
   - Chromium: `/etc/chromium/policies/managed/`
   - Brave: `/etc/brave/policies/managed/`
   - Microsoft Edge: `/etc/opt/edge/policies/managed/`
3. **Coexistence with existing policies:** Chrome automatically merges every `.json` file inside
   `policies/managed/`. Keeping `oxi-browser-use` settings in its own `oxi-browser-use.json` file
   preserves all pre-existing corporate policy files untouched.
4. **Mandatory directory and file permissions:** Chrome reads managed policies as the non-root user
   running the browser. Every directory in the path (`/etc/opt/chrome`, `/etc/opt/chrome/policies`,
   `/etc/opt/chrome/policies/managed`) **must** have mode `0755`, and `oxi-browser-use.json`
   **must** have mode `0644`. Restrictive `0700` permissions cause Chrome to fail reading managed
   storage and put the extension into fail-closed `policy_unreadable` state.

Template: [deploy/policies/linux/oxi-browser-use.json.example](../deploy/policies/linux/oxi-browser-use.json.example).

```json
{
  "ExtensionSettings": {
    "ncglmljpkcjkpdcbhnhdajcbagigoble": {
      "installation_mode": "force_installed",
      "update_url": "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/latest/download/update.xml"
    }
  },
  "3rdparty": {
    "extensions": {
      "ncglmljpkcjkpdcbhnhdajcbagigoble": {
        "enabled": true,
        "telemetryMode": "standard",
        "enterpriseConsent": true,
        "consentRevision": 1,
        "protectedDomains": [
          "bank.example",
          "idp.example"
        ]
      }
    }
  }
}
```

#### Retiring Superseded Extension IDs

To retire superseded Chromium extension IDs non-disruptively on Linux without touching browser
profile databases, removing unrelated extensions, or restarting Chrome, pass repeatable
`--retire-extension-id <32-char-a-p>` flags to `deploy/scripts/install-host.sh --install-policy`.
Each ID is validated (`[a-p]{32}`), deduplicated in stable order, and checked fail-closed so the
active `--extension-id` can never be marked `"removed"`. Retired IDs are emitted strictly as
`"<retired_id>": { "installation_mode": "removed" }` entries under `ExtensionSettings` alongside
the active `force_installed` `oxi-browser-use` entry (never under `3rdparty.extensions`, Native
Messaging manifests, or `admission.json`); omitting the flag emits zero `"removed"` entries.

### macOS: GoogleUpdater & Chrome Enterprise Core

1. **Browser binary updates:** Official GoogleUpdater keeps Chrome Beta and Chrome Stable up to
   date in the background without forced restarts.
2. **Extension & policy management:** Use **Chrome Enterprise Core** enrolled via
   `/Library/Google/Chrome/CloudManagementEnrollmentToken` (directory `0755`, token file `0644`).
   - Works across **Google Chrome Beta** and **Google Chrome Stable** without requiring Apple MDM.
   - Delivers both `ExtensionSettings` (`force_installed` + HTTPS GitHub Releases `update.xml`) and
     extension policy JSON (`enabled`, `telemetryMode`, `enterpriseConsent`, `consentRevision`,
     `protectedDomains`, and optional `allowTaskScopedOwnerTabs`) from Google Admin Console.
3. **Do not deploy conflicting local `ExtensionSettings` plists:** On macOS, platform-level managed
   preferences (`com.google.Chrome.plist` / `com.google.Chrome.beta.plist`) take precedence over
   cloud-delivered policies by default. Writing local `ExtensionSettings` alongside Chrome
   Enterprise Core causes silent override conflicts and drift. `deploy/scripts/install-host.sh`
   intentionally refuses `--install-policy` on macOS and directs operators to
   [deploy/policies/macos/chrome-enterprise-core.md](../deploy/policies/macos/chrome-enterprise-core.md).
4. **Zero OS network or security tampering:** Never edit `/etc/hosts` or `/etc/resolver/*`, and
   never weaken SIP, Gatekeeper, MDM, or Chromium sandboxing.

## Managed Extension Schema

On Linux (`/etc/opt/chrome/policies/managed/*.json`), Chromium reads extension policy keys directly
under `3rdparty.extensions.ncglmljpkcjkpdcbhnhdajcbagigoble` (do **not** wrap them inside an extra
`"policy"` object, or Chrome rejects the unknown `"policy"` key and leaves `chrome.storage.managed`
empty). On macOS via Google Admin Console / Chrome Enterprise Core, the cloud editor wraps each
setting in `{ "Value": ... }` (see
[deploy/policies/macos/chrome-enterprise-core.md](../deploy/policies/macos/chrome-enterprise-core.md)),
which Chrome delivers to `chrome.storage.managed` as the same flat keys.

Every managed policy payload delivered to `chrome.storage.managed` must strictly conform to
[packages/extension/managed_schema.json](../packages/extension/managed_schema.json):

| Key | Type | Constraints | Purpose |
|---|---|---|---|
| `enabled` | `boolean` | `true` or `false` | Organization kill-switch. Setting `true` activates default isolated tab-group sessions (subject to owner pause); setting `false` disables all agent sessions and locks the popup toggle off. |
| `telemetryMode` | `string` | `"off"`, `"standard"`, `"full"` | Locks telemetry/diagnostic mode across the profile (recommended managed default: `"standard"`). |
| `enterpriseConsent` | `boolean` | `true` or `false` | Grants organization-managed consent for isolated tab-group activation when paired with a current `consentRevision`. |
| `consentRevision` | `integer` | `>= 1` | Accepted consent text revision (must be `>= CONSENT_REVISION`, currently `1`). |
| `protectedDomains` | `string[]` | Hostnames or `*.domain` | Domains blocked fail-closed from agent navigation, observation, capture, and cookie access. |
| `allowTaskScopedOwnerTabs` | `boolean` | `true` or `false` (default `false`) | Optional explicit gate for task-scoped borrowing of existing owner tabs (`owner_borrowed`, detach-only). Omitting or setting `false` keeps existing owner tabs unreachable via task-scoped requests; setting `true` or `false` locks the popup toggle (`ownerTabsLocked = true`), while owner pause (`enabled = false`) still disables borrowing immediately. |
| `useTabGroups` | `boolean` | `true` or `false` (default `false`) | Optional explicit opt-in for placing agent tabs into Chrome tab groups. Omitting or setting `false` keeps ephemeral agent sessions as ungrouped background tabs (`active: false`) with zero Chrome Saved Tab Group persistence/sync shortcuts; setting `true` or `false` locks the popup toggle (`useTabGroupsLocked = true`). |

### Managed Default Isolated Tab-Group Activation

Deploying the baseline managed policy (`enabled: true`, `enterpriseConsent: true`,
`consentRevision: 1`, `telemetryMode: "standard"`, and organization `protectedDomains`) activates
**isolated per-agent tab groups (`isolated_group`)** automatically on owned/managed devices with no
per-profile first-run consent click-through required:

- Every agent session opens inside its own newly created, creation-time-proven tab group
  (`storage.session` + `SHA-256(generation)` reclaim digest).
- Pre-existing user tabs remain completely invisible and untouchable by default.
- The local browser owner can still pause all automation at any moment from the extension popup,
  and neither the owner nor a host config can remove any domain listed in managed
  `protectedDomains`.

## Explicit Task-Scoped Existing Owner-Tab Security Model

While **isolated created tab groups (`isolated_group`)** remain the unconditional default, some
workflows need an authorized agent to interact with a specific pre-existing user-owned tab (for
example, an already-authenticated internal dashboard). `oxi-browser-use` enforces a strict
least-privilege security model for existing owner tabs — combining interactive popup sharing with
explicit task-scoped access guardrails:

1. **Explicit authorization & policy gating (default off):**
   - Existing user tabs are never attached implicitly or silently.
   - Outside explicit manual owner tab sharing from the extension popup, task-scoped existing
     owner-tab access requires both:
     - an explicit extension policy opt-in (`allowTaskScopedOwnerTabs: true` in managed or owner
       extension policy; defaults to `false`), and
     - an authorized `TaskIdentity` with an explicit owner-tab grant in `fleet.toml`'s
       `[caller_policy]`: for non-CI owned hosts (`scoped_ci_task = false`), either
       `CallerPolicy::allow_task_scoped_owner_tabs = true` or membership in
       `CallerPolicy::owner_tab_allowed_hosts`; for scoped CI/burst tasks (`scoped_ci_task = true`),
       a matching non-expired `ScopedCiGrant` with
       `ScopedCiGrant::allow_task_scoped_owner_tabs = true`.
   - Unlisted callers, ungranted tasks, or profiles where `allowTaskScopedOwnerTabs` is absent or
     `false` fail closed immediately.
   - `McpServer` disables `owner_tab_attach`, `owner_tab_detach`, and `owner_tab_audit` by default
     (`with_allow_owner_tabs(false)`). `oxi-browser-use mcp` enforces its bound caller identity
     (`with_enforced_caller`) and refuses owner-tab tools fail-closed (`mcp_owner_tabs_disabled`)
     in `--local` or direct socket mode, exposing them only when routed through a `fleet.toml`
     `HubRouter` policy.
2. **Least-data matching (zero broad tab enumeration):**
   - Agents **never** receive a full list of open user tabs, window titles, or browsing history.
   - A task submits a narrow scoped `OwnerTabRequest` specifying an exact `http://` or `https://`
     `allowed_origin`, an optional `url_prefix` or `tab_id`, a bounded non-secret `purpose`
     (`<= 120` characters), and a bounded `lease_ttl_secs` (default `300`, capped at `900`
     seconds).
   - Matching runs strictly locally inside the extension. Requests targeting restricted schemes
     (`chrome://`, `chrome-extension://`, `chrome-search://`, `chrome-untrusted://`, `devtools://`,
     `edge://`, `brave://`, `view-source:`, `javascript:`, `file:`, `data:`, `about:`, `blob:`,
     `filesystem:`) or any domain in `protectedDomains` fail closed with
     `Refusal::ProtectedDomain`.
   - If no existing tab matches the narrow criteria, the extension returns
     `Refusal::TargetNotFound` without revealing any information about unrelated open tabs.
3. **Never-close, detach-only guarantee (`owner_borrowed`):**
   - Attached existing user tabs are tracked strictly as `owner_borrowed` and are **never** moved
     into or merged with agent `SessionGroup`s.
   - Across `Target.closeTarget`, `Page.close`, `session_close`, command timeout, executor crash,
     idle expiry, lease expiry, navigation into a protected domain, and `revoke`, the extension
     strictly **detaches `chrome.debugger` only** and **never** calls `chrome.tabs.remove` on an
     owner-owned tab.
4. **Unconditional CDP, cookie, storage, and protected-domain isolation:**
   - Every fail-closed relay and extension boundary remains active on borrowed owner tabs:
     profile-wide cookie dumping (`Network.getAllCookies`, `Storage.getCookies`), cross-origin
     cookie reads/writes, destructive cache/cookie clearing, foreign `Target.*` attachment, and
     protected-domain navigation or persistent-script persistence are unconditionally blocked.
   - Zero credentials or cookies are exported externally, and zero website, browser, OS, or MDM
     access controls or anti-bot checks are ever bypassed.
5. **Visible audit trail & one-click kill switch:**
   - Every owner-tab lease records a bounded, metadata-only local audit entry (`lease_id`,
     `task_id`, `agent_id`, `origin`, `purpose`, `granted_at`, `detached_at`, `reason` — never page
     content, DOM, cookies, or secrets), readable via `oxi-browser-use session audit`.
   - Active `owner_borrowed` or shared tabs are surfaced visibly in the extension popup and badge
     with one-click per-tab **Detach / Revoke** and the global **Allow agent sessions** kill
     switch, which immediately disconnects the native host, revokes every owner-tab lease, and
     detaches all `chrome.debugger` sessions regardless of managed `enabled: true`.

## Secret-Isolated Authorized Native-Autofill Login (`session login`)

For tasks that need to sign in to a site inside an **isolated agent tab-group session** without
exposing saved passwords, session cookies, or credentials to AI agents or raw CDP clients,
`oxi-browser-use` provides an extension-mediated `session.login` workflow (`oxi-browser-use session
login`, Rust SDK `OxiBrowserUse::session_login`, and MCP `session_login`):

1. **Isolated-session scope only:** `session login` runs strictly inside a creation-time-proven
   isolated agent tab-group session (verified by `session_id` + `recovery_digest`). It refuses
   `owner_borrowed` and `personal` shared tabs fail-closed with `unauthorized_caller`.
2. **Full-lifecycle blind secret isolation barrier (extension + daemon):**
   - Before creating a login tab or navigating to `login_url`, both the daemon and the extension arm
     a blind barrier (`blind_login_active` / `blindLoginSessions` + `blindLoginTabs`), purge all
     pre-existing agent-planted `SetupJournal` init scripts, `Runtime.addBinding` bindings,
     `Fetch.enable` interceptions, and debugger attachments (`isolateStrict`), refuse all incoming
     raw CDP commands (`Runtime.evaluate`, `Network.enable`, `Fetch.enable`,
     `Page.captureScreenshot`, `Accessibility.getFullAXTree`, etc.) with `unauthorized_caller`, drop
     all outgoing debugger events, and suppress `tab_event` updates until verified post-auth release.
   - Inside the login runner, `Network.enable`, `Fetch.enable`, `DOM.enable`, cookie/storage reads,
     screenshots, and `input[type="password"].value` reads are never issued; password fields are
     probed strictly via the boolean `:-webkit-autofill` selector and element geometry.
   - Arbitrary agent CDP is re-enabled **only** after the settled page satisfies all release
     conditions: canonical `allowed_origin` + `authenticated_url_prefix`, non-protected/non-restricted
     URL, `document.readyState === "complete"`, zero `input[type="password"]` elements anywhere in the
     document, open shadow DOM, or same-origin iframes, lingering temporary login popups closed, and
     the internal `chrome.debugger` attachment strictly detached.
3. **Structured task-authorized routine consents (`RoutineConsentGrant`):**
   - Keyword filters alone never authorize clicking a consent or authorization prompt.
   - A routine prompt button may be clicked only when an explicit `RoutineConsentGrant` matches the
     exact canonical `origin === allowed_origin`, the visible prompt container contains
     `expected_prompt_text`, exactly one unambiguous visible button matches `button_label`, and zero
     material-obligation or permission-elevation terms (payments, billing, subscriptions, fees,
     account deletion, admin/write/app permissions, Terms of Service, privacy policies, legal
     agreements) appear anywhere in the prompt or button labels.
   - Material, unmatched, or ambiguous consents fail closed with zero clicks to
     `owner_handoff_required` (`material_consent_required`).
4. **Verified Chrome Beta 161 native autofill & handoff boundaries:**
   - MV3 `chrome.debugger` does not expose `Autofill.enable` (`-32601`). Chrome Password Manager
     natively autofills (`:-webkit-autofill`) single/default saved credentials on 1-page & SPA forms
     and exact `account_hint` accounts on 2-step username-then-password forms (even with multiple
     saved accounts on the same origin), submitted via trusted CDP `Input.dispatchMouseEvent`.
   - Chrome's Browser-process Views multi-account dropdown (`AutofillPopupViewViews`) intentionally
     ignores CDP keyboard events (`ArrowDown`/`Enter`), and overwriting `#username` over Chrome's
     auto-filled account would submit the wrong password. Multi-account 1-page mismatches
     (`account_picker_required`), missing saved credentials (`no_saved_credential`), OS
     biometric/keychain prompts, MFA/OTP/2FA/WebAuthn/Passkey/CAPTCHA
     (`user_presence_or_mfa_required`), wrong origins (`wrong_origin`), login rejections
     (`login_rejected`), and timeouts (`login_timeout`) all fail closed to a resumable
     `owner_handoff_required` card while keeping raw CDP blocked (`pending_login_handoff_tabs`)
     until a verified password-free page is reached.
   - Zero OS accessibility, AppleScript, `xdotool`, credential-store reading, or platform-protection
     bypasses are ever used.
5. **Verification separation & metadata-only telemetry:**
   - Integrated E2E verification seeds disposable synthetic credentials through the real Chrome
     Password Manager UI (`chrome://password-manager/passwords`) inside a temporary sandboxed
     profile to exercise real native autofill, multi-account mismatch, and zero-credential paths,
     while keeping mocked local loopback fixtures strictly scoped to synthetic consent and MFA/OTP
     prompts.
   - Audit and telemetry record strictly non-secret metadata (`final_origin`, query-stripped
     `final_path`, `outcome`, `handoff_reason`, `autofill_used`, `consent_accepted`,
     `recovered_popup`, `elapsed_ms`) and emit zero records when `telemetry_mode = "off"`.

## Policy Precedence (`managed` > `user` > `host` > `defaults`)

`packages/extension/src/policy.ts` (`overlaySettings`) merges managed policy, owner popup settings
(`chrome.storage.local`), local host configuration (`config.toml`), and built-in defaults using
strict safety-preserving rules:

| Setting | Effective Resolution | Owner Override Rule |
|---|---|---|
| **`enabled` (Kill-Switch)** | `allowed = consented && owner.enabled && (managed.enabled !== false)` | **Owner can always pause.** Setting `managed.enabled = false` locks agent sessions off (`enabledLocked = true`), but `managed.enabled = true` **cannot** force-enable sessions while the owner has paused the extension. |
| **`consent`** | `(managed.enterpriseConsent === true && managed.consentRevision >= 1) \|\| (owner.acceptedConsent >= 1)` | Enterprise consent avoids per-profile click-through in managed fleets; standalone users must explicitly consent in the extension popup. |
| **`telemetryMode`** | `managed.telemetryMode ?? owner.telemetryMode ?? host.telemetryMode ?? "standard"` | Managed policy wins and locks the popup selector (`telemetryLocked = true`). Otherwise owner preference wins over host config and the `"standard"` default. |
| **`protectedDomains`** | `normalize(managed ∪ owner ∪ host)` | **Strictly additive union.** No layer can remove a domain protected by another layer. Domains are normalized to lowercase punycode, deduplicated, and sorted. |
| **`allowTaskScopedOwnerTabs`** | `allowed && (managed.allowTaskScopedOwnerTabs ?? owner.allowTaskScopedOwnerTabs)` (default `false`) | Managed policy wins when set (`true` or `false`) and locks the popup toggle (`ownerTabsLocked = true`). Otherwise defaults to `false` unless explicitly enabled by the owner. Because resolution is gated on `allowed`, pausing the extension (`owner.enabled = false`), missing consent, or `managed.enabled = false` immediately disables owner-tab borrowing regardless of `managed.allowTaskScopedOwnerTabs`. |
| **`useTabGroups`** | `managed.useTabGroups ?? owner.useTabGroups` (default `false`) | Managed policy wins when set (`true` or `false`) and locks the popup toggle (`useTabGroupsLocked = true`). Otherwise defaults to `false` (ephemeral ungrouped background tabs) unless explicitly enabled by the owner. |

### Fail-Closed Policy Loading

If `chrome.storage.managed.get(null)` fails (for example, due to an unreadable Linux policy
directory or corrupted storage state):
1. The extension transitions immediately to `policy_unreadable`.
2. It disconnects the Native Messaging port, revokes any shared personal tab, and detaches all
   `chrome.debugger` sessions.
3. No new agent sessions are admitted until managed storage becomes readable again (retried on the
   periodic `reconnect` alarm and `chrome.storage.onChanged`).

## Non-Disruptive Updates

### Never Force-Restart Chrome

- Never configure `RelaunchNotification` to forced (`2`) or kill browser processes during host or
  extension rollouts.
- Browser upgrades apply naturally at the user's own restart cadence.

### Extension Updates (`onUpdateAvailable` Graceful Drain)

Extension updates flow from GitHub Releases through Omaha v2 `update.xml` and verified CRX3
signatures without restarting Chrome:

1. **Detection:** Chrome fetches `update.xml` over HTTPS, verifies the CRX3 RSA-2048 signature and
   SHA-256 digest, downloads the new version, and fires `chrome.runtime.onUpdateAvailable`.
2. **Admission freeze:** The extension records `pendingUpdate`, refuses new `session_open` requests
   with `handoff_in_progress`, and notifies the local daemon via
   `update_status { state: "pending", version }`.
3. **Active session drain:** The daemon invokes `HandoffGate::begin(HandoffScope::Profile(...))`,
   blocking new sessions on that profile while allowing in-flight sessions to finish normally.
4. **Idle extension reload:** As soon as active tab groups, shared personal tabs, and pending human
   handoffs reach zero (`finishUpdateWhenIdle`), the extension sends
   `update_status { state: "ready" }` and calls `chrome.runtime.reload()` after `250ms`.
5. **Re-admission:** Only the extension reloads — open user tabs and Chrome windows are untouched.
   When the updated extension reconnects with `hello`, the daemon clears the profile handoff hold
   and resumes admission (bounded by `reconnect_timeout`, default 60 seconds).

### Host Binary Updates (`previous` / `current` Atomic Swap)

1. `oxi-browser-use update --binary <new_binary>` (or `deploy/scripts/install-host.sh --binary ...`)
   stages the new executable alongside the target, probes `<staged> version` to verify protocol
   compatibility (`protocol_version == 1`), preserves the running binary at `<binary>.previous`, and
   atomically renames the new binary into place.
2. `oxi-browser-use update --drain-timeout 60` requests `UpdateHandoff { kind: Restart }` over the
   control socket. The daemon freezes new admission (`HandoffScope::Host`), waits for active
   sessions to close cleanly, and executes an in-place `exec()` into the updated binary.
3. Even if the binary is replaced on disk externally (for example, by a configuration management run
   or `install-host.sh`), the daemon's `BinaryWatch` checks `(dev, ino)` every 5 seconds and
   performs an idle restart automatically as soon as zero sessions are active.

## Policy Verification Checklist

1. Validate script syntax, static templates (pinned to `ncglmljpkcjkpdcbhnhdajcbagigoble`), and
   rendered files against `packages/extension/managed_schema.json`:
   ```sh
   bash -n deploy/scripts/*.sh
   ./deploy/scripts/verify-deploy-fixtures.sh
   ```
2. On Linux, confirm `0755`/`0644` permissions and zero `policy_unreadable` findings:
   ```sh
   oxi-browser-use doctor
   ```
3. In Chrome, open `chrome://policy`, click **Reload policies**, and confirm `ExtensionSettings`
   and `Oxi Browser Use` (`ncglmljpkcjkpdcbhnhdajcbagigoble`) policy entries report status `OK`.
