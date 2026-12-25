# Enterprise Policies & Non-Disruptive Updates

`oxi-browser-use` uses only official browser management mechanisms on Linux and macOS, enforces
strict fail-closed policy precedence, and updates host binaries and extensions without force-closing
active user browser sessions.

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
    "REPLACE_WITH_32_CHAR_EXTENSION_ID": {
      "installation_mode": "force_installed",
      "update_url": "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/latest/download/update.xml"
    }
  },
  "3rdparty": {
    "extensions": {
      "REPLACE_WITH_32_CHAR_EXTENSION_ID": {
        "policy": {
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
}
```

### macOS: GoogleUpdater & Chrome Enterprise Core

1. **Browser binary updates:** Official GoogleUpdater keeps Chrome Beta and Chrome Stable up to
   date in the background without forced restarts.
2. **Extension & policy management:** Use **Chrome Enterprise Core** enrolled via
   `/Library/Google/Chrome/CloudManagementEnrollmentToken` (directory `0755`, token file `0644`).
   - Works across **Google Chrome Beta** and **Google Chrome Stable** without requiring Apple MDM.
   - Delivers both `ExtensionSettings` (`force_installed` + HTTPS GitHub Releases `update.xml`) and
     extension policy JSON (`enabled`, `telemetryMode`, `enterpriseConsent`, `consentRevision`,
     `protectedDomains`) from Google Admin Console.
3. **Do not deploy conflicting local `ExtensionSettings` plists:** On macOS, platform-level managed
   preferences (`com.google.Chrome.plist` / `com.google.Chrome.beta.plist`) take precedence over
   cloud-delivered policies by default. Writing local `ExtensionSettings` alongside Chrome
   Enterprise Core causes silent override conflicts and drift. `deploy/scripts/install-host.sh`
   intentionally refuses `--install-policy` on macOS and directs operators to
   [deploy/policies/macos/chrome-enterprise-core.md](../deploy/policies/macos/chrome-enterprise-core.md).
4. **Zero OS network or security tampering:** Never edit `/etc/hosts` or `/etc/resolver/*`, and
   never weaken SIP, Gatekeeper, MDM, or Chromium sandboxing.

## Managed Extension Schema

Every managed policy payload under `3rdparty.extensions.<EXTENSION_ID>.policy` must strictly conform
to [packages/extension/managed_schema.json](../packages/extension/managed_schema.json):

| Key | Type | Constraints | Purpose |
|---|---|---|---|
| `enabled` | `boolean` | `true` or `false` | Organization kill-switch. Setting `false` disables all agent sessions and locks the popup toggle off. |
| `telemetryMode` | `string` | `"off"`, `"standard"`, `"full"` | Locks telemetry/diagnostic mode across the profile. |
| `enterpriseConsent` | `boolean` | `true` or `false` | Grants organization-managed consent when paired with a current `consentRevision`. |
| `consentRevision` | `integer` | `>= 1` | Accepted consent text revision (must be `>= CONSENT_REVISION`, currently `1`). |
| `protectedDomains` | `string[]` | Hostnames or `*.domain` | Domains blocked from agent navigation, observation, capture, and cookie access. |

## Policy Precedence (`managed` > `user` > `host` > `defaults`)

`packages/extension/src/policy.ts` (`overlaySettings`) merges managed policy, owner popup settings
(`chrome.storage.local`), local host configuration (`config.toml`), and built-in defaults using
strict safety-preserving rules:

| Setting | Effective Resolution | Owner Override Rule |
|---|---|---|
| **`enabled` (Kill-Switch)** | `consented && owner.enabled && (managed.enabled !== false)` | **Owner can always pause.** Setting `managed.enabled = false` locks agent sessions off (`enabledLocked = true`), but `managed.enabled = true` **cannot** force-enable sessions while the owner has paused the extension. |
| **`consent`** | `(managed.enterpriseConsent === true && managed.consentRevision >= 1) \|\| (owner.acceptedConsent >= 1)` | Enterprise consent avoids per-profile click-through in managed fleets; standalone users must explicitly consent in the extension popup. |
| **`telemetryMode`** | `managed.telemetryMode ?? owner.telemetryMode ?? host.telemetryMode ?? "standard"` | Managed policy wins and locks the popup selector (`telemetryLocked = true`). Otherwise owner preference wins over host config and the `"standard"` default. |
| **`protectedDomains`** | `normalize(managed ∪ owner ∪ host)` | **Strictly additive union.** No layer can remove a domain protected by another layer. Domains are normalized to lowercase punycode, deduplicated, and sorted. |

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

1. Validate policy templates and rendered files against `packages/extension/managed_schema.json`:
   ```sh
   ./deploy/scripts/verify-deploy-fixtures.sh
   ```
2. On Linux, confirm `0755`/`0644` permissions and zero `policy_unreadable` findings:
   ```sh
   oxi-browser-use doctor
   ```
3. In Chrome, open `chrome://policy`, click **Reload policies**, and confirm `ExtensionSettings`
   and `Oxi Browser Use` policy entries report status `OK`.
