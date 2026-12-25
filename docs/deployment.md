# Deployment, Fleet Routing & Rollback Guide

This guide covers verifying release artifacts, deploying standalone hosts on Linux and macOS,
connecting multi-device fleets over authenticated SSH tunnels, discovering browser/profile
inventory, executing staged ring rollouts, and performing one-command rollbacks.

## 1. Verify GitHub Release Artifacts

`oxi-browser-use` publishes release assets exclusively to **GitHub Releases** (never to external
package registries or the Chrome Web Store). Every tagged release includes:
- Host binary tarballs (`oxi-browser-use-<tag>-<target>.tar.gz`) for `x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu`, and `aarch64-apple-darwin`
- Signed MV3 extension package (`oxi-browser-use-<version>.crx`) and Omaha v2 manifest
  (`update.xml`)
- `SHA256SUMS` checksum manifest
- GitHub SLSA build provenance attestations (`actions/attest-build-provenance`)

Verify checksums, provenance, and CRX3 signature before installing:

```sh
# 1. Verify SHA-256 checksums of downloaded release assets
sha256sum --check SHA256SUMS

# 2. Verify GitHub SLSA build provenance attestation
gh attestation verify oxi-browser-use-v0.1.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo NDDev-Technocracy-OpenNetwork/oxi-browser-use
gh attestation verify oxi-browser-use-0.1.0.crx \
  --repo NDDev-Technocracy-OpenNetwork/oxi-browser-use

# 3. Verify CRX3 signature and expected 32-char extension ID
oxi-browser-use-tools verify-crx oxi-browser-use-0.1.0.crx \
  --expected-id "<32_CHAR_EXTENSION_ID>"
```

## 2. Standalone Host Setup

### Linux (Chrome Beta + Managed Policy)

Preview every planned filesystem change first with `--dry-run`:

```sh
tar -xzf oxi-browser-use-v0.1.0-x86_64-unknown-linux-gnu.tar.gz

# Preview without modifying any files
./deploy/scripts/install-host.sh \
  --dry-run \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --extension-id "<32_CHAR_EXTENSION_ID>" \
  --binary ./oxi-browser-use-v0.1.0-x86_64-unknown-linux-gnu/oxi-browser-use \
  --install-bin "$HOME/.local/bin/oxi-browser-use"
```

Apply the per-user host binary, Native Messaging manifest, and `admission.json` (`0700`/`0600`):

```sh
./deploy/scripts/install-host.sh \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --extension-id "<32_CHAR_EXTENSION_ID>" \
  --binary ./oxi-browser-use-v0.1.0-x86_64-unknown-linux-gnu/oxi-browser-use \
  --install-bin "$HOME/.local/bin/oxi-browser-use"
```

To also deploy the system-wide Linux managed policy JSON (`/etc/opt/chrome/policies/managed/oxi-browser-use.json`
with `0755` directory and `0644` file permissions, preserving all pre-existing policy files):

```sh
sudo ./deploy/scripts/install-host.sh \
  --platform linux \
  --scope system \
  --channel chrome-beta \
  --extension-id "<32_CHAR_EXTENSION_ID>" \
  --binary ./oxi-browser-use-v0.1.0-x86_64-unknown-linux-gnu/oxi-browser-use \
  --install-bin /usr/local/bin/oxi-browser-use \
  --install-policy \
  --telemetry-mode standard \
  --enterprise-consent true \
  --consent-revision 1 \
  --protected-domain bank.example \
  --protected-domain idp.example
```

When using `--scope system`, each interactive user who will run browser sessions should also admit
the extension ID in their private `admission.json` (`0600`):

```sh
/usr/local/bin/oxi-browser-use install \
  --browser chrome-beta \
  --extension-id "<32_CHAR_EXTENSION_ID>"
```

### macOS (Chrome Beta + Chrome Enterprise Core)

1. Enroll Chrome Beta into Chrome Enterprise Core using
   [deploy/policies/macos/chrome-enterprise-core.md](../deploy/policies/macos/chrome-enterprise-core.md)
   (`/Library/Google/Chrome/CloudManagementEnrollmentToken`). Do **not** install conflicting local
   `ExtensionSettings` plists.
2. Install the host binary and Native Messaging manifest without restarting Chrome:

```sh
tar -xzf oxi-browser-use-v0.1.0-aarch64-apple-darwin.tar.gz

./deploy/scripts/install-host.sh \
  --platform macos \
  --scope user \
  --channel chrome-beta \
  --extension-id "<32_CHAR_EXTENSION_ID>" \
  --binary ./oxi-browser-use-v0.1.0-aarch64-apple-darwin/oxi-browser-use \
  --install-bin "$HOME/.local/bin/oxi-browser-use"
```

### Per-User Host Configuration (`config.toml`)

Create a private `0600` configuration file inside the `0700` config directory:
- Linux: `~/.config/oxi-browser-use/config.toml`
- macOS: `~/Library/Application Support/oxi-browser-use/config/config.toml`

```toml
device = "workstation-linux"

[settings]
command_timeout_ms = 30000
idle_timeout_ms = 300000
telemetry_mode = "standard"
protected_domains = ["bank.example", "idp.example"]

[settings.retention]
max_age_hours = 24
max_bytes = 67108864
```

Verify installation health without mutating any browser profile:

```sh
oxi-browser-use doctor
oxi-browser-use status
```

## 3. Multi-Device SSH Fleet Setup

In multi-device deployments, browser execution always stays beside the target browser on its host.
A central `HubRouter` (via `oxi-browser-use-client`) routes framed JSON-line RPCs over
authenticated `AF_UNIX` or OpenSSH stdio transports (`BatchMode=yes`, strict single-quoting, zero
public TCP listeners).

### Declarative `RouterConfig` Example

```toml
max_concurrency = 32

[fleet]
local_device = "hub"
default_allowed_callers = ["hub"]

[[fleet.devices]]
device_id = "hub"
intermittent = false
timeout_ms = 20000

[fleet.devices.transport]
kind = "local_unix"
socket_path = "/home/operator/.local/state/oxi-browser-use/run/daemon.sock"

[[fleet.devices]]
device_id = "workstation-linux"
intermittent = false
timeout_ms = 20000
allowed_callers = ["hub"]

[fleet.devices.transport]
kind = "ssh_stdio"
ssh_alias = "workstation-linux"
remote_cli = "/usr/local/bin/oxi-browser-use"
connect_timeout_secs = 10

[[fleet.devices.declared_targets]]
browser = "chrome-beta"
profile = "Default"

[[fleet.devices]]
device_id = "laptop-macos"
intermittent = true
timeout_ms = 15000
allowed_callers = ["hub"]

[fleet.devices.transport]
kind = "ssh_stdio"
ssh_alias = "laptop-macos"
remote_cli = "/Users/operator/.local/bin/oxi-browser-use"
connect_timeout_secs = 5

[[fleet.devices.declared_targets]]
browser = "chrome-beta"
profile = "Default"

[caller_policy]
owned_hosts = ["hub"]
deny_hosts = []

[[caller_policy.scoped_ci_grants]]
caller_device = "ci-runner-1"
task_id = "release-smoke-001"
# SHA-256 hex digest of the scoped task secret (never store raw secrets in config)
token_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
allowed_target_devices = ["workstation-linux"]
allowed_agents = ["smoke-agent"]
```

### SSH Transport Hardening Checklist

- Configure OpenSSH host aliases in `~/.ssh/config` with key-based authentication (`BatchMode=yes`,
  no interactive password prompts) and `IdentitiesOnly yes`.
- Use `intermittent = true` on laptops and workstations that sleep so unreachable SSH states report
  clean `device_sleeping` diagnostics rather than hanging or paging as hard outages.
- For pre-established persistent tunnels, use `kind = "forwarded_unix"` pointing at a private
  `0700`/`0600` forwarded Unix socket (`ssh -L /run/private/spoke.sock:/remote/daemon.sock`).
- Keep `caller_policy.owned_hosts` minimal and issue short-lived `scoped_ci_grants` (revoked via
  `HubRouter::revoke_ci_task`) for burst or CI tasks.

## 4. Device & Profile Inventory Discovery

Browser profiles self-register with the local per-user daemon as soon as the extension connects over
Chrome Native Messaging. The daemon derives a stable opaque profile key per extension installation
(`install_id`) and tracks `(device, browser, profile)`.

Query live and offline targets:

```sh
# Human-readable target inventory
oxi-browser-use targets list

# Machine-readable JSON inventory for automation or fleet scripts
oxi-browser-use targets list --json
oxi-browser-use status --json
```

Each target entry reports:
- `target`: `{ device, browser, profile }`
- `ready`: `true` when connected and not draining for an update
- `active_sessions`: count of active isolated agent sessions
- `owner_review_groups`: count of restored unverified groups quarantined for manual review
- `state`: `ready`, `updating`, `browser_closed`, or (across a router) `device_sleeping`

If two browser installations report the same profile key on one host, the daemon qualifies both as
`profile#install_id` and refuses ambiguous unqualified selectors with
`ambiguous_profile_use_profile#install_id`.

## 5. Staged Ring Rollout (`canary` -> `fleet`)

Always roll out binary and extension changes in two rings without interrupting active user browsing:

### Ring 0: `canary`

1. Publish a prerelease tag (for example `v0.2.0-rc.1`). The GitHub Release workflow marks hyphenated
   tags as prereleases (`make_latest: false`), so `releases/latest/download/update.xml` for the
   production fleet is **not** modified.
2. Deploy the candidate binary to one canary Linux workstation and one canary macOS host using
   `deploy/scripts/install-host.sh --dry-run` followed by `install-host.sh`, then drain-restart the
   daemon:
   ```sh
   oxi-browser-use update --drain-timeout 60
   ```
3. Point only the canary machine's Linux policy (or canary OU in Chrome Enterprise Core) at the
   prerelease `update.xml` URL.
4. Run full canary verification:
   - `oxi-browser-use doctor` exits `0` with zero `error` findings.
   - `oxi-browser-use targets list --json` shows `ready: true`, `owner_review_groups: 0`.
   - Open an isolated session, run synthetic navigation + snapshot, close the session, and confirm
     `surviving_tabs == 0` with zero user tabs disturbed.

### Ring 1: `fleet`

1. Tag the production release (for example `v0.2.0`). The release workflow signs the CRX3, renders
   `update.xml`, emits SLSA attestations, and updates `releases/latest/download/update.xml`.
2. Chrome instances across the fleet fetch the updated CRX3 via Omaha v2 and drain gracefully via
   `onUpdateAvailable` without restarting Chrome.
3. Converge host binaries across fleet devices with `deploy/scripts/install-host.sh` and
   `oxi-browser-use update --drain-timeout 60` (or let `BinaryWatch` swap automatically on idle).
4. Confirm fleet convergence via `oxi-browser-use status --json` and `oxi-browser-use doctor`.

## 6. One-Command Rollback

### Host Binary Rollback (In-Place Graceful Drain)

If a newly installed binary exhibits regressions, swap immediately back to `<binary>.previous` and
drain active sessions cleanly:

```sh
oxi-browser-use update --rollback --drain-timeout 60
```

### Full Host, Manifest & Policy Rollback

To roll back the host binary, Native Messaging manifest(s), `admission.json`, and (on Linux)
`oxi-browser-use.json` while leaving all pre-existing unrelated manifests and corporate policies
100% intact:

```sh
# Preview rollback actions first
./deploy/scripts/rollback-host.sh \
  --dry-run \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --install-bin "$HOME/.local/bin/oxi-browser-use" \
  --rollback-policy

# Execute 1-command rollback (zero Chrome restarts)
./deploy/scripts/rollback-host.sh \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --install-bin "$HOME/.local/bin/oxi-browser-use" \
  --rollback-policy
```

### Extension Rollback Note (Omaha Monotonic Versioning)

Chrome's Omaha updater does not silently downgrade a CRX to a lower manifest `version`. To roll back
a fleet extension release cleanly:
1. Build the known-good commit with a monotonically higher patch version (for example `0.2.1`
   reverting `0.2.0`), sign it with the same `CRX_SIGNING_KEY_PEM`, and publish a new release tag so
   Chrome drains and upgrades forward to the clean revision automatically.
2. For emergency containment while preparing the fix release, set `"enabled": false` in managed
   policy (Linux `oxi-browser-use.json` or Chrome Enterprise Core) to immediately pause all agent
   sessions fleet-wide without uninstalling or restarting Chrome.
