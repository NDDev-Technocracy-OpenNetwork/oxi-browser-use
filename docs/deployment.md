# Deployment, Fleet Routing & Rollback Guide

This guide covers verifying release artifacts, deploying standalone hosts on Linux and macOS,
connecting multi-device fleets over authenticated SSH tunnels, discovering browser/profile
inventory, executing staged ring rollouts, and performing one-command rollbacks.

## 1. Verify GitHub Release Artifacts

`oxi-browser-use` publishes release assets exclusively to **GitHub Releases** — never to the
Chrome Web Store or external package registries until after verified multi-device fleet rollout.
Every tagged release includes:
- Host binary tarballs (`oxi-browser-use-<tag>-<target>.tar.gz`) for `x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu`, and `aarch64-apple-darwin`
- Signed MV3 extension package (`oxi-browser-use-<version>.crx`) and Omaha v2 manifest
  (`update.xml`)
- `SHA256SUMS` checksum manifest
- GitHub SLSA build provenance attestations (`actions/attest-build-provenance`)

### Permanent Official Extension Identity

- **Deterministic Chrome CRX3 Extension ID:** `ncglmljpkcjkpdcbhnhdajcbagigoble`
- **Public X.509 `SubjectPublicKeyInfo` (SPKI) DER SHA-256:**
  `d26bcb9fa29af3217d7309210686e1b476a2a82bd4e151910773018e9a465a0a`

Verify checksums, provenance, and CRX3 signature before installing:

```sh
# 1. Verify SHA-256 checksums of downloaded release assets
sha256sum --check SHA256SUMS

# 2. Verify GitHub SLSA build provenance attestation
gh attestation verify oxi-browser-use-v0.1.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo NDDev-Technocracy-OpenNetwork/oxi-browser-use
gh attestation verify oxi-browser-use-0.1.0.crx \
  --repo NDDev-Technocracy-OpenNetwork/oxi-browser-use

# 3. Verify CRX3 signature and permanent official 32-char extension ID
oxi-browser-use-tools verify-crx oxi-browser-use-0.1.0.crx \
  --expected-id ncglmljpkcjkpdcbhnhdajcbagigoble
```

## 2. Standalone Host Setup

`deploy/scripts/install-host.sh` defaults to the permanent official extension ID
`ncglmljpkcjkpdcbhnhdajcbagigoble`. Pass `--extension-id <32-char-a-p>` only when registering a
local unpacked development build.

### Linux (Chrome Beta + Managed Policy)

Preview every planned filesystem change first with `--dry-run`:

```sh
tar -xzf oxi-browser-use-v0.1.0-x86_64-unknown-linux-gnu.tar.gz

# Preview without modifying any files (defaults to official extension ID ncglmljpkcjkpdcbhnhdajcbagigoble)
./deploy/scripts/install-host.sh \
  --dry-run \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --binary ./oxi-browser-use-v0.1.0-x86_64-unknown-linux-gnu/oxi-browser-use \
  --install-bin "$HOME/.local/bin/oxi-browser-use"
```

Apply the per-user host binary, Native Messaging manifest, and `admission.json` (`0700`/`0600`):

```sh
./deploy/scripts/install-host.sh \
  --platform linux \
  --scope user \
  --channel chrome-beta \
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
the official extension ID in their private `admission.json` (`0600`):

```sh
/usr/local/bin/oxi-browser-use install \
  --browser chrome-beta \
  --extension-id ncglmljpkcjkpdcbhnhdajcbagigoble
```

### macOS (Chrome Beta + Chrome Enterprise Core)

1. Enroll Chrome Beta into Chrome Enterprise Core using
   [deploy/policies/macos/chrome-enterprise-core.md](../deploy/policies/macos/chrome-enterprise-core.md)
   (`/Library/Google/Chrome/CloudManagementEnrollmentToken`), pinning extension ID
   `ncglmljpkcjkpdcbhnhdajcbagigoble`. Do **not** install conflicting local `ExtensionSettings`
   plists.
2. Install the host binary and Native Messaging manifest without restarting Chrome:

```sh
tar -xzf oxi-browser-use-v0.1.0-aarch64-apple-darwin.tar.gz

./deploy/scripts/install-host.sh \
  --platform macos \
  --scope user \
  --channel chrome-beta \
  --binary ./oxi-browser-use-v0.1.0-aarch64-apple-darwin/oxi-browser-use \
  --install-bin "$HOME/.local/bin/oxi-browser-use"
```

### Per-User Host Configuration (`config.toml`)

Create a private **`0600`** configuration file inside the `0700` config directory (looser
permissions or symlinks are rejected fail-closed):
- Linux: `~/.config/oxi-browser-use/config.toml`
- macOS: `~/Library/Application Support/oxi-browser-use/config/config.toml`

> **Fleet Requirement:** Every spoke machine's `config.toml` **must** set
> `device = "<device_id>"` to match its exact `device_id` entry in `fleet.toml`. If the values
> disagree, the spoke daemon refuses forwarded fleet sessions fail-closed with `unknown_device`.

```toml
# Must match this host's `device_id` in fleet.toml when enrolled in a fleet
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

Enforce private permissions and verify installation health without mutating any browser profile:

```sh
chmod 0700 ~/.config/oxi-browser-use
chmod 0600 ~/.config/oxi-browser-use/config.toml

oxi-browser-use doctor
oxi-browser-use status
```

## 3. Multi-Device SSH Fleet Setup (`fleet.toml`)

In multi-device deployments, browser execution always stays beside the target browser on its host.
`oxi-browser-use router` (and CLI commands invoked with `--fleet <path>`) load a declarative
`fleet.toml` configuration and route framed JSON-line RPCs over authenticated `AF_UNIX` or OpenSSH
stdio transports (`BatchMode=yes`, strict single-quoting, zero public TCP listeners).

Default `fleet.toml` location (overridable via `--fleet <path>`):
- Linux: `~/.config/oxi-browser-use/fleet.toml`
- macOS: `~/Library/Application Support/oxi-browser-use/config/fleet.toml`

> **Mandatory File Permissions (`0600`):** `fleet.toml` contains `[caller_policy]` and scoped CI
> grant digests, so `oxi-browser-use` strictly requires mode **`0600`** on a regular file (never a
> symlink) and fails closed if group or world permission bits are set.
>
> **Mandatory Spoke `device` Alignment:** Every device listed under `[[fleet.devices]]` must set
> `device = "<device_id>"` in its own `0600` `config.toml` to the exact same identifier.

### Declarative `fleet.toml` (`RouterConfig`) Example

For `ssh_stdio`, omitting `timeout_ms` or setting it to `20000` selects the default.
Ordinary requests keep the 20-second deadline. Close and revoke have 60 seconds
for the SSH exchange, including the remote daemon's 45-second cleanup budget.
The default client allows 65 seconds for the router reply. Other per-device
values override the SSH timeout even for cleanup. A timeout leaves the outcome
unconfirmed. Check session status before taking further action.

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
# Optional task-scoped existing owner-tab grants (disabled by default):
# allow_task_scoped_owner_tabs = false
# owner_tab_allowed_hosts = ["hub"]

[[caller_policy.scoped_ci_grants]]
caller_device = "ci-runner-1"
task_id = "release-smoke-001"
# SHA-256 hex digest of the scoped task secret (never store raw secrets in config)
token_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
allowed_target_devices = ["workstation-linux"]
allowed_agents = ["smoke-agent"]
# Optional expiry, key name for zero-downtime token rotation, and owner-tab grant (default false):
# expires_at_unix_ms = 1798761600000
# key_id = "primary-2026"
# allow_task_scoped_owner_tabs = false
```

Lock down permissions before starting the router or running `--fleet` commands:

```sh
chmod 0600 ~/.config/oxi-browser-use/fleet.toml
```

### Optional Task-Scoped Owner-Tab Grants (`[caller_policy]`)

Task-scoped borrowing of existing owner tabs (`session attach-owner-tab`) is **disabled by default**
and requires both an explicit router grant in `fleet.toml` and an explicit extension policy opt-in
(`allowTaskScopedOwnerTabs: true` in managed or owner extension policy; see
[Enterprise Policies & Non-Disruptive Updates](enterprise-policies.md)):

| Field | Type | Default | Effect |
|---|---|---|---|
| `caller_policy.allow_task_scoped_owner_tabs` | `bool` | `false` | When `true`, grants all hosts listed in `caller_policy.owned_hosts` permission to borrow existing owner tabs (`scoped_ci_task = false` only; never applies to scoped CI tasks). |
| `caller_policy.owner_tab_allowed_hosts` | `string[]` | `[]` | Grants task-scoped owner-tab access only to the named interactive hosts (each host must also be listed in `caller_policy.owned_hosts` and not in `deny_hosts`). Prefer this narrower allowlist over `allow_task_scoped_owner_tabs = true`. |
| `caller_policy.scoped_ci_grants[].allow_task_scoped_owner_tabs` | `bool` | `false` | Per-grant opt-in (`ScopedCiGrant::allow_task_scoped_owner_tabs`) required for a scoped CI/burst task (`scoped_ci_task = true`) to borrow an existing owner tab. |

Unlisted callers or ungranted tasks fail closed with `Refusal::UnauthorizedCaller`
(`owner_tab_access_not_granted` or `ci_task_owner_tab_access_not_granted`). Authorized callers can
always run `session detach-owner-tab` and `session audit` even if owner-tab borrowing is later
disabled.

### SSH Transport Hardening Checklist

- Over `ssh_stdio`, the router invokes `<remote_cli> --local` (plus optional `--socket <path>`)
  with `-T -o BatchMode=yes -o ConnectTimeout=<N>` and strict single-quoting. On the spoke host,
  `oxi-browser-use --local` reads one public-contract JSON request line from stdin, relays it to the
  local daemon socket, and prints one reply line on stdout (host-local administrative requests are
  never exposed over `--local`).
- Configure OpenSSH host aliases in `~/.ssh/config` with key-based authentication (`BatchMode=yes`,
  no interactive password prompts) and `IdentitiesOnly yes`.
- Use `intermittent = true` on laptops and workstations that sleep so unreachable SSH states report
  clean `device_sleeping` diagnostics rather than hanging or paging as hard outages.
- For pre-established persistent tunnels, use `kind = "forwarded_unix"` pointing at a private
  `0700`/`0600` forwarded Unix socket (`ssh -L /run/private/spoke.sock:/remote/daemon.sock`).
- Keep `caller_policy.owned_hosts` minimal and issue bounded, time-limited `scoped_ci_grants`
  (rotatable via `key_id` and revocable via `HubRouter::revoke_ci_task`) for burst or CI tasks.

## 4. CLI Command Reference

All commands accept `--json` for machine-readable output. Routing flags that a subcommand would
ignore are rejected fail-closed.

### Global Routing Flags

| Flag | Scope | Behavior |
|---|---|---|
| `--local` | Contract commands, `mcp`, or standalone | Targets the local daemon. Without a subcommand (`oxi-browser-use --local`), serves one public-contract JSON request line on stdio for `SshStdioTransport`. Cannot be combined with `--fleet` or `router`. |
| `--fleet <path>` | `router`, `mcp`, `status`, `targets list`, `session new`, `session close`, `session attach-owner-tab`, `session detach-owner-tab`, `session audit`, `revoke` | Loads a `0600` `fleet.toml` file directly. Cannot be combined with `--local` or `--socket`, and is refused on local-only commands (`session list`, `session ownership`, `session reclaim`, `session new --cdp`, `session attach-owner-tab --cdp`). |
| `--socket <path>` | `router`, `mcp`, `status`, `targets list`, `session *`, `revoke`, `--local` | Connects to a specific daemon or router Unix socket (or sets the bind path for `router`, defaulting to `router.sock` in the private runtime directory). |
| `--device <id>` | `status`, `targets list`, `session new`, `session close`, `session attach-owner-tab`, `session detach-owner-tab`, `session audit`, `revoke` | Scopes the operation to a single device. When paired with `--fleet`, only `<id>` is contacted — no other fleet device is dialed. |

### Command Summary

| Command | Purpose | Fleet / Local Scope |
|---|---|---|
| `oxi-browser-use daemon` | Run the per-user local daemon in the foreground (`daemon.sock`, `0700`/`0600`). | Local host |
| `oxi-browser-use router [--fleet <path>] [--socket <path>]` | Serve a fleet on a private `0600` Unix socket (`router.sock` by default; reads `fleet.toml` unless `--fleet` is given). Refuses to take over a live socket and removes it cleanly on `SIGTERM`/`SIGINT`. | Hub host |
| `oxi-browser-use mcp [--fleet <path> \| --socket <path> \| --local]` | Serve opt-in JSON-RPC 2.0 Model Context Protocol over stdin/stdout with zero TCP ports. | Local or fleet |
| `oxi-browser-use --local [--socket <path>]` | Answer one public-contract JSON request line on stdio (invoked by remote `ssh_stdio` routers). | Spoke host |
| `oxi-browser-use status [--device <id>]` | Show daemon health and connected/offline browser profiles. | Local or `--fleet` |
| `oxi-browser-use targets list [--device <id>]` | List known `(device, browser, profile)` targets and states. | Local or `--fleet` |
| `oxi-browser-use session new --browser <ch> --profile <prof> [--device <id>] [--label <text>] [--agent-id <id>] [--task-id <id>] [--cdp]` | Open an isolated session and return `session_id` + `recovery_digest`. `--cdp` checks for a local daemon before opening. If endpoint lookup fails after opening, the CLI requests verified cleanup of that session. | Local daemon with `--cdp`. Router or `--fleet` without it. |
| `oxi-browser-use session list` | List active sessions on the local daemon. | Local only |
| `oxi-browser-use session ownership <session_id>` | Print owned tab details for a local session. | Local only |
| `oxi-browser-use session close <session_id> --digest <recovery_digest> --browser <ch> --profile <prof> [--device <id>] [--keep-tabs]` | Close an agent session and verify `surviving_tabs == 0` (`--keep-tabs` releases tabs to the owner without closing them). | Local or `--fleet` |
| `oxi-browser-use session reclaim <session_id> --digest <recovery_digest> --browser <ch> --profile <prof> [--device <id>]` | Reclaim and clean up verified tabs left behind by a crashed local daemon. | Local only |
| `oxi-browser-use session attach-owner-tab --browser <ch> --profile <prof> --origin <origin> --purpose <text> [--url-prefix <prefix>] [--tab-id <id>] [--ttl <secs>] [--agent-id <id>] [--task-id <id>] [--device <id>] [--cdp]` | Borrow a single existing owner tab matching `--origin` (optional `--url-prefix`/`--tab-id`, `--purpose` <= 120 chars, `--ttl` default `300`, max `900` s; detach-only, never closed). `--cdp` prints the private `AF_UNIX` CDP endpoint (local-only). | Local or `--fleet` (without `--cdp`) |
| `oxi-browser-use session detach-owner-tab <lease_id> --digest <recovery_digest> --browser <ch> --profile <prof> [--device <id>] [--agent-id <id>] [--task-id <id>] [--reason <text>]` (alias `detach`) | Detach `chrome.debugger` from a borrowed owner tab without closing the tab (`--reason` defaults to `normal`). | Local or `--fleet` |
| `oxi-browser-use session audit --browser <ch> --profile <prof> [--device <id>] [--agent-id <id>] [--task-id <id>] [--limit <n>]` | Print bounded metadata-only owner-tab access audit entries for the target profile. | Local or `--fleet` |
| `oxi-browser-use revoke --browser <ch> --profile <prof> [--device <id>] [--reason <text>]` | Immediately close every active agent session on the target profile. | Local or `--fleet` |
| `oxi-browser-use install --browser <ch> --extension-id <id> [--replace]` | Admit extension ID(s) in `admission.json` (`0600`) and write per-user Native Messaging manifest(s). | Local host |
| `oxi-browser-use update [--binary <path> \| --rollback] [--drain-timeout <secs>]` | Atomically install or roll back the host binary and drain-restart the daemon. | Local host |
| `oxi-browser-use doctor` | Run read-only offline and live host diagnostics without mutating browser profiles. | Local host |
| `oxi-browser-use version` | Print JSON version and protocol metadata (works without `HOME`). | Local host |

### Common CLI Workflows

```sh
# 1. Start the local daemon (or let Chrome Native Messaging auto-spawn it)
oxi-browser-use daemon

# 2. Serve a fleet router over a private 0600 Unix socket
oxi-browser-use router --fleet ~/.config/oxi-browser-use/fleet.toml

# 3. Query fleet inventory directly or scoped to one device (without touching other devices)
oxi-browser-use --fleet ~/.config/oxi-browser-use/fleet.toml targets list --json
oxi-browser-use --fleet ~/.config/oxi-browser-use/fleet.toml status --device workstation-linux

# 4. Run optional stdio MCP backed by the local daemon or by a fleet file
oxi-browser-use mcp --local
oxi-browser-use mcp --fleet ~/.config/oxi-browser-use/fleet.toml

# 5. Open, inspect, and cleanly close a local session (with optional --cdp endpoint)
oxi-browser-use session new --browser chrome-beta --profile Default --label triage --cdp
oxi-browser-use session list
oxi-browser-use session ownership "<session_id>"
oxi-browser-use session close "<session_id>" \
  --digest "<recovery_digest>" \
  --browser chrome-beta \
  --profile Default

# 6. Open and close a remote session on a spoke machine via fleet.toml
oxi-browser-use --fleet ~/.config/oxi-browser-use/fleet.toml \
  session new --device workstation-linux --browser chrome-beta --profile Default --label smoke
oxi-browser-use --fleet ~/.config/oxi-browser-use/fleet.toml \
  session close "<session_id>" \
  --digest "<recovery_digest>" \
  --device workstation-linux --browser chrome-beta --profile Default

# 7. Check diagnostics, version metadata, or revoke all sessions on a target
oxi-browser-use version
oxi-browser-use doctor
oxi-browser-use --fleet ~/.config/oxi-browser-use/fleet.toml \
  revoke --device workstation-linux --browser chrome-beta --profile Default --reason "maintenance"
```

## 5. Device & Profile Inventory Discovery

Browser profiles self-register with the local per-user daemon as soon as the extension connects over
Chrome Native Messaging. The daemon derives a stable opaque profile key per extension installation
(`install_id`) and tracks `(device, browser, profile)`.

Query live and offline targets:

```sh
# Human-readable target inventory (local or fleet)
oxi-browser-use targets list
oxi-browser-use --fleet ~/.config/oxi-browser-use/fleet.toml targets list --device workstation-linux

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

## 6. Staged Ring Rollout (`canary` -> `fleet`)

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

## 7. One-Command Rollback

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
