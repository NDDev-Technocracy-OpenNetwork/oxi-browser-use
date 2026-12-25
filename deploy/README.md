# Deployment Templates & Non-Disruptive Scripts

This directory contains official enterprise policy templates, Native Messaging host manifest
templates, and non-disruptive installation/rollback scripts for `oxi-browser-use`.

## Official Release Extension Identity

All official `oxi-browser-use` releases are published exclusively to **GitHub Releases** (signed
CRX3 + Omaha v2 `update.xml` + SLSA build provenance) with zero external Chrome Web Store or
third-party registry publishing until verified fleet rollout completes:

- **Permanent deterministic Chrome CRX3 Extension ID:** `ncglmljpkcjkpdcbhnhdajcbagigoble`
- **Public X.509 `SubjectPublicKeyInfo` (SPKI) DER SHA-256:**
  `d26bcb9fa29af3217d7309210686e1b476a2a82bd4e151910773018e9a465a0a`

`scripts/install-host.sh` defaults to `ncglmljpkcjkpdcbhnhdajcbagigoble` and still accepts
`--extension-id <32-char-a-p>` overrides for local unpacked development builds.

## Layout

- `policies/linux/oxi-browser-use.json.example` — Linux Chromium/Chrome managed policy template
  configuring `ExtensionSettings` (`force_installed` + HTTPS GitHub Releases `update.xml`) and
  `3rdparty.extensions.ncglmljpkcjkpdcbhnhdajcbagigoble` matching
  `packages/extension/managed_schema.json`.
- `policies/macos/chrome-enterprise-core.md` — Official macOS Chrome Enterprise Core
  (`/Library/Google/Chrome/CloudManagementEnrollmentToken`) enrollment guide (works across Chrome
  Beta without Apple MDM and avoids local plist `ExtensionSettings` conflicts).
- `native-messaging/ai.nddev.oxi.browser_use.json.example` — Native Messaging host manifest
  template for Linux and macOS user/system directories pinned to
  `chrome-extension://ncglmljpkcjkpdcbhnhdajcbagigoble/`.
- `scripts/install-host.sh` — Non-disruptive atomic installer for the host binary, Native Messaging
  manifest(s), per-user `admission.json`, and Linux managed policy JSON (`--dry-run`, `--root`,
  `--channel`, optional `--extension-id` override, and repeatable `--retire-extension-id
  <32-char-a-p>`). Preserves all unrelated manifests and policies and never force-restarts Chrome.
- `scripts/rollback-host.sh` — One-command rollback restoring the previous host binary (`.previous`)
  and reverting only `oxi-browser-use`-owned manifests, `admission.json`, and Linux policy files
  (`--dry-run`, `--root`, `--rollback-policy`).
- `scripts/verify-deploy-fixtures.sh` — Self-contained temp-directory validation suite checking
  JSON schema conformance against `packages/extension/managed_schema.json`, default official
  extension ID install and `--extension-id` override/rollback, `--retire-extension-id` policy
  emission and fail-closed validation, preservation of unrelated native hosts and policies, and
  `0755`/`0644` permissions.

## Retiring Superseded Extension IDs

Pass repeatable `--retire-extension-id <32-char-a-p>` flags to `scripts/install-host.sh
--install-policy` to retire superseded Chromium extension IDs non-disruptively via Linux
`ExtensionSettings` (`"installation_mode": "removed"`) without touching browser profile databases
or restarting Chrome. Each ID is validated (`[a-p]{32}`), deduplicated in order, and rejected
fail-closed if it matches the active `--extension-id`. When omitted, no `"removed"` entries are
emitted.

## Native Messaging Manifest Paths

| Browser Channel | Linux (User) | Linux (System) | macOS (User) | macOS (System) |
|---|---|---|---|---|
| `chrome-beta` | `~/.config/google-chrome-beta/NativeMessagingHosts/` | `/etc/opt/chrome/native-messaging-hosts/` | `~/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/` | `/Library/Google/Chrome/NativeMessagingHosts/` |
| `chrome` | `~/.config/google-chrome/NativeMessagingHosts/` | `/etc/opt/chrome/native-messaging-hosts/` | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` | `/Library/Google/Chrome/NativeMessagingHosts/` |
| `chromium` | `~/.config/chromium/NativeMessagingHosts/` | `/etc/chromium/native-messaging-hosts/` | `~/Library/Application Support/Chromium/NativeMessagingHosts/` | `/Library/Application Support/Chromium/NativeMessagingHosts/` |
| `brave` | `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/` | `/etc/brave/native-messaging-hosts/` | `~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/` | `/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/` |
| `edge` | `~/.config/microsoft-edge/NativeMessagingHosts/` | `/etc/opt/edge/native-messaging-hosts/` | `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/` | `/Library/Application Support/Microsoft Edge/NativeMessagingHosts/` |

Manifest filename in every directory: `ai.nddev.oxi.browser_use.json`.

## Verification

```sh
bash -n deploy/scripts/*.sh
./deploy/scripts/verify-deploy-fixtures.sh
```
