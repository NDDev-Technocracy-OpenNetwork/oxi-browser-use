# Deployment Templates & Non-Disruptive Scripts

This directory contains official enterprise policy templates, Native Messaging host manifest
templates, and non-disruptive installation/rollback scripts for `oxi-browser-use`.

## Layout

- `policies/linux/oxi-browser-use.json.example` — Linux Chromium/Chrome managed policy template
  configuring `ExtensionSettings` (`force_installed` + HTTPS GitHub Releases `update.xml`) and
  `3rdparty.extensions.<EXTENSION_ID>.policy` matching `packages/extension/managed_schema.json`.
- `policies/macos/chrome-enterprise-core.md` — Official macOS Chrome Enterprise Core
  (`/Library/Google/Chrome/CloudManagementEnrollmentToken`) enrollment guide (works across Chrome
  Beta without Apple MDM and avoids local plist `ExtensionSettings` conflicts).
- `native-messaging/ai.nddev.oxi.browser_use.json.example` — Native Messaging host manifest
  template for Linux and macOS user/system directories.
- `scripts/install-host.sh` — Non-disruptive atomic installer for the host binary, Native Messaging
  manifest(s), and Linux managed policy JSON (`--dry-run`, `--root`, `--channel`). Preserves all
  unrelated manifests and policies and never force-restarts Chrome.
- `scripts/rollback-host.sh` — One-command rollback restoring the previous host binary (`.previous`)
  and reverting only `oxi-browser-use`-owned manifests and policy files (`--dry-run`, `--root`).
- `scripts/verify-deploy-fixtures.sh` — Self-contained temp-directory validation suite checking
  JSON schema conformance against `packages/extension/managed_schema.json`, preservation of
  unrelated native hosts and policies, and `0755`/`0644` permissions.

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
