# Browser & Platform Compatibility Matrix

`oxi-browser-use` targets Chromium-family browsers that provide Manifest V3 `chrome.debugger`
(CDP 1.3), `chrome.tabGroups`, `chrome.storage.managed`, `chrome.storage.session`, and stdio Native
Messaging. Every support tier below reflects verified architecture and official vendor channels —
never private browser APIs, profile-directory hacks, or security-control bypasses.

## Release Binaries & Official Extension Identity

Official binaries and signed CRX3 packages are published exclusively via **GitHub Releases** (no
external Chrome Web Store or third-party package registry publishing until verified fleet rollout):

- **Permanent deterministic Chrome CRX3 Extension ID:** `ncglmljpkcjkpdcbhnhdajcbagigoble`
- **Public X.509 `SubjectPublicKeyInfo` (SPKI) DER SHA-256:**
  `d26bcb9fa29af3217d7309210686e1b476a2a82bd4e151910773018e9a465a0a`

| Target Triple | Platform | Verification |
|---|---|---|
| `x86_64-unknown-linux-gnu` | Linux x86_64 (`ubuntu-24.04`) | Zero OpenSSL dynamic linkage (`readelf -d`), SHA-256 + SLSA provenance |
| `aarch64-unknown-linux-gnu` | Linux arm64 (`ubuntu-24.04-arm`) | Zero OpenSSL dynamic linkage (`readelf -d`), SHA-256 + SLSA provenance |
| `aarch64-apple-darwin` | macOS Apple Silicon (`macos-15`) | Zero OpenSSL dynamic linkage (`otool -L`), SHA-256 + SLSA provenance |

## Support Tiers

### Tier 1 — Primary Managed Target

| Browser | Channel Key (`BrowserChannel`) | Platforms | Min Version | Official Install & Update Channel |
|---|---|---|---|---|
| **Google Chrome Beta** | `chrome-beta` | Linux (`x86_64`, `aarch64`), macOS (`aarch64`) | Chrome `125` | Linux: official Google APT repo (`google-chrome-beta`) + `/etc/opt/chrome/policies/managed/`<br>macOS: official GoogleUpdater + Chrome Enterprise Core (`/Library/Google/Chrome/CloudManagementEnrollmentToken`) |

Why **Google Chrome Beta** is Tier 1:
- Full MV3 support for `chrome.debugger`, `chrome.tabGroups`, `chrome.storage.session`,
  `chrome.storage.managed`, `chrome.alarms`, `chrome.notifications`, and stdio Native Messaging.
- Early visibility into upcoming Chromium MV3/CDP behavior changes (for example, `chrome.storage`
  and `chrome.debugger.detach` shutdown timeouts bounded in `packages/extension/src/restore.ts`)
  before they reach Chrome Stable fleets.
- Supports official managed extension deployment via Linux managed JSON policies and macOS Chrome
  Enterprise Core without requiring Apple MDM or forced browser restarts.

### Tier 2 — Supported Chromium-Family Browsers

| Browser | Channel Key (`BrowserChannel`) | Linux User Native Messaging Path | macOS User Native Messaging Path | Linux Managed Policy Dir |
|---|---|---|---|---|
| **Google Chrome Stable** | `chrome` | `~/.config/google-chrome/NativeMessagingHosts/` | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` | `/etc/opt/chrome/policies/managed/` |
| **Google Chrome Dev** | `chrome-dev` | `~/.config/google-chrome-unstable/NativeMessagingHosts/` | `~/Library/Application Support/Google/Chrome Dev/NativeMessagingHosts/` | `/etc/opt/chrome/policies/managed/` |
| **Google Chrome Canary** | `chrome-canary` | `~/.config/google-chrome-canary/NativeMessagingHosts/` | `~/Library/Application Support/Google/Chrome Canary/NativeMessagingHosts/` | `/etc/opt/chrome/policies/managed/` |
| **Chrome for Testing** | `chrome-for-testing` | `~/.config/google-chrome-for-testing/NativeMessagingHosts/` | `~/Library/Application Support/Google/Chrome for Testing/NativeMessagingHosts/` | `/etc/opt/chrome/policies/managed/` |
| **Chromium** | `chromium` | `~/.config/chromium/NativeMessagingHosts/` | `~/Library/Application Support/Chromium/NativeMessagingHosts/` | `/etc/chromium/policies/managed/` |
| **Brave Browser** | `brave` | `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/` | `~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/` | `/etc/brave/policies/managed/` |
| **Microsoft Edge** | `edge` | `~/.config/microsoft-edge/NativeMessagingHosts/` | `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/` | `/etc/opt/edge/policies/managed/` |

Operational notes for Tier 2 channels:
- **Chrome for Testing (`chrome-for-testing`)** is used for isolated synthetic E2E testing with
  ephemeral temporary profiles and `chromiumSandbox: true` enforced.
- **Channel identification:** Browser extensions can inspect only the browser brand
  (`Google Chrome`, `Chromium`, `Brave`, `Microsoft Edge`) via `navigator.userAgentData.brands`.
  The local `oxi-browser-use` native bridge resolves `chrome-beta`, `chrome`, `chrome-dev`,
  `chrome-canary`, and `chrome-for-testing` automatically by inspecting the parent browser process
  (through wrapper shells where needed) with profile-directory fallback, while preserving explicit
  brand reports such as `edge` and `brave`.
- **Profile disambiguation:** If multiple installations share the same profile key (for example,
  two Chrome Beta profiles both presenting the same profile key), the daemon qualifies targets as
  `profile#install_id` so commands never attach to the wrong profile.
- **Incognito mode:** Disabled by manifest (`"incognito": "not_allowed"`). Agents cannot operate
  in incognito windows.

### Unsupported Browsers (Architectural Boundaries, Zero Hacks)

| Browser | Status | Architectural Reason |
|---|---|---|
| **Apple Safari** | **Unsupported** | Safari does not implement Chromium's `chrome.debugger` CDP MV3 extension API, does not expose Chromium `chrome.tabGroups` creation-time isolation semantics, and uses WebKit Web Inspector rather than Chrome DevTools Protocol. Safari Web Extensions also require Xcode-signed macOS host app bundles (`NSExtension`) rather than Chromium stdio Native Messaging manifests. `oxi-browser-use` does **not** use Accessibility UI scripting, AppleScript injection, private WebKit SPIs, or SIP/security bypasses to fake Safari support. |
| **Mozilla Firefox** | **Unsupported** | Firefox does not implement Chromium's `chrome.debugger` MV3 extension API for tab-scoped CDP attachment, has deprecated legacy CDP in favor of WebDriver BiDi, and does not provide equivalent Chromium `chrome.tabGroups` / Saved Tab Group semantics inside a WebExtension. `oxi-browser-use` does **not** launch Firefox with global remote-debugging TCP ports (`--remote-debugging-port`) or mutate user `prefs.js` to weaken browser isolation. |

## Feature & Protocol Requirements

| Capability | Requirement | Enforcement Point |
|---|---|---|
| Tab-scoped CDP relay | MV3 `chrome.debugger` v1.3, flat child sessions only | `packages/extension/src/restore.ts`, `crates/oxi-browser-use/src/cdp_relay.rs` |
| Isolated tab ownership & owner-tab guardrails | `chrome.tabGroups` + `chrome.storage.session` proof (`isolated_group` default; detach-only `owner_borrowed` for explicitly authorized/shared user tabs) | `packages/extension/src/groups.ts` |
| Policy schema delivery | `chrome.storage.managed` + `managed_schema.json` | `packages/extension/src/policy.ts` |
| Native transport | Stdio length-prefixed Native Messaging (500 KiB outbound chunking / 32 MiB inbound drain) | `crates/oxi-browser-use/src/native_bridge.rs` |
| Explicit human handoff | Isolated-world closed Shadow DOM card (CSP & Trusted Types safe) + OS notifications | `packages/extension/src/handoff.ts` |

## Roadmap

### Phase 3 — Android ADB Adapter

Planned support for controlling Chromium on Android devices attached via authenticated ADB
debugging without rooting or bypassing OS/browser security controls:
- Implement a dedicated `RemoteTransport` / device adapter over ADB Unix/local forwarding that
  exposes Android targets through the exact same `OxiBrowserUse` contract, `TaskIdentity`
  authorization, and `DeviceSleeping` offline diagnostics when the handset is locked or unplugged.
- Require explicit USB debugging consent on the device; never attempt lockscreen bypass, device
  rooting, or credential extraction.

### Opt-In Redacted Session Recording

Planned opt-in local diagnostic recording strictly gated behind `telemetry_mode = "full"`:
- Bounded local `0700`/`0600` redacted action timelines and scrubbed visual/DOM checkpoints
  governed by `RetentionPolicy` (`max_age_hours`, `max_bytes`).
- Fail-closed suppression (`{"private": true}`) on owner-protected or policy-protected domains.
- Zero automatic upload or external export of recorded frames, DOM trees, URLs, or credentials.
