# macOS Managed Deployment via Chrome Enterprise Core

On macOS, **Chrome Enterprise Core** (formerly Chrome Browser Cloud Management) is the official,
non-disruptive deployment channel for managing the `oxi-browser-use` extension across Google Chrome
Beta and Google Chrome Stable **without requiring Apple MDM enrollment**.

## Why Chrome Enterprise Core (and Why Not Local Plist `ExtensionSettings`)

1. **No Apple MDM requirement:** Placing a cloud enrollment token file at
   `/Library/Google/Chrome/CloudManagementEnrollmentToken` enrolls Chrome directly with Google Admin
   Console without DEP, configuration profiles (`.mobileconfig`), or device management servers.
2. **Works across Chrome Beta and Stable:** On macOS, Google Chrome Beta and Google Chrome Stable
   both read `/Library/Google/Chrome/CloudManagementEnrollmentToken` and receive cloud-delivered
   policies.
3. **Avoids platform-vs-cloud policy conflicts:** On macOS, local `.plist` preferences under
   `/Library/Managed Preferences/` or `/Library/Preferences/com.google.Chrome*.plist` act as
   platform-level policies. Setting `ExtensionSettings` or `ExtensionInstallForcelist` in a local
   plist overrides or conflicts with Chrome Enterprise Core cloud policies (unless
   `CloudPolicyOverridesPlatformPolicy` is explicitly managed), leading to silent policy drift,
   broken `update_url` pinning, or duplicate force-install entries. Do **not** deploy a local
   `ExtensionSettings` plist alongside Chrome Enterprise Core.
4. **Non-disruptive updates:** GoogleUpdater updates Chrome in the background and never forces
   running sessions to close unless an administrator configures forced relaunch policies. Never set
   `RelaunchNotification` to forced (`2`). Extension updates drain active sessions via
   `chrome.runtime.onUpdateAvailable` without restarting Chrome.
5. **Strict OS boundary hygiene:** Enrollment never modifies `/etc/hosts`, `/etc/resolver/*`,
   Gatekeeper, SIP, or browser sandboxing.

## Official Release Extension Identity

Official `oxi-browser-use` releases are distributed exclusively via GitHub Releases (signed CRX3 +
Omaha v2 `update.xml` + SLSA build provenance) — never via the Chrome Web Store or third-party
registries until verified fleet rollout completes:

- **Permanent deterministic Chrome CRX3 Extension ID:** `ncglmljpkcjkpdcbhnhdajcbagigoble`
- **Public X.509 `SubjectPublicKeyInfo` (SPKI) DER SHA-256:**
  `d26bcb9fa29af3217d7309210686e1b476a2a82bd4e151910773018e9a465a0a`

## Minimal Extension-Only OU Scope

Keep the Chrome Enterprise Core Organizational Unit strictly scoped to `oxi-browser-use` extension
delivery and managed storage so enrollment remains non-disruptive and easy to audit:

- [ ] **Configure ONLY `ExtensionSettings`:** force-install `ncglmljpkcjkpdcbhnhdajcbagigoble`
  (`"installation_mode": "force_installed"`) from the GitHub Releases Omaha v2 `update.xml` URL
  (`https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/latest/download/update.xml`),
  plus optional `"installation_mode": "removed"` entries for any superseded legacy extension IDs.
- [ ] **Configure ONLY the extension's managed policy JSON:** set `enabled`, `telemetryMode`,
  `enterpriseConsent`, `consentRevision`, `protectedDomains`, and optional
  `allowTaskScopedOwnerTabs` (defaulting to `false` when omitted) matching
  `packages/extension/managed_schema.json`.
- [ ] **Zero broad browser or OS policies:** leave unrelated Chrome browser, sync, bookmark,
  network, certificate, and macOS settings unconfigured in this OU.
- [ ] **Zero forced relaunch policies:** never configure `RelaunchNotification` (especially forced
  `2`) or any policy that forces Chrome to restart active user sessions.
- [ ] **Zero Apple MDM:** enroll only via `/Library/Google/Chrome/CloudManagementEnrollmentToken`
  with zero DEP, `.mobileconfig` profiles, or MDM servers.
- [ ] **Zero local Chrome plists:** do not install local `ExtensionSettings` or
  `ExtensionInstallForcelist` plists under `/Library/Managed Preferences/` or
  `/Library/Preferences/com.google.Chrome*.plist`.
- [ ] **Stage the enrollment token from a private secret store:** fetch or render the token directly
  onto each target macOS host from a private secret store (for example, an encrypted SOPS vault or
  secret manager). Never copy tokens between hosts or share them in chat, email, logs, or Git.

## Step 1: Obtain an Enrollment Token

1. In Google Admin Console, navigate to **Chrome browser -> Managed browsers** (or **Devices ->
   Chrome -> Managed browsers**).
2. Select the target Organizational Unit (for example, a `canary` OU first, then the `fleet` OU).
3. Click **Enroll** and store the UUID enrollment token directly in your private secret store. Never
   copy enrollment tokens between hosts, commit them to Git, or share them in chat, email, or logs.

## Step 2: Configure Extension Policy in Google Admin Console

Configure the Organizational Unit with **only** the two extension policies matching
`packages/extension/managed_schema.json`:

1. **Force-install extension from HTTPS GitHub Releases Omaha v2 manifest**
   (`Apps & extensions -> Users & browsers -> Add by URL` or `ExtensionSettings`):
   - **Extension ID:** `ncglmljpkcjkpdcbhnhdajcbagigoble` (verified with
     `oxi-browser-use-tools verify-crx <file>.crx --expected-id ncglmljpkcjkpdcbhnhdajcbagigoble`).
   - **Installation policy:** `Force install` (`installation_mode: "force_installed"`).
   - **Update URL:**
     `https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/latest/download/update.xml`
   - **Superseded legacy extension IDs (optional):** add `"installation_mode": "removed"` entries in
     `ExtensionSettings` for any legacy extension IDs being retired without restarting Chrome.
2. **Managed extension policy JSON**
   (`Policy for extensions` targeting `ncglmljpkcjkpdcbhnhdajcbagigoble`):

```json
{
  "enabled": {
    "Value": true
  },
  "telemetryMode": {
    "Value": "standard"
  },
  "enterpriseConsent": {
    "Value": true
  },
  "consentRevision": {
    "Value": 1
  },
  "protectedDomains": {
    "Value": [
      "bank.example",
      "idp.example"
    ]
  }
}
```

> Note: Google Admin Console wraps each managed extension setting in a `{ "Value": ... }` object
> inside the cloud policy editor, which Chrome delivers to `chrome.storage.managed` as flat keys
> matching `packages/extension/managed_schema.json`. Optional `"allowTaskScopedOwnerTabs"` defaults
> to `false` when omitted; set `"allowTaskScopedOwnerTabs": { "Value": true }` only when
> task-scoped owner-tab access is explicitly approved for that OU.

## Step 3: Enroll the macOS Host (Zero Chrome Restarts)

Stage the enrollment token from your private secret store and write it as `root` with `0755`
directory and `0644` file permissions so Chrome can read it as the invoking user:

```sh
sudo install -d -m 0755 /Library/Google/Chrome
# Render <ENROLLMENT_TOKEN> directly from a private secret store on this host
# (never copy tokens between hosts or share them in chat, email, logs, or Git)
sudo sh -c 'umask 022 && printf "%s\n" "$1" > /Library/Google/Chrome/CloudManagementEnrollmentToken' _ "<ENROLLMENT_TOKEN>"
sudo chmod 0644 /Library/Google/Chrome/CloudManagementEnrollmentToken
```

Next, register the local `oxi-browser-use` Native Messaging host without touching policies or
restarting Chrome (`install-host.sh` defaults to the official extension ID
`ncglmljpkcjkpdcbhnhdajcbagigoble`; pass `--extension-id <dev-id>` only for unpacked local
development builds):

```sh
./deploy/scripts/install-host.sh \
  --platform macos \
  --scope user \
  --channel chrome-beta \
  --binary /path/to/oxi-browser-use \
  --install-bin "$HOME/.local/bin/oxi-browser-use"
```

## Step 4: Verify Policy Convergence

1. Open `chrome://policy` in Google Chrome Beta and click **Reload policies** (no browser restart
   required).
2. Confirm:
   - `ExtensionSettings` shows source `Cloud` with `installation_mode: "force_installed"` and the
     HTTPS `update.xml` URL.
   - The `Oxi Browser Use` extension section shows `enabled`, `telemetryMode`, `enterpriseConsent`,
     `consentRevision`, and `protectedDomains` with status `OK` and zero conflicts.
   - No local platform plist (`com.google.Chrome.plist` or `com.google.Chrome.beta.plist`) defines
     conflicting `ExtensionSettings` keys.
3. Run `oxi-browser-use doctor` and `oxi-browser-use status` to confirm native host admission and
   profile registration.

### Operational Reproducibility Note

- **Verify the browser record's actual OU in Google Admin Console:** returning managed browser
  records do not automatically move into a new child OU from the enrollment token alone. Check
  **Devices -> Chrome -> Managed browsers** and confirm the host record sits in the target OU
  before debugging missing policies.
- **Keep `Policy for extensions` managed consent JSON configured:** force-installing via
  `ExtensionSettings` and `update.xml` loads the signed extension, while automatic headless
  `connectNative` activation requires `Policy for extensions` JSON (`enterpriseConsent: true`,
  `consentRevision: 1`) so the fail-closed consent gate activates without manual popup interaction.

## Unenrollment & Rollback

To unenroll a macOS host from Chrome Enterprise Core without disrupting unrelated Chrome data:

```sh
sudo rm -f /Library/Google/Chrome/CloudManagementEnrollmentToken
./deploy/scripts/rollback-host.sh \
  --platform macos \
  --scope user \
  --channel chrome-beta \
  --install-bin "$HOME/.local/bin/oxi-browser-use"
```

Optionally delete or move the browser record out of the Organizational Unit in Google Admin Console.
