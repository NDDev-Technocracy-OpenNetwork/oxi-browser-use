#!/usr/bin/env bash
# Self-contained temp-dir validation test for deploy/ templates and scripts.
#
# Validates:
# 1. Static policy JSON and Native Messaging templates strictly conform to
#    packages/extension/managed_schema.json, NativeHostManifest schema, and the
#    permanent official CRX3 extension ID (ncglmljpkcjkpdcbhnhdajcbagigoble).
# 2. install-host.sh --dry-run performs zero mutations (using the default official ID).
# 3. Default official-ID install-host.sh + rollback-host.sh preserve pre-existing
#    unrelated Native Messaging manifests (other.vendor.host.json) and enterprise
#    policies 100% intact.
# 4. Linux managed policy directory permissions are converged from 0700 -> 0755 and
#    policy/manifest file permissions are 0644 (admission.json 0700/0600).
# 5. Custom --extension-id overrides for unpacked dev builds work and roll back cleanly
#    to the prior official extension ID.
# 6. macOS isolated install + rollback work without touching local policy plists.
# 7. Invalid inputs (bad extension ID, non-HTTPS update URL, unsupported channel) fail closed.
# 8. Rollback ownership guard leaves pre-existing oxi-browser-use files untouched when
#    neither .bak nor .absent markers exist in --state-dir.
# 9. Optional --allow-task-scoped-owner-tabs <true|false> emits schema-valid
#    allowTaskScopedOwnerTabs only when explicitly passed, and Linux managed JSON
#    rejects erroneous "policy" wrapper nesting.
# 10. Repeatable --retire-extension-id <32-char-a-p> emits deduplicated
#     ExtensionSettings "removed" entries alongside the active force_installed ID,
#     leaves default output byte-for-byte unchanged when omitted, and fails closed
#     on active-ID collision or malformed IDs.
# 11. Any Linux managed-policy-only flag passed without --install-policy fails
#     closed (both Linux and macOS, including under --dry-run) with zero
#     filesystem mutations, while default installs without policy flags and
#     Linux installs with --install-policy continue to pass.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

INSTALL_SCRIPT="${SCRIPT_DIR}/install-host.sh"
ROLLBACK_SCRIPT="${SCRIPT_DIR}/rollback-host.sh"
MANAGED_SCHEMA="${REPO_ROOT}/packages/extension/managed_schema.json"
LINUX_POLICY_TEMPLATE="${REPO_ROOT}/deploy/policies/linux/oxi-browser-use.json.example"
NATIVE_HOST_TEMPLATE="${REPO_ROOT}/deploy/native-messaging/ai.nddev.oxi.browser_use.json.example"

OFFICIAL_EXT_ID="ncglmljpkcjkpdcbhnhdajcbagigoble"
DEV_EXT_ID_OVERRIDE="ponmlkjihgfedcbaponmlkjihgfedcba"
RETIRE_EXT_ID_A="abcdefghijklmnopabcdefghijklmnop"
RETIRE_EXT_ID_B="aabbccddeeffgghhiijjkkllmmnnoopp"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/oxi-deploy-verify.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

file_mode() {
  local path="$1"
  if stat -c '%a' "$path" >/dev/null 2>&1; then
    stat -c '%a' "$path"
  else
    stat -f '%Lp' "$path"
  fi
}

assert_mode() {
  local path="$1"
  local expected="$2"
  local actual
  actual="$(file_mode "$path")"
  if [[ "$actual" != "$expected" ]]; then
    fail "expected mode $expected on $path, got $actual"
  fi
}

assert_file_content() {
  local path="$1"
  local expected="$2"
  local actual
  if [[ ! -f "$path" ]]; then
    fail "expected file $path to exist"
  fi
  actual="$(cat "$path")"
  if [[ "$actual" != "$expected" ]]; then
    fail "content mismatch in $path"
  fi
}

assert_files_identical() {
  local expected="$1"
  local actual="$2"
  if [[ ! -f "$actual" ]]; then
    fail "expected file $actual to exist"
  fi
  if ! cmp -s "$expected" "$actual"; then
    fail "byte-for-byte content mismatch in $actual"
  fi
}

assert_install_fails_without_mutation() {
  local desc="$1"
  local watch_root="$2"
  local expected_err_1="$3"
  local expected_err_2="$4"
  shift 4
  local stderr_file="${WORK_DIR}/install-stderr.log"
  local err_text

  if "$INSTALL_SCRIPT" "$@" >/dev/null 2>"$stderr_file"; then
    fail "${desc}: expected non-zero exit"
  fi
  err_text="$(cat "$stderr_file")"
  if [[ "$err_text" != *"$expected_err_1"* ]]; then
    fail "${desc}: expected stderr to contain '${expected_err_1}', got: ${err_text}"
  fi
  if [[ -n "$expected_err_2" && "$err_text" != *"$expected_err_2"* ]]; then
    fail "${desc}: expected stderr to contain '${expected_err_2}', got: ${err_text}"
  fi
  if [[ -e "$watch_root" ]]; then
    fail "${desc}: expected zero filesystem mutations, but ${watch_root} was created"
  fi
}

validate_policy_json() {
  local policy_path="$1"
  local expected_id="${2:-}"
  local expected_owner_tabs="${3:-}"
  local expected_retired="${4:-}"
  python3 -c 'import json, re, sys
schema_path, policy_path, expected_id, expected_owner_tabs, expected_retired = sys.argv[1:6]
with open(schema_path, "r", encoding="utf-8") as fh:
    schema = json.load(fh)
with open(policy_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

assert isinstance(doc, dict), "policy root must be an object"
assert "RelaunchNotification" not in doc, "RelaunchNotification must not be set"
assert "ExtensionSettings" in doc and isinstance(doc["ExtensionSettings"], dict), "missing ExtensionSettings"
assert "3rdparty" in doc and isinstance(doc["3rdparty"], dict), "missing 3rdparty"
extensions = doc["3rdparty"].get("extensions")
assert isinstance(extensions, dict) and len(extensions) > 0, "missing 3rdparty.extensions"

schema_props = schema["properties"]
force_installed_ids = []
removed_ids = []
for ext_id, ext_cfg in doc["ExtensionSettings"].items():
    assert isinstance(ext_cfg, dict), f"ExtensionSettings.{ext_id} must be an object"
    assert re.fullmatch(r"[a-p]{32}", ext_id), f"invalid extension id {ext_id}"
    mode = ext_cfg.get("installation_mode")
    if mode == "removed":
        if expected_id:
            assert ext_id != expected_id, f"retired extension id {ext_id} collides with active {expected_id}"
        assert ext_id not in extensions, f"retired extension id {ext_id} must not appear in 3rdparty.extensions"
        assert set(ext_cfg.keys()) == {"installation_mode"}, f"retired entry {ext_id} has unexpected keys: {sorted(ext_cfg.keys())}"
        removed_ids.append(ext_id)
    else:
        assert mode == "force_installed", f"unexpected installation_mode {mode!r} for {ext_id}"
        if expected_id:
            assert ext_id == expected_id, f"unexpected extension id {ext_id}"
        update_url = ext_cfg.get("update_url", "")
        assert isinstance(update_url, str) and update_url.startswith("https://"), "update_url must be https://"
        assert "@" not in update_url, "update_url must not embed credentials"
        assert ext_id in extensions, f"{ext_id} missing from 3rdparty.extensions"
        force_installed_ids.append(ext_id)

assert len(force_installed_ids) > 0, "missing force_installed entry in ExtensionSettings"
if expected_id:
    assert force_installed_ids == [expected_id], f"expected active extension id {expected_id}, got {force_installed_ids}"
if expected_retired == "none":
    assert removed_ids == [], f"expected no retired extension ids, got {removed_ids}"
elif expected_retired:
    expected_retired_ids = expected_retired.split(",")
    assert removed_ids == expected_retired_ids, f"expected retired extension ids {expected_retired_ids}, got {removed_ids}"

for ext_id, pol in extensions.items():
    if expected_id:
        assert ext_id == expected_id, f"unexpected 3rdparty extension id {ext_id}"
    assert isinstance(pol, dict), "3rdparty.extensions.<id> must be an object"
    assert "policy" not in pol, "3rdparty.extensions.<id> must not wrap keys in a policy object"
    assert len(pol) > 0, "3rdparty.extensions.<id> must not be empty"
    unknown = set(pol.keys()) - set(schema_props.keys())
    assert not unknown, f"unknown policy keys not in managed_schema.json: {sorted(unknown)}"
    if expected_owner_tabs == "absent":
        assert "allowTaskScopedOwnerTabs" not in pol, "allowTaskScopedOwnerTabs must be omitted by default"
    elif expected_owner_tabs == "true":
        assert pol.get("allowTaskScopedOwnerTabs") is True, "expected allowTaskScopedOwnerTabs=true"
    elif expected_owner_tabs == "false":
        assert pol.get("allowTaskScopedOwnerTabs") is False, "expected allowTaskScopedOwnerTabs=false"
    for key, val in pol.items():
        spec = schema_props[key]
        t = spec["type"]
        if t == "boolean":
            assert isinstance(val, bool), f"{key} must be boolean"
        elif t == "string":
            assert isinstance(val, str), f"{key} must be string"
            if "enum" in spec:
                allowed = spec["enum"]
                assert val in allowed, f"{key}={val!r} not in {allowed}"
        elif t == "integer":
            assert isinstance(val, int) and not isinstance(val, bool), f"{key} must be integer"
            if "minimum" in spec:
                minimum = spec["minimum"]
                assert val >= minimum, f"{key}={val} below minimum {minimum}"
        elif t == "array":
            assert isinstance(val, list), f"{key} must be array"
            item_type = spec["items"]["type"]
            if item_type == "string":
                assert all(isinstance(x, str) and len(x) > 0 for x in val), f"{key} items must be non-empty strings"
' "$MANAGED_SCHEMA" "$policy_path" "$expected_id" "$expected_owner_tabs" "$expected_retired"
}

validate_native_manifest_json() {
  local manifest_path="$1"
  local expected_id="${2:-}"
  python3 -c 'import json, sys
manifest_path, expected_id = sys.argv[1], sys.argv[2]
with open(manifest_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)
assert doc.get("name") == "ai.nddev.oxi.browser_use", "unexpected native host name"
assert doc.get("type") == "stdio", "type must be stdio"
assert isinstance(doc.get("description"), str) and doc["description"], "missing description"
assert isinstance(doc.get("path"), str) and doc["path"].startswith("/"), "path must be absolute"
origins = doc.get("allowed_origins")
assert isinstance(origins, list) and len(origins) > 0, "allowed_origins must be non-empty list"
for origin in origins:
    assert isinstance(origin, str) and origin.startswith("chrome-extension://") and origin.endswith("/"), f"invalid origin {origin}"
if expected_id:
    assert origins == [f"chrome-extension://{expected_id}/"], f"unexpected allowed_origins {origins}"
' "$manifest_path" "$expected_id"
}

validate_admission_json() {
  local admission_path="$1"
  local expected_id="$2"
  python3 -c 'import json, re, sys
admission_path, expected_id = sys.argv[1], sys.argv[2]
with open(admission_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)
version = doc.get("version")
assert version == 1, f"unexpected admission version {version}"
ext_ids = doc.get("extension_ids")
assert isinstance(ext_ids, list) and ext_ids == [expected_id], f"unexpected extension_ids {ext_ids}"
assert re.fullmatch(r"[a-p]{32}", expected_id), f"invalid extension id {expected_id}"
' "$admission_path" "$expected_id"
}

printf '1. Validating static templates against managed_schema.json and official extension ID...\n'
validate_policy_json "$LINUX_POLICY_TEMPLATE" "$OFFICIAL_EXT_ID" "absent" "none"
validate_native_manifest_json "$NATIVE_HOST_TEMPLATE" "$OFFICIAL_EXT_ID"

printf '2. Testing Linux --dry-run non-mutation and restrictive 0700 policy dir fixture...\n'
LINUX_ROOT="${WORK_DIR}/linux-root"
LINUX_HOME="${LINUX_ROOT}/home/tester"
mkdir -p \
  "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts" \
  "${LINUX_HOME}/.config/chromium/NativeMessagingHosts" \
  "${LINUX_HOME}/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts" \
  "${LINUX_HOME}/.config/microsoft-edge/NativeMessagingHosts" \
  "${LINUX_ROOT}/etc/opt/chrome/policies/managed" \
  "${LINUX_ROOT}/etc/chromium/policies/managed" \
  "${LINUX_ROOT}/usr/local/bin"

OTHER_HOST_CONTENT='{"name":"other.vendor.host","description":"pre-existing","path":"/usr/bin/other","type":"stdio","allowed_origins":["chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"]}'
OTHER_POLICY_CONTENT='{"BookmarkBarEnabled":true}'

printf '%s\n' "$OTHER_HOST_CONTENT" > "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/other.vendor.host.json"
printf '%s\n' "$OTHER_HOST_CONTENT" > "${LINUX_HOME}/.config/chromium/NativeMessagingHosts/other.vendor.host.json"
printf '%s\n' "$OTHER_POLICY_CONTENT" > "${LINUX_ROOT}/etc/opt/chrome/policies/managed/corp-baseline.json"
printf '%s\n' "$OTHER_POLICY_CONTENT" > "${LINUX_ROOT}/etc/chromium/policies/managed/corp-baseline.json"

# Simulate restrictive 0700 Linux policy dir failure mode
chmod 0700 "${LINUX_ROOT}/etc/opt/chrome/policies/managed"
chmod 0700 "${LINUX_ROOT}/etc/opt/chrome/policies"

MOCK_V1="${WORK_DIR}/oxi-v1"
MOCK_V2="${WORK_DIR}/oxi-v2"
printf '#!/bin/sh\necho v1\n' > "$MOCK_V1"
printf '#!/bin/sh\necho v2\n' > "$MOCK_V2"
chmod 0755 "$MOCK_V1" "$MOCK_V2"
cp "$MOCK_V1" "${LINUX_ROOT}/usr/local/bin/oxi-browser-use"
chmod 0755 "${LINUX_ROOT}/usr/local/bin/oxi-browser-use"

"$INSTALL_SCRIPT" \
  --dry-run \
  --root "$LINUX_ROOT" \
  --home "$LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --channel chromium \
  --channel brave \
  --channel edge \
  --binary "$MOCK_V2" \
  --install-bin /usr/local/bin/oxi-browser-use \
  --install-policy \
  --protected-domain bank.example \
  --protected-domain idp.example >/dev/null

[[ ! -e "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" ]] || fail "dry-run created native manifest"
[[ ! -e "${LINUX_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json" ]] || fail "dry-run created policy file"
[[ ! -e "${LINUX_ROOT}/usr/local/bin/oxi-browser-use.previous" ]] || fail "dry-run modified binary"
assert_mode "${LINUX_ROOT}/etc/opt/chrome/policies/managed" "700"
assert_file_content "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"
assert_file_content "${LINUX_ROOT}/etc/opt/chrome/policies/managed/corp-baseline.json" "$OTHER_POLICY_CONTENT"

printf '3. Testing Linux default official-ID install (0755/0644, schema compliance, unrelated preservation)...\n'
"$INSTALL_SCRIPT" \
  --root "$LINUX_ROOT" \
  --home "$LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --channel chromium \
  --channel brave \
  --channel edge \
  --binary "$MOCK_V2" \
  --install-bin /usr/local/bin/oxi-browser-use \
  --install-policy \
  --protected-domain bank.example \
  --protected-domain idp.example >/dev/null

for mpath in \
  "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" \
  "${LINUX_HOME}/.config/chromium/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" \
  "${LINUX_HOME}/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" \
  "${LINUX_HOME}/.config/microsoft-edge/NativeMessagingHosts/ai.nddev.oxi.browser_use.json"; do
  assert_mode "$mpath" "644"
  validate_native_manifest_json "$mpath" "$OFFICIAL_EXT_ID"
done

assert_mode "${LINUX_HOME}/.config/oxi-browser-use" "700"
assert_mode "${LINUX_HOME}/.config/oxi-browser-use/admission.json" "600"
validate_admission_json "${LINUX_HOME}/.config/oxi-browser-use/admission.json" "$OFFICIAL_EXT_ID"

for pbase in \
  "${LINUX_ROOT}/etc/opt/chrome" \
  "${LINUX_ROOT}/etc/chromium" \
  "${LINUX_ROOT}/etc/brave" \
  "${LINUX_ROOT}/etc/opt/edge"; do
  assert_mode "$pbase" "755"
  assert_mode "${pbase}/policies" "755"
  assert_mode "${pbase}/policies/managed" "755"
  assert_mode "${pbase}/policies/managed/oxi-browser-use.json" "644"
  validate_policy_json "${pbase}/policies/managed/oxi-browser-use.json" "$OFFICIAL_EXT_ID" "absent" "none"
  assert_file_content "${pbase}/policies/managed/oxi-browser-use.json" "$(cat "$LINUX_POLICY_TEMPLATE")"
done

assert_mode "${LINUX_ROOT}/usr/local/bin/oxi-browser-use" "755"
assert_file_content "${LINUX_ROOT}/usr/local/bin/oxi-browser-use" "$(cat "$MOCK_V2")"
assert_file_content "${LINUX_ROOT}/usr/local/bin/oxi-browser-use.previous" "$(cat "$MOCK_V1")"

# Verify pre-existing unrelated files remain 100% intact
assert_file_content "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"
assert_file_content "${LINUX_HOME}/.config/chromium/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"
assert_file_content "${LINUX_ROOT}/etc/opt/chrome/policies/managed/corp-baseline.json" "$OTHER_POLICY_CONTENT"
assert_file_content "${LINUX_ROOT}/etc/chromium/policies/managed/corp-baseline.json" "$OTHER_POLICY_CONTENT"

printf '4. Testing rollback --dry-run and real 1-command rollback...\n'
"$ROLLBACK_SCRIPT" \
  --dry-run \
  --root "$LINUX_ROOT" \
  --home "$LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --channel chromium \
  --channel brave \
  --channel edge \
  --install-bin /usr/local/bin/oxi-browser-use \
  --rollback-policy >/dev/null

[[ -f "${LINUX_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json" ]] || fail "rollback dry-run removed policy file"
assert_file_content "${LINUX_ROOT}/usr/local/bin/oxi-browser-use" "$(cat "$MOCK_V2")"

"$ROLLBACK_SCRIPT" \
  --root "$LINUX_ROOT" \
  --home "$LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --channel chromium \
  --channel brave \
  --channel edge \
  --install-bin /usr/local/bin/oxi-browser-use \
  --rollback-policy >/dev/null

assert_file_content "${LINUX_ROOT}/usr/local/bin/oxi-browser-use" "$(cat "$MOCK_V1")"
[[ ! -e "${LINUX_ROOT}/usr/local/bin/oxi-browser-use.previous" ]] || fail "rollback left stale .previous"
[[ ! -e "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" ]] || fail "rollback did not remove chrome-beta manifest"
[[ ! -e "${LINUX_HOME}/.config/oxi-browser-use/admission.json" ]] || fail "rollback did not remove admission.json"
[[ ! -e "${LINUX_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json" ]] || fail "rollback did not remove chrome policy"
[[ ! -e "${LINUX_ROOT}/etc/chromium/policies/managed/oxi-browser-use.json" ]] || fail "rollback did not remove chromium policy"

# Pre-existing unrelated files MUST still be 100% intact and dirs remain readable (0755)
assert_file_content "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"
assert_file_content "${LINUX_HOME}/.config/chromium/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"
assert_file_content "${LINUX_ROOT}/etc/opt/chrome/policies/managed/corp-baseline.json" "$OTHER_POLICY_CONTENT"
assert_file_content "${LINUX_ROOT}/etc/chromium/policies/managed/corp-baseline.json" "$OTHER_POLICY_CONTENT"
assert_mode "${LINUX_ROOT}/etc/opt/chrome/policies/managed" "755"

printf '5. Testing dev --extension-id override and clean rollback back to official extension ID...\n'
"$INSTALL_SCRIPT" \
  --root "$LINUX_ROOT" \
  --home "$LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --install-policy >/dev/null

validate_native_manifest_json "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" "$OFFICIAL_EXT_ID"
validate_admission_json "${LINUX_HOME}/.config/oxi-browser-use/admission.json" "$OFFICIAL_EXT_ID"
validate_policy_json "${LINUX_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json" "$OFFICIAL_EXT_ID"

"$INSTALL_SCRIPT" \
  --root "$LINUX_ROOT" \
  --home "$LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --extension-id "$DEV_EXT_ID_OVERRIDE" \
  --install-policy >/dev/null

validate_native_manifest_json "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" "$DEV_EXT_ID_OVERRIDE"
validate_admission_json "${LINUX_HOME}/.config/oxi-browser-use/admission.json" "$DEV_EXT_ID_OVERRIDE"
validate_policy_json "${LINUX_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json" "$DEV_EXT_ID_OVERRIDE"

"$ROLLBACK_SCRIPT" \
  --root "$LINUX_ROOT" \
  --home "$LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --rollback-policy >/dev/null

validate_native_manifest_json "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" "$OFFICIAL_EXT_ID"
validate_admission_json "${LINUX_HOME}/.config/oxi-browser-use/admission.json" "$OFFICIAL_EXT_ID"
validate_policy_json "${LINUX_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json" "$OFFICIAL_EXT_ID"
assert_file_content "${LINUX_HOME}/.config/google-chrome-beta/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"
assert_file_content "${LINUX_ROOT}/etc/opt/chrome/policies/managed/corp-baseline.json" "$OTHER_POLICY_CONTENT"

printf '6. Testing macOS isolated default official-ID install, local-plist refusal, and rollback...\n'
MAC_ROOT="${WORK_DIR}/mac-root"
MAC_HOME="${MAC_ROOT}/Users/tester"
mkdir -p "${MAC_HOME}/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts"
printf '%s\n' "$OTHER_HOST_CONTENT" > "${MAC_HOME}/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/other.vendor.host.json"

if "$INSTALL_SCRIPT" \
  --root "$MAC_ROOT" \
  --home "$MAC_HOME" \
  --platform macos \
  --channel chrome-beta \
  --install-policy >/dev/null 2>&1; then
  fail "expected macOS --install-policy to fail closed"
fi

"$INSTALL_SCRIPT" \
  --root "$MAC_ROOT" \
  --home "$MAC_HOME" \
  --platform macos \
  --scope user \
  --channel chrome-beta \
  --channel chrome \
  --channel edge \
  --channel brave \
  --binary "$MOCK_V2" \
  --install-bin "${MAC_HOME}/.local/bin/oxi-browser-use" >/dev/null

validate_native_manifest_json "${MAC_HOME}/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" "$OFFICIAL_EXT_ID"
assert_mode "${MAC_HOME}/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" "644"
validate_admission_json "${MAC_HOME}/Library/Application Support/oxi-browser-use/config/admission.json" "$OFFICIAL_EXT_ID"
assert_file_content "${MAC_HOME}/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"

"$ROLLBACK_SCRIPT" \
  --root "$MAC_ROOT" \
  --home "$MAC_HOME" \
  --platform macos \
  --scope user \
  --channel chrome-beta \
  --channel chrome \
  --channel edge \
  --channel brave \
  --install-bin "${MAC_HOME}/.local/bin/oxi-browser-use" >/dev/null

[[ ! -e "${MAC_HOME}/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" ]] || fail "macOS rollback did not remove manifest"
assert_file_content "${MAC_HOME}/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"

printf '7. Testing fail-closed input validation...\n'
if "$INSTALL_SCRIPT" --dry-run --root "$LINUX_ROOT" --extension-id "invalid-id" >/dev/null 2>&1; then
  fail "accepted invalid extension id"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$LINUX_ROOT" --update-url "http://example.com/update.xml" >/dev/null 2>&1; then
  fail "accepted non-HTTPS update URL"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$LINUX_ROOT" --channel safari >/dev/null 2>&1; then
  fail "accepted unsupported browser channel"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$LINUX_ROOT" --telemetry-mode verbose >/dev/null 2>&1; then
  fail "accepted invalid telemetry mode"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$LINUX_ROOT" --allow-task-scoped-owner-tabs maybe >/dev/null 2>&1; then
  fail "accepted invalid allow-task-scoped-owner-tabs value"
fi

printf '8. Testing rollback ownership guard preserves pre-existing files without rollback markers...\n'
UNTRACKED_ROOT="${WORK_DIR}/untracked-rollback-root"
UNTRACKED_HOME="${UNTRACKED_ROOT}/home/tester"
EMPTY_STATE_DIR="${WORK_DIR}/empty-state-dir"
EXPECTED_DIR="${WORK_DIR}/untracked-expected"

UNTRACKED_MANIFEST="${UNTRACKED_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json"
UNTRACKED_POLICY="${UNTRACKED_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json"
UNTRACKED_ADMISSION="${UNTRACKED_HOME}/.config/oxi-browser-use/admission.json"

mkdir -p \
  "$(dirname "$UNTRACKED_MANIFEST")" \
  "$(dirname "$UNTRACKED_POLICY")" \
  "$(dirname "$UNTRACKED_ADMISSION")" \
  "$EMPTY_STATE_DIR" \
  "$EXPECTED_DIR"

printf '{\n  "name": "ai.nddev.oxi.browser_use",\n  "description": "pre-existing custom manifest",\n  "path": "/opt/custom/oxi-browser-use",\n  "type": "stdio",\n  "allowed_origins": ["chrome-extension://%s/"]\n}\n' "$OFFICIAL_EXT_ID" > "$UNTRACKED_MANIFEST"
printf '{\n  "ExtensionSettings": {\n    "%s": {\n      "installation_mode": "force_installed",\n      "update_url": "https://example.invalid/pre-existing/update.xml"\n    }\n  }\n}\n' "$OFFICIAL_EXT_ID" > "$UNTRACKED_POLICY"
printf '{\n  "version": 1,\n  "extension_ids": [\n    "%s"\n  ]\n}\n' "$OFFICIAL_EXT_ID" > "$UNTRACKED_ADMISSION"

cp "$UNTRACKED_MANIFEST" "${EXPECTED_DIR}/manifest.json"
cp "$UNTRACKED_POLICY" "${EXPECTED_DIR}/policy.json"
cp "$UNTRACKED_ADMISSION" "${EXPECTED_DIR}/admission.json"

DRY_RUN_OUT="$("$ROLLBACK_SCRIPT" \
  --dry-run \
  --root "$UNTRACKED_ROOT" \
  --home "$UNTRACKED_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --rollback-policy \
  --state-dir "$EMPTY_STATE_DIR")"

if [[ "$DRY_RUN_OUT" != *"no rollback backup or marker found for ${UNTRACKED_MANIFEST}; leaving untouched"* ]]; then
  fail "dry-run did not report leaving untracked manifest untouched"
fi
if [[ "$DRY_RUN_OUT" != *"no rollback backup or marker found for ${UNTRACKED_ADMISSION}; leaving untouched"* ]]; then
  fail "dry-run did not report leaving untracked admission.json untouched"
fi
if [[ "$DRY_RUN_OUT" != *"no rollback backup or marker found for ${UNTRACKED_POLICY}; leaving untouched"* ]]; then
  fail "dry-run did not report leaving untracked policy untouched"
fi
if [[ "$DRY_RUN_OUT" == *"remove freshly installed file"* ]]; then
  fail "dry-run unexpectedly planned removal without an .absent marker"
fi

"$ROLLBACK_SCRIPT" \
  --root "$UNTRACKED_ROOT" \
  --home "$UNTRACKED_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --rollback-policy \
  --state-dir "$EMPTY_STATE_DIR" >/dev/null

assert_files_identical "${EXPECTED_DIR}/manifest.json" "$UNTRACKED_MANIFEST"
assert_files_identical "${EXPECTED_DIR}/policy.json" "$UNTRACKED_POLICY"
assert_files_identical "${EXPECTED_DIR}/admission.json" "$UNTRACKED_ADMISSION"

printf '9. Testing --allow-task-scoped-owner-tabs and rejecting wrapped policy JSON...\n'
OWNER_TABS_ROOT="${WORK_DIR}/owner-tabs-root"
OWNER_TABS_HOME="${OWNER_TABS_ROOT}/home/tester"
OWNER_TABS_POLICY="${OWNER_TABS_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json"

"$INSTALL_SCRIPT" \
  --root "$OWNER_TABS_ROOT" \
  --home "$OWNER_TABS_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --install-policy \
  --protected-domain bank.example \
  --protected-domain idp.example \
  --allow-task-scoped-owner-tabs true >/dev/null

validate_policy_json "$OWNER_TABS_POLICY" "$OFFICIAL_EXT_ID" "true"

"$INSTALL_SCRIPT" \
  --root "$OWNER_TABS_ROOT" \
  --home "$OWNER_TABS_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --install-policy \
  --allow-task-scoped-owner-tabs false >/dev/null

validate_policy_json "$OWNER_TABS_POLICY" "$OFFICIAL_EXT_ID" "false"

WRAPPED_POLICY="${WORK_DIR}/wrapped-policy.json"
printf '{\n  "ExtensionSettings": {\n    "%s": {\n      "installation_mode": "force_installed",\n      "update_url": "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/latest/download/update.xml"\n    }\n  },\n  "3rdparty": {\n    "extensions": {\n      "%s": {\n        "policy": {\n          "enabled": true,\n          "telemetryMode": "standard",\n          "enterpriseConsent": true,\n          "consentRevision": 1,\n          "protectedDomains": []\n        }\n      }\n    }\n  }\n}\n' "$OFFICIAL_EXT_ID" "$OFFICIAL_EXT_ID" > "$WRAPPED_POLICY"

if validate_policy_json "$WRAPPED_POLICY" "$OFFICIAL_EXT_ID" >/dev/null 2>&1; then
  fail "accepted Linux managed policy wrapped in an erroneous policy object"
fi

printf '10. Testing repeatable --retire-extension-id emission, deduplication, and fail-closed guards...\n'
RETIRE_ROOT="${WORK_DIR}/retire-root"
RETIRE_HOME="${RETIRE_ROOT}/home/tester"
RETIRE_POLICY="${RETIRE_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json"
RETIRE_MANIFEST="${RETIRE_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json"
RETIRE_ADMISSION="${RETIRE_HOME}/.config/oxi-browser-use/admission.json"

mkdir -p \
  "${RETIRE_HOME}/.config/google-chrome-beta/NativeMessagingHosts" \
  "${RETIRE_ROOT}/etc/opt/chrome/policies/managed"
printf '%s\n' "$OTHER_HOST_CONTENT" > "${RETIRE_HOME}/.config/google-chrome-beta/NativeMessagingHosts/other.vendor.host.json"
printf '%s\n' "$OTHER_POLICY_CONTENT" > "${RETIRE_ROOT}/etc/opt/chrome/policies/managed/corp-baseline.json"

"$INSTALL_SCRIPT" \
  --root "$RETIRE_ROOT" \
  --home "$RETIRE_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --install-policy \
  --retire-extension-id "$RETIRE_EXT_ID_A" \
  --retire-extension-id "$RETIRE_EXT_ID_B" >/dev/null

assert_mode "$RETIRE_POLICY" "644"
validate_policy_json "$RETIRE_POLICY" "$OFFICIAL_EXT_ID" "absent" "${RETIRE_EXT_ID_A},${RETIRE_EXT_ID_B}"
validate_native_manifest_json "$RETIRE_MANIFEST" "$OFFICIAL_EXT_ID"
validate_admission_json "$RETIRE_ADMISSION" "$OFFICIAL_EXT_ID"
assert_file_content "${RETIRE_HOME}/.config/google-chrome-beta/NativeMessagingHosts/other.vendor.host.json" "$OTHER_HOST_CONTENT"
assert_file_content "${RETIRE_ROOT}/etc/opt/chrome/policies/managed/corp-baseline.json" "$OTHER_POLICY_CONTENT"

cp "$RETIRE_POLICY" "${WORK_DIR}/retire-expected.json"

# Repeating an already-listed ID must deduplicate in stable order (byte-for-byte identical)
"$INSTALL_SCRIPT" \
  --root "$RETIRE_ROOT" \
  --home "$RETIRE_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --install-policy \
  --retire-extension-id "$RETIRE_EXT_ID_A" \
  --retire-extension-id "$RETIRE_EXT_ID_B" \
  --retire-extension-id "$RETIRE_EXT_ID_A" >/dev/null

assert_files_identical "${WORK_DIR}/retire-expected.json" "$RETIRE_POLICY"

# Fail-closed rejection: active extension ID collision and malformed IDs
if "$INSTALL_SCRIPT" --dry-run --root "$RETIRE_ROOT" --install-policy --retire-extension-id "$OFFICIAL_EXT_ID" >/dev/null 2>&1; then
  fail "accepted --retire-extension-id matching default official --extension-id"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$RETIRE_ROOT" --install-policy --retire-extension-id "$DEV_EXT_ID_OVERRIDE" --extension-id "$DEV_EXT_ID_OVERRIDE" >/dev/null 2>&1; then
  fail "accepted --retire-extension-id matching custom --extension-id (before)"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$RETIRE_ROOT" --install-policy --extension-id "$DEV_EXT_ID_OVERRIDE" --retire-extension-id "$DEV_EXT_ID_OVERRIDE" >/dev/null 2>&1; then
  fail "accepted --retire-extension-id matching custom --extension-id (after)"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$RETIRE_ROOT" --install-policy --retire-extension-id "invalid-id" >/dev/null 2>&1; then
  fail "accepted malformed --retire-extension-id"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$RETIRE_ROOT" --install-policy --retire-extension-id "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" >/dev/null 2>&1; then
  fail "accepted out-of-range --retire-extension-id"
fi
if "$INSTALL_SCRIPT" --dry-run --root "$RETIRE_ROOT" --install-policy --retire-extension-id "" >/dev/null 2>&1; then
  fail "accepted empty --retire-extension-id"
fi

# Validator fail-closed checks on malformed, 3rdparty-leaked, or active-colliding removed entries
BAD_RETIRE_ID_POLICY="${WORK_DIR}/bad-retire-id.json"
printf '{\n  "ExtensionSettings": {\n    "%s": {\n      "installation_mode": "force_installed",\n      "update_url": "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/latest/download/update.xml"\n    },\n    "not-a-valid-extension-id": {\n      "installation_mode": "removed"\n    }\n  },\n  "3rdparty": {\n    "extensions": {\n      "%s": {\n        "enabled": true,\n        "telemetryMode": "standard",\n        "enterpriseConsent": true,\n        "consentRevision": 1,\n        "protectedDomains": []\n      }\n    }\n  }\n}\n' "$OFFICIAL_EXT_ID" "$OFFICIAL_EXT_ID" > "$BAD_RETIRE_ID_POLICY"

if validate_policy_json "$BAD_RETIRE_ID_POLICY" "$OFFICIAL_EXT_ID" >/dev/null 2>&1; then
  fail "accepted malformed retired extension ID in ExtensionSettings"
fi

RETIRED_IN_3RDPARTY_POLICY="${WORK_DIR}/retired-in-3rdparty.json"
printf '{\n  "ExtensionSettings": {\n    "%s": {\n      "installation_mode": "force_installed",\n      "update_url": "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/latest/download/update.xml"\n    },\n    "%s": {\n      "installation_mode": "removed"\n    }\n  },\n  "3rdparty": {\n    "extensions": {\n      "%s": {\n        "enabled": true,\n        "telemetryMode": "standard",\n        "enterpriseConsent": true,\n        "consentRevision": 1,\n        "protectedDomains": []\n      },\n      "%s": {\n        "enabled": false\n      }\n    }\n  }\n}\n' "$OFFICIAL_EXT_ID" "$RETIRE_EXT_ID_A" "$OFFICIAL_EXT_ID" "$RETIRE_EXT_ID_A" > "$RETIRED_IN_3RDPARTY_POLICY"

if validate_policy_json "$RETIRED_IN_3RDPARTY_POLICY" "$OFFICIAL_EXT_ID" >/dev/null 2>&1; then
  fail "accepted retired extension ID present in 3rdparty.extensions"
fi

ACTIVE_REMOVED_POLICY="${WORK_DIR}/active-removed.json"
printf '{\n  "ExtensionSettings": {\n    "%s": {\n      "installation_mode": "removed"\n    }\n  },\n  "3rdparty": {\n    "extensions": {\n      "%s": {\n        "enabled": true,\n        "telemetryMode": "standard",\n        "enterpriseConsent": true,\n        "consentRevision": 1,\n        "protectedDomains": []\n      }\n    }\n  }\n}\n' "$OFFICIAL_EXT_ID" "$OFFICIAL_EXT_ID" > "$ACTIVE_REMOVED_POLICY"

if validate_policy_json "$ACTIVE_REMOVED_POLICY" "$OFFICIAL_EXT_ID" >/dev/null 2>&1; then
  fail "accepted active extension ID marked as removed"
fi

printf '11. Testing fail-closed guard for policy-only flags without --install-policy...\n'
NO_POLICY_LINUX_ROOT="${WORK_DIR}/no-policy-linux-root"
NO_POLICY_LINUX_HOME="${NO_POLICY_LINUX_ROOT}/home/tester"
NO_POLICY_MAC_ROOT="${WORK_DIR}/no-policy-mac-root"
NO_POLICY_MAC_HOME="${NO_POLICY_MAC_ROOT}/Users/tester"

# --retire-extension-id without --install-policy (Linux real, Linux --dry-run, macOS real, macOS --dry-run)
assert_install_fails_without_mutation \
  "Linux --retire-extension-id without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--retire-extension-id" \
  "requires --install-policy" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --binary "$MOCK_V2" \
  --install-bin /usr/local/bin/oxi-browser-use \
  --retire-extension-id "$RETIRE_EXT_ID_A"

assert_install_fails_without_mutation \
  "Linux --dry-run --retire-extension-id without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--retire-extension-id" \
  "requires --install-policy" \
  --dry-run \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --retire-extension-id "$RETIRE_EXT_ID_A"

assert_install_fails_without_mutation \
  "macOS --retire-extension-id without --install-policy" \
  "$NO_POLICY_MAC_ROOT" \
  "--retire-extension-id" \
  "intentionally disabled on macOS" \
  --root "$NO_POLICY_MAC_ROOT" \
  --home "$NO_POLICY_MAC_HOME" \
  --platform macos \
  --scope user \
  --channel chrome-beta \
  --binary "$MOCK_V2" \
  --install-bin "${NO_POLICY_MAC_HOME}/.local/bin/oxi-browser-use" \
  --retire-extension-id "$RETIRE_EXT_ID_A"

assert_install_fails_without_mutation \
  "macOS --dry-run --retire-extension-id without --install-policy" \
  "$NO_POLICY_MAC_ROOT" \
  "requires --install-policy" \
  "intentionally disabled on macOS" \
  --dry-run \
  --root "$NO_POLICY_MAC_ROOT" \
  --home "$NO_POLICY_MAC_HOME" \
  --platform macos \
  --retire-extension-id "$RETIRE_EXT_ID_A"

# --allow-task-scoped-owner-tabs without --install-policy (Linux real, Linux --dry-run, macOS)
assert_install_fails_without_mutation \
  "Linux --allow-task-scoped-owner-tabs true without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--allow-task-scoped-owner-tabs" \
  "requires --install-policy" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --binary "$MOCK_V2" \
  --install-bin /usr/local/bin/oxi-browser-use \
  --allow-task-scoped-owner-tabs true

assert_install_fails_without_mutation \
  "Linux --dry-run --allow-task-scoped-owner-tabs false without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--allow-task-scoped-owner-tabs" \
  "requires --install-policy" \
  --dry-run \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --allow-task-scoped-owner-tabs false

assert_install_fails_without_mutation \
  "macOS --allow-task-scoped-owner-tabs true without --install-policy" \
  "$NO_POLICY_MAC_ROOT" \
  "--allow-task-scoped-owner-tabs" \
  "intentionally disabled on macOS" \
  --root "$NO_POLICY_MAC_ROOT" \
  --home "$NO_POLICY_MAC_HOME" \
  --platform macos \
  --allow-task-scoped-owner-tabs true

# Remaining Linux managed-policy-only flags without --install-policy
assert_install_fails_without_mutation \
  "Linux --protected-domain without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--protected-domain" \
  "requires --install-policy" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --protected-domain example.com

assert_install_fails_without_mutation \
  "Linux --update-url without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--update-url" \
  "requires --install-policy" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --update-url https://example.com/update.xml

assert_install_fails_without_mutation \
  "Linux --telemetry-mode without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--telemetry-mode" \
  "requires --install-policy" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --telemetry-mode off

assert_install_fails_without_mutation \
  "Linux --enabled without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--enabled" \
  "requires --install-policy" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --enabled false

assert_install_fails_without_mutation \
  "Linux --enterprise-consent without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--enterprise-consent" \
  "requires --install-policy" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --enterprise-consent false

assert_install_fails_without_mutation \
  "Linux --consent-revision without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "--consent-revision" \
  "requires --install-policy" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --consent-revision 2

# Multiple and repeated policy-only flags deduplicate cleanly in error output
assert_install_fails_without_mutation \
  "Linux multiple repeated policy-only flags without --install-policy" \
  "$NO_POLICY_LINUX_ROOT" \
  "managed policy options --protected-domain, --allow-task-scoped-owner-tabs require --install-policy" \
  "" \
  --root "$NO_POLICY_LINUX_ROOT" \
  --home "$NO_POLICY_LINUX_HOME" \
  --platform linux \
  --protected-domain a.example \
  --protected-domain b.example \
  --allow-task-scoped-owner-tabs true

# Default Linux install without --install-policy and without policy-only flags succeeds
DEFAULT_NO_POLICY_ROOT="${WORK_DIR}/default-no-policy-root"
DEFAULT_NO_POLICY_HOME="${DEFAULT_NO_POLICY_ROOT}/home/tester"
"$INSTALL_SCRIPT" \
  --root "$DEFAULT_NO_POLICY_ROOT" \
  --home "$DEFAULT_NO_POLICY_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta >/dev/null

validate_native_manifest_json "${DEFAULT_NO_POLICY_HOME}/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json" "$OFFICIAL_EXT_ID"
validate_admission_json "${DEFAULT_NO_POLICY_HOME}/.config/oxi-browser-use/admission.json" "$OFFICIAL_EXT_ID"
[[ ! -e "${DEFAULT_NO_POLICY_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json" ]] || fail "default Linux install without --install-policy unexpectedly wrote policy file"

# Policy-only flag placed before --install-policy succeeds on Linux
FLAG_ORDER_ROOT="${WORK_DIR}/flag-order-root"
FLAG_ORDER_HOME="${FLAG_ORDER_ROOT}/home/tester"
"$INSTALL_SCRIPT" \
  --root "$FLAG_ORDER_ROOT" \
  --home "$FLAG_ORDER_HOME" \
  --platform linux \
  --scope user \
  --channel chrome-beta \
  --retire-extension-id "$RETIRE_EXT_ID_A" \
  --install-policy >/dev/null

validate_policy_json "${FLAG_ORDER_ROOT}/etc/opt/chrome/policies/managed/oxi-browser-use.json" "$OFFICIAL_EXT_ID" "absent" "$RETIRE_EXT_ID_A"

printf 'DEPLOY_FIXTURES_OK\n'
