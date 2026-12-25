#!/usr/bin/env bash
# Non-disruptive installer for oxi-browser-use host binary, Native Messaging manifests,
# and Linux managed Chrome/Chromium policy files.
#
# Invariants:
# - Supports --dry-run (zero filesystem mutations).
# - Supports --root <dir> for isolated testing without touching system directories.
# - Preserves all pre-existing unrelated Native Messaging manifests and managed policies.
# - Sets explicit 0755/0644 permissions on Linux managed policy directories and files.
# - Never force-restarts active Chrome sessions.
# - Never modifies /etc/hosts, /etc/resolver/*, or OS/MDM/browser security controls.

set -euo pipefail

NATIVE_HOST_NAME="ai.nddev.oxi.browser_use"
DEFAULT_EXTENSION_ID="ncglmljpkcjkpdcbhnhdajcbagigoble"
DEFAULT_UPDATE_URL="https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/latest/download/update.xml"

DRY_RUN="false"
ROOT_DIR=""
HOME_DIR=""
PLATFORM=""
SCOPE="user"
BINARY_SRC=""
INSTALL_BIN=""
EXTENSION_ID="$DEFAULT_EXTENSION_ID"
UPDATE_URL="$DEFAULT_UPDATE_URL"
INSTALL_POLICY="false"
POLICY_ENABLED="true"
TELEMETRY_MODE="standard"
ENTERPRISE_CONSENT="true"
CONSENT_REVISION="1"
ALLOW_TASK_SCOPED_OWNER_TABS=""
STATE_DIR=""

CHANNELS=()
PROTECTED_DOMAINS=()
RETIRE_EXTENSION_IDS=()
POLICY_ONLY_FLAGS=()

usage() {
  printf '%s\n' \
    "Usage: $0 [OPTIONS]" \
    "" \
    "Non-disruptive installer for oxi-browser-use host binary, Native Messaging manifests," \
    "and Linux managed browser policy JSON." \
    "" \
    "Options:" \
    "  --dry-run                         Print planned actions without writing files" \
    "  --root <dir>                      Prefix all system paths under <dir> for isolated testing" \
    "  --home <dir>                      Override user home directory" \
    "  --platform <linux|macos>          Target platform (default: auto-detected)" \
    "  --scope <user|system>             Native Messaging manifest scope (default: user)" \
    "  --channel <name>                  Browser channel (repeatable): chrome-beta, chrome," \
    "                                    chrome-dev, chrome-canary, chrome-for-testing," \
    "                                    chromium, brave, edge (default: chrome-beta)" \
    "  --extension-id <32-char-a-p>      32-character Chromium extension ID" \
    "                                    (default: ${DEFAULT_EXTENSION_ID}; override for unpacked dev builds)" \
    "  --binary <path>                   Source oxi-browser-use binary to install atomically" \
    "  --install-bin <path>              Target binary path recorded in Native Messaging manifest" \
    "  --install-policy                  Install Linux managed policy JSON (0755/0644); required by" \
    "                                    --update-url, --enabled, --telemetry-mode, --enterprise-consent," \
    "                                    --consent-revision, --protected-domain," \
    "                                    --allow-task-scoped-owner-tabs, and --retire-extension-id" \
    "  --update-url <https-url>          HTTPS Omaha v2 update.xml URL for ExtensionSettings" \
    "  --enabled <true|false>            Managed policy enabled flag (default: true)" \
    "  --telemetry-mode <mode>           Managed telemetryMode: off|standard|full (default: standard)" \
    "  --enterprise-consent <true|false> Managed enterpriseConsent flag (default: true)" \
    "  --consent-revision <int>          Managed consentRevision >= 1 (default: 1)" \
    "  --protected-domain <domain>       Add protected domain to managed policy (repeatable)" \
    "  --allow-task-scoped-owner-tabs <true|false>" \
    "                                    Optional allowTaskScopedOwnerTabs policy flag (omitted by default)" \
    "  --retire-extension-id <32-char-a-p>" \
    "                                    Retire a superseded extension ID via Linux ExtensionSettings" \
    "                                    (\"installation_mode\": \"removed\") (repeatable)" \
    "  --state-dir <dir>                 Directory for 1-command rollback backups" \
    "  -h, --help                        Show this help"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

log() {
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    printf '[install] %s\n' "$*"
  fi
}

require_value() {
  if [[ $# -lt 2 || -z "${2}" ]]; then
    die "option $1 requires a non-empty value"
  fi
}

detect_platform() {
  case "$(uname -s)" in
    Linux) printf 'linux' ;;
    Darwin) printf 'macos' ;;
    *) die "unsupported host OS: $(uname -s) (use --platform linux|macos for isolated testing)" ;;
  esac
}

validate_channel() {
  case "$1" in
    chrome-beta|chrome|chrome-dev|chrome-canary|chrome-for-testing|chromium|brave|edge)
      return 0
      ;;
    *)
      die "unsupported browser channel '$1' (expected chrome-beta, chrome, chrome-dev, chrome-canary, chrome-for-testing, chromium, brave, or edge)"
      ;;
  esac
}

validate_extension_id() {
  local ext_id="$1"
  local label="${2:---extension-id}"
  if [[ ! "$ext_id" =~ ^[a-p]{32}$ ]]; then
    die "invalid ${label} '${ext_id}': must be exactly 32 lowercase characters in range a-p"
  fi
}

add_retire_extension_id() {
  local ext_id="$1"
  local existing
  validate_extension_id "$ext_id" "--retire-extension-id"
  if [[ "${#RETIRE_EXTENSION_IDS[@]}" -gt 0 ]]; then
    for existing in "${RETIRE_EXTENSION_IDS[@]}"; do
      if [[ "$existing" == "$ext_id" ]]; then
        return 0
      fi
    done
  fi
  RETIRE_EXTENSION_IDS+=("$ext_id")
}

record_policy_only_flag() {
  local flag="$1"
  local existing
  if [[ "${#POLICY_ONLY_FLAGS[@]}" -gt 0 ]]; then
    for existing in "${POLICY_ONLY_FLAGS[@]}"; do
      if [[ "$existing" == "$flag" ]]; then
        return 0
      fi
    done
  fi
  POLICY_ONLY_FLAGS+=("$flag")
}

format_policy_only_flags() {
  local joined=""
  local flag
  for flag in "${POLICY_ONLY_FLAGS[@]}"; do
    if [[ -n "$joined" ]]; then
      joined="${joined}, ${flag}"
    else
      joined="$flag"
    fi
  done
  printf '%s' "$joined"
}

validate_bool() {
  case "$2" in
    true|false) return 0 ;;
    *) die "invalid $1 '$2': expected true or false" ;;
  esac
}

validate_telemetry_mode() {
  case "$1" in
    off|standard|full) return 0 ;;
    *) die "invalid --telemetry-mode '$1': expected off, standard, or full" ;;
  esac
}

validate_positive_int() {
  if [[ ! "$2" =~ ^[1-9][0-9]*$ ]]; then
    die "invalid $1 '$2': expected positive integer >= 1"
  fi
}

validate_https_url() {
  local url="$1"
  if [[ "$url" != https://* ]]; then
    die "invalid --update-url '$url': must use https://"
  fi
  if [[ "$url" == *@* ]]; then
    die "invalid --update-url: must not contain embedded credentials"
  fi
  if [[ "$url" =~ [[:space:]\"\\] ]]; then
    die "invalid --update-url: contains whitespace, quotes, or backslashes"
  fi
}

validate_domain() {
  local domain="$1"
  if [[ ! "$domain" =~ ^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$ ]]; then
    die "invalid --protected-domain '$domain'"
  fi
}

validate_safe_path() {
  local label="$1"
  local value="$2"
  if [[ "$value" != /* ]]; then
    die "$label must be an absolute path: '$value'"
  fi
  if [[ "$value" =~ [\"\\] || "$value" == *$'\n'* || "$value" == *$'\r'* ]]; then
    die "$label contains unsupported characters"
  fi
}

prefixed_path() {
  local target="$1"
  if [[ -z "$ROOT_DIR" ]]; then
    printf '%s' "$target"
  elif [[ "$target" == "$ROOT_DIR" || "$target" == "$ROOT_DIR/"* ]]; then
    printf '%s' "$target"
  else
    printf '%s%s' "$ROOT_DIR" "$target"
  fi
}

backup_key() {
  local p="$1"
  p="${p//_/_U_}"
  p="${p//\//_S_}"
  p="${p// /_W_}"
  p="${p//./_D_}"
  printf '%s' "$p"
}

ensure_dir_mode() {
  local dir="$1"
  local mode="$2"
  if [[ "$DRY_RUN" == "true" ]]; then
    log "ensure directory $dir (mode $mode)"
    return 0
  fi
  mkdir -p "$dir"
  chmod "$mode" "$dir"
}

record_backup() {
  local target="$1"
  local key
  key="$(backup_key "$target")"
  if [[ "$DRY_RUN" == "true" ]]; then
    if [[ -e "$target" ]]; then
      log "backup existing $target -> ${STATE_DIR}/${key}.bak"
    else
      log "mark freshly created $target -> ${STATE_DIR}/${key}.absent"
    fi
    return 0
  fi
  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  if [[ -f "$target" ]]; then
    rm -f "${STATE_DIR}/${key}.absent"
    cp -p "$target" "${STATE_DIR}/${key}.bak"
  else
    rm -f "${STATE_DIR}/${key}.bak"
    : > "${STATE_DIR}/${key}.absent"
  fi
}

write_atomic_file() {
  local target="$1"
  local mode="$2"
  local content="$3"
  local parent tmp
  parent="$(dirname "$target")"
  if [[ "$DRY_RUN" == "true" ]]; then
    log "write $target (mode $mode)"
    return 0
  fi
  tmp="${parent}/.$(basename "$target").$$.tmp"
  rm -f "$tmp"
  (
    umask 077
    printf '%s' "$content" > "$tmp"
  )
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$target"
}

native_manifest_dir() {
  local platform="$1"
  local scope="$2"
  local channel="$3"
  if [[ "$platform" == "linux" ]]; then
    if [[ "$scope" == "user" ]]; then
      case "$channel" in
        chrome-beta) printf '%s/.config/google-chrome-beta/NativeMessagingHosts' "$HOME_DIR" ;;
        chrome) printf '%s/.config/google-chrome/NativeMessagingHosts' "$HOME_DIR" ;;
        chrome-dev) printf '%s/.config/google-chrome-unstable/NativeMessagingHosts' "$HOME_DIR" ;;
        chrome-canary) printf '%s/.config/google-chrome-canary/NativeMessagingHosts' "$HOME_DIR" ;;
        chrome-for-testing) printf '%s/.config/google-chrome-for-testing/NativeMessagingHosts' "$HOME_DIR" ;;
        chromium) printf '%s/.config/chromium/NativeMessagingHosts' "$HOME_DIR" ;;
        brave) printf '%s/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts' "$HOME_DIR" ;;
        edge) printf '%s/.config/microsoft-edge/NativeMessagingHosts' "$HOME_DIR" ;;
      esac
    else
      case "$channel" in
        chrome-beta|chrome|chrome-dev|chrome-canary|chrome-for-testing)
          prefixed_path "/etc/opt/chrome/native-messaging-hosts" ;;
        chromium) prefixed_path "/etc/chromium/native-messaging-hosts" ;;
        brave) prefixed_path "/etc/brave/native-messaging-hosts" ;;
        edge) prefixed_path "/etc/opt/edge/native-messaging-hosts" ;;
      esac
    fi
  else
    if [[ "$scope" == "user" ]]; then
      case "$channel" in
        chrome-beta) printf '%s/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts' "$HOME_DIR" ;;
        chrome) printf '%s/Library/Application Support/Google/Chrome/NativeMessagingHosts' "$HOME_DIR" ;;
        chrome-dev) printf '%s/Library/Application Support/Google/Chrome Dev/NativeMessagingHosts' "$HOME_DIR" ;;
        chrome-canary) printf '%s/Library/Application Support/Google/Chrome Canary/NativeMessagingHosts' "$HOME_DIR" ;;
        chrome-for-testing) printf '%s/Library/Application Support/Google/Chrome for Testing/NativeMessagingHosts' "$HOME_DIR" ;;
        chromium) printf '%s/Library/Application Support/Chromium/NativeMessagingHosts' "$HOME_DIR" ;;
        brave) printf '%s/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts' "$HOME_DIR" ;;
        edge) printf '%s/Library/Application Support/Microsoft Edge/NativeMessagingHosts' "$HOME_DIR" ;;
      esac
    else
      case "$channel" in
        chrome-beta|chrome|chrome-dev|chrome-canary|chrome-for-testing)
          prefixed_path "/Library/Google/Chrome/NativeMessagingHosts" ;;
        chromium) prefixed_path "/Library/Application Support/Chromium/NativeMessagingHosts" ;;
        brave) prefixed_path "/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts" ;;
        edge) prefixed_path "/Library/Application Support/Microsoft Edge/NativeMessagingHosts" ;;
      esac
    fi
  fi
}

linux_policy_base() {
  local channel="$1"
  case "$channel" in
    chrome-beta|chrome|chrome-dev|chrome-canary|chrome-for-testing) printf '/etc/opt/chrome' ;;
    chromium) printf '/etc/chromium' ;;
    brave) printf '/etc/brave' ;;
    edge) printf '/etc/opt/edge' ;;
  esac
}

admission_file_path() {
  if [[ "$PLATFORM" == "macos" ]]; then
    printf '%s/Library/Application Support/oxi-browser-use/config/admission.json' "$HOME_DIR"
  else
    printf '%s/.config/oxi-browser-use/admission.json' "$HOME_DIR"
  fi
}

render_native_manifest() {
  local bin_path="$1"
  local ext_id="$2"
  printf '{\n  "name": "%s",\n  "description": "oxi-browser-use native messaging host",\n  "path": "%s",\n  "type": "stdio",\n  "allowed_origins": [\n    "chrome-extension://%s/"\n  ]\n}\n' \
    "$NATIVE_HOST_NAME" "$bin_path" "$ext_id"
}

render_admission_json() {
  local ext_id="$1"
  printf '{\n  "version": 1,\n  "extension_ids": [\n    "%s"\n  ]\n}\n' "$ext_id"
}

render_linux_policy_json() {
  local ext_id="$1"
  local update_url="$2"
  local retired_entries=""
  local retired_id
  local domains_json=""
  local owner_tabs_entry=""
  local i
  if [[ "${#RETIRE_EXTENSION_IDS[@]}" -gt 0 ]]; then
    for retired_id in "${RETIRE_EXTENSION_IDS[@]}"; do
      retired_entries="${retired_entries},"$'\n'"    \"${retired_id}\": {"$'\n'"      \"installation_mode\": \"removed\""$'\n'"    }"
    done
  fi

  if [[ "${#PROTECTED_DOMAINS[@]}" -eq 0 ]]; then
    domains_json="[]"
  else
    domains_json=$'[\n'
    for ((i = 0; i < ${#PROTECTED_DOMAINS[@]}; i++)); do
      if ((i + 1 < ${#PROTECTED_DOMAINS[@]})); then
        domains_json="${domains_json}          \"${PROTECTED_DOMAINS[$i]}\","$'\n'
      else
        domains_json="${domains_json}          \"${PROTECTED_DOMAINS[$i]}\""$'\n'
      fi
    done
    domains_json="${domains_json}        ]"
  fi

  if [[ -n "$ALLOW_TASK_SCOPED_OWNER_TABS" ]]; then
    owner_tabs_entry=$',\n'"        \"allowTaskScopedOwnerTabs\": ${ALLOW_TASK_SCOPED_OWNER_TABS}"
  fi

  printf '{\n  "ExtensionSettings": {\n    "%s": {\n      "installation_mode": "force_installed",\n      "update_url": "%s"\n    }%s\n  },\n  "3rdparty": {\n    "extensions": {\n      "%s": {\n        "enabled": %s,\n        "telemetryMode": "%s",\n        "enterpriseConsent": %s,\n        "consentRevision": %s,\n        "protectedDomains": %s%s\n      }\n    }\n  }\n}\n' \
    "$ext_id" "$update_url" "$retired_entries" "$ext_id" "$POLICY_ENABLED" "$TELEMETRY_MODE" "$ENTERPRISE_CONSENT" "$CONSENT_REVISION" "$domains_json" "$owner_tabs_entry"
}

install_binary() {
  local src="$1"
  local dest="$2"
  local dest_dir staged previous
  if [[ ! -f "$src" ]]; then
    die "--binary source file does not exist: $src"
  fi
  dest_dir="$(dirname "$dest")"
  previous="${dest}.previous"
  if [[ "$DRY_RUN" == "true" ]]; then
    log "ensure directory $dest_dir (mode 0755)"
    if [[ -f "$dest" ]]; then
      log "preserve existing binary $dest -> $previous"
    else
      record_backup "$dest"
    fi
    log "install binary $src -> $dest (mode 0755, atomic)"
    return 0
  fi
  mkdir -p "$dest_dir"
  chmod 0755 "$dest_dir"
  staged="${dest_dir}/.$(basename "$dest").$$.tmp"
  rm -f "$staged"
  cp "$src" "$staged"
  chmod 0755 "$staged"
  if [[ -f "$dest" ]]; then
    rm -f "$previous"
    cp -p "$dest" "$previous"
    chmod 0755 "$previous"
  else
    record_backup "$dest"
  fi
  mv -f "$staged" "$dest"
  log "installed binary $dest (previous preserved if present)"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --root)
      require_value "$@"
      ROOT_DIR="${2%/}"
      shift 2
      ;;
    --home)
      require_value "$@"
      HOME_DIR="${2%/}"
      shift 2
      ;;
    --platform)
      require_value "$@"
      PLATFORM="$2"
      shift 2
      ;;
    --scope)
      require_value "$@"
      SCOPE="$2"
      shift 2
      ;;
    --channel)
      require_value "$@"
      validate_channel "$2"
      CHANNELS+=("$2")
      shift 2
      ;;
    --extension-id)
      require_value "$@"
      EXTENSION_ID="$2"
      shift 2
      ;;
    --binary)
      require_value "$@"
      BINARY_SRC="$2"
      shift 2
      ;;
    --install-bin)
      require_value "$@"
      INSTALL_BIN="$2"
      shift 2
      ;;
    --install-policy)
      INSTALL_POLICY="true"
      shift
      ;;
    --update-url)
      require_value "$@"
      record_policy_only_flag "$1"
      UPDATE_URL="$2"
      shift 2
      ;;
    --enabled)
      require_value "$@"
      validate_bool "--enabled" "$2"
      record_policy_only_flag "$1"
      POLICY_ENABLED="$2"
      shift 2
      ;;
    --telemetry-mode)
      require_value "$@"
      validate_telemetry_mode "$2"
      record_policy_only_flag "$1"
      TELEMETRY_MODE="$2"
      shift 2
      ;;
    --enterprise-consent)
      require_value "$@"
      validate_bool "--enterprise-consent" "$2"
      record_policy_only_flag "$1"
      ENTERPRISE_CONSENT="$2"
      shift 2
      ;;
    --consent-revision)
      require_value "$@"
      validate_positive_int "--consent-revision" "$2"
      record_policy_only_flag "$1"
      CONSENT_REVISION="$2"
      shift 2
      ;;
    --protected-domain)
      require_value "$@"
      validate_domain "$2"
      record_policy_only_flag "$1"
      PROTECTED_DOMAINS+=("$2")
      shift 2
      ;;
    --allow-task-scoped-owner-tabs)
      require_value "$@"
      validate_bool "--allow-task-scoped-owner-tabs" "$2"
      record_policy_only_flag "$1"
      ALLOW_TASK_SCOPED_OWNER_TABS="$2"
      shift 2
      ;;
    --retire-extension-id)
      require_value "$@"
      add_retire_extension_id "$2"
      record_policy_only_flag "$1"
      shift 2
      ;;
    --state-dir)
      require_value "$@"
      STATE_DIR="${2%/}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (use --help)"
      ;;
  esac
done

if [[ -z "$PLATFORM" ]]; then
  PLATFORM="$(detect_platform)"
fi
case "$PLATFORM" in
  linux|macos) ;;
  *) die "invalid --platform '$PLATFORM': expected linux or macos" ;;
esac

case "$SCOPE" in
  user|system) ;;
  *) die "invalid --scope '$SCOPE': expected user or system" ;;
esac

if [[ -z "$EXTENSION_ID" ]]; then
  EXTENSION_ID="$DEFAULT_EXTENSION_ID"
fi
validate_extension_id "$EXTENSION_ID"
if [[ "${#RETIRE_EXTENSION_IDS[@]}" -gt 0 ]]; then
  for retired_id in "${RETIRE_EXTENSION_IDS[@]}"; do
    if [[ "$retired_id" == "$EXTENSION_ID" ]]; then
      die "--retire-extension-id '${retired_id}' matches active --extension-id '${EXTENSION_ID}'; refusing to mark active extension as removed"
    fi
  done
fi
validate_https_url "$UPDATE_URL"

if [[ "${#CHANNELS[@]}" -eq 0 ]]; then
  CHANNELS=("chrome-beta")
fi

if [[ -z "$HOME_DIR" ]]; then
  if [[ -n "$ROOT_DIR" ]]; then
    HOME_DIR="${ROOT_DIR}/home/user"
  else
    HOME_DIR="${HOME%/}"
  fi
fi
validate_safe_path "home directory" "$HOME_DIR"

if [[ -z "$INSTALL_BIN" ]]; then
  if [[ "$SCOPE" == "system" ]]; then
    INSTALL_BIN="/usr/local/bin/oxi-browser-use"
  else
    INSTALL_BIN="${HOME_DIR}/.local/bin/oxi-browser-use"
  fi
fi
validate_safe_path "--install-bin" "$INSTALL_BIN"

if [[ -z "$STATE_DIR" ]]; then
  if [[ "$SCOPE" == "system" ]]; then
    STATE_DIR="$(prefixed_path "/var/lib/oxi-browser-use/deploy-backups")"
  else
    STATE_DIR="${HOME_DIR}/.local/state/oxi-browser-use/deploy-backups"
  fi
fi

if [[ "$INSTALL_POLICY" == "true" && "$PLATFORM" == "macos" ]]; then
  die "local managed plist policies are intentionally disabled on macOS to prevent conflicts with Chrome Enterprise Core; follow deploy/policies/macos/chrome-enterprise-core.md"
fi

if [[ "$INSTALL_POLICY" != "true" && "${#POLICY_ONLY_FLAGS[@]}" -gt 0 ]]; then
  policy_flags_list="$(format_policy_only_flags)"
  if [[ "${#POLICY_ONLY_FLAGS[@]}" -eq 1 ]]; then
    policy_flag_noun="option"
    policy_flag_verb="requires"
    policy_flag_ref="this flag"
  else
    policy_flag_noun="options"
    policy_flag_verb="require"
    policy_flag_ref="these flags"
  fi
  if [[ "$PLATFORM" == "macos" ]]; then
    die "managed policy ${policy_flag_noun} ${policy_flags_list} ${policy_flag_verb} --install-policy, and local managed plist policies are intentionally disabled on macOS to prevent conflicts with Chrome Enterprise Core; follow deploy/policies/macos/chrome-enterprise-core.md"
  fi
  die "managed policy ${policy_flag_noun} ${policy_flags_list} ${policy_flag_verb} --install-policy (pass --install-policy to write Linux managed policy JSON, or remove ${policy_flag_ref})"
fi

# 1. Install host binary atomically (preserving previous binary for 1-command rollback)
if [[ -n "$BINARY_SRC" ]]; then
  disk_bin="$(prefixed_path "$INSTALL_BIN")"
  install_binary "$BINARY_SRC" "$disk_bin"
fi

# 2. Install Native Messaging manifests (strictly preserving all unrelated manifests)
manifest_content="$(render_native_manifest "$INSTALL_BIN" "$EXTENSION_ID")"
seen_manifest_dirs=()
for channel in "${CHANNELS[@]}"; do
  mdir="$(native_manifest_dir "$PLATFORM" "$SCOPE" "$channel")"
  duplicate="false"
  for seen in "${seen_manifest_dirs[@]:-}"; do
    if [[ "$seen" == "$mdir" ]]; then
      duplicate="true"
      break
    fi
  done
  if [[ "$duplicate" == "true" ]]; then
    continue
  fi
  seen_manifest_dirs+=("$mdir")

  mfile="${mdir}/${NATIVE_HOST_NAME}.json"
  ensure_dir_mode "$mdir" 0755
  record_backup "$mfile"
  write_atomic_file "$mfile" 0644 "$manifest_content"
  log "configured Native Messaging manifest: $mfile"
done

# 3. In user scope, write per-user admission.json (0700 dir / 0600 file)
if [[ "$SCOPE" == "user" ]]; then
  adm_file="$(admission_file_path)"
  adm_dir="$(dirname "$adm_file")"
  adm_content="$(render_admission_json "$EXTENSION_ID")"
  ensure_dir_mode "$adm_dir" 0700
  record_backup "$adm_file"
  write_atomic_file "$adm_file" 0600 "$adm_content"
  log "configured per-user extension admission: $adm_file"
fi

# 4. Install Linux managed policy JSON with explicit 0755/0644 permissions
if [[ "$INSTALL_POLICY" == "true" ]]; then
  policy_content="$(render_linux_policy_json "$EXTENSION_ID" "$UPDATE_URL")"
  seen_policy_bases=()
  for channel in "${CHANNELS[@]}"; do
    base="$(linux_policy_base "$channel")"
    duplicate="false"
    for seen in "${seen_policy_bases[@]:-}"; do
      if [[ "$seen" == "$base" ]]; then
        duplicate="true"
        break
      fi
    done
    if [[ "$duplicate" == "true" ]]; then
      continue
    fi
    seen_policy_bases+=("$base")

    pbase="$(prefixed_path "$base")"
    ppolicies="${pbase}/policies"
    pmanaged="${ppolicies}/managed"
    pfile="${pmanaged}/oxi-browser-use.json"

    ensure_dir_mode "$pbase" 0755
    ensure_dir_mode "$ppolicies" 0755
    ensure_dir_mode "$pmanaged" 0755
    record_backup "$pfile"
    write_atomic_file "$pfile" 0644 "$policy_content"
    log "configured Linux managed policy: $pfile (0755 dir / 0644 file)"
  done
fi

log "completed without restarting any running Chrome sessions"
