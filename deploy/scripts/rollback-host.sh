#!/usr/bin/env bash
# One-command non-disruptive rollback for oxi-browser-use host binary, Native Messaging
# manifests, and Linux managed Chrome/Chromium policy files.
#
# Invariants:
# - Supports --dry-run (zero filesystem mutations).
# - Supports --root <dir> for isolated testing.
# - Reverts ONLY oxi-browser-use-owned artifacts; leaves all unrelated Native Messaging
#   manifests and enterprise policies 100% intact.
# - Never force-restarts active Chrome sessions.
# - Never modifies /etc/hosts, /etc/resolver/*, or OS/MDM/browser security controls.

set -euo pipefail

NATIVE_HOST_NAME="ai.nddev.oxi.browser_use"
OFFICIAL_EXTENSION_ID="ncglmljpkcjkpdcbhnhdajcbagigoble"

DRY_RUN="false"
ROOT_DIR=""
HOME_DIR=""
PLATFORM=""
SCOPE="user"
INSTALL_BIN=""
ROLLBACK_POLICY="false"
STATE_DIR=""

CHANNELS=()

usage() {
  printf '%s\n' \
    "Usage: $0 [OPTIONS]" \
    "" \
    "One-command non-disruptive rollback for oxi-browser-use host binary, Native Messaging" \
    "manifests (${NATIVE_HOST_NAME}, official extension ID ${OFFICIAL_EXTENSION_ID})," \
    "per-user admission.json, and Linux managed policy JSON." \
    "" \
    "Options:" \
    "  --dry-run                 Print planned rollback actions without writing files" \
    "  --root <dir>              Prefix all system paths under <dir> for isolated testing" \
    "  --home <dir>              Override user home directory" \
    "  --platform <linux|macos>  Target platform (default: auto-detected)" \
    "  --scope <user|system>     Native Messaging manifest scope (default: user)" \
    "  --channel <name>          Browser channel (repeatable): chrome-beta, chrome," \
    "                            chrome-dev, chrome-canary, chrome-for-testing," \
    "                            chromium, brave, edge (default: chrome-beta)" \
    "  --install-bin <path>      Installed binary path to roll back from .previous" \
    "  --rollback-policy         Also roll back Linux managed policy file oxi-browser-use.json" \
    "  --state-dir <dir>         Directory containing install-host.sh backups" \
    "  -h, --help                Show this help"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

log() {
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    printf '[rollback] %s\n' "$*"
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
      die "unsupported browser channel '$1'"
      ;;
  esac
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

restore_or_remove_file() {
  local target="$1"
  local mode="$2"
  local key bak absent parent tmp
  key="$(backup_key "$target")"
  bak="${STATE_DIR}/${key}.bak"
  absent="${STATE_DIR}/${key}.absent"
  parent="$(dirname "$target")"

  if [[ -f "$bak" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      log "restore backup $bak -> $target (mode $mode)"
      return 0
    fi
    mkdir -p "$parent"
    tmp="${parent}/.$(basename "$target").$$.tmp"
    cp "$bak" "$tmp"
    chmod "$mode" "$tmp"
    mv -f "$tmp" "$target"
    rm -f "$bak"
    log "restored previous file: $target"
  elif [[ -f "$absent" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      log "remove freshly installed file $target (preserving unrelated files in $parent)"
      return 0
    fi
    rm -f "$target" "$absent"
    log "removed freshly installed file: $target"
  else
    log "no rollback backup or marker found for $target; leaving untouched"
  fi
}

rollback_binary() {
  local dest="$1"
  local previous="${dest}.previous"
  local key absent parent tmp
  key="$(backup_key "$dest")"
  absent="${STATE_DIR}/${key}.absent"
  parent="$(dirname "$dest")"

  if [[ -f "$previous" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      log "restore previous binary $previous -> $dest (mode 0755, atomic)"
      return 0
    fi
    tmp="${parent}/.$(basename "$dest").$$.tmp"
    cp -p "$previous" "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$dest"
    rm -f "$previous"
    log "restored previous binary: $dest"
  elif [[ -f "$absent" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      log "remove freshly installed binary $dest"
      return 0
    fi
    rm -f "$dest" "$absent"
    log "removed freshly installed binary: $dest"
  else
    log "no previous binary backup found for $dest"
  fi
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
    --install-bin)
      require_value "$@"
      INSTALL_BIN="$2"
      shift 2
      ;;
    --rollback-policy)
      ROLLBACK_POLICY="true"
      shift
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

if [[ -z "$INSTALL_BIN" ]]; then
  if [[ "$SCOPE" == "system" ]]; then
    INSTALL_BIN="/usr/local/bin/oxi-browser-use"
  else
    INSTALL_BIN="${HOME_DIR}/.local/bin/oxi-browser-use"
  fi
fi

if [[ -z "$STATE_DIR" ]]; then
  if [[ "$SCOPE" == "system" ]]; then
    STATE_DIR="$(prefixed_path "/var/lib/oxi-browser-use/deploy-backups")"
  else
    STATE_DIR="${HOME_DIR}/.local/state/oxi-browser-use/deploy-backups"
  fi
fi

# 1. Roll back host binary from .previous (if present)
disk_bin="$(prefixed_path "$INSTALL_BIN")"
rollback_binary "$disk_bin"

# 2. Roll back ONLY oxi-browser-use Native Messaging manifests (never unrelated manifests)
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
  restore_or_remove_file "$mfile" 0644
done

# 3. Roll back per-user admission.json when in user scope
if [[ "$SCOPE" == "user" ]]; then
  adm_file="$(admission_file_path)"
  restore_or_remove_file "$adm_file" 0600
fi

# 4. Roll back ONLY oxi-browser-use.json managed policy on Linux (never unrelated policies)
if [[ "$ROLLBACK_POLICY" == "true" && "$PLATFORM" == "linux" ]]; then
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

    pfile="$(prefixed_path "${base}/policies/managed/oxi-browser-use.json")"
    restore_or_remove_file "$pfile" 0644
  done
fi

log "rollback completed without restarting any running Chrome sessions"
