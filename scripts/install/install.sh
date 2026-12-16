#!/bin/sh
# sshc installer for Linux and macOS (POSIX sh compatible)
# Usage: curl -fsSL https://github.com/bestony/sshc/releases/latest/download/install.sh | sh

if [ -n "${ZSH_VERSION:-}" ]; then
  emulate -L sh 2>/dev/null || emulate sh
fi

set -eu

DEFAULT_DOWNLOAD_BASE="https://github.com/bestony/sshc"
RELEASES_PAGE_URL="https://github.com/bestony/sshc/releases"
MARKER_BEGIN="# >>> sshc installer >>>"
MARKER_END="# <<< sshc installer <<<"

TMP_DIR=""
STAGED_BIN=""
USE_COLOR=0

OPT_VERSION=""
OPT_DIR=""
OPT_ARCH=""
OPT_NO_MODIFY_PATH=0
OPT_NO_COMPLETIONS=0
OPT_UNINSTALL=0
OPT_FORCE=0
OPT_YES=0
OPT_HELP=0

DOWNLOAD_BASE=""
IS_MIRROR=0
ALLOW_HTTP=0
DL_TOOL=""
HASH_TOOL=""

TARGET_OS=""
TARGET_ARCH=""
HOME_DIR=""
IS_ROOT=0
STATE_DIR=""
INSTALL_RECORD=""
INSTALL_DIR=""
TARGET_BIN=""
TARGET_VERSION=""

REC_EXISTS=0
REC_VERSION=""
REC_OS=""
REC_ARCH=""
REC_INSTALL_DIR=""
REC_BINARY_PATH=""
REC_PATH_MODIFIED=0

RC_FILES_LIST=""
COMP_FILES_LIST=""
MAN_DIR_USED=""
MAN_FILES_LIST=""
PATH_MODIFIED_FLAG=0

cleanup() {
  if [ -n "${STAGED_BIN:-}" ] && [ -e "$STAGED_BIN" ]; then
    rm -f "$STAGED_BIN" 2>/dev/null || true
  fi
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR" 2>/dev/null || true
  fi
}

on_signal() {
  cleanup
  exit 1
}

init_color() {
  if [ -z "${NO_COLOR:-}" ] && [ -t 2 ]; then
    USE_COLOR=1
  else
    USE_COLOR=0
  fi
}

log_info() {
  if [ "$USE_COLOR" -eq 1 ]; then
    printf '\033[1;34m==>\033[0m %s\n' "$1"
  else
    printf '==> %s\n' "$1"
  fi
}

log_ok() {
  if [ "$USE_COLOR" -eq 1 ]; then
    printf '\033[1;32m✓\033[0m %s\n' "$1"
  else
    printf 'OK: %s\n' "$1"
  fi
}

log_warn() {
  if [ "$USE_COLOR" -eq 1 ]; then
    printf '\033[1;33mWarning:\033[0m %s\n' "$1" >&2
  else
    printf 'Warning: %s\n' "$1" >&2
  fi
}

die() {
  _die_code="$1"
  _die_step="$2"
  _die_msg="$3"
  _die_hint="${4:-}"
  if [ "$USE_COLOR" -eq 1 ]; then
    printf '\033[1;31mError [%s]:\033[0m %s\n' "$_die_step" "$_die_msg" >&2
  else
    printf 'Error [%s]: %s\n' "$_die_step" "$_die_msg" >&2
  fi
  if [ -n "$_die_hint" ]; then
    printf 'Next step: %s\n' "$_die_hint" >&2
  fi
  exit "$_die_code"
}

die_checksum() {
  _dc_file="$1"
  _dc_expected="$2"
  _dc_actual="$3"
  _dc_hint="$4"
  printf 'checksum mismatch: %s (expected %s, got %s)\n' "$_dc_file" "$_dc_expected" "$_dc_actual" >&2
  if [ -n "$_dc_hint" ]; then
    printf 'Next step: %s\n' "$_dc_hint" >&2
  fi
  exit 1
}

is_truthy() {
  case "${1:-}" in
    1|true|TRUE|True|yes|YES|Yes) return 0 ;;
    *) return 1 ;;
  esac
}

print_usage() {
  cat <<'EOF'
Usage:
  curl -fsSL https://github.com/bestony/sshc/releases/latest/download/install.sh | sh
  curl -fsSL https://github.com/bestony/sshc/releases/latest/download/install.sh | sh -s -- [OPTIONS]

Options:
  --version X.Y.Z     Install a specific stable release (vX.Y.Z also accepted; env: SSHC_VERSION)
  --dir PATH          Installation directory (env: SSHC_INSTALL_DIR)
  --arch ARCH         Override detected architecture: amd64 or arm64 (env: SSHC_ARCH)
  --no-modify-path    Do not modify shell rc files for PATH (env: SSHC_NO_MODIFY_PATH=1)
  --no-completions    Skip shell completions and man pages (env: SSHC_NO_COMPLETIONS=1)
  --force             Reinstall even if up to date or another sshc exists in PATH (env: SSHC_FORCE=1)
  --yes               Non-interactive mode for CI (env: SSHC_YES=1)
  --uninstall         Remove sshc binary, shell snippets, completions, man pages, and install record
  --help, -h          Show this help message

Environment:
  SSHC_DOWNLOAD_BASE  Override download base URL (mirror or local file server)
  XDG_STATE_HOME      Override state directory for install.json (default: ~/.local/state)
  NO_COLOR            Disable colored output when non-empty
EOF
}

validate_semver() {
  _vs_raw="$1"
  _vs_clean="${_vs_raw#v}"
  if [ -z "$_vs_clean" ]; then
    return 1
  fi
  printf '%s\n' "$_vs_clean" | awk '
    /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/ { ok = 1 }
    END { exit(ok ? 0 : 1) }
  '
}

compare_semver() {
  # Prints -1 if $1 < $2, 0 if $1 == $2, 1 if $1 > $2
  awk -v a="$1" -v b="$2" '
    BEGIN {
      split(a, pa, ".")
      split(b, pb, ".")
      for (i = 1; i <= 3; i++) {
        va = pa[i] + 0
        vb = pb[i] + 0
        if (va < vb) { print -1; exit 0 }
        if (va > vb) { print 1; exit 0 }
      }
      print 0
    }
  '
}

parse_args() {
  OPT_VERSION="${SSHC_VERSION:-}"
  OPT_DIR="${SSHC_INSTALL_DIR:-}"
  OPT_ARCH="${SSHC_ARCH:-}"
  if is_truthy "${SSHC_NO_MODIFY_PATH:-}"; then OPT_NO_MODIFY_PATH=1; fi
  if is_truthy "${SSHC_NO_COMPLETIONS:-}"; then OPT_NO_COMPLETIONS=1; fi
  if is_truthy "${SSHC_FORCE:-}"; then OPT_FORCE=1; fi
  if is_truthy "${SSHC_YES:-}"; then OPT_YES=1; fi

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --version)
        if [ "$#" -lt 2 ] || [ -z "$2" ]; then
          die 2 "args" "Missing value for --version" "Pass a stable version such as --version 1.2.3."
        fi
        OPT_VERSION="$2"
        shift 2
        ;;
      --version=*)
        OPT_VERSION="${1#--version=}"
        if [ -z "$OPT_VERSION" ]; then
          die 2 "args" "Missing value for --version" "Pass a stable version such as --version 1.2.3."
        fi
        shift
        ;;
      --dir)
        if [ "$#" -lt 2 ] || [ -z "$2" ]; then
          die 2 "args" "Missing value for --dir" "Pass a target directory path such as --dir ~/.local/bin."
        fi
        OPT_DIR="$2"
        shift 2
        ;;
      --dir=*)
        OPT_DIR="${1#--dir=}"
        if [ -z "$OPT_DIR" ]; then
          die 2 "args" "Missing value for --dir" "Pass a target directory path such as --dir ~/.local/bin."
        fi
        shift
        ;;
      --arch)
        if [ "$#" -lt 2 ] || [ -z "$2" ]; then
          die 2 "args" "Missing value for --arch" "Pass amd64 or arm64."
        fi
        OPT_ARCH="$2"
        shift 2
        ;;
      --arch=*)
        OPT_ARCH="${1#--arch=}"
        if [ -z "$OPT_ARCH" ]; then
          die 2 "args" "Missing value for --arch" "Pass amd64 or arm64."
        fi
        shift
        ;;
      --no-modify-path)
        OPT_NO_MODIFY_PATH=1
        shift
        ;;
      --no-completions)
        OPT_NO_COMPLETIONS=1
        shift
        ;;
      --force)
        OPT_FORCE=1
        shift
        ;;
      --yes)
        OPT_YES=1
        shift
        ;;
      --uninstall)
        OPT_UNINSTALL=1
        shift
        ;;
      --help|-h)
        OPT_HELP=1
        shift
        ;;
      --)
        shift
        if [ "$#" -gt 0 ]; then
          die 2 "args" "Unexpected positional argument: $1" "Run with --help to see supported options."
        fi
        ;;
      -*)
        die 2 "args" "Unknown option: $1" "Run with --help to see supported options."
        ;;
      *)
        die 2 "args" "Unexpected argument: $1" "Run with --help to see supported options."
        ;;
    esac
  done

  if [ "$OPT_HELP" -eq 1 ]; then
    print_usage
    exit 0
  fi

  if [ -n "$OPT_VERSION" ]; then
    if ! validate_semver "$OPT_VERSION"; then
      die 2 "args" "Invalid version format: $OPT_VERSION" "Use stable semantic version X.Y.Z (optional leading v), e.g. 1.2.3."
    fi
    OPT_VERSION="${OPT_VERSION#v}"
  fi
}

expand_tilde() {
  # shellcheck disable=SC2088
  case "$1" in
    "~") printf '%s\n' "$HOME_DIR" ;;
    "~/"*) printf '%s/%s\n' "$HOME_DIR" "${1#~/}" ;;
    *) printf '%s\n' "$1" ;;
  esac
}

strip_trailing_slash() {
  _sts_val="$1"
  while [ "$_sts_val" != "/" ]; do
    case "$_sts_val" in
      */) _sts_val="${_sts_val%/}" ;;
      *) break ;;
    esac
  done
  printf '%s\n' "$_sts_val"
}

resolve_path() {
  # Best-effort physical path resolution (works even if leaf does not yet exist)
  _rp_path="$1"
  if [ -z "$_rp_path" ]; then
    printf '\n'
    return 0
  fi
  case "$_rp_path" in
    /*) ;;
    *) _rp_path="$(pwd)/$_rp_path" ;;
  esac

  _rp_cur="$_rp_path"
  _rp_suffix=""
  while [ ! -e "$_rp_cur" ] && [ ! -L "$_rp_cur" ]; do
    _rp_parent="$(dirname "$_rp_cur")"
    _rp_base="$(basename "$_rp_cur")"
    if [ "$_rp_parent" = "$_rp_cur" ]; then
      break
    fi
    if [ -n "$_rp_suffix" ]; then
      _rp_suffix="$_rp_base/$_rp_suffix"
    else
      _rp_suffix="$_rp_base"
    fi
    _rp_cur="$_rp_parent"
  done

  _rp_hops=0
  while [ -L "$_rp_cur" ] && [ "$_rp_hops" -lt 40 ]; do
    _rp_link="$(readlink "$_rp_cur" 2>/dev/null || true)"
    if [ -z "$_rp_link" ]; then
      break
    fi
    case "$_rp_link" in
      /*) _rp_cur="$_rp_link" ;;
      *) _rp_cur="$(dirname "$_rp_cur")/$_rp_link" ;;
    esac
    _rp_hops=$((_rp_hops + 1))
  done

  if [ -d "$_rp_cur" ]; then
    _rp_phys="$(cd "$_rp_cur" 2>/dev/null && pwd -P || printf '%s' "$_rp_cur")"
  else
    _rp_dir="$(dirname "$_rp_cur")"
    _rp_base="$(basename "$_rp_cur")"
    if [ -d "$_rp_dir" ]; then
      _rp_dir_phys="$(cd "$_rp_dir" 2>/dev/null && pwd -P || printf '%s' "$_rp_dir")"
    else
      _rp_dir_phys="$_rp_dir"
    fi
    if [ "$_rp_dir_phys" = "/" ]; then
      _rp_phys="/$_rp_base"
    else
      _rp_phys="$_rp_dir_phys/$_rp_base"
    fi
  fi

  if [ -n "$_rp_suffix" ]; then
    if [ "$_rp_phys" = "/" ]; then
      _rp_phys="/$_rp_suffix"
    else
      _rp_phys="$_rp_phys/$_rp_suffix"
    fi
  fi
  strip_trailing_slash "$_rp_phys"
}

is_under_dir() {
  _iu_base="$(strip_trailing_slash "$1")"
  _iu_target="$(strip_trailing_slash "$2")"
  if [ "$_iu_target" = "$_iu_base" ]; then
    return 0
  fi
  case "$_iu_target" in
    "$_iu_base"/*) return 0 ;;
    *) return 1 ;;
  esac
}

init_environment() {
  HOME_DIR="${HOME:-}"
  if [ -z "$HOME_DIR" ]; then
    die 1 "env" "HOME environment variable is not set" "Set HOME and retry."
  fi
  HOME_DIR="$(strip_trailing_slash "$HOME_DIR")"

  if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=1
  else
    IS_ROOT=0
  fi

  _state_base="${XDG_STATE_HOME:-}"
  case "$_state_base" in
    /*) ;;
    *) _state_base="$HOME_DIR/.local/state" ;;
  esac
  _state_base="$(strip_trailing_slash "$_state_base")"
  STATE_DIR="$_state_base/sshc"
  INSTALL_RECORD="$STATE_DIR/install.json"

  _ssh_phys="$(resolve_path "$HOME_DIR/.ssh")"
  _state_phys="$(resolve_path "$STATE_DIR")"
  if is_under_dir "$_ssh_phys" "$_state_phys"; then
    die 1 "state" "Refusing to store install.json inside SSH directory: $STATE_DIR" "Set XDG_STATE_HOME outside ~/.ssh and retry."
  fi
}

detect_os() {
  _os_raw="$(uname -s 2>/dev/null || printf 'unknown')"
  case "$_os_raw" in
    Linux)
      TARGET_OS="linux"
      ;;
    Darwin)
      TARGET_OS="darwin"
      ;;
    MINGW*|MSYS*|CYGWIN*)
      die 1 "platform" "Detected Windows environment ($_os_raw); install.sh is for Linux and macOS" "Run install.ps1 in PowerShell instead: irm https://github.com/bestony/sshc/releases/latest/download/install.ps1 | iex"
      ;;
    *)
      die 1 "platform" "Unsupported operating system: $_os_raw" "sshc releases support linux, darwin, and windows (amd64/arm64) only."
      ;;
  esac
}

detect_arch() {
  if [ -n "$OPT_ARCH" ]; then
    _arch_raw="$OPT_ARCH"
  else
    _arch_raw="$(uname -m 2>/dev/null || printf 'unknown')"
  fi

  case "$_arch_raw" in
    x86_64|amd64)
      TARGET_ARCH="amd64"
      ;;
    aarch64|arm64)
      TARGET_ARCH="arm64"
      ;;
    *)
      die 1 "platform" "Unsupported architecture: $_arch_raw" "sshc releases support amd64 and arm64 only (override with --arch amd64|arm64 if detection is wrong)."
      ;;
  esac

  if [ "$TARGET_OS" = "darwin" ] && [ "$TARGET_ARCH" = "amd64" ] && [ -z "$OPT_ARCH" ]; then
    if command -v sysctl >/dev/null 2>&1; then
      _rosetta="$(sysctl -n sysctl.proc_translated 2>/dev/null || true)"
      if [ "$_rosetta" = "1" ]; then
        log_info "Detected Rosetta translation on Apple Silicon; selecting darwin/arm64"
        TARGET_ARCH="arm64"
      fi
    fi
  fi
}

json_escape() {
  SSHC_JSON_IN="$1" awk '
    BEGIN {
      s = ENVIRON["SSHC_JSON_IN"]
      gsub(/\\/, "\\\\", s)
      gsub(/"/, "\\\"", s)
      gsub(/\t/, "\\t", s)
      gsub(/\r/, "\\r", s)
      gsub(/\n/, "\\n", s)
      printf "%s", s
    }
  '
}

read_json_string() {
  _rjs_file="$1"
  _rjs_key="$2"
  awk -v key="$_rjs_key" '
    function unescape(val,    out, i, c, n, nxt) {
      out = ""
      n = length(val)
      for (i = 1; i <= n; i++) {
        c = substr(val, i, 1)
        if (c == "\\" && i < n) {
          i++
          nxt = substr(val, i, 1)
          if (nxt == "t") out = out "\t"
          else if (nxt == "n") out = out "\n"
          else if (nxt == "r") out = out "\r"
          else out = out nxt
        } else {
          out = out c
        }
      }
      return out
    }
    NR == 1 { sub(/^\357\273\277/, "") }
    {
      sub(/\r$/, "")
      pat = "^[[:space:]]*\"" key "\"[[:space:]]*:[[:space:]]*\""
      if (match($0, pat)) {
        rest = substr($0, RSTART + RLENGTH)
        sub(/",[[:space:]]*$/, "", rest)
        sub(/"[[:space:]]*$/, "", rest)
        print unescape(rest)
        exit 0
      }
    }
  ' "$_rjs_file" 2>/dev/null || true
}

read_json_bool() {
  _rjb_file="$1"
  _rjb_key="$2"
  awk -v key="$_rjb_key" '
    NR == 1 { sub(/^\357\273\277/, "") }
    {
      sub(/\r$/, "")
      pat = "^[[:space:]]*\"" key "\"[[:space:]]*:[[:space:]]*true([[:space:]]*,?[[:space:]]*)$"
      if ($0 ~ pat) {
        print "1"
        exit 0
      }
    }
  ' "$_rjb_file" 2>/dev/null || true
}

read_json_array() {
  _rja_file="$1"
  _rja_key="$2"
  awk -v key="$_rja_key" '
    function unescape(val,    out, i, c, n, nxt) {
      out = ""
      n = length(val)
      for (i = 1; i <= n; i++) {
        c = substr(val, i, 1)
        if (c == "\\" && i < n) {
          i++
          nxt = substr(val, i, 1)
          if (nxt == "t") out = out "\t"
          else if (nxt == "n") out = out "\n"
          else if (nxt == "r") out = out "\r"
          else out = out nxt
        } else {
          out = out c
        }
      }
      return out
    }
    NR == 1 { sub(/^\357\273\277/, "") }
    {
      sub(/\r$/, "")
      if (!in_arr) {
        start_empty = "^[[:space:]]*\"" key "\"[[:space:]]*:[[:space:]]*\\[[[:space:]]*\\]"
        if ($0 ~ start_empty) {
          exit 0
        }
        start_pat = "^[[:space:]]*\"" key "\"[[:space:]]*:[[:space:]]*\\["
        if ($0 ~ start_pat) {
          in_arr = 1
        }
        next
      }
      if ($0 ~ /^[[:space:]]*\]/) {
        exit 0
      }
      if (match($0, /^[[:space:]]*"/)) {
        rest = substr($0, RSTART + RLENGTH)
        sub(/",[[:space:]]*$/, "", rest)
        sub(/"[[:space:]]*$/, "", rest)
        print unescape(rest)
      }
    }
  ' "$_rja_file" 2>/dev/null || true
}

verify_path_owned_private() {
  _vpo_path="$1"
  _vpo_label="$2"
  if [ -L "$_vpo_path" ]; then
    die 1 "state" "Refusing symlink for $_vpo_label: $_vpo_path" "Remove the symlink or set XDG_STATE_HOME to a private directory."
  fi
  # shellcheck disable=SC2012
  _vpo_meta="$(ls -ldn -- "$_vpo_path" 2>/dev/null | awk '{print $1 " " $3}')"
  _vpo_mode="${_vpo_meta%% *}"
  _vpo_uid="${_vpo_meta#* }"
  _vpo_me="$(id -u)"
  if [ -z "$_vpo_mode" ] || [ "$_vpo_uid" != "$_vpo_me" ]; then
    die 1 "state" "Untrusted owner on $_vpo_label: $_vpo_path" "Ensure $_vpo_path is owned by the current user (uid $_vpo_me)."
  fi
  case "$_vpo_mode" in
    ?????w*|????????w*)
      die 1 "state" "Insecure group/world-writable permissions on $_vpo_label: $_vpo_path ($_vpo_mode)" "Restrict permissions (chmod 0700 on state dir / 0600 on install.json) and retry."
      ;;
  esac
}

load_install_record() {
  REC_EXISTS=0
  REC_VERSION=""
  REC_OS=""
  REC_ARCH=""
  REC_INSTALL_DIR=""
  REC_BINARY_PATH=""
  REC_PATH_MODIFIED=0

  if [ -L "$STATE_DIR" ]; then
    die 1 "state" "Refusing symlink for state directory: $STATE_DIR" "Remove the symlink or set XDG_STATE_HOME to a private directory."
  fi
  if [ -L "$INSTALL_RECORD" ]; then
    die 1 "state" "Refusing symlink for install record: $INSTALL_RECORD" "Remove the symlink at $INSTALL_RECORD and retry."
  fi
  if [ -d "$INSTALL_RECORD" ]; then
    die 1 "state" "Install record path is a directory: $INSTALL_RECORD" "Remove the directory at $INSTALL_RECORD and retry."
  fi
  if [ ! -e "$INSTALL_RECORD" ]; then
    return 0
  fi
  if [ ! -f "$INSTALL_RECORD" ] || [ ! -r "$INSTALL_RECORD" ]; then
    die 1 "state" "Install record is not a readable regular file: $INSTALL_RECORD" "Inspect permissions on $INSTALL_RECORD and retry."
  fi

  verify_path_owned_private "$STATE_DIR" "state directory"
  verify_path_owned_private "$INSTALL_RECORD" "install record"

  REC_VERSION="$(read_json_string "$INSTALL_RECORD" "version")"
  REC_OS="$(read_json_string "$INSTALL_RECORD" "os")"
  REC_ARCH="$(read_json_string "$INSTALL_RECORD" "arch")"
  REC_INSTALL_DIR="$(read_json_string "$INSTALL_RECORD" "install_dir")"
  REC_BINARY_PATH="$(read_json_string "$INSTALL_RECORD" "binary_path")"
  if [ "$(read_json_bool "$INSTALL_RECORD" "path_modified")" = "1" ]; then
    REC_PATH_MODIFIED=1
  fi
  if [ -n "$REC_BINARY_PATH" ] || [ -n "$REC_INSTALL_DIR" ]; then
    REC_EXISTS=1
  fi
}

normalize_abs_dir() {
  _nad_in="$1"
  case "$_nad_in" in
    /*) _nad_abs="$_nad_in" ;;
    *) _nad_abs="$(pwd)/$_nad_in" ;;
  esac
  if [ -d "$_nad_abs" ]; then
    if _nad_resolved="$(cd "$_nad_abs" 2>/dev/null && pwd)"; then
      strip_trailing_slash "$_nad_resolved"
    else
      strip_trailing_slash "$_nad_abs"
    fi
    return 0
  fi
  _nad_parent="$(dirname "$_nad_abs")"
  _nad_base="$(basename "$_nad_abs")"
  if [ -d "$_nad_parent" ]; then
    if ! _nad_p="$(cd "$_nad_parent" 2>/dev/null && pwd)"; then
      _nad_p="$_nad_parent"
    fi
    _nad_p="$(strip_trailing_slash "$_nad_p")"
    if [ "$_nad_p" = "/" ]; then
      printf '/%s\n' "$_nad_base"
    else
      printf '%s/%s\n' "$_nad_p" "$_nad_base"
    fi
    return 0
  fi
  strip_trailing_slash "$_nad_abs"
}

resolve_install_dir() {
  if [ -n "$OPT_DIR" ]; then
    INSTALL_DIR="$(expand_tilde "$OPT_DIR")"
  elif [ "$REC_EXISTS" -eq 1 ] && [ -n "$REC_INSTALL_DIR" ]; then
    INSTALL_DIR="$REC_INSTALL_DIR"
  elif [ "$IS_ROOT" -eq 1 ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="$HOME_DIR/.local/bin"
  fi
  INSTALL_DIR="$(normalize_abs_dir "$INSTALL_DIR")"
  INSTALL_DIR="$(strip_trailing_slash "$INSTALL_DIR")"
  if [ "$INSTALL_DIR" = "/" ]; then
    TARGET_BIN="/sshc"
  else
    TARGET_BIN="$INSTALL_DIR/sshc"
  fi
}

suggest_pkg_manager_upgrade() {
  _spm_raw="$1"
  _spm_phys="$2"
  case "$_spm_raw:$_spm_phys" in
    *"/Cellar/"*|*"/opt/homebrew/"*|*"/home/linuxbrew/.linuxbrew/"*|*"/.linuxbrew/"*)
      printf 'brew upgrade sshc\n'
      return 0
      ;;
  esac
  if [ "$_spm_raw" = "/usr/bin/sshc" ] || [ "$_spm_raw" = "/bin/sshc" ] || [ "$_spm_phys" = "/usr/bin/sshc" ] || [ "$_spm_phys" = "/bin/sshc" ]; then
    if [ -f "/var/lib/dpkg/info/sshc.list" ]; then
      printf 'sudo apt update && sudo apt upgrade sshc\n'
      return 0
    fi
    for _dpkg_f in /var/lib/dpkg/info/sshc:*.list; do
      if [ -f "$_dpkg_f" ]; then
        printf 'sudo apt update && sudo apt upgrade sshc\n'
        return 0
      fi
    done
    if [ -d "/var/lib/rpm" ] || [ -d "/usr/lib/sysimage/rpm" ]; then
      if command -v dnf >/dev/null 2>&1; then
        printf 'sudo dnf upgrade sshc\n'
        return 0
      elif command -v zypper >/dev/null 2>&1; then
        printf 'sudo zypper update sshc\n'
        return 0
      elif command -v yum >/dev/null 2>&1; then
        printf 'sudo yum upgrade sshc\n'
        return 0
      fi
    fi
  fi
  printf '\n'
}

check_existing_path_conflict() {
  if [ "$OPT_FORCE" -eq 1 ]; then
    return 0
  fi

  _rec_phys=""
  if [ "$REC_EXISTS" -eq 1 ] && [ -n "$REC_BINARY_PATH" ]; then
    _rec_phys="$(resolve_path "$REC_BINARY_PATH")"
  fi

  _old_ifs="$IFS"
  IFS=":"
  set -f
  # shellcheck disable=SC2086
  set -- ${PATH:-}
  set +f
  IFS="$_old_ifs"

  for _pdir in "$@"; do
    if [ -z "$_pdir" ]; then
      _pdir="."
    fi
    _cand="$(strip_trailing_slash "$_pdir")/sshc"
    if [ -f "$_cand" ] && [ -x "$_cand" ]; then
      _cand_phys="$(resolve_path "$_cand")"
      if [ -n "$_rec_phys" ] && [ "$_cand_phys" = "$_rec_phys" ]; then
        continue
      fi
      _upgrade_cmd="$(suggest_pkg_manager_upgrade "$_cand" "$_cand_phys")"
      if [ -n "$_upgrade_cmd" ]; then
        die 1 "conflict" "Found existing sshc at $_cand (managed outside this installer)" "Upgrade with '$_upgrade_cmd', or re-run with --force to install a separate copy."
      else
        die 1 "conflict" "Found existing sshc at $_cand that was not installed by this installer" "Upgrade it via its original package manager, remove it, or re-run with --force."
      fi
    fi
  done
}

sudo_install_hint() {
  _sih_args=""
  if [ -n "$OPT_VERSION" ]; then
    _sih_args="$_sih_args --version $OPT_VERSION"
  fi
  if [ -n "$OPT_DIR" ]; then
    _sih_args="$_sih_args --dir '$INSTALL_DIR'"
  fi
  if [ -n "$OPT_ARCH" ]; then
    _sih_args="$_sih_args --arch $OPT_ARCH"
  fi
  if [ "$OPT_NO_MODIFY_PATH" -eq 1 ]; then
    _sih_args="$_sih_args --no-modify-path"
  fi
  if [ "$OPT_NO_COMPLETIONS" -eq 1 ]; then
    _sih_args="$_sih_args --no-completions"
  fi
  if [ "$OPT_FORCE" -eq 1 ]; then
    _sih_args="$_sih_args --force"
  fi
  if [ -n "$_sih_args" ]; then
    printf "curl -fsSL %s/releases/latest/download/install.sh | sudo sh -s --%s\n" "$DEFAULT_DOWNLOAD_BASE" "$_sih_args"
  else
    printf "curl -fsSL %s/releases/latest/download/install.sh | sudo sh\n" "$DEFAULT_DOWNLOAD_BASE"
  fi
}

check_dir_writable() {
  _cdw_dir="$1"
  _cdw_probe="$_cdw_dir"
  while [ ! -e "$_cdw_probe" ]; do
    _cdw_parent="$(dirname "$_cdw_probe")"
    if [ "$_cdw_parent" = "$_cdw_probe" ]; then
      break
    fi
    _cdw_probe="$_cdw_parent"
  done

  if [ -e "$_cdw_dir" ] && [ ! -d "$_cdw_dir" ]; then
    die 1 "permissions" "Install path exists and is not a directory: $_cdw_dir" "Choose another directory with --dir PATH."
  fi

  if [ ! -w "$_cdw_probe" ]; then
    die 1 "permissions" "No write permission for directory: $_cdw_dir" "Choose a writable --dir PATH, or run with sudo: $(sudo_install_hint)"
  fi
}

is_loopback_http_url() {
  _ilh_rest="${1#http://}"
  if [ "$_ilh_rest" = "$1" ]; then
    return 1
  fi
  _ilh_auth="${_ilh_rest%%/*}"
  case "$_ilh_auth" in
    *@*|*\?*|*\#*) return 1 ;;
  esac
  case "$_ilh_auth" in
    127.0.0.1|localhost|\[::1\]) return 0 ;;
    127.0.0.1:*)
      _ilh_port="${_ilh_auth#127.0.0.1:}"
      case "$_ilh_port" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac
      ;;
    localhost:*)
      _ilh_port="${_ilh_auth#localhost:}"
      case "$_ilh_port" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac
      ;;
    \[::1\]:*)
      _ilh_port="${_ilh_auth#\[::1\]:}"
      case "$_ilh_port" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac
      ;;
    *) return 1 ;;
  esac
}

init_download_config() {
  if [ -n "${SSHC_DOWNLOAD_BASE:-}" ]; then
    DOWNLOAD_BASE="$(strip_trailing_slash "$SSHC_DOWNLOAD_BASE")"
    IS_MIRROR=1
  else
    DOWNLOAD_BASE="$DEFAULT_DOWNLOAD_BASE"
    IS_MIRROR=0
  fi

  case "$DOWNLOAD_BASE" in
    https://*)
      ALLOW_HTTP=0
      ;;
    *)
      if is_loopback_http_url "$DOWNLOAD_BASE"; then
        ALLOW_HTTP=1
      else
        die 1 "download" "Refusing insecure non-HTTPS download base: $DOWNLOAD_BASE" "Use an https:// URL for SSHC_DOWNLOAD_BASE."
      fi
      ;;
  esac

  if command -v curl >/dev/null 2>&1; then
    DL_TOOL="curl"
  elif command -v wget >/dev/null 2>&1; then
    DL_TOOL="wget"
  else
    die 1 "download" "Neither curl nor wget is installed" "Install curl or wget and retry."
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    HASH_TOOL="sha256sum"
  elif command -v shasum >/dev/null 2>&1; then
    HASH_TOOL="shasum"
  elif command -v openssl >/dev/null 2>&1; then
    HASH_TOOL="openssl"
  else
    die 1 "verify" "No SHA-256 verification tool found (checked sha256sum, shasum, openssl)" "Install coreutils (sha256sum), perl/shasum, or openssl and retry."
  fi

  if [ "$IS_MIRROR" -eq 1 ]; then
    if [ "$USE_COLOR" -eq 1 ]; then
      printf '\033[1;33mWarning:\033[0m Using custom download base (%s); checksums.txt will also be downloaded from this mirror.\n' "$DOWNLOAD_BASE"
    else
      printf 'Warning: Using custom download base (%s); checksums.txt will also be downloaded from this mirror.\n' "$DOWNLOAD_BASE"
    fi
  fi
}

resolve_latest_version() {
  _rlv_url="$DOWNLOAD_BASE/releases/latest"
  _rlv_final=""

  if [ "$DL_TOOL" = "curl" ]; then
    if [ "$ALLOW_HTTP" -eq 1 ]; then
      _rlv_final="$(curl -fsSL -I -o /dev/null -w '%{url_effective}' "$_rlv_url" 2>/dev/null || curl -fsSL -o /dev/null -w '%{url_effective}' "$_rlv_url" 2>/dev/null || true)"
    else
      _rlv_final="$(curl -fsSL --proto '=https' --tlsv1.2 -I -o /dev/null -w '%{url_effective}' "$_rlv_url" 2>/dev/null || curl -fsSL --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$_rlv_url" 2>/dev/null || true)"
    fi
  else
    if [ "$ALLOW_HTTP" -eq 1 ]; then
      _rlv_headers="$(wget --spider -S "$_rlv_url" 2>&1 || true)"
    elif wget --help 2>&1 | grep -q -- '--https-only'; then
      _rlv_headers="$(wget --https-only --max-redirect=10 --spider -S "$_rlv_url" 2>&1 || true)"
    else
      _rlv_headers="$(wget --spider -S "$_rlv_url" 2>&1 || true)"
    fi
    _rlv_final="$(printf '%s\n' "$_rlv_headers" | awk '
      /^[[:space:]]*[Ll]ocation:[[:space:]]*/ {
        sub(/^[[:space:]]*[Ll]ocation:[[:space:]]*/, "")
        sub(/\r$/, "")
        last = $0
      }
      END { print last }
    ')"
  fi

  _rlv_final="$(printf '%s' "$_rlv_final" | tr -d '\r' | sed 's/[?#].*$//')"
  _rlv_tag="${_rlv_final##*/}"
  case "$_rlv_tag" in
    v*)
      _rlv_ver="${_rlv_tag#v}"
      ;;
    *)
      _rlv_ver=""
      ;;
  esac

  if [ -z "$_rlv_ver" ] || ! validate_semver "$_rlv_ver"; then
    die 1 "version" "Failed to resolve latest release version from $_rlv_url" "Check network connectivity or pass --version X.Y.Z. Releases: $RELEASES_PAGE_URL"
  fi
  TARGET_VERSION="$_rlv_ver"
}

download_file() {
  _df_url="$1"
  _df_out="$2"
  if [ "$DL_TOOL" = "curl" ]; then
    if [ "$ALLOW_HTTP" -eq 1 ]; then
      curl -fsSL -o "$_df_out" "$_df_url"
    else
      curl -fsSL --proto '=https' --tlsv1.2 -o "$_df_out" "$_df_url"
    fi
  else
    if [ "$ALLOW_HTTP" -eq 1 ]; then
      wget -q -O "$_df_out" "$_df_url"
    elif wget --help 2>&1 | grep -q -- '--https-only'; then
      wget -q --https-only -O "$_df_out" "$_df_url"
    else
      wget -q -O "$_df_out" "$_df_url"
    fi
  fi
}

compute_sha256() {
  _cs_file="$1"
  case "$HASH_TOOL" in
    sha256sum)
      sha256sum "$_cs_file" | awk '{print tolower($1)}'
      ;;
    shasum)
      shasum -a 256 "$_cs_file" | awk '{print tolower($1)}'
      ;;
    openssl)
      openssl dgst -sha256 "$_cs_file" | awk '{print tolower($NF)}'
      ;;
    *)
      return 1
      ;;
  esac
}

lookup_checksum() {
  _lc_manifest="$1"
  _lc_name="$2"
  awk -v target="$_lc_name" '
    NR == 1 { sub(/^\357\273\277/, "") }
    {
      sub(/\r$/, "")
      if (NF == 2 && $2 == target && $1 ~ /^[0-9a-fA-F]{64}$/) {
        count++
        digest = tolower($1)
      }
    }
    END {
      if (count == 1) {
        print digest
        exit 0
      }
      exit 1
    }
  ' "$_lc_manifest"
}

append_list_item() {
  _ali_cur="$1"
  _ali_item="$2"
  if [ -z "$_ali_item" ]; then
    printf '%s' "$_ali_cur"
    return 0
  fi
  if [ -z "$_ali_cur" ]; then
    printf '%s' "$_ali_item"
    return 0
  fi
  _ali_found="$(printf '%s\n' "$_ali_cur" | awk -v x="$_ali_item" '$0 == x { f = 1 } END { print (f ? "1" : "0") }')"
  if [ "$_ali_found" = "1" ]; then
    printf '%s' "$_ali_cur"
  else
    printf '%s\n%s' "$_ali_cur" "$_ali_item"
  fi
}

atomic_write_from_file() {
  _aw_src="$1"
  _aw_dest="$2"
  _aw_mode="$3"
  _aw_target="$_aw_dest"
  if [ -L "$_aw_dest" ]; then
    _aw_target="$(resolve_path "$_aw_dest")"
  fi
  if [ -d "$_aw_target" ]; then
    return 1
  fi
  _aw_dir="$(dirname "$_aw_target")"
  mkdir -p "$_aw_dir" || return 1
  _aw_tmp="$_aw_dir/.$(basename "$_aw_target").tmp.$$"
  if ! cp "$_aw_src" "$_aw_tmp"; then
    rm -f "$_aw_tmp"
    return 1
  fi
  if [ -n "$_aw_mode" ]; then
    if ! chmod "$_aw_mode" "$_aw_tmp"; then
      rm -f "$_aw_tmp"
      return 1
    fi
  fi
  if ! mv -f "$_aw_tmp" "$_aw_target"; then
    rm -f "$_aw_tmp"
    return 1
  fi
}

upsert_marked_block() {
  _umb_file="$1"
  _umb_block="$2"
  _umb_target="$_umb_file"
  if [ -L "$_umb_file" ]; then
    _umb_target="$(resolve_path "$_umb_file")"
  fi
  _umb_dir="$(dirname "$_umb_target")"
  mkdir -p "$_umb_dir"

  _umb_out="$TMP_DIR/rc-out.$$"
  if [ -f "$_umb_target" ]; then
    _umb_has_markers="$(awk -v b="$MARKER_BEGIN" -v e="$MARKER_END" '
      { line = $0; sub(/\r$/, "", line) }
      line == b { has_b = 1 }
      line == e && has_b { has_e = 1 }
      END { print (has_b && has_e ? "1" : "0") }
    ' "$_umb_target")"

    if [ "$_umb_has_markers" = "1" ]; then
      awk -v b="$MARKER_BEGIN" -v e="$MARKER_END" -v blk="$_umb_block" '
        {
          line = $0
          sub(/\r$/, "", line)
          if (!replaced && line == b) {
            in_blk = 1
            while ((getline bline < blk) > 0) {
              print bline
            }
            close(blk)
            replaced = 1
            next
          }
          if (in_blk) {
            if (line == e) {
              in_blk = 0
            }
            next
          }
          print $0
        }
      ' "$_umb_target" > "$_umb_out"
    else
      cp "$_umb_target" "$_umb_out"
      if [ -s "$_umb_out" ]; then
        _umb_last="$(tail -c 1 "$_umb_out" | wc -l | awk '{print $1}')"
        if [ "$_umb_last" -eq 0 ]; then
          printf '\n' >> "$_umb_out"
        fi
      fi
      cat "$_umb_block" >> "$_umb_out"
    fi
  else
    cp "$_umb_block" "$_umb_out"
  fi

  _umb_tmp="$_umb_dir/.$(basename "$_umb_target").tmp.$$"
  cp "$_umb_out" "$_umb_tmp"
  if [ -f "$_umb_target" ]; then
    _umb_perm_tmp="$_umb_dir/.$(basename "$_umb_target").perm.$$"
    if cp -p "$_umb_target" "$_umb_perm_tmp" 2>/dev/null && cat "$_umb_out" > "$_umb_perm_tmp" 2>/dev/null; then
      rm -f "$_umb_tmp"
      _umb_tmp="$_umb_perm_tmp"
    else
      rm -f "$_umb_perm_tmp" 2>/dev/null || true
    fi
  fi
  mv -f "$_umb_tmp" "$_umb_target"
  rm -f "$_umb_out"
}

remove_marked_block() {
  _rmb_file="$1"
  _rmb_delete_if_empty="${2:-0}"
  if [ ! -e "$_rmb_file" ] && [ ! -L "$_rmb_file" ]; then
    return 0
  fi
  _rmb_target="$_rmb_file"
  if [ -L "$_rmb_file" ]; then
    _rmb_target="$(resolve_path "$_rmb_file")"
  fi
  if [ ! -f "$_rmb_target" ]; then
    return 0
  fi

  _rmb_has="$(awk -v b="$MARKER_BEGIN" -v e="$MARKER_END" '
    { line = $0; sub(/\r$/, "", line) }
    line == b { has_b = 1 }
    line == e && has_b { has_e = 1 }
    END { print (has_b && has_e ? "1" : "0") }
  ' "$_rmb_target")"
  if [ "$_rmb_has" != "1" ]; then
    return 0
  fi

  _rmb_dir="$(dirname "$_rmb_target")"
  _rmb_tmp="$_rmb_dir/.$(basename "$_rmb_target").tmp.$$"
  awk -v b="$MARKER_BEGIN" -v e="$MARKER_END" '
    {
      line = $0
      sub(/\r$/, "", line)
      if (!in_blk && line == b) {
        in_blk = 1
        next
      }
      if (in_blk) {
        if (line == e) {
          in_blk = 0
        }
        next
      }
      print $0
    }
  ' "$_rmb_target" > "$_rmb_tmp"

  if [ "$_rmb_delete_if_empty" -eq 1 ]; then
    _rmb_nonblank="$(awk 'NF > 0 { c++ } END { print c + 0 }' "$_rmb_tmp")"
    if [ "$_rmb_nonblank" -eq 0 ]; then
      rm -f "$_rmb_tmp" "$_rmb_target"
      return 0
    fi
  fi

  _rmb_perm_tmp="$_rmb_dir/.$(basename "$_rmb_target").perm.$$"
  if cp -p "$_rmb_target" "$_rmb_perm_tmp" 2>/dev/null && cat "$_rmb_tmp" > "$_rmb_perm_tmp" 2>/dev/null; then
    rm -f "$_rmb_tmp"
    _rmb_tmp="$_rmb_perm_tmp"
  else
    rm -f "$_rmb_perm_tmp" 2>/dev/null || true
  fi
  mv -f "$_rmb_tmp" "$_rmb_target"
}

install_completions_and_man() {
  ZSH_COMP_DIR=""
  ZSH_COMP_INSTALLED=0
  if [ "$OPT_NO_COMPLETIONS" -eq 1 ]; then
    log_info "Skipping shell completions and man pages (--no-completions)"
    return 0
  fi

  if [ "$IS_ROOT" -eq 1 ]; then
    _bash_comp="/usr/local/share/bash-completion/completions/sshc"
    ZSH_COMP_DIR="/usr/local/share/zsh/site-functions"
    _zsh_comp="$ZSH_COMP_DIR/_sshc"
    _fish_comp="/usr/local/share/fish/vendor_completions.d/sshc.fish"
    _man_dir="/usr/local/share/man"
  else
    _data_home="${XDG_DATA_HOME:-}"
    case "$_data_home" in
      /*) ;;
      *) _data_home="$HOME_DIR/.local/share" ;;
    esac
    _data_home="$(strip_trailing_slash "$_data_home")"

    _cfg_home="${XDG_CONFIG_HOME:-}"
    case "$_cfg_home" in
      /*) ;;
      *) _cfg_home="$HOME_DIR/.config" ;;
    esac
    _cfg_home="$(strip_trailing_slash "$_cfg_home")"

    _bash_comp="$_data_home/bash-completion/completions/sshc"
    ZSH_COMP_DIR="$_data_home/zsh/site-functions"
    _zsh_comp="$ZSH_COMP_DIR/_sshc"
    _fish_comp="$_cfg_home/fish/completions/sshc.fish"
    _man_dir="$_data_home/man"
  fi

  log_info "Generating shell completions (bash, zsh, fish)"

  _tmp_comp="$TMP_DIR/comp.out"
  if "$TARGET_BIN" completion bash > "$_tmp_comp" 2>/dev/null && [ -s "$_tmp_comp" ]; then
    if atomic_write_from_file "$_tmp_comp" "$_bash_comp" 0644 2>/dev/null; then
      COMP_FILES_LIST="$(append_list_item "$COMP_FILES_LIST" "$_bash_comp")"
      if [ ! -f "/usr/share/bash-completion/bash_completion" ] \
        && [ ! -f "/etc/bash_completion" ] \
        && [ ! -f "/usr/local/etc/profile.d/bash_completion.sh" ] \
        && [ ! -f "/opt/homebrew/etc/profile.d/bash_completion.sh" ]; then
        log_info "Note: install bash-completion 2.x to auto-load bash completions from $_bash_comp"
      fi
    else
      log_warn "Failed to write bash completion to $_bash_comp; continuing without rollback."
    fi
  else
    log_warn "Failed to generate bash completion; continuing without rollback."
  fi

  if "$TARGET_BIN" completion zsh > "$_tmp_comp" 2>/dev/null && [ -s "$_tmp_comp" ]; then
    if atomic_write_from_file "$_tmp_comp" "$_zsh_comp" 0644 2>/dev/null; then
      COMP_FILES_LIST="$(append_list_item "$COMP_FILES_LIST" "$_zsh_comp")"
      ZSH_COMP_INSTALLED=1
    else
      log_warn "Failed to write zsh completion to $_zsh_comp; continuing without rollback."
    fi
  else
    log_warn "Failed to generate zsh completion; continuing without rollback."
  fi

  if "$TARGET_BIN" completion fish > "$_tmp_comp" 2>/dev/null && [ -s "$_tmp_comp" ]; then
    if atomic_write_from_file "$_tmp_comp" "$_fish_comp" 0644 2>/dev/null; then
      COMP_FILES_LIST="$(append_list_item "$COMP_FILES_LIST" "$_fish_comp")"
    else
      log_warn "Failed to write fish completion to $_fish_comp; continuing without rollback."
    fi
  else
    log_warn "Failed to generate fish completion; continuing without rollback."
  fi

  log_info "Generating man pages in $_man_dir"
  _man_stage="$TMP_DIR/man"
  rm -rf "$_man_stage"
  if "$TARGET_BIN" man --dir "$_man_stage" >/dev/null 2>&1; then
    _man_ok=1
    for _sec in man1 man5; do
      if [ -d "$_man_stage/$_sec" ]; then
        for _sf in "$_man_stage/$_sec"/*; do
          if [ -f "$_sf" ]; then
            _dest_mf="$_man_dir/$_sec/$(basename "$_sf")"
            if atomic_write_from_file "$_sf" "$_dest_mf" 0644 2>/dev/null; then
              MAN_FILES_LIST="$(append_list_item "$MAN_FILES_LIST" "$_dest_mf")"
            else
              _man_ok=0
            fi
          fi
        done
      fi
    done
    if [ -n "$MAN_FILES_LIST" ]; then
      MAN_DIR_USED="$_man_dir"
    fi
    if [ "$_man_ok" -eq 0 ]; then
      log_warn "Some man pages could not be written to $_man_dir; continuing without rollback."
    fi
    if command -v man >/dev/null 2>&1; then
      if ! PATH="$INSTALL_DIR:${PATH:-}" man -w sshc >/dev/null 2>&1; then
        log_info "Note: man did not find sshc automatically; add to your shell config if needed: export MANPATH=\"$_man_dir:\${MANPATH:-}\""
      fi
    fi
  else
    log_warn "Failed to generate man pages in $_man_dir; continuing without rollback."
  fi
}

extract_marked_block() {
  _emb_file="$1"
  if [ ! -f "$_emb_file" ]; then
    return 0
  fi
  awk -v b="$MARKER_BEGIN" -v e="$MARKER_END" '
    {
      line = $0
      sub(/\r$/, "", line)
      if (!in_blk && line == b) {
        in_blk = 1
        next
      }
      if (in_blk) {
        if (line == e) {
          exit 0
        }
        print line
      }
    }
  ' "$_emb_file" 2>/dev/null || true
}

configure_shell_rc() {
  _in_path=0
  case ":${PATH:-}:" in
    *":$INSTALL_DIR:"*) _in_path=1 ;;
  esac

  _shell_name="$(basename "${SHELL:-sh}")"
  _cfg_home="${XDG_CONFIG_HOME:-}"
  case "$_cfg_home" in
    /*) ;;
    *) _cfg_home="$HOME_DIR/.config" ;;
  esac
  _cfg_home="$(strip_trailing_slash "$_cfg_home")"

  case "$_shell_name" in
    zsh)
      _zdot="${ZDOTDIR:-$HOME_DIR}"
      _rc_file="$(strip_trailing_slash "$_zdot")/.zshrc"
      ;;
    bash)
      if [ "$TARGET_OS" = "darwin" ]; then
        _rc_file="$HOME_DIR/.bash_profile"
      else
        _rc_file="$HOME_DIR/.bashrc"
      fi
      ;;
    fish)
      _rc_file="$_cfg_home/fish/conf.d/sshc.fish"
      ;;
    *)
      _rc_file="$HOME_DIR/.profile"
      ;;
  esac

  _existing_blk="$(extract_marked_block "$_rc_file")"
  _existing_path_line=""
  _existing_zsh_comp=""
  if [ -n "$_existing_blk" ]; then
    _existing_path_line="$(printf '%s\n' "$_existing_blk" | awk '/export PATH=|fish_add_path/ { print; exit }')"
    _existing_zsh_comp="$(printf '%s\n' "$_existing_blk" | awk '/^fpath=/ || in_c { in_c = 1; print }')"
  fi

  _need_path=0
  if [ "$OPT_NO_MODIFY_PATH" -eq 0 ]; then
    if [ "$_in_path" -eq 0 ] || [ "$REC_PATH_MODIFIED" -eq 1 ]; then
      _need_path=1
    fi
  fi

  _need_zsh_fpath=0
  if [ "$_shell_name" = "zsh" ] && [ "$IS_ROOT" -eq 0 ] && [ "${ZSH_COMP_INSTALLED:-0}" -eq 1 ] && [ -n "${ZSH_COMP_DIR:-}" ]; then
    _need_zsh_fpath=1
  fi

  if [ "$OPT_NO_MODIFY_PATH" -eq 1 ] && [ "$_in_path" -eq 0 ]; then
    log_info "Skipping PATH modification (--no-modify-path); add manually: export PATH=\"$INSTALL_DIR:\$PATH\""
  fi

  if [ "$_need_path" -eq 0 ] && [ "$_need_zsh_fpath" -eq 0 ]; then
    if [ -n "$_existing_path_line" ] || [ "$REC_PATH_MODIFIED" -eq 1 ]; then
      PATH_MODIFIED_FLAG=1
    fi
    return 0
  fi

  _blk="$TMP_DIR/rc-block.txt"
  {
    printf '%s\n' "$MARKER_BEGIN"
    if [ "$_shell_name" = "fish" ]; then
      if [ "$_need_path" -eq 1 ]; then
        printf 'fish_add_path --prepend "%s"\n' "$INSTALL_DIR"
      elif [ -n "$_existing_path_line" ]; then
        printf '%s\n' "$_existing_path_line"
      fi
    else
      if [ "$_need_path" -eq 1 ]; then
        # shellcheck disable=SC2016
        printf 'case ":$PATH:" in *":%s:"*) ;; *) export PATH="%s:$PATH" ;; esac\n' "$INSTALL_DIR" "$INSTALL_DIR"
      elif [ -n "$_existing_path_line" ]; then
        printf '%s\n' "$_existing_path_line"
      fi
      if [ "$_need_zsh_fpath" -eq 1 ]; then
        # shellcheck disable=SC2016
        printf 'fpath=("%s" $fpath)\n' "$ZSH_COMP_DIR"
        # shellcheck disable=SC2016
        printf 'if [ -n "${ZSH_VERSION:-}" ] && (( $+functions[compdef] )); then\n'
        printf '  autoload -Uz _sshc && compdef _sshc sshc\n'
        printf 'fi\n'
      elif [ "$_shell_name" = "zsh" ] && [ "$OPT_NO_COMPLETIONS" -eq 1 ] && [ -n "$_existing_zsh_comp" ]; then
        printf '%s\n' "$_existing_zsh_comp"
      fi
    fi
    printf '%s\n' "$MARKER_END"
  } > "$_blk"

  upsert_marked_block "$_rc_file" "$_blk"
  RC_FILES_LIST="$(append_list_item "$RC_FILES_LIST" "$_rc_file")"
  if [ "$_need_path" -eq 1 ] || [ -n "$_existing_path_line" ]; then
    PATH_MODIFIED_FLAG=1
  fi

  if [ "$_need_path" -eq 1 ] && [ "$_in_path" -eq 0 ]; then
    if [ "$_shell_name" = "fish" ]; then
      log_info "Updated $_rc_file; reopen your terminal or run: fish_add_path --prepend \"$INSTALL_DIR\""
    else
      log_info "Updated $_rc_file; reopen your terminal or run: export PATH=\"$INSTALL_DIR:\$PATH\""
    fi
  else
    log_info "Updated $_rc_file"
  fi
}

write_json_array() {
  _wja_name="$1"
  _wja_list="$2"
  _wja_comma="$3"
  if [ -z "$_wja_list" ]; then
    printf '  "%s": []%s\n' "$_wja_name" "$_wja_comma"
    return 0
  fi
  printf '  "%s": [\n' "$_wja_name"
  _wja_count="$(printf '%s\n' "$_wja_list" | wc -l | awk '{print $1}')"
  _wja_i=0
  printf '%s\n' "$_wja_list" | while IFS= read -r _wja_item; do
    _wja_i=$((_wja_i + 1))
    _wja_esc="$(json_escape "$_wja_item")"
    if [ "$_wja_i" -lt "$_wja_count" ]; then
      printf '    "%s",\n' "$_wja_esc"
    else
      printf '    "%s"\n' "$_wja_esc"
    fi
  done
  printf '  ]%s\n' "$_wja_comma"
}

write_install_record() {
  # Preserve previously recorded rc/completion/man files if upgrading
  if [ "$REC_EXISTS" -eq 1 ] && [ -f "$INSTALL_RECORD" ]; then
    _prev_rcs="$(read_json_array "$INSTALL_RECORD" "rc_files")"
    if [ -n "$_prev_rcs" ]; then
      while IFS= read -r _pr; do
        if [ -n "$_pr" ]; then
          RC_FILES_LIST="$(append_list_item "$RC_FILES_LIST" "$_pr")"
        fi
      done <<EOF
$_prev_rcs
EOF
    fi
    if [ "$OPT_NO_COMPLETIONS" -eq 1 ]; then
      _prev_comps="$(read_json_array "$INSTALL_RECORD" "completion_files")"
      if [ -n "$_prev_comps" ]; then
        while IFS= read -r _pc; do
          if [ -n "$_pc" ] && [ -e "$_pc" ]; then
            COMP_FILES_LIST="$(append_list_item "$COMP_FILES_LIST" "$_pc")"
          fi
        done <<EOF
$_prev_comps
EOF
      fi
      _prev_mans="$(read_json_array "$INSTALL_RECORD" "man_files")"
      if [ -n "$_prev_mans" ]; then
        while IFS= read -r _pm; do
          if [ -n "$_pm" ] && [ -e "$_pm" ]; then
            MAN_FILES_LIST="$(append_list_item "$MAN_FILES_LIST" "$_pm")"
          fi
        done <<EOF
$_prev_mans
EOF
      fi
      if [ -z "$MAN_DIR_USED" ]; then
        MAN_DIR_USED="$(read_json_string "$INSTALL_RECORD" "man_dir")"
      fi
    fi
  fi

  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR" 2>/dev/null || true

  _now_utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf '1970-01-01T00:00:00Z')"
  _pm_json="false"
  if [ "$PATH_MODIFIED_FLAG" -eq 1 ]; then
    _pm_json="true"
  fi

  _rec_tmp="$STATE_DIR/.install.json.tmp.$$"
  {
    printf '{\n'
    printf '  "schema_version": 1,\n'
    printf '  "installer": "install.sh",\n'
    printf '  "version": "%s",\n' "$(json_escape "$TARGET_VERSION")"
    printf '  "os": "%s",\n' "$(json_escape "$TARGET_OS")"
    printf '  "arch": "%s",\n' "$(json_escape "$TARGET_ARCH")"
    printf '  "install_dir": "%s",\n' "$(json_escape "$INSTALL_DIR")"
    printf '  "binary_path": "%s",\n' "$(json_escape "$TARGET_BIN")"
    printf '  "path_modified": %s,\n' "$_pm_json"
    write_json_array "rc_files" "$RC_FILES_LIST" ","
    write_json_array "profile_files" "" ","
    printf '  "windows_path_entry": "",\n'
    write_json_array "completion_files" "$COMP_FILES_LIST" ","
    printf '  "man_dir": "%s",\n' "$(json_escape "$MAN_DIR_USED")"
    write_json_array "man_files" "$MAN_FILES_LIST" ","
    printf '  "installed_at": "%s"\n' "$(json_escape "$_now_utc")"
    printf '}\n'
  } > "$_rec_tmp"
  chmod 0600 "$_rec_tmp"
  mv -f "$_rec_tmp" "$INSTALL_RECORD"
}

post_install_checks() {
  _found_bin="$(command -v sshc 2>/dev/null || true)"
  if [ -n "$_found_bin" ]; then
    _found_phys="$(resolve_path "$_found_bin")"
    _target_phys="$(resolve_path "$TARGET_BIN")"
    if [ "$_found_phys" != "$_target_phys" ]; then
      log_warn "Another sshc binary appears earlier in PATH: $_found_bin (installed: $TARGET_BIN). Adjust PATH so $INSTALL_DIR comes first."
    fi
  fi

  if ! command -v ssh >/dev/null 2>&1; then
    log_info "Note: OpenSSH client (ssh) was not found in PATH. Config editing works without ssh; install OpenSSH client when you need connect/exec."
  fi
}

prepare_state_dir() {
  if [ -L "$STATE_DIR" ]; then
    die 1 "state" "Refusing symlink for state directory: $STATE_DIR" "Remove the symlink or set XDG_STATE_HOME to a private directory."
  fi
  if ! mkdir -p "$STATE_DIR" 2>/dev/null; then
    die 1 "state" "Unable to create state directory: $STATE_DIR" "Ensure $STATE_DIR is writable or set XDG_STATE_HOME to a writable path."
  fi
  chmod 0700 "$STATE_DIR" 2>/dev/null || true
  verify_path_owned_private "$STATE_DIR" "state directory"
  if [ -d "$INSTALL_RECORD" ] || [ -L "$INSTALL_RECORD" ]; then
    die 1 "state" "Invalid install record destination: $INSTALL_RECORD" "Remove $INSTALL_RECORD and retry."
  fi
  _state_probe="$STATE_DIR/.sshc-write-test.$$"
  if ! : > "$_state_probe" 2>/dev/null; then
    die 1 "state" "State directory is not writable: $STATE_DIR" "Ensure $STATE_DIR is writable or set XDG_STATE_HOME to a writable path."
  fi
  rm -f "$_state_probe"
}

is_safe_uninstall_artifact() {
  _sua_path="$1"
  _sua_kind="$2"
  case "$_sua_path" in
    /*) ;;
    *) return 1 ;;
  esac
  if [ -L "$_sua_path" ] || [ -d "$_sua_path" ]; then
    return 1
  fi
  _sua_base="$(basename "$_sua_path")"
  case "$_sua_kind" in
    bin)
      [ "$_sua_base" = "sshc" ]
      ;;
    comp)
      case "$_sua_base" in
        sshc|_sshc|sshc.fish) return 0 ;;
        *) return 1 ;;
      esac
      ;;
    man)
      case "$_sua_base" in
        sshc.1|sshc-*.1|sshc-meta.5) return 0 ;;
        *) return 1 ;;
      esac
      ;;
    *)
      return 1
      ;;
  esac
}

run_uninstall() {
  detect_os
  init_environment
  load_install_record
  resolve_install_dir

  if [ "$REC_EXISTS" -eq 1 ] && [ -f "$INSTALL_RECORD" ]; then
    log_info "Uninstalling sshc using record $INSTALL_RECORD"
    if [ -n "$REC_BINARY_PATH" ] && [ -e "$REC_BINARY_PATH" ]; then
      if is_safe_uninstall_artifact "$REC_BINARY_PATH" "bin"; then
        rm -f "$REC_BINARY_PATH"
        log_info "Removed binary $REC_BINARY_PATH"
      else
        log_warn "Skipping unexpected binary path in install record: $REC_BINARY_PATH"
      fi
    fi

    _u_rcs="$(read_json_array "$INSTALL_RECORD" "rc_files")"
    if [ -n "$_u_rcs" ]; then
      while IFS= read -r _urc; do
        if [ -n "$_urc" ]; then
          case "$_urc" in
            */fish/conf.d/sshc.fish) remove_marked_block "$_urc" 1 ;;
            *) remove_marked_block "$_urc" 0 ;;
          esac
          log_info "Cleaned shell config $_urc"
        fi
      done <<EOF
$_u_rcs
EOF
    fi

    _u_comps="$(read_json_array "$INSTALL_RECORD" "completion_files")"
    if [ -n "$_u_comps" ]; then
      while IFS= read -r _uc; do
        if [ -n "$_uc" ] && [ -e "$_uc" ]; then
          if is_safe_uninstall_artifact "$_uc" "comp"; then
            rm -f "$_uc"
            log_info "Removed completion $_uc"
          else
            log_warn "Skipping unexpected completion path in install record: $_uc"
          fi
        fi
      done <<EOF
$_u_comps
EOF
    fi

    _u_mans="$(read_json_array "$INSTALL_RECORD" "man_files")"
    if [ -n "$_u_mans" ]; then
      while IFS= read -r _um; do
        if [ -n "$_um" ] && [ -e "$_um" ]; then
          if is_safe_uninstall_artifact "$_um" "man"; then
            rm -f "$_um"
          else
            log_warn "Skipping unexpected man page path in install record: $_um"
          fi
        fi
      done <<EOF
$_u_mans
EOF
      log_info "Removed installed man pages"
    fi

    rm -f "$INSTALL_RECORD"
    log_info "Removed install record $INSTALL_RECORD"
  else
    log_warn "Install record not found at $INSTALL_RECORD; removing binary from default location only."
    if [ -e "$TARGET_BIN" ]; then
      rm -f "$TARGET_BIN"
      log_info "Removed binary $TARGET_BIN"
    else
      log_info "No sshc binary found at $TARGET_BIN"
    fi
    log_info "Manual cleanup if previously configured: remove '# >>> sshc installer >>>' blocks from your shell rc, completion files, and man pages."
  fi

  _cfg_home="${XDG_CONFIG_HOME:-}"
  case "$_cfg_home" in
    /*) ;;
    *) _cfg_home="$HOME_DIR/.config" ;;
  esac
  _cfg_home="$(strip_trailing_slash "$_cfg_home")"

  log_ok "sshc uninstall complete."
  log_info "User data was preserved (delete manually if no longer needed):"
  printf '  - %s\n' "$HOME_DIR/.ssh/config"
  printf '  - %s\n' "$_cfg_home/sshc/config.toml"
  printf '  - %s\n' "$STATE_DIR/backups/"
  printf '  - Saved passwords in system keychain/credential store (use '\''sshc pass rm'\'' before uninstalling if you wish to remove them)\n'
  exit 0
}

run_install() {
  detect_os
  detect_arch
  init_environment
  load_install_record
  resolve_install_dir
  check_existing_path_conflict
  check_dir_writable "$INSTALL_DIR"
  init_download_config

  if [ -n "$OPT_VERSION" ]; then
    TARGET_VERSION="$OPT_VERSION"
  else
    log_info "Resolving latest stable sshc release"
    resolve_latest_version
  fi

  if [ "$REC_EXISTS" -eq 1 ] && [ -n "$REC_VERSION" ] && [ -x "$TARGET_BIN" ]; then
    _target_phys="$(resolve_path "$TARGET_BIN")"
    _rec_phys="$(resolve_path "$REC_BINARY_PATH")"
    if [ "$_target_phys" = "$_rec_phys" ] && validate_semver "$REC_VERSION"; then
      _cmp="$(compare_semver "$TARGET_VERSION" "$REC_VERSION")"
      _same_platform=1
      if [ -n "$REC_OS" ] && [ "$REC_OS" != "$TARGET_OS" ]; then
        _same_platform=0
      fi
      if [ -n "$REC_ARCH" ] && [ "$REC_ARCH" != "$TARGET_ARCH" ]; then
        _same_platform=0
      fi
      if [ "$_cmp" -eq 0 ] && [ "$_same_platform" -eq 1 ] && [ "$OPT_FORCE" -eq 0 ]; then
        log_ok "sshc $TARGET_VERSION is already up to date at $TARGET_BIN (use --force to reinstall)."
        exit 0
      elif [ "$_cmp" -lt 0 ]; then
        log_info "Downgrading sshc from $REC_VERSION to $TARGET_VERSION"
      elif [ "$_cmp" -gt 0 ]; then
        log_info "Upgrading sshc from $REC_VERSION to $TARGET_VERSION"
      fi
    fi
  fi

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sshc-install.XXXXXX")"
  _archive="sshc_${TARGET_VERSION}_${TARGET_OS}_${TARGET_ARCH}.tar.gz"
  _archive_url="$DOWNLOAD_BASE/releases/download/v${TARGET_VERSION}/${_archive}"
  _checksums_url="$DOWNLOAD_BASE/releases/download/v${TARGET_VERSION}/checksums.txt"

  log_info "Downloading $_archive (v$TARGET_VERSION)"
  if ! download_file "$_archive_url" "$TMP_DIR/$_archive"; then
    die 1 "download" "Failed to download $_archive_url" "Verify release v$TARGET_VERSION exists for $TARGET_OS/$TARGET_ARCH at $RELEASES_PAGE_URL"
  fi
  if ! download_file "$_checksums_url" "$TMP_DIR/checksums.txt"; then
    die 1 "download" "Failed to download $_checksums_url" "Verify release v$TARGET_VERSION exists at $RELEASES_PAGE_URL"
  fi

  log_info "Verifying SHA-256 checksum"
  if ! _expected_sha="$(lookup_checksum "$TMP_DIR/checksums.txt" "$_archive")"; then
    die 1 "verify" "Checksum entry not found for $_archive in checksums.txt" "Check $_checksums_url or download from $RELEASES_PAGE_URL"
  fi
  if ! _actual_sha="$(compute_sha256 "$TMP_DIR/$_archive")"; then
    die 1 "verify" "Failed to compute SHA-256 checksum for $_archive" "Ensure $HASH_TOOL works and retry."
  fi
  if [ "$_actual_sha" != "$_expected_sha" ]; then
    die_checksum "$_archive" "$_expected_sha" "$_actual_sha" "Temporary files were cleaned up. Retry or verify at $RELEASES_PAGE_URL/tag/v$TARGET_VERSION"
  fi

  mkdir -p "$TMP_DIR/extract"
  if ! tar -xzf "$TMP_DIR/$_archive" -C "$TMP_DIR/extract" sshc 2>/dev/null || [ ! -f "$TMP_DIR/extract/sshc" ]; then
    die 1 "extract" "Failed to extract sshc binary from $_archive" "Archive may be corrupt; retry or download from $RELEASES_PAGE_URL/tag/v$TARGET_VERSION"
  fi

  log_info "Installing sshc $TARGET_VERSION to $TARGET_BIN"
  if [ -d "$TARGET_BIN" ]; then
    die 1 "permissions" "Target binary path exists and is a directory: $TARGET_BIN" "Remove the directory or choose a different --dir PATH."
  fi
  prepare_state_dir
  if ! mkdir -p "$INSTALL_DIR" 2>/dev/null; then
    die 1 "permissions" "Unable to create directory: $INSTALL_DIR" "Choose a writable --dir PATH, or run with sudo: $(sudo_install_hint)"
  fi
  STAGED_BIN="$INSTALL_DIR/.sshc.tmp.$$"
  if ! cp "$TMP_DIR/extract/sshc" "$STAGED_BIN" 2>/dev/null || ! chmod 0755 "$STAGED_BIN" 2>/dev/null; then
    die 1 "permissions" "Unable to write binary to $INSTALL_DIR" "Choose a writable --dir PATH, or run with sudo: $(sudo_install_hint)"
  fi
  if ! mv -f "$STAGED_BIN" "$TARGET_BIN" 2>/dev/null; then
    die 1 "permissions" "Unable to replace $TARGET_BIN" "Choose a writable --dir PATH, or run with sudo: $(sudo_install_hint)"
  fi
  STAGED_BIN=""

  install_completions_and_man
  configure_shell_rc
  write_install_record
  post_install_checks

  log_ok "Installed sshc $TARGET_VERSION to $TARGET_BIN"
  if [ "$OPT_YES" -eq 1 ]; then
    :
  fi
}

main() {
  trap cleanup EXIT
  trap on_signal INT TERM HUP
  init_color
  parse_args "$@"
  if [ "$OPT_UNINSTALL" -eq 1 ]; then
    run_uninstall
  else
    run_install
  fi
}

main "$@"
