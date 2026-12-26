#!/usr/bin/env bash
# Loopback installer for Linux (any distro) and macOS.
#
#   ./install.sh [options]                       from a checkout or extracted release
#   curl -fsSL https://github.com/p5n-n3t/loopback/releases/latest/download/install.sh | bash -s -- [options]
#
# This script only prepares prerequisites (Python 3.11+ with venv, curl, tar and
# - only when requested - cloudflared / tailscale). Everything else is done by
# the single cross-platform implementation: python3 runtime/cli.py install.
#
# Options (passed through to 'cli.py install'):
#   --non-interactive  --ingress local|tailscale|cloudflare|both|ngrok  --host FQDN
#   --port N  --tailscale-mode serve|funnel  --cloudflare-oauth
#   --cloudflare-token-file PATH
#   --cloudflare-tunnel-id ID  --cloudflare-config YAML  --no-service  --no-autostart  --source DIR
#   --enable-linger  --tailscale-sudo  --install-agent-browser  --install-browser-engine
#   --ngrok-config PATH  --settings-file PATH  --yes  --allow-root
# Environment:
#   LOOPBACK_VERSION   release tag for the one-line install (default: latest)
#   LOOPBACK_CONFIG_DIR  install location (default ~/.config/loopback)
#   LOOPBACK_INSTALL_YES=1  same as --yes (CI)
set -Eeuo pipefail

REPO="p5n-n3t/loopback"
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
ROOT=""
if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
  ROOT="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
fi

if [ -t 1 ]; then
  YELLOW=$'\033[38;5;220m'; CYAN=$'\033[38;5;45m'; DIM=$'\033[2m'; BOLD=$'\033[1m'; RESET=$'\033[0m'
else
  YELLOW=""; CYAN=""; DIM=""; BOLD=""; RESET=""
fi

banner(){
  printf '%s%s' "$YELLOW" "$BOLD"
  cat <<'EOF'
██╗      ██████╗  ██████╗ ██████╗ ██████╗  █████╗  ██████╗██╗  ██╗
██║     ██╔═══██╗██╔═══██╗██╔══██╗██╔══██╗██╔══██╗██╔════╝██║ ██╔╝
██║     ██║   ██║██║   ██║██████╔╝██████╔╝███████║██║     █████╔╝
██║     ██║   ██║██║   ██║██╔═══╝ ██╔══██╗██╔══██║██║     ██╔═██╗
███████╗╚██████╔╝╚██████╔╝██║     ██████╔╝██║  ██║╚██████╗██║  ██╗
╚══════╝ ╚═════╝  ╚═════╝ ╚═╝     ╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝
EOF
  printf '%s%sMCP control plane installer%s\n\n' "$RESET" "$DIM" "$RESET"
}

die(){ printf '✗ %s\n' "$*" >&2; exit 1; }
usage_error(){ printf '✗ %s\n' "$*" >&2; exit 2; }
ok(){ printf '✓ %s\n' "$*"; }
warn(){ printf '! %s\n' "$*" >&2; }
info(){ printf '%s%s%s\n' "$CYAN" "$*" "$RESET"; }
have(){ command -v "$1" >/dev/null 2>&1; }

# ------------------------------------------------------------------ arguments
ARGS=("$@")
YES=0; [ "${LOOPBACK_INSTALL_YES:-0}" = 1 ] && YES=1; NONINTERACTIVE=0; ALLOW_ROOT=0; INGRESS=""; HAS_SOURCE=0; CLOUDFLARE_OAUTH=0
i=0
while [ $i -lt ${#ARGS[@]} ]; do
  a="${ARGS[$i]}"
  case "$a" in
    -y|--yes) YES=1 ;;
    --non-interactive) NONINTERACTIVE=1 ;;
    --allow-root) ALLOW_ROOT=1 ;;
    --cloudflare-oauth) CLOUDFLARE_OAUTH=1 ;;
    --ingress) i=$((i+1)); INGRESS="${ARGS[$i]:-}"; [ -n "$INGRESS" ] || usage_error "--ingress needs a value" ;;
    --ingress=*) INGRESS="${a#*=}"; [ -n "$INGRESS" ] || usage_error "--ingress needs a value" ;;
    --source|--source=*) HAS_SOURCE=1 ;;
    -h|--help)
      if [ -n "$ROOT" ]; then
        sed -n '2,20p' "$SCRIPT_PATH" | sed 's/^# \{0,1\}//'
      else
        echo "Loopback installer [--ingress local|tailscale|cloudflare|both|ngrok] [--host FQDN] [--non-interactive] [--yes]"
      fi
      exit 0 ;;
  esac
  i=$((i+1))
done

# Keep a piped installer script separate from its interactive input. Do not
# consume the next line of the shell program as a user's answer.
TTY_FD=0
if [ "$NONINTERACTIVE" = 0 ] && ! [ -t 0 ]; then
  if { exec 3<>/dev/tty; } 2>/dev/null; then
    TTY_FD=3
  else
    NONINTERACTIVE=1
    ARGS+=(--non-interactive)
  fi
fi
if [ "$NONINTERACTIVE" = 1 ]; then
  exec 3</dev/null
  TTY_FD=3
fi

if [ "$CLOUDFLARE_OAUTH" = 1 ] && [ "$NONINTERACTIVE" = 1 ]; then
  usage_error "Cloudflare browser OAuth needs an interactive terminal. Supply an existing tunnel ID, config, or token file for unattended setup."
fi

ask(){ # ask "question" -> 0 for yes
  [ "$YES" = 1 ] && return 0
  [ "$NONINTERACTIVE" = 1 ] && return 1
  local ans
  printf '%s [y/N] ' "$1" >&2
  IFS= read -r ans <&"$TTY_FD" || return 1
  case "$ans" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

banner

# ------------------------------------------------------------------ identity
if [ "$(id -u)" = 0 ]; then
  if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != root ]; then
    echo "✗ install.sh was started with sudo (SUDO_USER=$SUDO_USER)." >&2
    echo "  Loopback runs as your normal account and installs into your home directory." >&2
    echo "  Rerun it WITHOUT sudo; it asks for sudo itself only to install missing packages." >&2
    exit 2
  fi
  if [ "$ALLOW_ROOT" != 1 ]; then
    echo "✗ refusing to install as root. Run as the account that should own Loopback," >&2
    echo "  or pass --allow-root (e.g. single-account containers)." >&2
    exit 2
  fi
  SUDO=""
elif have sudo; then
  SUDO="sudo"
  if [ "$NONINTERACTIVE" = 1 ]; then SUDO="sudo -n"; fi
elif have doas; then
  SUDO="doas"
  if [ "$NONINTERACTIVE" = 1 ]; then SUDO="doas -n"; fi
else
  SUDO=""
fi

# ------------------------------------------------------------------ platform
if [ -z "$INGRESS" ] && [ "$NONINTERACTIVE" = 0 ]; then
  printf '%s\n' "Choose how clients should reach Loopback." \
    "  1) Local only (default)" "  2) Tailscale Serve (private)" \
    "  3) Cloudflare Tunnel (public hostname)" "  4) Both Cloudflare and Tailscale" \
    "  5) ngrok (public hostname with existing configuration)"
  printf '> '
  IFS= read -r choice <&"$TTY_FD" || usage_error "Installation cancelled before provisioning."
  case "${choice:-1}" in
    1) INGRESS=local ;; 2) INGRESS=tailscale ;; 3) INGRESS=cloudflare ;;
    4) INGRESS=both ;; 5) INGRESS=ngrok ;; *) INGRESS="$choice" ;;
  esac
  ARGS+=(--ingress "$INGRESS")
fi
case "$INGRESS" in
  ""|local|tailscale|cloudflare|both|ngrok) ;;
  *) usage_error "Choose local, tailscale, cloudflare, both or ngrok" ;;
esac
OS="$(uname -s)"
ARCH="$(uname -m)"
DISTRO=""; DISTRO_LIKE=""
case "$OS" in
  Linux)
    if [ -r /etc/os-release ]; then
      DISTRO="$(. /etc/os-release && printf '%s' "${ID:-}")"
      DISTRO_LIKE="$(. /etc/os-release && printf '%s' "${ID_LIKE:-}")"
    fi ;;
  Darwin) DISTRO="macos" ;;
  *) die "unsupported OS: $OS (Windows: use install.ps1 in PowerShell)" ;;
esac
PKG=""
for pm in apt-get dnf yum zypper pacman apk brew; do
  if have "$pm"; then PKG="$pm"; break; fi
done
ok "platform: $OS/$ARCH ${DISTRO:+($DISTRO${DISTRO_LIKE:+ like $DISTRO_LIKE})} package manager: ${PKG:-none}"

pkg_install(){ # pkg_install pkg... (uses the detected package manager, asks first)
  local cmd=""
  case "$PKG" in
    apt-get) cmd="$SUDO apt-get update -qq && $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y $*" ;;
    dnf) cmd="$SUDO dnf install -y $*" ;;
    yum) cmd="$SUDO yum install -y $*" ;;
    zypper) cmd="$SUDO zypper --non-interactive install $*" ;;
    pacman) cmd="$SUDO pacman -S --needed --noconfirm $*" ;;
    apk) cmd="$SUDO apk add --no-cache $*" ;;
    brew) cmd="brew install $*" ;;
    *) return 1 ;;
  esac
  if [ -z "$SUDO" ] && [ "$(id -u)" != 0 ] && [ "$PKG" != brew ]; then
    warn "no sudo/doas available; run as root: ${cmd}"
    return 1
  fi
  if ask "Run: ${cmd# } ?"; then
    sh -c "$cmd" <&"$TTY_FD"
  else
    warn "skipped. Install manually: ${cmd# }"
    return 1
  fi
}

# ------------------------------------------------------------------ python
python_ok(){ # python_ok BIN -> 0 when >= 3.11 with venv + ensurepip
  "$1" - <<'PY' >/dev/null 2>&1
import sys
if sys.version_info < (3, 11):
    raise SystemExit(1)
import venv, ensurepip  # noqa: F401
PY
}

find_python(){
  local c
  for c in python3.13 python3.12 python3.11 python3; do
    if have "$c" && python_ok "$(command -v "$c")"; then command -v "$c"; return 0; fi
  done
  if [ "$OS" = Darwin ] && have brew; then
    for c in "$(brew --prefix 2>/dev/null)/bin/python3.12" "$(brew --prefix 2>/dev/null)/bin/python3.13"; do
      if [ -x "$c" ] && python_ok "$c"; then printf '%s\n' "$c"; return 0; fi
    done
  fi
  return 1
}

PY="$(find_python || true)"
if [ -z "$PY" ]; then
  warn "Python 3.11+ with venv/ensurepip was not found."
  case "$PKG" in
    apt-get) pkg_install python3 python3-venv || true ;;
    dnf) pkg_install python3 python3-libs || true ;;
    yum) pkg_install python3.11 || true ;;
    zypper) pkg_install python311 || pkg_install python3 || true ;;
    pacman) pkg_install python || true ;;
    apk) pkg_install python3 py3-virtualenv || true ;;
    brew) pkg_install python@3.12 || true ;;
    *) [ "$OS" = Darwin ] && warn "install Homebrew (https://brew.sh) then: brew install python@3.12" ;;
  esac
  PY="$(find_python || true)"
  if [ -z "$PY" ]; then
    case "$PKG" in
      apt-get) hint="sudo apt-get install -y python3 python3-venv  (Debian/Ubuntu; Python 3.11+ needed, e.g. Debian 12 / Ubuntu 24.04)" ;;
      dnf|yum) hint="sudo dnf install -y python3 python3-libs  (Fedora)" ;;
      zypper) hint="sudo zypper install python311  (openSUSE)" ;;
      pacman) hint="sudo pacman -S python  (Arch)" ;;
      apk) hint="sudo apk add python3 py3-virtualenv  (Alpine)" ;;
      brew) hint="brew install python@3.12  (macOS)" ;;
      *) hint="install Python 3.11+ including the venv module" ;;
    esac
    die "Python 3.11+ with venv is required. ${hint}"
  fi
fi
ok "python: $PY ($("$PY" -c 'import platform;print(platform.python_version())'))"

for tool in curl tar; do
  if ! have "$tool"; then
    pkg_install "$tool" || die "$tool is required"
  fi
done
ok "curl + tar available"

sha256_check(){ # sha256_check SUMSFILE NAME (in current dir)
  local line="" digest filename extra
  while read -r digest filename extra || [ -n "${digest:-}" ]; do
    if [ "$filename" = "$2" ] || [ "$filename" = "*$2" ]; then
      [ -z "$line" ] && [ -z "$extra" ] && [[ "$digest" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
      line="$digest  $2"
    fi
  done < "$1"
  [ -n "$line" ] || { warn "no checksum for $2 in $1"; return 1; }
  if have sha256sum; then
    printf '%s\n' "$line" | sha256sum -c - >/dev/null
  elif have shasum; then
    printf '%s\n' "$line" | shasum -a 256 -c - >/dev/null
  else
    warn "no sha256sum/shasum available"; return 1
  fi
}

# ------------------------------------------------------------------ release download (one-line install)
TMPDIR_LB=""
cleanup(){ [ -n "$TMPDIR_LB" ] && rm -rf "$TMPDIR_LB"; return 0; }
trap cleanup EXIT

if [ -z "$ROOT" ] || [ ! -f "$ROOT/runtime/cli.py" ]; then
  TAG="${LOOPBACK_VERSION:-}"
  if [ -z "$TAG" ]; then
    TAG="$(curl --proto '=https' --proto-redir '=https' -fsSL -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$REPO/releases/latest" \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | sed -n '1p')" || TAG=""
    [ -n "$TAG" ] || die "could not determine the latest release (set LOOPBACK_VERSION=4.0.0)"
  fi
  case "$TAG" in v*) ;; *) TAG="v$TAG" ;; esac
  [[ "$TAG" =~ ^v[0-9]+([.][0-9]+){1,3}([+-][a-zA-Z0-9.-]+)?$ ]] || die "invalid release tag"
  TMPDIR_LB="$(mktemp -d 2>/dev/null || mktemp -d -t loopback)"
  base="https://github.com/$REPO/releases/download/$TAG"
  info "Downloading Loopback $TAG..."
  ( cd "$TMPDIR_LB" \
    && curl --proto '=https' --proto-redir '=https' -fsSL -o "loopback-$TAG.tar.gz" "$base/loopback-$TAG.tar.gz" \
    && curl --proto '=https' --proto-redir '=https' -fsSL -o SHA256SUMS "$base/SHA256SUMS" ) || die "download failed from $base"
  ( cd "$TMPDIR_LB" && sha256_check SHA256SUMS "loopback-$TAG.tar.gz" ) || die "checksum verification FAILED for loopback-$TAG.tar.gz"
  ok "verified loopback-$TAG.tar.gz (sha256)"
  tar -xzf "$TMPDIR_LB/loopback-$TAG.tar.gz" -C "$TMPDIR_LB"
  ROOT="$TMPDIR_LB/loopback-$TAG"
  [ -f "$ROOT/runtime/cli.py" ] || die "release archive is missing runtime/cli.py"
fi

# ------------------------------------------------------------------ optional ingress binaries
cf_arch(){
  case "$ARCH" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    armv7l|armv6l|arm) echo arm ;;
    i386|i686) echo 386 ;;
    *) echo "" ;;
  esac
}

# Pinned keys, signed package metadata and normal package-manager updates.
# Existing files under /etc always win. Never replace another installation.
install_apt_provider(){
  local name=$1 uri=$2 suite=$3 keyurl=$4 expected=$5 key list tmp
  [ "$PKG" = apt-get ] && { [ -n "$SUDO" ] || [ "$(id -u)" = 0 ]; } || return 1
  if have apt-cache && apt-cache show "$name" >/dev/null 2>&1; then
    pkg_install "$name" && have "$name"
    return
  fi
  key="/usr/share/keyrings/loopback-$name.gpg"
  list="/etc/apt/sources.list.d/loopback-$name.list"
  if [ -e "$key" ] || [ -e "$list" ] || [ -L "$key" ] || [ -L "$list" ]; then
    warn "Existing repository files found. Check $list and $key before retrying."
    return 1
  fi
  ask "Add the signed $uri repository and install $name with apt?" || return 1
  tmp="$(mktemp -d)" || return 1
  if ! curl --proto '=https' --proto-redir '=https' --max-time 60 -fsSL -o "$tmp/key" "$keyurl" ||
     ! printf '%s  %s\n' "$expected" "$tmp/key" | sha256sum -c - >/dev/null; then
    rm -rf "$tmp"; warn "Cannot verify the published $name signing key. Nothing added."; return 1
  fi
  printf 'deb [signed-by=%s] %s %s main\n' "$key" "$uri" "$suite" > "$tmp/list"
  if ! $SUDO install -m 0644 "$tmp/key" "$key"; then rm -rf "$tmp"; return 1; fi
  if ! $SUDO install -m 0644 "$tmp/list" "$list"; then
    $SUDO rm -f -- "$key"; rm -rf "$tmp"; return 1
  fi
  rm -rf "$tmp"
  if $SUDO apt-get update -qq <&"$TTY_FD" && $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "$name" <&"$TTY_FD" && have "$name"; then
    return 0
  fi
  warn "Package setup failed. Removing only the new repository and key."
  $SUDO rm -f -- "$list" "$key"
  return 1
}

install_cloudflared(){
  if [ -f "$HOME/.local/bin/cloudflared" ] && [ -x "$HOME/.local/bin/cloudflared" ]; then
    export PATH="$PATH:$HOME/.local/bin"
  fi
  have cloudflared && { ok "cloudflared present"; return 0; }
  if [ "$OS" = Darwin ]; then
    have brew && pkg_install cloudflared && have cloudflared && return 0
    warn "Install cloudflared with Homebrew and rerun."; return 1
  fi
  case "$PKG" in
    apt-get)
      install_apt_provider cloudflared https://pkg.cloudflare.com/cloudflared any \
        https://pkg.cloudflare.com/cloudflare-main.gpg 1bd95f4082b320d541bee351560fc2765aa9f9cd8efa4c9e32135e63f252721d && return 0 ;;
    dnf|yum|pacman) pkg_install cloudflared && have cloudflared && return 0 ;;
  esac
  local arch url dest tmp expected version=2026.12.2
  arch="$(cf_arch)"
  case "$arch" in
    amd64) expected=758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2 ;;
    arm64) expected=4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947 ;;
    arm) expected=e175a36a85d351d0eb2078bd1f7b7b1ce65330644ab85ce30849244f4eb60010 ;;
    386) expected=ebd67ce26bd6853563b4c1d54ab08f9a48dae125a5de07fd3274c9e1dccc85a2 ;;
    *) warn "No verified binary for $ARCH. Install cloudflared manually."; return 1 ;;
  esac
  dest="$HOME/.local/bin/cloudflared"
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    if [ -x "$dest" ]; then export PATH="$HOME/.local/bin:$PATH"; return 0; fi
    warn "Existing $dest left unchanged"; return 1
  fi
  ask "Install cloudflared $version from GitHub in ~/.local/bin after SHA-256 verification?" || return 1
  url="https://github.com/cloudflare/cloudflared/releases/download/$version/cloudflared-linux-$arch"
  mkdir -p "$HOME/.local/bin" || return 1
  tmp="$(mktemp "$HOME/.local/bin/.cloudflared.XXXXXXXX")" || return 1
  if ! curl --proto '=https' --proto-redir '=https' --max-time 240 -fsSL -o "$tmp" "$url" ||
     ! printf '%s  %s\n' "$expected" "$tmp" | sha256sum -c - >/dev/null ||
     ! chmod 0755 "$tmp" || ! mv "$tmp" "$dest"; then
    rm -f "$tmp"; warn "Cloudflare binary download or SHA-256 verification failed"; return 1
  fi
  export PATH="$HOME/.local/bin:$PATH"
  ok "cloudflared $version verified and installed in $dest"
}

install_tailscale(){
  have tailscale && { ok "tailscale present"; return 0; }
  if [ "$PKG" = apt-get ]; then
    local distro suite
    distro="$(. /etc/os-release && printf '%s' "$ID")"
    suite="$(. /etc/os-release && printf '%s' "${VERSION_CODENAME:-}")"
    case "$distro/$suite" in
      ubuntu/jammy|ubuntu/noble|ubuntu/resolute|debian/bookworm|debian/trixie) ;;
      *) warn "Install Tailscale for $DISTRO from https://pkgs.tailscale.com/stable/"; return 1 ;;
    esac
    install_apt_provider tailscale "https://pkgs.tailscale.com/stable/$distro" "$suite" \
      "https://pkgs.tailscale.com/stable/$distro/$suite.noarmor.gpg" \
      3e03dacf222698c60b8e2f990b809ca1b3e104de127767864284e6c228f1fb39 && return 0
  fi
  warn "Tailscale unavailable. Install it from https://tailscale.com/download and rerun."
  return 1
}

case "$INGRESS" in
  cloudflare|both) install_cloudflared || die "Cloudflare ingress was selected but cloudflared is unavailable. Install cloudflared and rerun so OAuth setup can finish." ;;
esac
case "$INGRESS" in
  tailscale|both) install_tailscale || warn "Tailscale unavailable. The local installation can continue, tailnet readiness is unknown." ;;
  ngrok) have ngrok || warn "Install the official ngrok agent and configure its v3 credentials file before public setup" ;;
esac
if [ "$NONINTERACTIVE" = 0 ] && [ "$YES" = 0 ] && [ "$PKG" = apt-get ] &&
   [ -n "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ] &&
   { ! have xdotool || ! have wmctrl || ! have scrot; }; then
  info "Optional X11 desktop tools. This does not grant desktop access or change policy."
  pkg_install xdotool wmctrl scrot || warn "Desktop dependencies remain optional."
fi

# ------------------------------------------------------------------ hand over to the Python installer
info "Running the Loopback installer..."
EXTRA=()
[ "$HAS_SOURCE" = 1 ] || EXTRA=(--source "$ROOT")
set +e
# ${arr[@]+"${arr[@]}"} keeps empty arrays safe under 'set -u' on bash 3.2 (macOS).
"$PY" "$ROOT/runtime/cli.py" install ${ARGS[@]+"${ARGS[@]}"} ${EXTRA[@]+"${EXTRA[@]}"} <&"$TTY_FD"
rc=$?
set -e
exit $rc
