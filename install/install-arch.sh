#!/usr/bin/env bash
# install/install-arch.sh — instalador de L1ghtRecon para Arch Linux (y derivadas)
#
# Instala TODAS las herramientas que usa L1ghtRecon. Estructura:
#   1. paquetes de sistema con pacman
#   2. yay (AUR) para lo que no esta en los repos oficiales
#   3. la parte comun (Go/pipx/git/findomain/nuclei) via install/common.sh
#
# Uso:  ./install/install-arch.sh
# No requiere ser root: usa sudo solo donde hace falta (pacman/yay)

set -uo pipefail

# ---------------------------------------------------------------------------
# Colores + helpers de log (los reutiliza common.sh)
# ---------------------------------------------------------------------------
if [[ -t 1 ]]; then
  C_G=$'\033[38;5;46m'; C_R=$'\033[38;5;196m'; C_Y=$'\033[38;5;220m'
  C_B=$'\033[38;5;39m'; C_O=$'\033[38;5;208m'; C_D=$'\033[2m'; C_X=$'\033[0m'
else
  C_G='' C_R='' C_Y='' C_B='' C_O='' C_D='' C_X=''
fi
section() { printf '\n%s%s== %s ==%s\n' "$C_O" "$C_D" "$1" "$C_X"; }
info()    { printf '%s[*]%s %s\n' "$C_B" "$C_X" "$1"; }
ok()      { printf '%s[+]%s %s\n' "$C_G" "$C_X" "$1"; }
warn()    { printf '%s[!]%s %s\n' "$C_Y" "$C_X" "$1"; }
error()   { printf '%s[-]%s %s\n' "$C_R" "$C_X" "$1" >&2; }

INSTALL_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# En Arch, 'python' ya es Python 3. Lo usa common.sh para los scripts de JS
PY_BIN="python"

printf '%s%s L1ghtRecon installer — Arch Linux %s\n' "$C_O" "$C_D" "$C_X"

# ---------------------------------------------------------------------------
# 1. Paquetes de sistema (pacman)
# ---------------------------------------------------------------------------
section "Base packages (pacman)"
PACMAN_PKGS=(
  base-devel git go
  python python-pip python-pipx
  curl wget unzip jq
  bind whois              # dig/host + whois
  nmap masscan libpcap    # escaneo de puertos
  whatweb                 # fingerprint
  seclists                # wordlists (para --wordlist / dir fuzz)
)
if sudo pacman -S --needed --noconfirm "${PACMAN_PKGS[@]}"; then
  ok "base packages installed"
else
  error "pacman failed — check the messages above"
fi

# ---------------------------------------------------------------------------
# 2. yay (AUR) para lo que no esta en repos oficiales
# ---------------------------------------------------------------------------
if ! command -v yay >/dev/null 2>&1; then
  section "Installing yay (AUR helper)"
  tmp="$(mktemp -d)"
  if git clone --depth 1 https://aur.archlinux.org/yay.git "$tmp/yay" >/dev/null 2>&1 \
     && (cd "$tmp/yay" && makepkg -si --noconfirm >/dev/null 2>&1); then
    ok "yay installed"
  else
    warn "could not install yay — AUR tools will be skipped"
  fi
  rm -rf "$tmp"
fi

if command -v yay >/dev/null 2>&1; then
  section "AUR packages"
  AUR_PKGS=(amass feroxbuster trufflehog gitleaks webanalyze-git)
  if yay -S --needed --noconfirm "${AUR_PKGS[@]}"; then
    ok "AUR packages installed"
  else
    warn "some AUR packages failed — check the detail above"
  fi
else
  warn "no yay: install amass/feroxbuster/trufflehog/gitleaks/webanalyze manually"
fi

# ---------------------------------------------------------------------------
# 3. Parte comun (Go/pipx/git/findomain/nuclei)
# ---------------------------------------------------------------------------
# shellcheck source=install/common.sh
source "$INSTALL_DIR/common.sh"
common_install

# ---------------------------------------------------------------------------
# Cierre
# ---------------------------------------------------------------------------
section "Done"
ok "installation finished"
info "reopen your terminal (or 'source ~/.zshrc') and verify with: ./L1ghtRecon.sh --check-tools"
