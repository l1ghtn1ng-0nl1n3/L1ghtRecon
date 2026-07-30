#!/usr/bin/env bash
# install/install-debian.sh — instalador de L1ghtRecon para Debian / Ubuntu / Kali
#
# Instala TODAS las herramientas que usa L1ghtRecon. Estructura:
#   1. paquetes de sistema con apt
#   2. herramientas que no siempre estan en apt (amass, feroxbuster, trufflehog,
#      gitleaks, webanalyze) con su via mas robusta por distro
#   3. la parte comun (Go/pipx/git/findomain/nuclei) via install/common.sh
#
# Uso:  ./install/install-debian.sh
# No requiere ser root: usa sudo solo donde hace falta (apt)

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

# En Debian/Ubuntu el binario es 'python3'. Lo usa common.sh para los scripts JS
PY_BIN="python3"

printf '%s%s L1ghtRecon installer — Debian / Ubuntu / Kali %s\n' "$C_O" "$C_D" "$C_X"

# ---------------------------------------------------------------------------
# 1. Paquetes de sistema (apt)
# ---------------------------------------------------------------------------
section "Base packages (apt)"
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -y || warn "apt-get update returned errors"

# Paquetes casi siempre presentes en Debian/Ubuntu/Kali
APT_PKGS=(
  build-essential git golang-go
  python3 python3-pip pipx
  curl wget unzip jq
  dnsutils whois          # dig/host + whois
  nmap masscan            # escaneo de puertos
)
if sudo apt-get install -y "${APT_PKGS[@]}"; then
  ok "base packages installed"
else
  warn "some base packages failed"
fi

# Paquetes que existen en Kali/algunas versiones pero no en todo Debian: se
# intentan por separado para que su ausencia no tumbe la instalacion
section "Optional apt packages (may not exist on plain Debian)"
for p in whatweb seclists; do
  if sudo apt-get install -y "$p" >/dev/null 2>&1; then
    ok "$p (apt)"
  else
    warn "$p is not in apt here — install it manually if you need it"
  fi
done

# ---------------------------------------------------------------------------
# 2. Herramientas sin paquete apt fiable
# ---------------------------------------------------------------------------
export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"

section "amass"
if command -v amass >/dev/null 2>&1; then
  ok "amass already installed"
elif sudo apt-get install -y amass >/dev/null 2>&1; then
  ok "amass (apt)"
elif command -v snap >/dev/null 2>&1 && sudo snap install amass >/dev/null 2>&1; then
  ok "amass (snap)"
else
  info "installing amass with go (may take a while)"
  if go install -v github.com/owasp-amass/amass/v4/...@master >/dev/null 2>&1; then
    ok "amass (go)"
  else
    warn "could not install amass — install it manually"
  fi
fi

section "feroxbuster"
if command -v feroxbuster >/dev/null 2>&1; then
  ok "feroxbuster already installed"
elif sudo apt-get install -y feroxbuster >/dev/null 2>&1; then
  ok "feroxbuster (apt)"
else
  info "downloading feroxbuster (official release)"
  if curl -fsSL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh \
       | bash -s "$HOME/.local/bin" >/dev/null 2>&1; then
    ok "feroxbuster installed in ~/.local/bin"
  else
    warn "could not install feroxbuster"
  fi
fi

section "trufflehog"
if command -v trufflehog >/dev/null 2>&1; then
  ok "trufflehog already installed"
else
  info "installing trufflehog (official script)"
  if curl -fsSL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
       | sh -s -- -b "$HOME/.local/bin" >/dev/null 2>&1; then
    ok "trufflehog installed in ~/.local/bin"
  else
    warn "could not install trufflehog"
  fi
fi

section "gitleaks"
if command -v gitleaks >/dev/null 2>&1; then
  ok "gitleaks already installed"
elif sudo apt-get install -y gitleaks >/dev/null 2>&1; then
  ok "gitleaks (apt)"
else
  info "installing gitleaks with go"
  if go install -v github.com/gitleaks/gitleaks/v8@latest >/dev/null 2>&1; then
    ok "gitleaks (go)"
  else
    warn "could not install gitleaks"
  fi
fi

section "webanalyze"
if command -v webanalyze >/dev/null 2>&1; then
  ok "webanalyze already installed"
else
  info "installing webanalyze with go"
  if go install -v github.com/rverton/webanalyze/cmd/webanalyze@latest >/dev/null 2>&1; then
    ok "webanalyze (go)"
  else
    warn "could not install webanalyze"
  fi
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
info "reopen your terminal (or 'source ~/.bashrc') and verify with: ./L1ghtRecon.sh --check-tools"
