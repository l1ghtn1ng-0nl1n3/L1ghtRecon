#!/usr/bin/env bash
# install/common.sh — parte del instalador COMUN a todas las distros
#
# los installers por distro (install-arch.sh / install-debian.sh) resuelven
# primero los paquetes de sistema con su gestor y luego sourcean este archivo,
# que instala lo que es identico en cualquier Linux: binarios de Go, utilidades
# de Python (pipx), clones de git (LinkFinder/SecretFinder/Gf-Patterns),
# findomain desde su release y las plantillas de nuclei
#
# no se ejecuta suelto: espera que el installer padre ya haya definido los
# helpers de log (info/ok/warn/error) y tenga Go + pipx disponibles

# ---------------------------------------------------------------------------
# rutas de trabajo
# ---------------------------------------------------------------------------
TOOLS_DIR="${TOOLS_DIR:-$HOME/.local/share/l1ghtrecon/tools}"
LOCAL_BIN="${LOCAL_BIN:-$HOME/.local/bin}"
GO_BIN="${GO_BIN:-$HOME/go/bin}"
mkdir -p "$TOOLS_DIR" "$LOCAL_BIN"

export PATH="$GO_BIN:$LOCAL_BIN:$PATH"

# ---------------------------------------------------------------------------
# helpers de instalacion
# ---------------------------------------------------------------------------
go_install() {
  local pkg="$1" name="$2"
  info "Go: $name"
  if go install -v "$pkg" >/dev/null 2>&1; then
    ok "$name"
  else
    error "could not install $name (Go)"
  fi
}

pipx_install() {
  local pkg="$1"
  info "pipx: $pkg"
  if pipx install "$pkg" >/dev/null 2>&1 || pipx install --force "$pkg" >/dev/null 2>&1; then
    ok "$pkg"
  else
    warn "$pkg was not installed (already present? check manually)"
  fi
}

# clona un repo de Python y expone su script principal como comando via symlink
git_tool() {
  local repo_url="$1" dir_name="$2" script="$3" cmd="$4"
  local dest="$TOOLS_DIR/$dir_name"
  if [[ ! -d "$dest" ]]; then
    info "git clone: $dir_name"
    git clone --depth 1 "$repo_url" "$dest" >/dev/null 2>&1 || { error "clone of $dir_name failed"; return 1; }
  else
    ok "$dir_name already exists"
  fi
  # requisitos (si los hay). --break-system-packages para PEP 668 (Arch/Debian
  # nuevos marcan el entorno como "externally managed")
  if [[ -f "$dest/requirements.txt" ]]; then
    "${PY_BIN}" -m pip install --user --break-system-packages -r "$dest/requirements.txt" >/dev/null 2>&1 \
      || warn "could not install requirements for $dir_name"
  fi
  chmod +x "$dest/$script" 2>/dev/null || true
  # wrapper en LOCAL_BIN que invoca el script con el interprete correcto
  cat > "$LOCAL_BIN/$cmd" <<EOF
#!/usr/bin/env bash
exec "${PY_BIN}" "$dest/$script" "\$@"
EOF
  chmod +x "$LOCAL_BIN/$cmd"
  ok "$cmd available at $LOCAL_BIN/$cmd"
}

# ---------------------------------------------------------------------------
# findomain (binario oficial desde GitHub releases — igual en toda distro)
# ---------------------------------------------------------------------------
install_findomain() {
  if command -v findomain >/dev/null 2>&1; then
    ok "findomain already installed"
    return 0
  fi
  info "Downloading findomain (official release)"
  local url="https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux.zip"
  local tmp; tmp="$(mktemp -d)"
  if curl -fsSL "$url" -o "$tmp/findomain.zip" 2>/dev/null && unzip -o "$tmp/findomain.zip" -d "$tmp" >/dev/null 2>&1; then
    chmod +x "$tmp/findomain"
    mv "$tmp/findomain" "$LOCAL_BIN/findomain"
    ok "findomain installed at $LOCAL_BIN/findomain"
  else
    warn "could not download findomain — install it manually if you want it"
  fi
  rm -rf "$tmp"
}

# ---------------------------------------------------------------------------
# fase comun de instalacion
# ---------------------------------------------------------------------------
common_install() {
  section "Go tools (recon)"
  # enumeracion de subdominios / OSINT
  go_install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" "subfinder"
  go_install "github.com/tomnomnom/assetfinder@latest" "assetfinder"
  go_install "github.com/projectdiscovery/chaos-client/cmd/chaos@latest" "chaos-client"
  # FIX: github-subdomains no estaba en el instalador viejo (lo usa la fase de subdominios)
  go_install "github.com/gwen001/github-subdomains@latest" "github-subdomains"
  # resolucion / sondeo HTTP
  go_install "github.com/projectdiscovery/dnsx/cmd/dnsx@latest" "dnsx"
  go_install "github.com/projectdiscovery/httpx/cmd/httpx@latest" "httpx"
  # crawl / URLs historicas
  go_install "github.com/projectdiscovery/katana/cmd/katana@latest" "katana"
  go_install "github.com/tomnomnom/waybackurls@latest" "waybackurls"
  go_install "github.com/lc/gau/v2/cmd/gau@latest" "gau"
  go_install "github.com/hakluke/hakrawler@latest" "hakrawler"
  # parametros
  go_install "github.com/tomnomnom/gf@latest" "gf"
  # puertos
  go_install "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" "naabu"
  # fuzzing
  go_install "github.com/ffuf/ffuf/v2@latest" "ffuf"
  # escaneo de vulnerabilidades
  go_install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" "nuclei"

  section "Python tools (pipx)"
  pipx ensurepath >/dev/null 2>&1 || true
  pipx_install "wafw00f"
  # FIX: uro no estaba en el instalador viejo (lo usa la fase de crawl para
  # colapsar URLs estructuralmente similares)
  pipx_install "uro"

  section "JS analysis scripts (git)"
  git_tool "https://github.com/GerbenJavado/LinkFinder.git" "LinkFinder"   "linkfinder.py"  "linkfinder"
  git_tool "https://github.com/m4ll0k/SecretFinder.git"     "SecretFinder" "SecretFinder.py" "secretfinder"

  section "gf patterns"
  local gfp="$TOOLS_DIR/Gf-Patterns"
  mkdir -p "$HOME/.gf"
  if [[ ! -d "$gfp" ]]; then
    git clone --depth 1 https://github.com/1ndianl33t/Gf-Patterns.git "$gfp" >/dev/null 2>&1 \
      || warn "could not clone Gf-Patterns"
  fi
  [[ -d "$gfp" ]] && cp "$gfp"/*.json "$HOME/.gf/" 2>/dev/null && ok "gf patterns in ~/.gf"

  section "findomain"
  install_findomain

  section "nuclei templates"
  if command -v nuclei >/dev/null 2>&1; then
    info "Updating nuclei and templates"
    if nuclei -update-templates >/dev/null 2>&1; then
      ok "nuclei templates updated"
    else
      warn "could not update nuclei templates"
    fi
  else
    warn "nuclei is not in PATH — reopen your terminal and run: nuclei -update-templates"
  fi

  section "webanalyze signatures"
  # webanalyze no sirve sin technologies.json. su '-update' SIEMPRE escribe en el
  # CWD e ignora rutas, asi que bajamos las firmas a una ruta estable (cd + update)
  # que el modulo fingerprint referencia con -apps
  if command -v webanalyze >/dev/null 2>&1; then
    local wa_dir="${XDG_CONFIG_HOME:-$HOME/.config}/webanalyze"
    mkdir -p "$wa_dir"
    if ( cd "$wa_dir" && webanalyze -update >/dev/null 2>&1 ); then
      ok "webanalyze signatures at $wa_dir/technologies.json"
    else
      warn "could not fetch webanalyze signatures — first fingerprint run will retry"
    fi
  else
    warn "webanalyze is not in PATH — reopen your terminal and run: webanalyze -update"
  fi

  section "PATH"
  # el $HOME va literal a los rc (se expande al abrir la shell), no aca
  # shellcheck disable=SC2016
  local path_line='export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"'
  local rc
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    touch "$rc"
    grep -Fxq "$path_line" "$rc" || echo "$path_line" >> "$rc"
  done
  ok "PATH configured in ~/.bashrc and ~/.zshrc (reopen your terminal to apply it)"

  section "Config"
  # se crea el config de ejemplo con el perfil 'default' (~normal) si aun no
  # existe. --init-config nunca pisa un config que ya este, asi que es seguro
  # correrlo en cada instalacion. el motor se ubica relativo a este archivo
  local repo_root engine
  repo_root="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." >/dev/null 2>&1 && pwd)"
  engine="$repo_root/L1ghtRecon.sh"
  if [[ -x "$engine" ]]; then
    if "$engine" --init-config >/dev/null 2>&1; then
      ok "config with 'default' profile at ~/.config/l1ghtrecon/config"
    else
      info "config already exists — leaving it untouched (edit with: $engine --init-config)"
    fi
  else
    warn "L1ghtRecon.sh not found to create the config — run: ./L1ghtRecon.sh --init-config"
  fi
}
