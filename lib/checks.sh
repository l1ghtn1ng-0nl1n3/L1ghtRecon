#!/usr/bin/env bash
# lib/checks.sh — inventario de herramientas y verificacion previa
#
# antes de correr, L1ghtRecon revisa que tools estan instaladas y avisa cuales
# faltan, indicando a que fase afectan. ninguna herramienta es obligatoria:
# si falta una, su paso se salta o cae a un fallback, nunca aborta todo
# el recon. las unicas criticas para que la fase corra tienen su propio chequeo
# dentro del modulo

# ---------------------------------------------------------------------------
# registro tool -> (categoria, fase, para que sirve)
# ---------------------------------------------------------------------------
# formato de cada entrada: "tool|phase|role[|apikey_env]"
#   phase      : clave del modulo al que pertenece (subdomains, http, ...)
#   role       : core (la fase la necesita si o si) | optional (suma, no imprescindible)
#   apikey_env : (opcional) nombre de la variable de config/entorno con la API key
#                que la tool necesita para dar resultados. vacio = no necesita key
# se usa tanto para el reporte (--check-tools) como para el resumen de arranque
L1_TOOLS=(
  # subdomains
  "subfinder|subdomains|optional"
  "amass|subdomains|optional"
  "assetfinder|subdomains|optional"
  "findomain|subdomains|optional"
  "chaos|subdomains|optional|PDCP_API_KEY"
  "github-subdomains|subdomains|optional|GITHUB_TOKEN"
  "dnsx|subdomains|core"
  # http probe
  "httpx|http|core"
  "jq|http|optional"
  # crawl
  "katana|crawl|optional"
  "waybackurls|crawl|optional"
  "gau|crawl|optional"
  "hakrawler|crawl|optional"
  "uro|crawl|optional"
  # params
  "gf|params|optional"
  # js
  "linkfinder|js|optional"
  "secretfinder|js|optional"
  # fingerprint
  "whatweb|fingerprint|optional"
  "webanalyze|fingerprint|optional"
  "wafw00f|fingerprint|optional"
  # nuclei
  "nuclei|nuclei|core"
  # secrets
  "trufflehog|secrets|optional"
  "gitleaks|secrets|optional"
  # ports
  "naabu|ports|optional"
  "masscan|ports|optional"
  "nmap|ports|optional"
  # dirfuzz
  "ffuf|dirfuzz|optional"
  "feroxbuster|dirfuzz|optional"
  # transversales
  "curl|http|core"
)

# devuelve las tools (unicas) que participan de un conjunto de fases dado
# $@ = claves de fase activas
_tools_for_phases() {
  local wanted=" $* " entry tool phase
  for entry in "${L1_TOOLS[@]}"; do
    tool="${entry%%|*}"; phase="${entry#*|}"; phase="${phase%%|*}"
    [[ "$wanted" == *" $phase "* ]] && echo "$tool"
  done | sort -u
}

# ---------------------------------------------------------------------------
# deteccion de distro (para saber a que instalador apuntar)
# ---------------------------------------------------------------------------
detect_distro() {
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}${ID_LIKE:-}" in
      *arch*)              echo "arch";   return ;;
      *debian*|*ubuntu*)   echo "debian"; return ;;
    esac
  fi
  have pacman && { echo "arch"; return; }
  have apt-get && { echo "debian"; return; }
  echo "unknown"
}

# ---------------------------------------------------------------------------
# reporte de herramientas (--check-tools)
# ---------------------------------------------------------------------------
# tabla legible: estado + tool + fase + rol. al final, resumen y sugerencia de instalador segun la distro
checks_report() {
  ui_section "Tool inventory"
  printf '  %s%-4s %-20s %-13s %s%s\n' "$C_DIM" "" "TOOL" "PHASE" "ROLE" "$C_RESET"

  local entry tool phase role keyvar keynote
  local installed=0 missing_core=0 missing_opt=0 need_keys=0
  for entry in "${L1_TOOLS[@]}"; do
    IFS='|' read -r tool phase role keyvar <<< "$entry"

    # nota de API key: si la tool necesita una, mostramos cual y si ya esta
    # cargada (via config o entorno). indireccion ${!keyvar} para leer su valor
    keynote=""
    if [[ -n "$keyvar" ]]; then
      if [[ -n "${!keyvar:-}" ]]; then
        keynote="${C_DIM}(needs ${keyvar}: set)${C_RESET}"
      else
        keynote="${C_YELLOW}(needs ${keyvar}: not set)${C_RESET}"
        need_keys=$((need_keys + 1))
      fi
    fi

    if have "$tool"; then
      printf '  %s[+]%s %-20s %s%-13s %s%s  %s\n' \
        "$C_GREEN" "$C_RESET" "$tool" "$C_DIM" "$phase" "$role" "$C_RESET" "$keynote"
      installed=$((installed + 1))
    else
      if [[ "$role" == "core" ]]; then
        printf '  %s[-]%s %-20s %s%-13s %score%s  %s\n' \
          "$C_RED" "$C_RESET" "$tool" "$C_DIM" "$phase" "$C_RED" "$C_RESET" "$keynote"
        missing_core=$((missing_core + 1))
      else
        printf '  %s[!]%s %-20s %s%-13s %s%s  %s\n' \
          "$C_YELLOW" "$C_RESET" "$tool" "$C_DIM" "$phase" "$role" "$C_RESET" "$keynote"
        missing_opt=$((missing_opt + 1))
      fi
    fi
  done

  echo
  log_info "installed: ${installed}   missing (optional): ${missing_opt}   missing (core): ${missing_core}"
  [[ "$need_keys" -gt 0 ]] && \
    log_warn "${need_keys} tool(s) need an API key that is not set — add it to ${L1_CONFIG_FILE} (see --init-config)"

  # rutas de recursos que tambien conviene mostrar
  echo
  ui_section "Resolved paths"
  printf '  %-22s %s\n' "output base"      "${OUTPUT_BASE}"
  printf '  %-22s %s\n' "nuclei-templates" "${NUCLEI_TEMPLATES_DIR:-<none>}"
  printf '  %-22s %s\n' "seclists"         "${SECLISTS_DIR:-<none>}"
  printf '  %-22s %s\n' "dir wordlist"     "${DIR_WORDLIST:-<none>}"
  printf '  %-22s %s\n' "python"           "${PYTHON_BIN:-<none>}"
  printf '  %-22s %s\n' "config file"      "${L1_CONFIG_LOADED:-<none loaded>}"

  local distro; distro="$(detect_distro)"
  echo
  case "$distro" in
    arch)   log_info "detected Arch — install missing tools with: ./install/install-arch.sh" ;;
    debian) log_info "detected Debian/Ubuntu — install missing tools with: ./install/install-debian.sh" ;;
    *)      log_warn "distro not recognized — see README for manual tool installation" ;;
  esac
}

# ---------------------------------------------------------------------------
# verificacion previa al recon
# ---------------------------------------------------------------------------
# revisa solo las tools de las fases que realmente se van a correr. si falta
# alguna 'core', ofrece: instalar (via el installer de la distro) o continuar
# igual. si el usuario elige continuar, NO se vuelve a preguntar (respeta el
# pedido: "continuar con lo instalado y no instalar mas")
# $@ = claves de fase activas. devuelve 0 si se puede seguir
checks_preflight() {
  local phases=("$@")
  local tool present_missing_core=() present_missing_opt=()

  while IFS= read -r tool; do
    [[ -z "$tool" ]] && continue
    have "$tool" && continue
    if _tool_is_core "$tool"; then
      present_missing_core+=("$tool")
    else
      present_missing_opt+=("$tool")
    fi
  done < <(_tools_for_phases "${phases[@]}")

  if [[ ${#present_missing_opt[@]} -gt 0 ]]; then
    log_warn "optional tools missing (their steps will be skipped or use fallbacks): ${present_missing_opt[*]}"
  fi

  if [[ ${#present_missing_core[@]} -eq 0 ]]; then
    log_ok "all core tools for the selected phases are present"
    return 0
  fi

  log_error "core tools missing for the selected phases: ${present_missing_core[*]}"

  local distro; distro="$(detect_distro)"
  local installer=""
  case "$distro" in
    arch)   installer="./install/install-arch.sh" ;;
    debian) installer="./install/install-debian.sh" ;;
  esac

  if [[ -n "$installer" ]] && ui_confirm "Run ${installer} to install missing tools now?" n; then
    log_step "Launching installer: ${installer}"
    if [[ -x "$installer" ]]; then
      "$installer" || log_warn "installer finished with errors — continuing with what is installed"
    else
      bash "$installer" || log_warn "installer finished with errors — continuing with what is installed"
    fi
    # re-chequeo tras instalar; lo que siga faltando se avisa pero no bloquea
    local still_missing=()
    for tool in "${present_missing_core[@]}"; do
      have "$tool" || still_missing+=("$tool")
    done
    [[ ${#still_missing[@]} -gt 0 ]] && \
      log_warn "still missing after install: ${still_missing[*]} — affected phases will be limited"
    return 0
  fi

  # el usuario decidio no instalar
  # las fases sin su tool core se auto-saltan dentro del modulo
  log_warn "continuing without installing — phases needing the missing tools will be skipped"
  return 0
}

# la tool es 'core' para alguna fase? (mira todo el registro, no filtra por fases activas,
# si es core en su fase y su fase esta activa, ya vino filtrada)
_tool_is_core() {
  local target="$1" entry tool phase role keyvar
  for entry in "${L1_TOOLS[@]}"; do
    IFS='|' read -r tool phase role keyvar <<< "$entry"
    [[ "$tool" == "$target" ]] || continue
    [[ "$role" == "core" ]] && return 0
  done
  return 1
}
