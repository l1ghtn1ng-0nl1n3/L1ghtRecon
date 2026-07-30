#!/usr/bin/env bash
# lib/config.sh — config, rutas y knobs de tuning
#
# resuelve por precedencia todo lo que antes estaba hardcodeado (rutas de
# nuclei-templates, seclists, python, API keys):
#   flags > entorno > config file > autodeteccion
# nada obligatorio: sin config, la autodeteccion alcanza

# helper global usado por todos los modulos: ¿existe este comando en PATH?
have() { command -v "$1" >/dev/null 2>&1; }

# Ctrl+C
run_capped() {
  local secs="$1"; shift
  timeout --foreground "$secs" "$@"
}

# destino del stderr de las herramientas. por defecto se descarta (/dev/null)
# para que la salida quede limpia. con --debug, L1ghtRecon.sh lo apunta a
# /dev/stderr para ver el error real de cada tool (util para distinguir "no
# instalada" de "fallo por red / falta API key"). los modulos redirigen el
# stderr de cada tool con  2>>"$L1_TOOL_ERR"  en vez de  2>/dev/null
L1_TOOL_ERR="${L1_TOOL_ERR:-/dev/null}"

# ---------------------------------------------------------------------------
# ubicacion del archivo de config (estandar XDG)
# ---------------------------------------------------------------------------
L1_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}/l1ghtrecon"
L1_CONFIG_FILE="${L1_CONFIG_FILE:-$L1_CONFIG_HOME/config}"

# ---------------------------------------------------------------------------
# autodeteccion de rutas dependientes de la distro
# ---------------------------------------------------------------------------
# nuclei-templates cambio de lugar entre versiones: las nuevas lo guardan en
# ~/.local/nuclei-templates, las viejas en ~/nuclei-templates. se prueba en
# orden y gana el primero que exista
_detect_nuclei_templates() {
  local c
  for c in "$HOME/.local/nuclei-templates" "$HOME/nuclei-templates" \
           "/usr/share/nuclei-templates"; do
    [[ -d "$c" ]] && { echo "$c"; return; }
  done
  # si ninguno existe todavia, se devuelve el default moderno (nuclei lo crea)
  echo "$HOME/.local/nuclei-templates"
}

# SecLists vive en rutas distintas segun la distro/instalacion. en Arch el
# paquete 'seclists' lo pone en /usr/share/seclists; en Debian/Kali suele ser
# /usr/share/seclists tambien, pero por pip/manual puede caer en ~/wordlists
_detect_seclists() {
  local c
  for c in "/usr/share/seclists" "/usr/share/SecLists" \
           "$HOME/wordlists/seclists" "$HOME/seclists"; do
    [[ -d "$c" ]] && { echo "$c"; return; }
  done
  echo ""
}

# wordlist de fuzzing de directorios: la clasica de SecLists si esta, si no
# vacia (el modulo de fuzz avisa y se salta en vez de romper)
_detect_dir_wordlist() {
  local seclists="$1" c
  for c in "$seclists/Discovery/Web-Content/directory-list-2.3-medium.txt" \
           "$seclists/Discovery/Web-Content/common.txt" \
           "$HOME/wordlists/assetnote/httparchive_apiroutes_2024_05_28.txt"; do
    [[ -f "$c" ]] && { echo "$c"; return; }
  done
  echo ""
}

# binario de Python: Arch usa 'python' (es py3), Debian/Ubuntu 'python3'.
# LinkFinder/SecretFinder (fallbacks) lo necesitan
_detect_python() {
  if have python3; then echo "python3"
  elif have python; then echo "python"
  else echo ""
  fi
}

# ---------------------------------------------------------------------------
# defaults (se aplican y luego el config/flags los pueden pisar)
# ---------------------------------------------------------------------------
config_set_defaults() {
  # dónde se guardan los resultados. una carpeta por dominio cuelga de aca
  OUTPUT_BASE="${OUTPUT_BASE:-./l1ghtrecon-results}"

  # rutas de recursos externos (autodetectadas si no vienen del entorno)
  NUCLEI_TEMPLATES_DIR="${NUCLEI_TEMPLATES_DIR:-$(_detect_nuclei_templates)}"
  CUSTOM_TEMPLATES_DIR="${CUSTOM_TEMPLATES_DIR:-}"   # templates propios (nuclei -t)
  SECLISTS_DIR="${SECLISTS_DIR:-$(_detect_seclists)}"
  DIR_WORDLIST="${DIR_WORDLIST:-$(_detect_dir_wordlist "$SECLISTS_DIR")}"
  PYTHON_BIN="${PYTHON_BIN:-$(_detect_python)}"

  # API keys: se leen del entorno/config y se exportan para las tools que las
  # usan (github-subdomains, chaos, shodan). vacias por defecto -> esos pasos
  # simplemente se saltan, no fallan
  GITHUB_TOKEN="${GITHUB_TOKEN:-}"
  # chaos lee su key de PDCP_API_KEY (ProjectDiscovery Cloud Platform). se
  # acepta CHAOS_API_KEY como alias por compatibilidad: si esta seteada y
  # PDCP_API_KEY no, se copia
  PDCP_API_KEY="${PDCP_API_KEY:-${CHAOS_API_KEY:-}}"
  CHAOS_API_KEY="${CHAOS_API_KEY:-}"
  SHODAN_API_KEY="${SHODAN_API_KEY:-}"

  # ---- knobs de tuning (los ajusta --speed; ver config_apply_speed) --------
  # crawl activo (katana): SIEMPRE acotado. sin estos limites, en un sitio con
  # paginacion combinatoria katana no converge y genera trafico sostenido
  # contra el target — justo lo que los programas de BB prohiben
  KATANA_DEPTH="${KATANA_DEPTH:-2}"
  KATANA_DURATION="${KATANA_DURATION:-3m}"
  KATANA_RATELIMIT="${KATANA_RATELIMIT:-20}"
  KATANA_CONCURRENCY="${KATANA_CONCURRENCY:-5}"
  KATANA_TIMEOUT="${KATANA_TIMEOUT:-240}"   # backstop shell (segundos)

  HTTPX_TIMEOUT="${HTTPX_TIMEOUT:-10}"

  # tope de seguridad de URLs: si el crawl explota, se trunca y se deja
  # constancia en vez de dejar crecer el archivo sin limite
  URLS_CAP="${URLS_CAP:-200000}"

  # analisis de JS (LinkFinder/SecretFinder corren 1 vez por archivo). en un
  # sitio grande urls_all puede traer miles de .js; sin tope el modulo js tarda
  # horas y parece colgado. se analizan como mucho JS_MAX_FILES (se avisa si se
  # trunca) y cada archivo tiene su propio timeout para que uno lento no estanque
  JS_MAX_FILES="${JS_MAX_FILES:-400}"
  JS_FILE_TIMEOUT="${JS_FILE_TIMEOUT:-25}"

  # escaneo de secretos sobre JS (descarga + trufflehog + regex en 1 pasada)
  SECRETS_DURATION="${SECRETS_DURATION:-5m}"
  SECRETS_CONCURRENCY="${SECRETS_CONCURRENCY:-10}"

  # escaneo de puertos (modo normal/aggressive)
  NAABU_RATE="${NAABU_RATE:-1000}"
  NMAP_TOP_PORTS="${NMAP_TOP_PORTS:-100}"

  # tope por cada fuente OSINT de subdominios (subfinder, assetfinder, chaos,
  # findomain, github-subdomains, crt.sh). sin esto, una fuente que se cuelga
  # esperando la red estanca toda la fase indefinidamente. amass tiene su propio
  # cap aparte (mas alto) porque su pasada pasiva es mas lenta por diseño
  SUBENUM_TIMEOUT="${SUBENUM_TIMEOUT:-90}"

  # ---- reporte -------------------------------------------------------------
  # color de ACENTO de marca del report.html (logo, barras de seccion, foco).
  # vacio = rojo por defecto (el built-in del CSS). acepta #hex o nombre CSS.
  # la paleta de severidad NO se toca: un "critical" nunca se confunde con
  # un detalle de diseño. lo puede pisar --report-accent
  REPORT_ACCENT="${REPORT_ACCENT:-}"
}

# ---------------------------------------------------------------------------
# carga del archivo de config
# ---------------------------------------------------------------------------
# el archivo es bash valido (VAR="valor"). se sourcea si existe. se hace ANTES
# de aplicar defaults para que la autodeteccion respete lo que el usuario ya
# fijo, pero DESPUES de leer el entorno (por eso los defaults usan ${VAR:-})
config_load_file() {
  local file="${1:-$L1_CONFIG_FILE}"
  if [[ -f "$file" ]]; then
    # shellcheck disable=SC1090
    source "$file" || die "invalid config file: $file"
    # se lee en el motor (resumen de arranque) y en checks_report
    # shellcheck disable=SC2034
    L1_CONFIG_LOADED="$file"
  fi
}

# ---------------------------------------------------------------------------
# presets de velocidad (--speed slow|normal|fast)
# ---------------------------------------------------------------------------
# ajustan agresividad del crawl y timeouts. 'slow' es amable con el target y
# con programas estrictos; 'fast' cubre mas rapido a costa de mas ruido
config_apply_speed() {
  case "${1:-normal}" in
    slow)
      KATANA_DEPTH=1;  KATANA_DURATION="2m"; KATANA_RATELIMIT=10
      KATANA_CONCURRENCY=3; KATANA_TIMEOUT=180; HTTPX_TIMEOUT=15
      SECRETS_DURATION="3m"; SECRETS_CONCURRENCY=5; NAABU_RATE=500
      SUBENUM_TIMEOUT=120; JS_MAX_FILES=200
      ;;
    normal)
      : # se quedan los defaults
      ;;
    fast)
      KATANA_DEPTH=3;  KATANA_DURATION="5m"; KATANA_RATELIMIT=40
      KATANA_CONCURRENCY=10; KATANA_TIMEOUT=420; HTTPX_TIMEOUT=8
      SECRETS_DURATION="8m"; SECRETS_CONCURRENCY=20; NAABU_RATE=2000
      SUBENUM_TIMEOUT=60; JS_MAX_FILES=800
      ;;
    *)
      die "invalid speed: '$1' (use: slow, normal, fast)"
      ;;
  esac
}

# ---------------------------------------------------------------------------
# exportar lo que las tools hijas necesitan ver en su entorno
# ---------------------------------------------------------------------------
config_export_env() {
  export GITHUB_TOKEN PDCP_API_KEY CHAOS_API_KEY SHODAN_API_KEY
}

# ---------------------------------------------------------------------------
# generar un config de ejemplo en la ubicacion estandar (--init-config)
# ---------------------------------------------------------------------------
# $1 (destino) es opcional a proposito: --init-config la llama sin args y cae al
# default; se ignora SC2120 para no exigir siempre el argumento
# shellcheck disable=SC2120
config_write_example() {
  local dest="${1:-$L1_CONFIG_FILE}"
  mkdir -p "$(dirname "$dest")"
  if [[ -f "$dest" ]]; then
    log_warn "config already exists at ${dest} — not overwriting"
    return 0
  fi
  cat > "$dest" <<'EOF'
# L1ghtRecon config — this file is valid bash (VAR="value").
# Uncomment and tweak only what you need; everything has autodetection/defaults.

# Where to store results (one subfolder per domain).
# OUTPUT_BASE="$HOME/recon"

# Paths to external resources (autodetected if left commented out).
# NUCLEI_TEMPLATES_DIR="$HOME/.local/nuclei-templates"
# CUSTOM_TEMPLATES_DIR="$HOME/nuclei/custom"
# SECLISTS_DIR="/usr/share/seclists"
# DIR_WORDLIST="/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt"
# PYTHON_BIN="python3"

# API keys (enable extra steps; empty = those steps are skipped).
# GITHUB_TOKEN=""
# PDCP_API_KEY=""        # ProjectDiscovery (chaos). CHAOS_API_KEY is accepted as an alias.
# SHODAN_API_KEY=""

# Fine tuning (usually controlled via --speed).
# KATANA_DEPTH=2
# KATANA_DURATION="3m"
# KATANA_RATELIMIT=20
# URLS_CAP=200000
# SUBENUM_TIMEOUT=90   # per-source time cap (seconds) for subdomain OSINT
# JS_MAX_FILES=400     # max JS files analyzed by LinkFinder/SecretFinder
# JS_FILE_TIMEOUT=25   # per-file time cap (seconds) for JS analysis

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
# Accent (brand) color of report.html: logo, section bars, focus highlights.
# Empty = red by default. Accepts #hex or a CSS name. Overridden by --report-accent.
# REPORT_ACCENT="#ff3b3b"

# ---------------------------------------------------------------------------
# Profiles (named presets)
# ---------------------------------------------------------------------------
# A profile is a profile_<name> function that sets default values. Invoke it
# with --<name> (or --profile <name>). Any real flag you also pass overrides
# whatever the profile sets (flags always win).
#
# L1_DEFAULT_PROFILE is the one that runs when none is chosen (including a
# no-argument invocation). It ships pointing at 'default' (~normal): neither
# fully passive nor fully aggressive, with an HTML report at the end.
L1_DEFAULT_PROFILE="default"

profile_default() {
  MODE="normal"        # passive | normal | aggressive
  SPEED="normal"       # slow | normal | fast
  WANT_REPORT=1        # 1 = generate report.html + report.md at the end
}

# Examples (uncomment and adapt; create as many as you want):
#
# profile_deep() {                 # deep sweep
#   MODE="aggressive"; SPEED="fast"; WANT_REPORT=1
# }
#
# profile_stealth() {              # quietest, without touching the target
#   MODE="passive"; SPEED="slow"; WANT_REPORT=1
# }
EOF
  log_ok "example config written to ${dest}"
}
