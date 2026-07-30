#!/usr/bin/env bash
# L1ghtRecon.sh — suite de reconocimiento pasivo + activo para bug bounty
#
# Motor unico y portable (Arch / Debian-Ubuntu). Orquesta las fases de recon,
# resuelve toda la config sin rutas hardcodeadas y guarda una carpeta de
# resultados autocontenida por dominio
#
#   Uso rapido:   ./L1ghtRecon.sh example.com
#   Ayuda:        ./L1ghtRecon.sh --help
#
# by l1ghtn1ng — github.com/l1ghtn1ng-0nl1n3/L1ghtRecon

set -euo pipefail

VERSION="1.0.0"

# ---------------------------------------------------------------------------
# Localizacion de la propia instalacion (para sourcear lib/ pase lo que pase)
# ---------------------------------------------------------------------------
# Resuelve el directorio real del script aunque se invoque via symlink o desde
# otro cwd, para poder cargar lib/ y llamar a los installers
_resolve_self() {
  local src="${BASH_SOURCE[0]}" dir
  while [[ -h "$src" ]]; do
    dir="$(cd -P "$(dirname "$src")" >/dev/null 2>&1 && pwd)"
    src="$(readlink "$src")"
    [[ "$src" != /* ]] && src="$dir/$src"
  done
  cd -P "$(dirname "$src")" >/dev/null 2>&1 && pwd
}
L1_HOME="$(_resolve_self)"
L1_LIB="$L1_HOME/lib"

# ---------------------------------------------------------------------------
# Carga de librerias
# ---------------------------------------------------------------------------
# shellcheck source=lib/ui.sh
source "$L1_LIB/ui.sh"
# shellcheck source=lib/config.sh
source "$L1_LIB/config.sh"
# shellcheck source=lib/checks.sh
source "$L1_LIB/checks.sh"

# Modulos de recon (cada uno define una funcion mod_*)
for _m in subdomains http_probe crawl params js fingerprint \
          nuclei_passive secrets ports dirfuzz nuclei_targeted ai_summary report; do
  # shellcheck source=/dev/null
  source "$L1_LIB/modules/${_m}.sh"
done
unset _m

# ---------------------------------------------------------------------------
# Definicion de fases (pasos)
# ---------------------------------------------------------------------------
# Orden canonico de ejecucion. Cada paso tiene:
#   - id      : nombre que usa el usuario en --only/--skip
#   - funcion : mod_* que ejecuta la fase
#   - toolkey : clave de fase para el chequeo de tools (ver lib/checks.sh)
#   - titulo  : etiqueta legible (solo informativa aca; el modulo pinta su header)
STEP_ORDER=(subdomains http crawl params js fingerprint nuclei_passive \
            secrets ports dirfuzz nuclei_targeted ai_summary report)

declare -A STEP_FUNC=(
  [subdomains]=mod_subdomains
  [http]=mod_http_probe
  [crawl]=mod_crawl
  [params]=mod_params
  [js]=mod_js
  [fingerprint]=mod_fingerprint
  [nuclei_passive]=mod_nuclei_passive
  [secrets]=mod_secrets
  [ports]=mod_ports
  [dirfuzz]=mod_dirfuzz
  [nuclei_targeted]=mod_nuclei_targeted
  [ai_summary]=mod_ai_summary
  [report]=mod_report
)

# Clave de fase (para el inventario de tools). ai_summary y report no usan
# herramientas externas (son pura agregacion local en bash)
declare -A STEP_TOOLKEY=(
  [subdomains]=subdomains
  [http]=http
  [crawl]=crawl
  [params]=params
  [js]=js
  [fingerprint]=fingerprint
  [nuclei_passive]=nuclei
  [secrets]=secrets
  [ports]=ports
  [dirfuzz]=dirfuzz
  [nuclei_targeted]=nuclei
  [ai_summary]=""
  [report]=""
)

declare -A STEP_DESC=(
  [subdomains]="Subdomain enumeration (OSINT + resolve)"
  [http]="HTTP/HTTPS probing"
  [crawl]="URL discovery (crawl + historical)"
  [params]="Interesting-parameter discovery"
  [js]="JavaScript discovery + basic automated analysis (collect files, extract endpoints/secrets — deeper review is manual)"
  [fingerprint]="Technology & WAF fingerprinting"
  [nuclei_passive]="Nuclei passive scan (low-risk)"
  [secrets]="Secret scanning"
  [ports]="Port scanning (active)"
  [dirfuzz]="Directory fuzzing (active)"
  [nuclei_targeted]="Nuclei targeted scan (active)"
  [ai_summary]="Attack-surface summary"
  [report]="Self-contained HTML report"
)

# Conjuntos de fases por modo
#   passive    : solo recon no intrusivo (OSINT, crawl acotado, fingerprint,
#                nuclei de bajo riesgo). Sin secretos-por-descarga ni activos
#   normal     : lo de passive + escaneo de secretos. Es el modo por defecto
#   aggressive : todo lo anterior + port scan, dir fuzz y nuclei dirigido
PHASES_PASSIVE=(subdomains http crawl params js fingerprint nuclei_passive ai_summary)
PHASES_NORMAL=(subdomains http crawl params js fingerprint nuclei_passive secrets ai_summary)
PHASES_AGGRESSIVE=(subdomains http crawl params js fingerprint nuclei_passive secrets ports dirfuzz nuclei_targeted ai_summary)

# ---------------------------------------------------------------------------
# Ayuda / version / listado
# ---------------------------------------------------------------------------
print_version() { printf 'L1ghtRecon %s\n' "$VERSION"; }

print_help() {
  cat <<EOF
L1ghtRecon ${VERSION} — passive + active recon suite for bug bounty

USAGE
  ./L1ghtRecon.sh <domain> [options]
  ./L1ghtRecon.sh --check-tools
  ./L1ghtRecon.sh --init-config

MODES (pick one; default: --normal)
  --passive            OSINT + light recon only (no active scanning)
  --normal             passive set + secret scanning        [default]
  --aggressive         everything + port scan, dir fuzz, targeted nuclei

PHASE SELECTION
  --only  <a,b,c>      run ONLY these phases (comma-separated ids)
  --skip  <a,b,c>      run everything EXCEPT these phases
  --list-modules       list phase ids and exit

TUNING
  --speed <slow|normal|fast>   crawl aggressiveness / timeouts   [normal]
  -o, --output <dir>           base output directory
  --wordlist <file>            directory-fuzz wordlist
  --nuclei-templates <dir>     nuclei templates directory
  --config <file>              use an alternate config file

REPORTING
  --report             build a self-contained report (report.html + report.md)
                       at the end. Works standalone too: --only report
                       regenerates it from an already-scanned folder without
                       re-scanning. HTML has a dark/light toggle and an in-page
                       "PDF" button (always light); report.md holds ALL results.
  --report-accent <c>  brand accent color for the report (#hex or CSS name).
                       Default: red. Severity colors stay separate on purpose.
  --no-report          skip the report even if a profile/config enables it

PROFILES (named presets defined in the config file)
  --profile <name>     apply a named preset (profile_<name> in the config)
  --<name>             shorthand for --profile <name> (e.g. --deep, --stealth)
                       Any real flag you also pass OVERRIDES the profile. With
                       no profile chosen, L1_DEFAULT_PROFILE runs. See
                       --init-config for the template.

TOOLING
  --check-tools        show tool inventory + resolved paths, then exit
  --install            run the installer for the detected distro, then exit
  --init-config        write an example config file, then exit

MISC
  -y, --yes            assume "yes" to prompts (non-interactive)
  --debug              show each tool's real stderr (instead of discarding it);
                       helps tell "not installed" from "failed by network / key"
  --no-color           disable colored output
  -h, --help           show this help
  --version            show version

EXAMPLES
  ./L1ghtRecon.sh example.com
  ./L1ghtRecon.sh example.com --aggressive --speed fast -o ~/recon --report
  ./L1ghtRecon.sh example.com --only subdomains,http,crawl
  ./L1ghtRecon.sh example.com --skip ports,dirfuzz
  ./L1ghtRecon.sh example.com --only report        # rebuild report, no re-scan
  ./L1ghtRecon.sh example.com --deep               # run a named profile

Config precedence: flags > env vars > config file (incl. profile) > autodetect/defaults.
Results are written to <output>/<domain>/ (one self-contained dir per domain).
EOF
}

print_modules() {
  ui_section "Available phases (ids for --only / --skip)"
  local id
  for id in "${STEP_ORDER[@]}"; do
    printf '  %s%-16s%s %s\n' "$C_BOLD" "$id" "$C_RESET" "${STEP_DESC[$id]}"
  done
  echo
  printf '  %sModes:%s passive=%d phases, normal=%d, aggressive=%d\n' \
    "$C_DIM" "$C_RESET" "${#PHASES_PASSIVE[@]}" "${#PHASES_NORMAL[@]}" "${#PHASES_AGGRESSIVE[@]}"
}

# ---------------------------------------------------------------------------
# Ejecucion del installer de la distro
# ---------------------------------------------------------------------------
run_installer() {
  local distro; distro="$(detect_distro)"
  local installer=""
  case "$distro" in
    arch)   installer="$L1_HOME/install/install-arch.sh" ;;
    debian) installer="$L1_HOME/install/install-debian.sh" ;;
    *) die "unrecognized distro — install tools manually (see README)" ;;
  esac
  [[ -f "$installer" ]] || die "installer not found: $installer"
  log_step "Running installer: $installer"
  bash "$installer"
}

# ---------------------------------------------------------------------------
# Parseo de argumentos
# ---------------------------------------------------------------------------
DOMAIN=""
MODE="normal"
SPEED="normal"
ONLY=""
SKIP=""
CONFIG_FILE_OVERRIDE=""
ACTION=""            # check-tools | install | init-config | list-modules
RESERVED_NOTES=()    # flags reservadas pedidas por el usuario

# Overrides que pisan config/entorno (se aplican DESPUES de cargar config)
OPT_OUTPUT=""
OPT_WORDLIST=""
OPT_NUCLEI_TPL=""
OPT_REPORT_ACCENT=""     # --report-accent: color de marca del reporte

# Perfil (preset con nombre) resuelto en resolve_profile
PROFILE_ACTIVE=""        # nombre del perfil que efectivamente se aplico

ASSUME_YES=0
DEBUG=0              # --debug: mostrar el stderr real de cada tool (no /dev/null)
WANT_REPORT=0        # --report: genera report.html + report.md al final

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --passive)     MODE="passive" ;;
      --normal)      MODE="normal" ;;
      --aggressive)  MODE="aggressive" ;;
      --speed)       SPEED="${2:?--speed requires a value}"; shift ;;
      --only)        ONLY="${2:?--only requires a value}"; shift ;;
      --skip)        SKIP="${2:?--skip requires a value}"; shift ;;
      -o|--output)   OPT_OUTPUT="${2:?--output requires a value}"; shift ;;
      --wordlist)    OPT_WORDLIST="${2:?--wordlist requires a value}"; shift ;;
      --nuclei-templates) OPT_NUCLEI_TPL="${2:?--nuclei-templates requires a value}"; shift ;;
      --config)      CONFIG_FILE_OVERRIDE="${2:?--config requires a value}"; shift ;;
      --check-tools) ACTION="check-tools" ;;
      --install)     ACTION="install" ;;
      --init-config) ACTION="init-config" ;;
      --list-modules) ACTION="list-modules" ;;
      -y|--yes)      ASSUME_YES=1 ;;
      --debug)       DEBUG=1 ;;
      --no-color)    NO_COLOR=1 ;;
      --report)      WANT_REPORT=1 ;;
      --no-report)   WANT_REPORT=0 ;;
      --report-accent) OPT_REPORT_ACCENT="${2:?--report-accent requires a value}"; shift ;;
      # El perfil ya se aplico en resolve_profile; aca solo se valida y consume
      # el token (el nombre en si no se vuelve a usar)
      --profile)     : "${2:?--profile requires a name}"; shift ;;
      -h|--help)     ACTION="help" ;;
      --version)     ACTION="version" ;;
      --) shift; break ;;
      -*)
        # ¿Es el nombre de un perfil definido en la config? (--deep, --stealth…)
        # Ya se aplico en resolve_profile; aca es un no-op para no romper
        if declare -F "profile_${1#--}" >/dev/null 2>&1; then
          :
        else
          printf 'Unknown option: %s (see --help)\n' "$1" >&2
          exit 2
        fi
        ;;
      *)
        if [[ -z "$DOMAIN" ]]; then
          DOMAIN="$1"
        else
          printf 'Unexpected extra argument: %s\n' "$1" >&2
          exit 2
        fi
        ;;
    esac
    shift
  done
}

# ---------------------------------------------------------------------------
# Pre-parseo: ubicar --config antes de cargar la config
# ---------------------------------------------------------------------------
# El archivo de config define las funciones profile_*, asi que hay que saber
# QUE archivo cargar antes de resolver el perfil. Solo mira --config
_preparse_config() {
  local prev="" a
  for a in "$@"; do
    if [[ "$prev" == "--config" ]]; then
      CONFIG_FILE_OVERRIDE="$a"
      return 0
    fi
    prev="$a"
  done
}

# ---------------------------------------------------------------------------
# Resolucion del perfil activo (presets con nombre definidos en la config)
# ---------------------------------------------------------------------------
# Se corre DESPUES de config_load_file (que define profile_*) y ANTES de
# parse_args. Aplica el perfil elegido —o el default— como BASE; los flags
# reales que venga en parse_args lo pisan despues (los flags siempre ganan)
resolve_profile() {
  local name="" prev="" a
  # 1) --profile <nombre>  o  un token suelto --<nombre> que matchee un perfil
  for a in "$@"; do
    if [[ "$prev" == "--profile" ]]; then
      name="$a"; break
    fi
    if [[ "$a" == --* ]] && declare -F "profile_${a#--}" >/dev/null 2>&1; then
      name="${a#--}"; break
    fi
    prev="$a"
  done

  if [[ -n "$name" ]]; then
    # Perfil pedido explicitamente: tiene que existir
    declare -F "profile_${name}" >/dev/null 2>&1 || \
      die "unknown profile: '${name}' (define profile_${name} in your config — see --init-config)"
    "profile_${name}"
    PROFILE_ACTIVE="$name"
    return 0
  fi

  # 2) Sin perfil explicito: aplicar el default de la config, si existe
  local def="${L1_DEFAULT_PROFILE:-}"
  if [[ -n "$def" ]] && declare -F "profile_${def}" >/dev/null 2>&1; then
    "profile_${def}"
    PROFILE_ACTIVE="$def"
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Resolucion de las fases a ejecutar (modo -> only/skip)
# ---------------------------------------------------------------------------
# Devuelve (por variable global ACTIVE_STEPS) la lista ordenada de pasos a
# correr, partiendo del set del modo y aplicando --only / --skip
ACTIVE_STEPS=()
resolve_steps() {
  local base=()
  case "$MODE" in
    passive)    base=("${PHASES_PASSIVE[@]}") ;;
    normal)     base=("${PHASES_NORMAL[@]}") ;;
    aggressive) base=("${PHASES_AGGRESSIVE[@]}") ;;
  esac

  # --only: se ignora el set del modo y se toman solo los ids pedidos (validados
  # y reordenados segun el orden canonico para respetar dependencias)
  if [[ -n "$ONLY" ]]; then
    local wanted=",${ONLY},"
    base=()
    local id
    for id in "${STEP_ORDER[@]}"; do
      [[ "$wanted" == *",$id,"* ]] && base+=("$id")
    done
    # Validar que todos los ids pedidos existan
    _validate_ids "$ONLY"
  fi

  # --skip: quita ids del set actual
  if [[ -n "$SKIP" ]]; then
    _validate_ids "$SKIP"
    local skip_set=",${SKIP}," filtered=() id
    for id in "${base[@]}"; do
      [[ "$skip_set" == *",$id,"* ]] || filtered+=("$id")
    done
    base=("${filtered[@]}")
  fi

  # --report: agrega la fase de reporte al final (si no estaba ya). Va ultima
  # siempre, para que lea la salida de todas las demas
  if [[ "$WANT_REPORT" -eq 1 ]]; then
    local has_report=0 id
    for id in "${base[@]}"; do
      [[ "$id" == "report" ]] && { has_report=1; break; }
    done
    [[ "$has_report" -eq 0 ]] && base+=(report)
  fi

  ACTIVE_STEPS=("${base[@]}")
}

# Valida una lista separada por comas contra STEP_ORDER; aborta si hay un id
# desconocido (mejor fallar claro que ignorar en silencio un typo)
_validate_ids() {
  local list="$1" id ok
  IFS=',' read -ra _ids <<< "$list"
  for id in "${_ids[@]}"; do
    [[ -z "$id" ]] && continue
    ok=0
    local known
    for known in "${STEP_ORDER[@]}"; do
      [[ "$id" == "$known" ]] && { ok=1; break; }
    done
    [[ "$ok" -eq 1 ]] || die "unknown phase id: '$id' (see --list-modules)"
  done
}

# Claves de fase (para el chequeo de tools) de los pasos activos, unicas
_active_toolkeys() {
  local id key
  for id in "${ACTIVE_STEPS[@]}"; do
    key="${STEP_TOOLKEY[$id]}"
    [[ -n "$key" ]] && echo "$key"
  done | sort -u
}

# ---------------------------------------------------------------------------
# Validacion y clasificacion del target
# ---------------------------------------------------------------------------
# Ademas del dominio clasico (example.com) se aceptan targets "literales":
# una IPv4, o un host/IP con puerto explicito (10.0.0.5:8080, app.local:3000)
# Son el caso tipico de un lab / entorno interno / pentest con alcance fijo,
# donde no hay nada que enumerar por OSINT: no hay DNS publico, no hay CT logs
# y el "subdominio vivo" es el target mismo. Para esos casos se marca
# G_TARGET_LITERAL=1 y las fases que dependen de DNS publico se autoadaptan
# (ver lib/modules/subdomains.sh) en vez de fallar o devolver vacio
#
# Globals que exporta (los consumen los modulos):
#   G_TARGET_LITERAL : 1 si es IP/host:puerto, 0 si es un dominio normal
#   G_TARGET_HOST    : host sin puerto
#   G_TARGET_PORT    : puerto explicito, o "" si no se dio
#   G_TARGET_SCHEME  : http|https (autodetectado con curl para el literal)
G_TARGET_LITERAL=0
G_TARGET_HOST=""
G_TARGET_PORT=""
G_TARGET_SCHEME="https"

_is_ipv4() {
  local ip="$1" o
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  IFS='.' read -ra _o <<< "$ip"
  for o in "${_o[@]}"; do
    (( o >= 0 && o <= 255 )) || return 1
    # descartar ceros a la izquierda (007.1.1.1 no es una IPv4 canonica)
    [[ "$o" == "0" || "$o" != 0* ]] || return 1
  done
  return 0
}

_is_hostname() {
  [[ "$1" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]]
}

validate_domain() {
  [[ -n "$DOMAIN" ]] || { print_help; echo; die "no domain given (see usage above)"; }

  # Comodidad: aceptar que peguen una URL entera y quedarnos con el authority
  # (http://host:8080/path -> host:8080). Un slash suelto tambien se limpia
  local raw="$DOMAIN"
  DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN#https://}"
  DOMAIN="${DOMAIN%%/*}"
  [[ "$DOMAIN" != "$raw" ]] && log_warn "normalized target '$raw' -> '$DOMAIN'"

  # Separar host:puerto si viene puerto explicito
  local host="$DOMAIN" port=""
  if [[ "$DOMAIN" == *:* ]]; then
    host="${DOMAIN%:*}"
    port="${DOMAIN##*:}"
    if ! [[ "$port" =~ ^[0-9]{1,5}$ ]] || (( port < 1 || port > 65535 )); then
      die "'$DOMAIN' has an invalid port (expected host:1-65535)"
    fi
  fi

  if _is_ipv4 "$host"; then
    G_TARGET_LITERAL=1
  elif _is_hostname "$host"; then
    # Un hostname CON puerto tambien es un target literal: el puerto fija el
    # servicio concreto y no tiene sentido enumerar subdominios de el
    [[ -n "$port" ]] && G_TARGET_LITERAL=1
  else
    die "'$raw' doesn't look like a valid target (expected example.com, 10.0.0.5, or host:8080)"
  fi

  G_TARGET_HOST="$host"
  G_TARGET_PORT="$port"

  # Esquema: para un dominio normal se asume https (lo que hacian los modulos)
  # Para un literal se sondea de verdad, porque un lab en :8080 suele ser HTTP
  # plano y asumir https deja el crawl entero en cero
  if [[ "$G_TARGET_LITERAL" -eq 1 ]]; then
    G_TARGET_SCHEME="$(_probe_scheme "$DOMAIN")"
    log_info "literal target detected (${G_TARGET_SCHEME}://${DOMAIN}) — DNS-based phases will adapt"
  fi

  export G_TARGET_LITERAL G_TARGET_HOST G_TARGET_PORT G_TARGET_SCHEME
}

# Devuelve http o https segun cual responda. https primero (si el servicio habla
# TLS queremos usarlo); si no contesta, se cae a http. Si ninguno responde se
# devuelve http y las fases lo reportaran como target caido
_probe_scheme() {
  local authority="$1" s
  if have curl; then
    for s in https http; do
      if curl -sk -o /dev/null -m 6 "${s}://${authority}/" 2>/dev/null; then
        echo "$s"; return 0
      fi
    done
  fi
  echo "http"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  ui_init

  # --config debe conocerse antes de cargar la config (define los perfiles)
  _preparse_config "$@"

  # Cargar config: define variables y las funciones profile_*
  config_load_file "${CONFIG_FILE_OVERRIDE:-$L1_CONFIG_FILE}"

  # Perfil (base) -> parse_args pisa lo que haga falta con los flags reales
  resolve_profile "$@"

  # Flags explicitos: maxima precedencia sobre el perfil
  parse_args "$@"

  # Acciones que salen temprano y no necesitan dominio
  case "$ACTION" in
    help)    print_help; exit 0 ;;
    version) print_version; exit 0 ;;
  esac

  # Defaults con autodeteccion (respetan lo que ya fijaron entorno/config/perfil)
  config_set_defaults

  # Aplicar overrides de flags (maxima precedencia) sobre lo resuelto
  [[ -n "$OPT_OUTPUT" ]]          && OUTPUT_BASE="$OPT_OUTPUT"
  [[ -n "$OPT_WORDLIST" ]]        && DIR_WORDLIST="$OPT_WORDLIST"
  [[ -n "$OPT_NUCLEI_TPL" ]]      && NUCLEI_TEMPLATES_DIR="$OPT_NUCLEI_TPL"
  [[ -n "$OPT_REPORT_ACCENT" ]]   && REPORT_ACCENT="$OPT_REPORT_ACCENT"
  # REPORT_ACCENT lo lee el modulo de reporte desde el entorno
  export REPORT_ACCENT

  config_apply_speed "$SPEED"
  config_export_env

  # --debug: mandar el stderr real de las tools a la terminal en vez de /dev/null
  if [[ "$DEBUG" -eq 1 ]]; then
    L1_TOOL_ERR="/dev/stderr"
    export L1_TOOL_ERR
  fi

  # Acciones utilitarias (ya con config resuelta para mostrar rutas reales)
  case "$ACTION" in
    list-modules) print_modules; exit 0 ;;
    check-tools)  ui_banner; checks_report; exit 0 ;;
    init-config)  config_write_example; exit 0 ;;
    install)      run_installer; exit 0 ;;
  esac

  # Recon normal: banner + validaciones
  ui_banner
  validate_domain

  # Avisar sobre flags reservadas si se pidieron
  if [[ ${#RESERVED_NOTES[@]} -gt 0 ]]; then
    local note
    for note in "${RESERVED_NOTES[@]}"; do
      log_warn "${note} is in development and has no effect yet — ignoring"
    done
  fi

  resolve_steps
  if [[ ${#ACTIVE_STEPS[@]} -eq 0 ]]; then
    die "no phases left to run after applying --only/--skip"
  fi

  # Carpeta de salida por target (autocontenida). Se sanitizan los caracteres
  # que no son seguros en un nombre de directorio: un target con puerto
  # ('10.0.0.5:8080') generaria una carpeta con ':' que rompe tools y rutas
  local out_slug="${DOMAIN//[^a-zA-Z0-9._-]/_}"
  OUT="${OUTPUT_BASE%/}/${out_slug}"
  mkdir -p "$OUT" || die "could not create output directory: $OUT"
  # Globals que consumen los modulos
  G_DOMAIN="$DOMAIN"
  export G_DOMAIN OUT

  # Resumen de la corrida antes de empezar
  log_info "target:   ${C_BOLD}${DOMAIN}${C_RESET}"
  log_info "mode:     ${MODE}   speed: ${SPEED}"
  log_info "output:   ${OUT}"
  log_info "phases:   ${ACTIVE_STEPS[*]}"
  [[ -n "${PROFILE_ACTIVE:-}" ]] && log_info "profile:  ${PROFILE_ACTIVE}"
  [[ -n "${L1_CONFIG_LOADED:-}" ]] && log_info "config:   ${L1_CONFIG_LOADED}"
  [[ "$DEBUG" -eq 1 ]] && log_info "debug:    on (tool stderr goes to the terminal)"

  # Chequeo previo de herramientas para las fases activas
  local -a toolkeys=()
  mapfile -t toolkeys < <(_active_toolkeys)
  checks_preflight "${toolkeys[@]}"

  # Ocultar el cursor durante el pipeline. El trap EXIT/INT lo restaura al
  # terminar o ante Ctrl-C, y ui_confirm lo repone antes de cualquier prompt
  ui_cursor_hide
  run_pipeline
}

# ---------------------------------------------------------------------------
# run_pipeline — UNA pasada completa del pipeline: corre cada fase activa en
# orden, tolera fallos individuales (los registra y sigue) y cierra con un
# resumen que lista las fases que terminaron con error
# ---------------------------------------------------------------------------
run_pipeline() {
  local total="${#ACTIVE_STEPS[@]}" i=0 id fn
  local -a done_ok=() done_fail=()

  # Ejecutar cada fase con su contador i/N. Un fallo se registra y se sigue
  for id in "${ACTIVE_STEPS[@]}"; do
    i=$((i + 1))
    fn="${STEP_FUNC[$id]}"
    if "$fn" "${i}/${total}"; then
      done_ok+=("$id")
    else
      log_error "phase '${id}' ended with a non-zero status — continuing with the rest"
      done_fail+=("$id")
    fi
  done

  ui_section "Done"
  log_ok "recon complete for ${C_BOLD}${DOMAIN}${C_RESET}"
  log_info "results: ${OUT}"
  log_info "phases run: ${#done_ok[@]}/${total}"
  [[ ${#done_fail[@]} -gt 0 ]] && log_warn "phases with errors: ${done_fail[*]}"
  [[ -f "$OUT/ai_input_summary.md" ]] && \
    log_info "start here: ${OUT}/ai_input_summary.md"
  return 0
}

# ---------------------------------------------------------------------------
# Traps: restaurar la terminal y cortar limpio ante Ctrl-C
# ---------------------------------------------------------------------------
# Al salir (por cualquier via) devolvemos el cursor: si el script muere en pleno
# pipeline con el cursor oculto, la terminal quedaria sin cursor visible
_l1_cleanup() { ui_cursor_show; }

# Ctrl-C / SIGTERM: cortar el recon limpio necesita DOS cosas juntas
#   1. Este trap: sin el, cada 'cmd || log_warn' de las fases enmascara el
#      SIGINT (exit 130) y bash seguiria con la fase siguiente. Aca salimos con
#      130 (EXIT dispara _l1_cleanup igual, lo llamamos por las dudas)
#   2. run_capped (= timeout --foreground) en los modulos: sin --foreground,
#      timeout aisla al tool en otro process group y lo BLINDA del Ctrl-C del
#      terminal, con lo que este trap no podia correr hasta que el tool venciera
#      solo. Ese era el bug del ^C^C^C... ^Z. Ver lib/config.sh:run_capped
_l1_interrupt() {
  ui_cursor_show
  printf '\n'
  log_warn "interrupted — stopping"
  exit 130
}

trap '_l1_cleanup' EXIT
trap '_l1_interrupt' INT TERM

main "$@"
