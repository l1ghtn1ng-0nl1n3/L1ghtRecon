#!/usr/bin/env bash
# lib/ui.sh — capa visual de L1ghtRecon
#
# Centraliza colores, banner, cabeceras y funciones de logging para que
# TODOS los modulos se vean igual y respeten --no-color / NO_COLOR / pipes
# Nada de logica de recon aca: solo presentacion

# ---------------------------------------------------------------------------
# Deteccion de capacidad de color
# ---------------------------------------------------------------------------
# Se desactiva el color si: el usuario lo pidio (--no-color -> NO_COLOR),
# la salida no es una terminal (pipe/redireccion), o TERM=dumb. Asi los
# logs guardados en archivo quedan limpios sin codigos ANSI
ui_color_enabled=1
_ui_init_color() {
  if [[ -n "${NO_COLOR:-}" ]] || [[ "${TERM:-}" == "dumb" ]] || [[ ! -t 1 ]]; then
    ui_color_enabled=0
  fi
}

# Nivel de color soportado: truecolor (24-bit) > 256 > basico (16)
# Determina como se pinta el degradado del banner
_ui_color_depth() {
  if [[ "${COLORTERM:-}" == *truecolor* ]] || [[ "${COLORTERM:-}" == *24bit* ]]; then
    echo "truecolor"
  elif [[ "${TERM:-}" == *256color* ]]; then
    echo "256"
  else
    echo "basic"
  fi
}

# ---------------------------------------------------------------------------
# Paleta
# ---------------------------------------------------------------------------
# Marca: rojo / naranja / amarillo (solo estos como colores "principales")
# Resto (verde, azul, cian, violeta, gris) para estados de mensajes
_ui_setup_palette() {
  if [[ "$ui_color_enabled" -eq 0 ]]; then
    C_RESET='' C_BOLD='' C_DIM=''
    C_RED='' C_ORANGE='' C_YELLOW=''
    C_GREEN='' C_BLUE='' C_CYAN='' C_MAGENTA='' C_GRAY=''
    return
  fi
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  # Marca (aprox a rojo/naranja/amarillo en 256 colores, portable)
  C_RED=$'\033[38;5;196m'
  C_ORANGE=$'\033[38;5;208m'
  C_YELLOW=$'\033[38;5;220m'
  # Estados (parte de la paleta comun; C_BLUE queda disponible para modulos)
  C_GREEN=$'\033[38;5;46m'
  # shellcheck disable=SC2034
  C_BLUE=$'\033[38;5;39m'
  C_CYAN=$'\033[38;5;51m'
  C_MAGENTA=$'\033[38;5;135m'
  C_GRAY=$'\033[38;5;245m'
}

ui_init() {
  _ui_init_color
  _ui_setup_palette
}

# ---------------------------------------------------------------------------
# Cursor de la terminal
# ---------------------------------------------------------------------------
# Durante el pipeline ocultamos el cursor para que no quede parpadeando sobre la
# salida de las herramientas. Solo se toca si stdout es una TTY (en pipes/CI no
# hay cursor que esconder). Se restaura desde el trap EXIT/INT y antes de pedir
# input al usuario (ui_confirm). tput con fallback a las secuencias ANSI
ui_cursor_hide() {
  [[ -t 1 ]] || return 0
  tput civis 2>/dev/null || printf '\033[?25l'
}
ui_cursor_show() {
  [[ -t 1 ]] || return 0
  tput cnorm 2>/dev/null || printf '\033[?25h'
}

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
# Arte figlet (estilo "speed") de "L1ghtRecon". Se pinta con un degradado
# vertical rojo->naranja->amarillo, una linea por color. Las lineas se
# guardan con comillas simples para preservar los backticks/backslashes del
# arte tal cual (si se interpretan, el dibujo se rompe). Por eso mismo se
# ignora SC1003: los \ del arte son literales, no escapes de comilla
# shellcheck disable=SC1003
_ui_banner_art=(
'    ____________       ______ _____________                         '
'    ___  /__<  /______ ___  /___  /___  __ \_______________________ '
'    __  / __  /__  __ `/_  __ \  __/_  /_/ /  _ \  ___/  __ \_  __ \'
'    _  /___  / _  /_/ /_  / / / /_ _  _, _//  __/ /__ / /_/ /  / / /'
'    /_____/_/  _\__, / /_/ /_/\__/ /_/ |_| \___/\___/ \____//_/ /_/ '
'              /____/                                                 '
)

# Colores del degradado segun profundidad de color de la terminal
# 6 lineas => 6 tonos que van de rojo puro a amarillo
_ui_gradient_truecolor=(
  $'\033[38;2;255;30;30m'   # rojo
  $'\033[38;2;255;74;0m'    # rojo-naranja
  $'\033[38;2;255;122;0m'   # naranja
  $'\033[38;2;255;160;0m'   # naranja-ambar
  $'\033[38;2;255;196;0m'   # ambar
  $'\033[38;2;255;224;0m'   # amarillo
)
_ui_gradient_256=(
  $'\033[38;5;196m' $'\033[38;5;202m' $'\033[38;5;208m'
  $'\033[38;5;214m' $'\033[38;5;220m' $'\033[38;5;226m'
)
# En 16 colores no existe naranja: se aproxima con rojo/amarillo
_ui_gradient_basic=(
  $'\033[91m' $'\033[91m' $'\033[31m'
  $'\033[33m' $'\033[93m' $'\033[93m'
)

ui_banner() {
  local -n grad
  case "$(_ui_color_depth)" in
    truecolor) grad=_ui_gradient_truecolor ;;
    256)       grad=_ui_gradient_256 ;;
    *)         grad=_ui_gradient_basic ;;
  esac

  echo
  local i
  for i in "${!_ui_banner_art[@]}"; do
    if [[ "$ui_color_enabled" -eq 1 ]]; then
      # %s imprime el arte literal (con \ y `) sin que echo -e lo altere
      printf '%s%s%s\n' "${grad[$i]}" "${_ui_banner_art[$i]}" "$C_RESET"
    else
      printf '%s\n' "${_ui_banner_art[$i]}"
    fi
  done

  # Subtitulo: descripcion + autoria (con rayo) + repo en texto normal
  local sub="passive + active recon suite"
  local by="by l1ghtn1ng"
  local repo="github.com/l1ghtn1ng-0nl1n3/L1ghtRecon"
  printf '    %s%s%s%s  -  %s%s \xE2\x9A\xA1%s\n' \
    "$C_BOLD" "$C_YELLOW" "$sub" "$C_RESET" "$C_DIM" "$by" "$C_RESET"
  printf '    %s%s%s\n\n' "$C_DIM" "$repo" "$C_RESET"
}

# ---------------------------------------------------------------------------
# Cabeceras / separadores
# ---------------------------------------------------------------------------
# Ancho de la terminal (con tope) para dibujar separadores que no desborden
_ui_width() {
  local w="${COLUMNS:-0}"
  [[ "$w" -gt 0 ]] || w=$(tput cols 2>/dev/null || echo 72)
  [[ "$w" -gt 100 ]] && w=100
  echo "$w"
}

ui_hr() {
  local w; w=$(_ui_width)
  printf '%s' "$C_DIM"
  printf '%.0s─' $(seq 1 "$w")
  printf '%s\n' "$C_RESET"
}

# Cabecera de seccion/fase: linea en blanco + titulo en naranja + subrayado
# $1 titulo, $2 (opcional) contador tipo "3/10"
ui_section() {
  local title="$1" counter="${2:-}"
  echo
  if [[ -n "$counter" ]]; then
    printf '%s%s▎ %s%s %s(%s)%s\n' \
      "$C_BOLD" "$C_ORANGE" "$title" "$C_RESET" "$C_DIM" "$counter" "$C_RESET"
  else
    printf '%s%s▎ %s%s\n' "$C_BOLD" "$C_ORANGE" "$title" "$C_RESET"
  fi
  ui_hr
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
# Convencion de marcadores (consistente en toda la tool):
#   [*] info     (cian)     paso en curso, informativo
#   [+] ok       (verde)    algo se completo / instalo bien
#   [!] warn     (amarillo) advertencia, sigue adelante
#   [-] error    (rojo)     error duro, a stderr
#   [>] step     (naranja)  inicio de una fase importante
#   [~] skip     (gris)     fase/tool omitida a proposito
log_info()  { printf '%s[*]%s %s\n' "$C_CYAN"   "$C_RESET" "$1"; }
log_ok()    { printf '%s[+]%s %s\n' "$C_GREEN"  "$C_RESET" "$1"; }
log_warn()  { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$1"; }
log_error() { printf '%s[-]%s %s\n' "$C_RED"    "$C_RESET" "$1" >&2; }
log_step()  { printf '%s[>]%s %s%s%s\n' "$C_ORANGE" "$C_RESET" "$C_BOLD" "$1" "$C_RESET"; }
log_skip()  { printf '%s[~] %s%s\n' "$C_GRAY" "$1" "$C_RESET"; }

# Error fatal: mensaje + salida con codigo (default 1)
die() { log_error "$1"; exit "${2:-1}"; }

# Aviso estandar de herramienta faltante. Unifica el mensaje que el usuario
# pidio: claro y en un solo formato en toda la suite
#   warn_missing_tool subfinder                 -> "subfinder not installed, skipping this step"
#   warn_missing_tool linkfinder "curl+grep"    -> "linkfinder not installed, continuing with curl+grep"
warn_missing_tool() {
  local tool="$1" fallback="${2:-}"
  if [[ -n "$fallback" ]]; then
    log_warn "${C_BOLD}${tool}${C_RESET} not installed, continuing with ${fallback}"
  else
    log_warn "${C_BOLD}${tool}${C_RESET} not installed, skipping this step"
  fi
}

# ---------------------------------------------------------------------------
# Confirmacion interactiva
# ---------------------------------------------------------------------------
# Devuelve 0 si el usuario acepta. Respeta ASSUME_YES (--yes) para poder
# correr sin interaccion (CI, cron). $1 pregunta, $2 default (y|n)
ui_confirm() {
  local prompt="$1" default="${2:-n}" reply
  if [[ "${ASSUME_YES:-0}" -eq 1 ]]; then
    return 0
  fi
  local hint="[y/N]"; [[ "$default" == "y" ]] && hint="[Y/n]"
  # Reponer el cursor para que se vea lo que se tipea; volver a ocultarlo despues
  # para no dejarlo parpadeando cuando el pipeline sigue
  ui_cursor_show
  printf '%s[?]%s %s %s ' "$C_MAGENTA" "$C_RESET" "$prompt" "$hint"
  read -r reply || true
  ui_cursor_hide
  reply="${reply:-$default}"
  [[ "$reply" =~ ^[Yy]$ ]]
}
