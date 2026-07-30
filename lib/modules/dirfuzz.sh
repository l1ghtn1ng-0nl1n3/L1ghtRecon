#!/usr/bin/env bash
# modules/dirfuzz.sh — fase: fuzzing de directorios (solo en modo --aggressive)
#
# busca rutas/archivos ocultos en cada host vivo con ffuf (o feroxbuster como
# alternativa). usa la wordlist configurada (DIR_WORDLIST); si no hay ninguna,
# la fase se salta con un aviso claro en vez de fallar
#
# OJO: genera trafico activo contra el target. solo corre en modo --aggressive
#
# Entrada: $OUT/httpx_results.txt (o subdomains_live.txt como fallback)
# Salida:  $OUT/dirfuzz_<host>.txt

mod_dirfuzz() {
  ui_section "Directory fuzzing" "$1"

  # sin wordlist no hay fuzzing posible: avisar y salir limpio
  if [[ -z "${DIR_WORDLIST:-}" ]] || [[ ! -f "$DIR_WORDLIST" ]]; then
    log_warn "no directory wordlist configured or file not found (DIR_WORDLIST='${DIR_WORDLIST:-}')"
    log_warn "set one with --wordlist <file>, in the config file, or install SecLists — skipping"
    return 0
  fi

  # lista de hosts vivos (URLs completas de httpx si estan)
  local input
  if [[ -s "$OUT/httpx_results.txt" ]]; then
    cut -f1 "$OUT/httpx_results.txt" | sort -u > "$OUT/_dirfuzz_targets.txt"
    input="$OUT/_dirfuzz_targets.txt"
  elif [[ -s "$OUT/subdomains_live.txt" ]]; then
    input="$OUT/subdomains_live.txt"
  else
    log_warn "no live hosts to fuzz, skipping"
    return 0
  fi

  # codigos que consideramos "interesantes" (existe algo, aunque sea protegido)
  local match_codes="200,204,301,302,307,401,403"
  log_step "Fuzzing $(wc -l < "$input") hosts with wordlist $(basename "$DIR_WORDLIST")"

  local url host fname target
  while read -r url; do
    # normalizar a URL con esquema y a un nombre de archivo seguro
    host="${url#http://}"; host="${host#https://}"; host="${host%%/*}"
    [[ -z "$host" ]] && continue
    fname="${host//[^a-zA-Z0-9._-]/_}"
    target="$url"
    [[ "$target" == http* ]] || target="https://$host"

    if have ffuf; then
      # -mc: solo reportar los codigos interesantes. -ac: filtro automatico de
      # respuestas "wildcard" (paginas que existen para cualquier ruta)
      ffuf -u "${target%/}/FUZZ" -w "$DIR_WORDLIST" \
        -mc "$match_codes" -ac -s \
        -o "$OUT/dirfuzz_${fname}.json" -of json 2>>"$L1_TOOL_ERR" || true
      # extraer solo las URLs encontradas a un .txt legible (si hay jq)
      if have jq && [[ -s "$OUT/dirfuzz_${fname}.json" ]]; then
        jq -r '.results[]?.url' "$OUT/dirfuzz_${fname}.json" 2>/dev/null \
          | sort -u > "$OUT/dirfuzz_${fname}.txt" || true
      fi
    elif have feroxbuster; then
      feroxbuster -u "$target" -w "$DIR_WORDLIST" \
        --status-codes "$match_codes" --silent \
        -o "$OUT/dirfuzz_${fname}.txt" 2>>"$L1_TOOL_ERR" || true
    else
      warn_missing_tool ffuf "no directory fuzzing (install ffuf or feroxbuster)"
      rm -f "$OUT/_dirfuzz_targets.txt"
      return 0
    fi
  done < "$input"

  rm -f "$OUT/_dirfuzz_targets.txt"
  log_ok "directory fuzzing complete → $OUT/dirfuzz_*.txt"
}
