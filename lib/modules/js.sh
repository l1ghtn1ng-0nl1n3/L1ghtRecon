#!/usr/bin/env bash
# modules/js.sh — Fase: descubrimiento y analisis de JavaScript
#
# Junta las URLs de archivos .js (del crawl y de un pase extra de katana -jc),
# las analiza con LinkFinder (extrae endpoints/rutas ocultas en el JS) y con
# SecretFinder (busca claves/tokens embebidos). Ambos son scripts de Python;
# se invocan con $PYTHON_BIN para funcionar igual en Arch (python) y Debian
# (python3)
#
# Entrada: $OUT/urls_all.txt  (reutiliza las URLs ya descubiertas y en scope)
# Salida:  $OUT/js_files.txt, $OUT/js_endpoints.txt, $OUT/secrets_candidates.txt

mod_js() {
  ui_section "JavaScript discovery & analysis" "$1"
  local input="$OUT/urls_all.txt"

  if [[ ! -s "$input" ]]; then
    log_warn "no URLs available ($input missing/empty), skipping JS analysis"
    return 0
  fi

  # 1. Extraer los .js ya presentes en urls_all.txt. Se reutiliza esa lista (en
  # vez de recrawlear) para no salirse del scope ya acotado en la fase de crawl
  log_step "Collecting JavaScript files"
  grep -Ei '\.js(\?.*)?$' "$input" | sort -u > "$OUT/js_files.txt" || true

  # 2. Pase extra opcional con katana -jc para archivos JS que solo se cargan de
  # forma dinamica. Acotado igual que el crawl principal
  if have katana; then
    log_info "extra katana pass for dynamically loaded JS (bounded)"
    # Mismas semillas que el crawl: con un target literal hay que darle a katana
    # la URL con esquema y puerto (ver lib/modules/crawl.sh)
    local js_seeds="$OUT/subdomains_live.txt"
    if [[ "${G_TARGET_LITERAL:-0}" -eq 1 ]]; then
      js_seeds="$OUT/_crawl_seeds.txt"
      [[ -s "$js_seeds" ]] || sed -e 's#^#'"${G_TARGET_SCHEME:-http}"'://#' "$OUT/subdomains_live.txt" > "$js_seeds"
    fi
    run_capped "$KATANA_TIMEOUT" katana -list "$js_seeds" -jc -fs fqdn -silent \
      -d "$KATANA_DEPTH" -ct "$KATANA_DURATION" -rl "$KATANA_RATELIMIT" \
      -c "$KATANA_CONCURRENCY" 2>>"$L1_TOOL_ERR" \
      | grep -Ei '\.js(\?.*)?$' >> "$OUT/js_files.txt" || true
    sort -u "$OUT/js_files.txt" -o "$OUT/js_files.txt"
  fi

  if [[ ! -s "$OUT/js_files.txt" ]]; then
    log_warn "no JavaScript files found, skipping analysis"
    return 0
  fi
  local js_total; js_total="$(wc -l < "$OUT/js_files.txt")"
  log_ok "$js_total JavaScript files collected"

  # Sin interprete de Python no se pueden correr LinkFinder/SecretFinder
  if [[ -z "${PYTHON_BIN:-}" ]] || ! have "$PYTHON_BIN"; then
    warn_missing_tool "python" "the JS file list only (no endpoint/secret extraction)"
    return 0
  fi

  # LinkFinder/SecretFinder corren 1 vez por archivo (descarga + regex). En un
  # sitio grande eso son miles de descargas y el modulo tardaria horas. Se
  # analizan como mucho JS_MAX_FILES; se avisa cuando se trunca (sin caps mudos)
  local analyze_list="$OUT/js_files.txt"
  if (( js_total > JS_MAX_FILES )); then
    analyze_list="$OUT/_js_analyze.txt"
    head -n "$JS_MAX_FILES" "$OUT/js_files.txt" > "$analyze_list"
    log_warn "analyzing the first $JS_MAX_FILES of $js_total JS files (raise JS_MAX_FILES to scan more)"
  fi

  # 3. LinkFinder: extrae endpoints y rutas escondidas dentro del JS
  if have linkfinder; then
    log_info "running LinkFinder on each JS file"
    : > "$OUT/js_endpoints.txt"
    local js
    while read -r js; do
      # -o cli imprime a stdout; -i acepta una URL remota. run_capped evita que
      # un JS enorme o una descarga colgada estanque todo el loop
      run_capped "$JS_FILE_TIMEOUT" linkfinder -i "$js" -o cli 2>>"$L1_TOOL_ERR" >> "$OUT/js_endpoints.txt" || true
    done < "$analyze_list"
    [[ -s "$OUT/js_endpoints.txt" ]] && sort -u "$OUT/js_endpoints.txt" -o "$OUT/js_endpoints.txt"
    log_info "endpoints extracted → $OUT/js_endpoints.txt"
  else
    warn_missing_tool linkfinder "no hidden-endpoint extraction from JS"
  fi

  # 4. SecretFinder: busca claves/tokens embebidos en el JS. Su salida se suma a
  # secrets_candidates.txt (la fase de secrets tambien escribe ahi; por eso se
  # hace APPEND y no se pisa)
  if have secretfinder; then
    log_info "running SecretFinder on each JS file"
    local js
    while read -r js; do
      run_capped "$JS_FILE_TIMEOUT" secretfinder -i "$js" -o cli 2>>"$L1_TOOL_ERR" >> "$OUT/secrets_candidates.txt" || true
    done < "$analyze_list"
    [[ -s "$OUT/secrets_candidates.txt" ]] && sort -u "$OUT/secrets_candidates.txt" -o "$OUT/secrets_candidates.txt"
    log_info "secret candidates → $OUT/secrets_candidates.txt"
  else
    warn_missing_tool secretfinder "no embedded-secret scan of JS"
  fi

  rm -f "$OUT/_js_analyze.txt"
  log_ok "JavaScript analysis complete"
}
