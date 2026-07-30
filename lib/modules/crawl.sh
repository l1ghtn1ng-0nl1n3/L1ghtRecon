#!/usr/bin/env bash
# modules/crawl.sh — Fase: descubrimiento de URLs (crawl activo + historico)
#
# Combina katana (crawl activo), waybackurls y gau (URLs historicas de fuentes
# de terceros) y hakrawler. Deduplica con uro y aplica un tope de seguridad
#
# Entrada: $OUT/subdomains_live.txt
# Salida:  $OUT/urls_all.txt

mod_crawl() {
  ui_section "URL discovery (crawl + historical)" "$1"
  local input="$OUT/subdomains_live.txt"

  if [[ ! -s "$input" ]]; then
    log_warn "no live subdomains to crawl ($input missing/empty), skipping"
    return 0
  fi

  local urls_tmp="$OUT/_urls.tmp"
  : > "$urls_tmp"
  log_step "Crawling $(wc -l < "$input") subdomains"

  # Semillas para katana. Con un target literal se le pasa la URL completa
  # (esquema + puerto): katana antepone https:// a las entradas sin esquema, y
  # contra un servicio HTTP en un puerto no estandar eso no crawlea nada
  local seeds="$input"
  if [[ "${G_TARGET_LITERAL:-0}" -eq 1 ]]; then
    seeds="$OUT/_crawl_seeds.txt"
    sed -e 's#^#'"${G_TARGET_SCHEME:-http}"'://#' "$input" > "$seeds"
  fi

  # --- Crawl activo con katana: SIEMPRE acotado ---------------------------
  # Sin limites, katana corre con sus defaults (depth 3, sin cap de duracion,
  # rate 150/s, concurrency 10). En un sitio con paginacion/combinaciones casi
  # infinitas (p.ej. un buscador con filtro x categoria x pagina) eso no
  # converge nunca: puede generar millones de URLs y trafico sostenido contra
  # la infra en vivo del target — justo lo que la mayoria de los programas de
  # bug bounty prohiben. Por eso el crawl activo va acotado en tiempo y rate
  # en TODOS los modos; --aggressive solo agrega port scan y dir fuzz, no
  # vuelve "aceptable" un crawl sin limites
  #
  # -fs fqdn: por defecto katana usa scope "rdn" (root domain) y crawlea TODOS
  # los subdominios del dominio raiz aunque se le pase una lista curada de
  # hosts. Con -fs fqdn se restringe al host exacto de cada semilla y no se
  # sale de scope en programas que no declaran wildcard
  if have katana; then
    log_info "running katana (bounded: depth=$KATANA_DEPTH, duration=$KATANA_DURATION, rate=${KATANA_RATELIMIT}/s, concurrency=$KATANA_CONCURRENCY)"
    run_capped "$KATANA_TIMEOUT" katana -list "$seeds" -jc -fs fqdn -silent \
      -d "$KATANA_DEPTH" -ct "$KATANA_DURATION" -rl "$KATANA_RATELIMIT" \
      -c "$KATANA_CONCURRENCY" -p "$KATANA_CONCURRENCY" -mrs 2097152 \
      -o "$OUT/urls_katana.txt" 2>>"$L1_TOOL_ERR" \
      || log_warn "katana ended with errors or hit the time/duration cap (expected on very large sites)"
    cat "$OUT/urls_katana.txt" >> "$urls_tmp" 2>/dev/null || true
  else
    warn_missing_tool katana "historical sources only (wayback/gau)"
  fi

  # --- URLs historicas: waybackurls (archive.org) -------------------------
  # No genera trafico directo al target, pero se envuelve en timeout por si la
  # API cuelga
  if have waybackurls; then
    log_info "fetching URLs from the Wayback Machine"
    run_capped 120 waybackurls < "$input" > "$OUT/urls_wayback.txt" 2>>"$L1_TOOL_ERR" \
      || log_warn "waybackurls ended with errors or timed out"
    cat "$OUT/urls_wayback.txt" >> "$urls_tmp" 2>/dev/null || true
  else
    warn_missing_tool waybackurls
  fi

  # --- URLs de CommonCrawl/otras fuentes: gau -----------------------------
  if have gau; then
    log_info "running gau"
    run_capped 120 gau < "$input" > "$OUT/urls_gau.txt" 2>>"$L1_TOOL_ERR" \
      || log_warn "gau ended with errors or timed out"
    cat "$OUT/urls_gau.txt" >> "$urls_tmp" 2>/dev/null || true
  else
    warn_missing_tool gau
  fi

  # --- Crawl alternativo: hakrawler (acotado por host) --------------------
  # timeout de red + timeout shell por host para que un host colgado no trabe
  # todo el loop. hakrawler v2 (hakluke) lee las URLs semilla por STDIN; no
  # tiene -url/-plain/-depth (esos eran de v1). Flags v2: -d profundidad,
  # -t threads, -timeout seg, -u salida unica, -subs incluir subdominios
  if have hakrawler; then
    log_info "running hakrawler (bounded: depth=2)"
    # El esquema no se puede hardcodear a https: un target literal en un puerto
    # no estandar (lab, entorno interno) suele hablar HTTP plano, y sembrar
    # hakrawler con https:// devuelve 0 URLs sin decir por que
    local scheme="${G_TARGET_SCHEME:-https}"
    local host fname
    while read -r host; do
      host="${host#http://}"; host="${host#https://}"
      fname="${host//[^a-zA-Z0-9._-]/_}"
      echo "${scheme}://$host" | run_capped 90 hakrawler -d 2 -timeout 15 -u \
        > "$OUT/urls_hakrawler_${fname}.txt" 2>>"$L1_TOOL_ERR" || true
      cat "$OUT/urls_hakrawler_${fname}.txt" >> "$urls_tmp" 2>/dev/null || true
    done < "$input"
  else
    warn_missing_tool hakrawler
  fi

  if [[ ! -s "$urls_tmp" ]]; then
    log_warn "no URLs found (are any crawling tools installed?)"
    rm -f "$urls_tmp"
    return 0
  fi

  # --- Limpieza: extraer URLs validas, quitar ANSI, descartar estaticos ---
  log_info "merging and cleaning URLs"
  grep -Eo "https?://[^[:space:]\"'<>]+" "$urls_tmp" \
    | sed 's/\x1b\[[0-9;]*m//g' \
    | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' \
    | grep -vE "\.(jpg|jpeg|png|gif|svg|ico|css|woff2?|ttf|eot|mp4|mp3)(\?.*)?$" \
    | sort -u > "$OUT/_urls_pre_uro.txt" || true
  rm -f "$urls_tmp"

  local raw_count; raw_count=$(wc -l < "$OUT/_urls_pre_uro.txt")

  # --- Dedup estructural con uro ------------------------------------------
  # uro normaliza URLs "estructuralmente similares" (mismo path con distinto
  # valor de query, paginacion ?page=1,2,3..., IDs numericos en el path). Clave
  # para que un sitio con paginacion combinatoria no infle urls_all.txt con
  # millones de variantes del mismo endpoint, sin perder diversidad real
  if have uro; then
    uro -i "$OUT/_urls_pre_uro.txt" -o "$OUT/urls_all.txt" 2>>"$L1_TOOL_ERR" \
      || cp "$OUT/_urls_pre_uro.txt" "$OUT/urls_all.txt"
    sort -u "$OUT/urls_all.txt" -o "$OUT/urls_all.txt"
    log_info "uro applied: $raw_count raw → $(wc -l < "$OUT/urls_all.txt") after collapsing similar patterns"
  else
    warn_missing_tool uro "plain dedup (sort -u, no pattern normalization)"
    cp "$OUT/_urls_pre_uro.txt" "$OUT/urls_all.txt"
  fi
  rm -f "$OUT/_urls_pre_uro.txt"

  # --- Tope de seguridad final --------------------------------------------
  # Si aun asi el resultado es enorme, no dejar crecer el archivo sin limite ni
  # fallar en silencio: truncar y dejar constancia
  local final_count; final_count=$(wc -l < "$OUT/urls_all.txt")
  if [[ "$final_count" -gt "$URLS_CAP" ]]; then
    log_warn "urls_all.txt has $final_count lines (> safety cap $URLS_CAP); truncating to the first $URLS_CAP and logging it — review manually if you need more coverage"
    head -n "$URLS_CAP" "$OUT/urls_all.txt" > "$OUT/urls_all.txt.tmp" && mv "$OUT/urls_all.txt.tmp" "$OUT/urls_all.txt"
  fi

  log_ok "URL discovery complete → $OUT/urls_all.txt ($(wc -l < "$OUT/urls_all.txt") URLs)"
}
