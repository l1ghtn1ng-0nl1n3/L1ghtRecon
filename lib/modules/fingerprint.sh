#!/usr/bin/env bash
# modules/fingerprint.sh — Fase: fingerprint de tecnologias y WAF
#
# Identifica el stack de cada servicio vivo (servidor, framework, CMS, librerias)
# con whatweb y webanalyze, y detecta el WAF/CDN con wafw00f. El resultado se
# combina en un unico archivo con secciones legibles
#
# Entrada: $OUT/httpx_results.txt  (o subdomains_live.txt como fallback)
# Salida:  $OUT/tech_fingerprint.txt

mod_fingerprint() {
  ui_section "Technology fingerprinting" "$1"

  # Preferimos las URLs ya confirmadas vivas por httpx; si no hay, usamos la
  # lista de subdominios resueltos
  local input
  if [[ -s "$OUT/httpx_results.txt" ]]; then
    # httpx_results.txt es TSV: la URL es el primer campo
    cut -f1 "$OUT/httpx_results.txt" | sort -u > "$OUT/_fingerprint_targets.txt"
    input="$OUT/_fingerprint_targets.txt"
  elif [[ -s "$OUT/subdomains_live.txt" ]]; then
    input="$OUT/subdomains_live.txt"
  else
    log_warn "no live hosts to fingerprint, skipping"
    return 0
  fi

  local report="$OUT/tech_fingerprint.txt"
  : > "$report"
  log_step "Fingerprinting $(wc -l < "$input") targets"

  # 1. whatweb: identificacion rapida de tecnologias. --aggression 3 sondea un
  # poco mas a fondo sin llegar a ser intrusivo
  if have whatweb; then
    log_info "running whatweb (aggression 3)"
    {
      echo "=================================================="
      echo " whatweb"
      echo "=================================================="
    } >> "$report"
    whatweb --aggression 3 --no-errors -i "$input" >> "$report" 2>>"$L1_TOOL_ERR" || true
    echo >> "$report"
  else
    warn_missing_tool whatweb
  fi

  # 2. webanalyze: usa las firmas de Wappalyzer para detectar frameworks/CMS
  if have webanalyze; then
    log_info "running webanalyze"
    {
      echo "=================================================="
      echo " webanalyze"
      echo "=================================================="
    } >> "$report"
    # webanalyze necesita technologies.json (firmas). Su '-update' SIEMPRE lo
    # escribe en el CWD e ignora -apps, asi que lo bajamos una sola vez a una
    # ruta estable (cd al dir + update) y luego lo referenciamos con -apps
    local wa_apps="${XDG_CONFIG_HOME:-$HOME/.config}/webanalyze/technologies.json"
    if [[ ! -s "$wa_apps" ]]; then
      log_info "fetching webanalyze technology signatures (first run)"
      mkdir -p "$(dirname "$wa_apps")"
      ( cd "$(dirname "$wa_apps")" && webanalyze -update ) >/dev/null 2>>"$L1_TOOL_ERR" || true
    fi
    # -hosts acepta un archivo con una URL/host por linea
    if [[ -s "$wa_apps" ]]; then
      webanalyze -hosts "$input" -apps "$wa_apps" -silent 2>>"$L1_TOOL_ERR" >> "$report" || true
    else
      log_warn "webanalyze signatures unavailable — skipping (run: webanalyze -update)"
    fi
    echo >> "$report"
  else
    warn_missing_tool webanalyze
  fi

  # 3. wafw00f: detecta si hay WAF/CDN adelante (Cloudflare, Akamai, etc.). Util
  # para saber por que ciertos payloads se filtran mas adelante
  if have wafw00f; then
    log_info "running wafw00f (WAF/CDN detection)"
    {
      echo "=================================================="
      echo " wafw00f (WAF / CDN)"
      echo "=================================================="
    } >> "$report"
    wafw00f -i "$input" 2>>"$L1_TOOL_ERR" >> "$report" || true
    echo >> "$report"
  else
    warn_missing_tool wafw00f "no WAF/CDN detection"
  fi

  rm -f "$OUT/_fingerprint_targets.txt"

  if [[ -s "$report" ]]; then
    log_ok "fingerprinting complete → $report"
  else
    log_warn "no fingerprint data produced (are whatweb/webanalyze/wafw00f installed?)"
  fi
}
