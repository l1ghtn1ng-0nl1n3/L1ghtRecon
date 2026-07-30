#!/usr/bin/env bash
# modules/report.sh — Fase: reporte HTML autocontenido
#
# Toma todo lo que dejaron las fases anteriores en $OUT y arma un unico
# report.html: sin dependencias externas (no pega a ninguna CDN), con tema
# claro/oscuro, y con los resultados clave arriba + acceso a TODOS los archivos
# crudos abajo, para no tener que re-escanear
#
# Se puede correr como parte del pipeline (--report) o solo sobre una carpeta ya
# escaneada (--only report): en ese caso lee lo que haya y no re-escanea nada
#
# Entrada: cualquier salida previa en $OUT
# Salida:  $OUT/report.html
#
# SEGURIDAD: todos los datos que vienen del objetivo (titulos de paginas, URLs,
# nombres de subdominios, hallazgos) se escapan a HTML antes de inyectarlos. Un
# reporte de recon que renderiza datos controlados por el target sin escapar es
# el mismo vulnerable a XSS cuando el investigador lo abre en el navegador

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Escapa stdin para poder meterlo en HTML (texto o atributos). El & va primero
_r_esc() {
  sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' \
      -e 's/"/\&quot;/g' -e "s/'/\&#39;/g"
}

# Cuenta lineas de un archivo (0 si no existe)
_r_count() {
  [[ -s "$1" ]] && wc -l < "$1" | tr -d ' ' || echo 0
}

# Escribe (append) en el reporte
_rw() { printf '%s\n' "$1" >> "$REPORT"; }

# Suma total de lineas de un glob (params_*.txt, etc.). Recibe el patron ya
# expandido por el caller
_r_sum() {
  local total=0 f
  for f in "$@"; do
    [[ -s "$f" ]] && total=$(( total + $(wc -l < "$f") ))
  done
  echo "$total"
}

# Bloque colapsable con el contenido crudo de un archivo (preview capado)
# $1 = ruta, $2 = etiqueta visible. El archivo completo siempre queda en disco
# y linkeado; aca solo se incrusta un preview para que el HTML sea compartible
_r_raw_block() {
  local file="$1" label="$2" name lines
  [[ -f "$file" ]] || return 0
  name="$(basename "$file")"
  lines="$(_r_count "$file")"
  _rw "<details class=\"raw\">"
  _rw "<summary><span class=\"raw-name\">${label}</span><span class=\"raw-meta\">${lines} lines · <a href=\"${name}\" class=\"raw-link\">open file ↗</a></span></summary>"
  _rw "<div class=\"raw-body\"><button class=\"copy\" data-copy>copy</button><pre>"
  if [[ "$lines" -gt "$REPORT_EMBED_MAX" ]]; then
    head -n "$REPORT_EMBED_MAX" "$file" | _r_esc >> "$REPORT"
    _rw "</pre><p class=\"trunc\">— preview truncated to ${REPORT_EMBED_MAX} of ${lines} lines. Full data in <code>${name}</code> (next to this report). —</p></div></details>"
  else
    _r_esc < "$file" >> "$REPORT"
    _rw "</pre></div></details>"
  fi
}

# ---------------------------------------------------------------------------
# Modulo
# ---------------------------------------------------------------------------
mod_report() {
  ui_section "HTML report" "${1:-}"

  REPORT="$OUT/report.html"
  REPORT_EMBED_MAX="${REPORT_EMBED_MAX:-600}"   # tope de lineas por preview crudo

  local now; now="$(date '+%Y-%m-%d %H:%M %Z')"
  local dom="${G_DOMAIN}"
  local dom_e; dom_e="$(printf '%s' "$dom" | _r_esc)"

  log_step "Building report for ${dom} → ${REPORT}"

  # ---- Metricas de la superficie de ataque -------------------------------
  local n_sub_all n_sub_live n_http n_urls n_js_files n_js_ep n_params n_nuclei n_secrets n_ports
  n_sub_all="$(_r_count "$OUT/subdomains_all.txt")"
  n_sub_live="$(_r_count "$OUT/subdomains_live.txt")"
  n_http="$(_r_count "$OUT/httpx_results.json")"
  [[ "$n_http" -eq 0 ]] && n_http="$(_r_count "$OUT/httpx_results.txt")"
  n_urls="$(_r_count "$OUT/urls_all.txt")"
  n_js_files="$(_r_count "$OUT/js_files.txt")"
  n_js_ep="$(_r_count "$OUT/js_endpoints.txt")"
  n_params="$(_r_sum "$OUT"/params_*.txt)"
  n_nuclei="$(( $(_r_count "$OUT/nuclei_passive.txt") + $(_r_count "$OUT/nuclei_targeted.txt") ))"
  n_secrets="$(_r_count "$OUT/secrets_candidates.txt")"
  n_ports="$(_r_count "$OUT/ports_open.txt")"

  # Si la carpeta parece SIN escanear (sin archivos core y todo en 0), casi
  # siempre es un desajuste de -o/--output: '--only report' lee de <output>/<dom>,
  # asi que si apunta a otra carpeta que la del escaneo, sale un reporte vacio
  if [[ ! -e "$OUT/subdomains_all.txt" && ! -e "$OUT/subdomains_live.txt" \
        && "$n_http" -eq 0 && "$n_urls" -eq 0 && "$n_nuclei" -eq 0 ]]; then
    log_warn "no scan data found in ${OUT} — the report will be empty"
    log_warn "if you scanned with a custom -o/--output, pass the SAME dir here (report reads <output>/${dom}/)"
  fi

  # Arranca el archivo desde cero
  : > "$REPORT"

  # ---- <head> + CSS + JS (estilo cyber-modern-minimal, dark/light) --------
  _report_head "$dom_e" "$now"

  # ---- Override del color de acento de marca (--report-accent) ------------
  _report_accent_override

  # ---- Barra superior -----------------------------------------------------
  cat >> "$REPORT" <<EOF
<header class="topbar">
  <div class="brand">
    <svg class="bolt" viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 4.5 13.5H11l-1 8.5L19.5 10H13z"/></svg>
    <span class="brand-name">L1ght<span class="accent">Recon</span></span>
  </div>
  <div class="target">
    <span class="t-label">target</span>
    <span class="t-value">${dom_e}</span>
  </div>
  <div class="topbar-actions">
    <a class="exp-btn" href="report.md" download title="Download full Markdown export (all results)">⭳ <span class="lbl">Markdown</span></a>
    <button id="pdf" class="exp-btn" title="Export to PDF (light theme, key results only)">⭳ <span class="lbl">PDF</span></button>
    <button id="theme" class="theme-btn" title="Toggle light / dark" aria-label="Toggle theme">
      <span class="th-dark">☾</span><span class="th-light">☀</span>
    </button>
  </div>
</header>
EOF

  # ---- Aviso de wildcard (si aplica) --------------------------------------
  if [[ -s "$OUT/WILDCARD_WARNING.txt" ]]; then
    _rw '<div class="wrap"><div class="banner warn">'
    _rw '<strong>Wildcard DNS detected.</strong> This domain resolves arbitrary subdomains, so the live-host count may include false positives. Verify hosts of interest individually before acting on them.'
    _rw '</div></div>'
  fi

  # ---- Meta + tarjetas de resumen -----------------------------------------
  cat >> "$REPORT" <<EOF
<main class="wrap">
  <section class="meta">
    <div class="meta-row"><span>scan date</span><b>${now}</b></div>
    <div class="meta-row"><span>mode</span><b>${MODE:-normal}</b></div>
    <div class="meta-row"><span>speed</span><b>${SPEED:-normal}</b></div>
    <div class="meta-row"><span>engine</span><b>L1ghtRecon ${VERSION:-}</b></div>
  </section>

  <h2 class="sec-title">Attack surface</h2>
  <section class="stats">
EOF
  _report_stat "$n_sub_live" "live subdomains" "#subdomains"
  _report_stat "$n_http" "http services" "#services"
  _report_stat "$n_urls" "urls discovered" "#urls"
  _report_stat "$n_params" "interesting params" "#params"
  _report_stat "$n_js_ep" "js endpoints" "#js"
  _report_stat "$n_nuclei" "nuclei findings" "#nuclei"
  _report_stat "$n_secrets" "secret candidates" "#secrets"
  _report_stat "$n_ports" "open ports" "#ports"
  _rw '  </section>'

  # ---- Servicios HTTP (lo mas util: tabla filtrable) ----------------------
  _report_http_services
  # ---- Subdominios --------------------------------------------------------
  _report_subdomains "$n_sub_live" "$n_sub_all"
  # ---- Nuclei -------------------------------------------------------------
  _report_nuclei
  # ---- Secretos -----------------------------------------------------------
  _report_secrets "$n_secrets"
  # ---- Parametros interesantes --------------------------------------------
  _report_params
  # ---- JavaScript ---------------------------------------------------------
  _report_js "$n_js_files" "$n_js_ep"
  # ---- Fingerprint --------------------------------------------------------
  _report_fingerprint
  # ---- Puertos ------------------------------------------------------------
  _report_ports "$n_ports"
  # ---- URLs (muchas: preview + link) --------------------------------------
  _report_urls "$n_urls"
  # ---- Resumen para LLM ---------------------------------------------------
  if [[ -s "$OUT/ai_input_summary.md" ]]; then
    _rw '<section id="summary" class="block"><h2 class="sec-title">Attack-surface summary <span class="hint">(LLM-ready)</span></h2>'
    _r_raw_block "$OUT/ai_input_summary.md" "ai_input_summary.md"
    _rw '</section>'
  fi

  # ---- Apendice: TODOS los archivos crudos --------------------------------
  _report_appendix

  # ---- Cierre -------------------------------------------------------------
  cat >> "$REPORT" <<EOF
</main>
<footer class="foot">
  <span>Generated by <b>L1ghtRecon ${VERSION:-}</b> · ${now}</span>
  <span class="foot-note">Authorized testing only. All target data in this report is HTML-escaped; open raw files with care.</span>
</footer>
<script>${REPORT_JS}</script>
</body></html>
EOF

  if [[ -s "$REPORT" ]]; then
    log_ok "report ready → ${REPORT} (open it in a browser)"
  else
    log_warn "report generation produced an empty file"
  fi

  # ---- Export Markdown (TODOS los resultados, sin truncar) ----------------
  # Pensado para que un LLM lo consuma entero: nada de previews capados
  _report_markdown "$dom" "$now"

  return 0
}

# ---------------------------------------------------------------------------
# Tarjeta de estadistica
# ---------------------------------------------------------------------------
_report_stat() {
  local n="$1" label="$2" anchor="$3" cls=""
  # Resalta lo accionable: secretos y hallazgos con valor > 0
  [[ "$label" == "secret candidates" && "$n" -gt 0 ]] && cls=" alert"
  [[ "$label" == "nuclei findings" && "$n" -gt 0 ]] && cls=" hot"
  _rw "    <a class=\"stat${cls}\" href=\"${anchor}\"><span class=\"n\">${n}</span><span class=\"l\">${label}</span></a>"
}

# ---------------------------------------------------------------------------
# Servicios HTTP — tabla filtrable desde httpx_results.txt (TSV)
# ---------------------------------------------------------------------------
_report_http_services() {
  local txt="$OUT/httpx_results.txt"
  _rw '<section id="services" class="block"><h2 class="sec-title">Live HTTP services</h2>'
  if [[ ! -s "$txt" ]]; then
    if [[ -s "$OUT/httpx_results.json" ]]; then
      _rw '<p class="empty">Raw NDJSON available (jq was missing, so no table was built).</p>'
      _r_raw_block "$OUT/httpx_results.json" "httpx_results.json"
    else
      _rw '<p class="empty">No HTTP probing results.</p>'
    fi
    _rw '</section>'
    return 0
  fi

  _rw '<div class="tbl-tools"><input type="text" class="filter" data-filter="#svc-tbl" placeholder="filter services (status, host, tech)…"></div>'
  _rw '<div class="tbl-wrap"><table id="svc-tbl"><thead><tr><th>status</th><th>url</th><th>title</th><th>server</th><th>tech</th></tr></thead><tbody>'
  # Escapar primero, luego awk arma las filas (los tabs sobreviven al escape)
  _r_esc < "$txt" | awk -F '\t' '
    {
      st=$2; gsub(/[\[\]]/,"",st);
      c=substr(st,1,1); cls="s-o";
      if(c=="2")cls="s-2"; else if(c=="3")cls="s-3"; else if(c=="4")cls="s-4"; else if(c=="5")cls="s-5";
      title=($3==""?"—":$3); srv=($4==""?"—":$4); tech=($5==""?"—":$5);
      printf "<tr data-k=\"%s\"><td><span class=\"badge %s\">%s</span></td><td class=\"u\"><a href=\"%s\" target=\"_blank\" rel=\"noopener noreferrer\">%s</a></td><td>%s</td><td>%s</td><td class=\"tech\">%s</td></tr>\n", tolower($0), cls, st, $1, $1, title, srv, tech
    }' >> "$REPORT"
  _rw '</tbody></table></div>'
  _r_raw_block "$txt" "httpx_results.txt (all services)"
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# Subdominios
# ---------------------------------------------------------------------------
_report_subdomains() {
  local live="$1" all="$2"
  _rw '<section id="subdomains" class="block"><h2 class="sec-title">Subdomains</h2>'
  if [[ "$all" -eq 0 ]]; then
    _rw '<p class="empty">No subdomains collected.</p></section>'
    return 0
  fi
  _rw "<p class=\"lead\"><b>${live}</b> live · <b>${all}</b> total discovered.</p>"
  if [[ -s "$OUT/subdomains_live.txt" ]]; then
    _rw '<div class="tbl-tools"><input type="text" class="filter" data-filter="#sub-list" placeholder="filter subdomains…"></div>'
    _rw '<ul id="sub-list" class="chip-list">'
    _r_esc < "$OUT/subdomains_live.txt" | awk '{printf "<li data-k=\"%s\"><a href=\"https://%s\" target=\"_blank\" rel=\"noopener noreferrer\">%s</a></li>\n", tolower($0), $0, $0}' >> "$REPORT"
    _rw '</ul>'
  fi
  _r_raw_block "$OUT/subdomains_live.txt" "subdomains_live.txt"
  _r_raw_block "$OUT/subdomains_all.txt" "subdomains_all.txt"
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# Nuclei (passive + targeted) con badge de severidad
# ---------------------------------------------------------------------------
_report_nuclei() {
  local p="$OUT/nuclei_passive.txt" t="$OUT/nuclei_targeted.txt"
  _rw '<section id="nuclei" class="block"><h2 class="sec-title">Nuclei findings</h2>'
  if [[ ! -s "$p" && ! -s "$t" ]]; then
    _rw '<p class="empty">No nuclei findings.</p></section>'
    return 0
  fi
  _rw '<div class="tbl-wrap"><table class="nuclei"><thead><tr><th>severity</th><th>finding</th></tr></thead><tbody>'
  local f
  for f in "$p" "$t"; do
    [[ -s "$f" ]] || continue
    _r_esc < "$f" | awk '
      {
        sev="info";
        if(index($0,"[critical]"))sev="critical";
        else if(index($0,"[high]"))sev="high";
        else if(index($0,"[medium]"))sev="medium";
        else if(index($0,"[low]"))sev="low";
        printf "<tr class=\"sev-%s\"><td><span class=\"badge sev %s\">%s</span></td><td class=\"mono\">%s</td></tr>\n", sev, sev, sev, $0
      }' >> "$REPORT"
  done
  _rw '</tbody></table></div>'
  _r_raw_block "$p" "nuclei_passive.txt"
  _r_raw_block "$t" "nuclei_targeted.txt"
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# Secretos (destacado: verificacion manual)
# ---------------------------------------------------------------------------
_report_secrets() {
  local n="$1" f="$OUT/secrets_candidates.txt"
  _rw '<section id="secrets" class="block"><h2 class="sec-title">Secret candidates</h2>'
  if [[ "$n" -eq 0 ]]; then
    _rw '<p class="empty">No secret candidates flagged.</p></section>'
    return 0
  fi
  _rw "<div class=\"banner alert\"><strong>${n} potential secret(s) flagged.</strong> These are candidates, not confirmed leaks — expect false positives. Verify each one manually before reporting.</div>"
  _r_raw_block "$f" "secrets_candidates.txt"
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# Parametros interesantes por categoria
# ---------------------------------------------------------------------------
_report_params() {
  local any=0 f cat n
  _rw '<section id="params" class="block"><h2 class="sec-title">Interesting parameters</h2>'
  _rw '<div class="cards">'
  for f in "$OUT"/params_*.txt; do
    [[ -s "$f" ]] || continue
    any=1
    cat="$(basename "$f" .txt)"; cat="${cat#params_}"
    n="$(_r_count "$f")"
    _rw "<div class=\"card\"><div class=\"card-h\"><span class=\"card-t\">${cat}</span><span class=\"card-n\">${n}</span></div><pre class=\"card-pre\">"
    head -n 6 "$f" | _r_esc >> "$REPORT"
    _rw "</pre><a class=\"card-link\" href=\"$(basename "$f")\">open ↗</a></div>"
  done
  _rw '</div>'
  [[ "$any" -eq 0 ]] && _rw '<p class="empty">No interesting parameters bucketed.</p>'
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# JavaScript
# ---------------------------------------------------------------------------
_report_js() {
  local nf="$1" ne="$2"
  _rw '<section id="js" class="block"><h2 class="sec-title">JavaScript</h2>'
  if [[ "$nf" -eq 0 && "$ne" -eq 0 ]]; then
    _rw '<p class="empty">No JavaScript collected.</p></section>'
    return 0
  fi
  _rw "<p class=\"lead\"><b>${nf}</b> JS files · <b>${ne}</b> extracted endpoints.</p>"
  _r_raw_block "$OUT/js_endpoints.txt" "js_endpoints.txt"
  _r_raw_block "$OUT/js_files.txt" "js_files.txt"
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# Fingerprint de tecnologias / WAF
# ---------------------------------------------------------------------------
_report_fingerprint() {
  local f="$OUT/tech_fingerprint.txt"
  _rw '<section id="fingerprint" class="block"><h2 class="sec-title">Technology &amp; WAF</h2>'
  if [[ ! -s "$f" ]]; then
    _rw '<p class="empty">No fingerprinting results.</p></section>'
    return 0
  fi
  _r_raw_block "$f" "tech_fingerprint.txt"
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# Puertos / servicios
# ---------------------------------------------------------------------------
_report_ports() {
  local n="$1"
  _rw '<section id="ports" class="block"><h2 class="sec-title">Ports &amp; services</h2>'
  if [[ "$n" -eq 0 && ! -s "$OUT/ports_services.txt" ]]; then
    _rw '<p class="empty">No port-scan results (aggressive mode only).</p></section>'
    return 0
  fi
  _r_raw_block "$OUT/ports_services.txt" "ports_services.txt"
  _r_raw_block "$OUT/ports_open.txt" "ports_open.txt"
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# URLs (potencialmente enormes: solo preview + link al archivo)
# ---------------------------------------------------------------------------
_report_urls() {
  local n="$1"
  _rw '<section id="urls" class="block"><h2 class="sec-title">Discovered URLs</h2>'
  if [[ "$n" -eq 0 ]]; then
    _rw '<p class="empty">No URLs discovered.</p></section>'
    return 0
  fi
  _rw "<p class=\"lead\"><b>${n}</b> URLs (crawl + historical).</p>"
  _r_raw_block "$OUT/urls_all.txt" "urls_all.txt"
  _rw '</section>'
}

# ---------------------------------------------------------------------------
# Apendice: lista de TODOS los archivos de salida presentes en la carpeta
# Garantiza que nada quede inaccesible sin re-escanear
# ---------------------------------------------------------------------------
_report_appendix() {
  _rw '<section id="raw" class="block"><h2 class="sec-title">All output files</h2>'
  _rw '<p class="lead">Every file below lives next to this report in the target folder — nothing needs re-scanning.</p>'
  _rw '<table class="files"><thead><tr><th>file</th><th>lines</th><th></th></tr></thead><tbody>'
  local f name lines
  # Se listan los archivos finales (se omiten temporales _* y *.tmp y los propios
  # derivados del reporte: report.html y report.md, ya accesibles desde la topbar)
  while IFS= read -r f; do
    name="$(basename "$f")"
    lines="$(_r_count "$f")"
    _rw "<tr><td class=\"mono\">${name}</td><td>${lines}</td><td><a href=\"${name}\" class=\"raw-link\">open ↗</a></td></tr>"
  done < <(find "$OUT" -maxdepth 1 -type f ! -name 'report.html' ! -name 'report.md' ! -name '_*' ! -name '*.tmp' -printf '%p\n' 2>/dev/null | sort)
  _rw '</tbody></table></section>'
}

# ---------------------------------------------------------------------------
# Override del color de acento de marca (--report-accent / REPORT_ACCENT)
# ---------------------------------------------------------------------------
# Solo se pisa --acc (el rojo de MARCA: logo, barras de seccion, foco). La
# paleta de severidad queda intacta a proposito: un hallazgo "critical" nunca
# debe confundirse con un detalle de diseño por compartir color. El valor se
# sanitiza (solo #hex o nombre CSS simple) porque se inyecta crudo en el CSS
_report_accent_override() {
  local acc="${REPORT_ACCENT:-}"
  [[ -z "$acc" ]] && return 0
  if [[ ! "$acc" =~ ^#([0-9A-Fa-f]{3}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})$ \
     && ! "$acc" =~ ^[a-zA-Z]{3,20}$ ]]; then
    log_warn "invalid --report-accent '${acc}' (use #hex or a CSS color name) — keeping default"
    return 0
  fi
  # Va DESPUES del <style> del head, asi pisa a --acc en ambos temas
  _rw "<style>:root,html[data-theme=\"light\"]{--acc:${acc}}</style>"
}

# ---------------------------------------------------------------------------
# Export a Markdown — TODOS los resultados, sin truncar (para consumo por LLM)
# ---------------------------------------------------------------------------
# A diferencia del HTML (que capa previews para ser compartible), este vuelca
# cada archivo entero dentro de un fence, para que una IA lo analice de una
_report_markdown() {
  local dom="$1" now="$2"
  REPORT_MD="$OUT/report.md"
  : > "$REPORT_MD"

  # Metricas (se recalculan aca para que la funcion sea autonoma)
  local n_sub_all n_sub_live n_http n_urls n_js_files n_js_ep n_params n_nuclei n_secrets n_ports
  n_sub_all="$(_r_count "$OUT/subdomains_all.txt")"
  n_sub_live="$(_r_count "$OUT/subdomains_live.txt")"
  n_http="$(_r_count "$OUT/httpx_results.txt")"
  [[ "$n_http" -eq 0 ]] && n_http="$(_r_count "$OUT/httpx_results.json")"
  n_urls="$(_r_count "$OUT/urls_all.txt")"
  n_js_files="$(_r_count "$OUT/js_files.txt")"
  n_js_ep="$(_r_count "$OUT/js_endpoints.txt")"
  n_params="$(_r_sum "$OUT"/params_*.txt)"
  n_nuclei="$(( $(_r_count "$OUT/nuclei_passive.txt") + $(_r_count "$OUT/nuclei_targeted.txt") ))"
  n_secrets="$(_r_count "$OUT/secrets_candidates.txt")"
  n_ports="$(_r_count "$OUT/ports_open.txt")"

  {
    printf '# L1ghtRecon report — %s\n\n' "$dom"
    printf '> Full, untruncated export of every result — intended for LLM analysis.\n\n'
    printf -- '- **Scan date:** %s\n' "$now"
    printf -- '- **Mode:** %s\n' "${MODE:-normal}"
    printf -- '- **Speed:** %s\n' "${SPEED:-normal}"
    printf -- '- **Engine:** L1ghtRecon %s\n\n' "${VERSION:-}"

    printf '## Attack surface\n\n'
    printf '| metric | count |\n|---|---|\n'
    printf '| live subdomains | %s |\n' "$n_sub_live"
    printf '| subdomains (total) | %s |\n' "$n_sub_all"
    printf '| http services | %s |\n' "$n_http"
    printf '| urls discovered | %s |\n' "$n_urls"
    printf '| interesting params | %s |\n' "$n_params"
    printf '| js files | %s |\n' "$n_js_files"
    printf '| js endpoints | %s |\n' "$n_js_ep"
    printf '| nuclei findings | %s |\n' "$n_nuclei"
    printf '| secret candidates | %s |\n' "$n_secrets"
    printf '| open ports | %s |\n\n' "$n_ports"
  } >> "$REPORT_MD"

  _md_section "Live HTTP services" "$OUT/httpx_results.txt"
  _md_section "Subdomains (live)"  "$OUT/subdomains_live.txt"
  _md_section "Subdomains (all discovered)" "$OUT/subdomains_all.txt"
  _md_section "Nuclei — passive"   "$OUT/nuclei_passive.txt"
  _md_section "Nuclei — targeted"  "$OUT/nuclei_targeted.txt"
  _md_section "Secret candidates"  "$OUT/secrets_candidates.txt"

  # Parametros: una subseccion por categoria
  local f cat any=0
  for f in "$OUT"/params_*.txt; do
    [[ -s "$f" ]] || continue
    if [[ "$any" -eq 0 ]]; then _mw '## Interesting parameters'; _mw ''; any=1; fi
    cat="$(basename "$f" .txt)"; cat="${cat#params_}"
    _mw "### ${cat}"; _mw ''
    _md_fence "$f"
  done

  _md_section "JavaScript endpoints" "$OUT/js_endpoints.txt"
  _md_section "JavaScript files"      "$OUT/js_files.txt"
  _md_section "Technology & WAF"      "$OUT/tech_fingerprint.txt"
  _md_section "Ports — services"      "$OUT/ports_services.txt"
  _md_section "Ports — open"          "$OUT/ports_open.txt"
  _md_section "Discovered URLs"       "$OUT/urls_all.txt"

  # Resumen para LLM: es markdown, se incrusta tal cual (no dentro de un fence)
  if [[ -s "$OUT/ai_input_summary.md" ]]; then
    _mw '## Attack-surface summary (ai_input_summary.md)'; _mw ''
    cat "$OUT/ai_input_summary.md" >> "$REPORT_MD"
    _mw ''
  fi

  if [[ -s "$REPORT_MD" ]]; then
    log_ok "markdown export → ${REPORT_MD} (all results, untruncated)"
  fi
}

# Escribe (append) una linea en el markdown
_mw() { printf '%s\n' "$1" >> "$REPORT_MD"; }

# Vuelca un archivo entero dentro de un fence (sin truncar). $1=ruta
_md_fence() {
  local file="$1"
  _mw '```'
  cat "$file" >> "$REPORT_MD"
  # Asegura salto de linea antes de cerrar el fence (por si el archivo no lo tiene)
  [[ -n "$(tail -c1 "$file")" ]] && _mw ''
  _mw '```'
  _mw ''
}

# Seccion completa: titulo H2 + volcado del archivo (o nota de vacio). $1=titulo,
# $2=ruta. Si el archivo no existe/esta vacio, se omite (no ensucia el export)
_md_section() {
  local title="$1" file="$2"
  [[ -s "$file" ]] || return 0
  _mw "## ${title}"; _mw ''
  _md_fence "$file"
}

# ---------------------------------------------------------------------------
# <head> con todo el CSS embebido (tema claro/oscuro)
# ---------------------------------------------------------------------------
_report_head() {
  local dom_e="$1"
  cat >> "$REPORT" <<'CSSEOF'
<!DOCTYPE html><html lang="en" data-theme="dark"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
CSSEOF
  _rw "<title>L1ghtRecon · ${dom_e}</title>"
  cat >> "$REPORT" <<'CSSEOF'
<style>
:root{
  --mono:'JetBrains Mono','Fira Code',ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,monospace;
  --sans:ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
  --bg:#0a0d10; --bg2:#0f1317; --elev:#13181d; --elev2:#181e24; --border:#232b33;
  --tx:#d9e0e6; --dim:#8a97a3; --faint:#5f6c78;
  /* --acc = color de MARCA (rojo): logo, barras de seccion, foco. --acc-y =
     amarillo de detalle (subtitulos, etiquetas). --acc2 = links (azul, legible
     en ambos temas y distinto del rojo de severidad). */
  --acc:#ff3b3b; --acc-y:#ffd166; --acc2:#4aa8ff;
  /* Severidad: paleta PROPIA, separada del acento de marca. Los badges van
     rellenos y con la palabra, para que "critical" nunca se confunda con un
     elemento de diseño rojo. critical usa un rojo-crimson distinto al rojo marca. */
  --crit:#e5484d; --high:#f5820b; --med:#f5a623; --low:#4aa8ff; --info:#94a3b8;
  --s2:#37d67a; --s3:#4aa8ff; --s4:#f5a623; --s5:#e5484d; --so:#94a3b8;
  --shadow:0 1px 0 rgba(255,255,255,.02),0 8px 24px rgba(0,0,0,.4);
}
html[data-theme="light"]{
  --bg:#f6f8fa; --bg2:#eef1f4; --elev:#ffffff; --elev2:#f3f5f8; --border:#e0e5ea;
  --tx:#1a2129; --dim:#5a6672; --faint:#8a97a3;
  /* En claro el amarillo puro es invisible sobre blanco -> ambar oscuro. */
  --acc:#dc2626; --acc-y:#b45309; --acc2:#2563eb;
  --crit:#dc2626; --high:#c2560a; --med:#b45309; --low:#2563eb; --info:#64748b;
  --s2:#16a34a; --s3:#2563eb; --s4:#b45309; --s5:#dc2626; --so:#64748b;
  --shadow:0 1px 2px rgba(16,24,32,.06),0 8px 24px rgba(16,24,32,.08);
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--tx);font-family:var(--sans);
  font-size:14.5px;line-height:1.55;-webkit-font-smoothing:antialiased;
  background-image:radial-gradient(900px 500px at 100% -10%,color-mix(in srgb,var(--acc) 7%,transparent),transparent 60%);}
a{color:var(--acc2);text-decoration:none}
a:hover{text-decoration:underline}
code,.mono{font-family:var(--mono)}
.wrap{max-width:1120px;margin:0 auto;padding:0 22px}
main.wrap{padding-bottom:60px}

/* topbar */
.topbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:18px;
  padding:12px 22px;background:color-mix(in srgb,var(--bg) 82%,transparent);
  backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:9px;font-family:var(--mono);font-weight:700;letter-spacing:.3px}
.brand-name{font-size:15px}
.bolt{width:20px;height:20px;fill:var(--acc);filter:drop-shadow(0 0 6px color-mix(in srgb,var(--acc) 55%,transparent))}
.accent{color:var(--acc)}
.target{margin-left:6px;display:flex;align-items:baseline;gap:8px;font-family:var(--mono);min-width:0}
.t-label{color:var(--acc-y);font-size:11px;text-transform:uppercase;letter-spacing:1px}
.t-value{color:var(--tx);font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.topbar-actions{margin-left:auto;display:flex;align-items:center;gap:8px}
.theme-btn{cursor:pointer;background:var(--elev);border:1px solid var(--border);
  color:var(--tx);width:42px;height:42px;border-radius:10px;font-size:22px;line-height:1;display:grid;place-items:center}
.theme-btn:hover{border-color:var(--acc);color:var(--acc)}
.th-light{display:none}
html[data-theme="light"] .th-dark{display:none}
html[data-theme="light"] .th-light{display:inline}
/* Botones de exportacion (PDF / Markdown) */
.exp-btn{cursor:pointer;font-family:var(--mono);font-size:12px;font-weight:600;color:var(--dim);
  background:var(--elev);border:1px solid var(--border);border-radius:9px;padding:0 13px;height:42px;
  display:inline-flex;align-items:center;gap:6px;text-decoration:none}
.exp-btn:hover{border-color:var(--acc);color:var(--acc);text-decoration:none}
@media(max-width:640px){.exp-btn span.lbl{display:none}.exp-btn{padding:0 11px}}

/* meta */
.meta{display:flex;flex-wrap:wrap;gap:10px;margin:26px 0 6px}
.meta-row{font-family:var(--mono);font-size:12px;background:var(--elev);border:1px solid var(--border);
  border-radius:8px;padding:7px 12px;display:flex;gap:8px;align-items:center}
.meta-row span{color:var(--faint);text-transform:uppercase;letter-spacing:.7px;font-size:10.5px}
.meta-row b{color:var(--tx);font-weight:600}

.sec-title{font-family:var(--mono);font-size:15px;font-weight:700;letter-spacing:.4px;
  margin:38px 0 14px;padding-left:12px;position:relative}
.sec-title::before{content:"";position:absolute;left:0;top:2px;bottom:2px;width:3px;
  background:linear-gradient(var(--acc),color-mix(in srgb,var(--acc) 55%,#000));border-radius:2px;
  -webkit-print-color-adjust:exact;print-color-adjust:exact}
.sec-title .num{color:var(--faint);font-weight:400;font-size:12px}
.sec-title .hint{color:var(--acc-y);font-weight:400;font-size:12px}

/* stats */
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px;margin-bottom:8px}
.stat{background:var(--elev);border:1px solid var(--border);border-radius:11px;padding:16px 15px;
  display:flex;flex-direction:column;gap:3px;box-shadow:var(--shadow);transition:.15s;position:relative;overflow:hidden}
.stat:hover{border-color:var(--acc);transform:translateY(-2px);text-decoration:none}
.stat .n{font-family:var(--mono);font-size:27px;font-weight:700;line-height:1;color:var(--tx)}
.stat .l{color:var(--dim);font-size:11.5px;text-transform:uppercase;letter-spacing:.6px}
.stat.alert{border-color:color-mix(in srgb,var(--crit) 55%,var(--border))}
.stat.alert .n{color:var(--crit)}
.stat.hot .n{color:var(--acc)}

/* blocks */
.block{scroll-margin-top:70px}
.lead{color:var(--dim);margin:4px 0 14px}
.lead b{color:var(--tx)}
.empty{color:var(--faint);font-style:italic;background:var(--elev);border:1px dashed var(--border);
  border-radius:9px;padding:14px 16px}

/* banners */
.banner{border-radius:10px;padding:13px 16px;margin:6px 0 16px;font-size:13.5px;border:1px solid}
.banner.warn{background:color-mix(in srgb,var(--med) 12%,var(--elev));border-color:color-mix(in srgb,var(--med) 45%,var(--border))}
.banner.alert{background:color-mix(in srgb,var(--crit) 12%,var(--elev));border-color:color-mix(in srgb,var(--crit) 45%,var(--border))}

/* tables */
.tbl-tools{margin:2px 0 10px}
.filter{width:100%;max-width:420px;font-family:var(--mono);font-size:13px;color:var(--tx);
  background:var(--elev);border:1px solid var(--border);border-radius:8px;padding:9px 12px}
.filter:focus{outline:none;border-color:var(--acc)}
.tbl-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:11px;background:var(--elev)}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{text-align:left;font-family:var(--mono);font-size:11px;text-transform:uppercase;letter-spacing:.8px;
  color:var(--faint);padding:11px 13px;border-bottom:1px solid var(--border);position:sticky;top:0;background:var(--elev2)}
tbody td{padding:9px 13px;border-bottom:1px solid var(--border);vertical-align:top}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover{background:var(--elev2)}
td.u a{font-family:var(--mono);overflow-wrap:anywhere}
td.tech{color:var(--dim);font-size:12px}
td.mono{font-family:var(--mono);font-size:12.5px;word-break:break-all}
/* Live HTTP services: se le da a la URL un ancho propio para que no quede
   partida en muchas lineas (filas altas). Ancho de tabla fijo por columna +
   min-width con scroll horizontal en pantallas chicas */
#svc-tbl{table-layout:fixed;min-width:820px}
#svc-tbl th:nth-child(1),#svc-tbl td:nth-child(1){width:78px}
#svc-tbl th:nth-child(2),#svc-tbl td:nth-child(2){width:42%}
#svc-tbl th:nth-child(3),#svc-tbl td:nth-child(3){width:24%}
#svc-tbl th:nth-child(4),#svc-tbl td:nth-child(4){width:15%}
#svc-tbl th:nth-child(5),#svc-tbl td:nth-child(5){width:15%}
#svc-tbl td{overflow-wrap:anywhere}

/* badges */
.badge{display:inline-block;font-family:var(--mono);font-size:11px;font-weight:700;
  padding:2px 8px;border-radius:6px;border:1px solid transparent;white-space:nowrap}
.s-2{color:var(--s2);border-color:color-mix(in srgb,var(--s2) 40%,transparent);background:color-mix(in srgb,var(--s2) 12%,transparent)}
.s-3{color:var(--s3);border-color:color-mix(in srgb,var(--s3) 40%,transparent);background:color-mix(in srgb,var(--s3) 12%,transparent)}
.s-4{color:var(--s4);border-color:color-mix(in srgb,var(--s4) 40%,transparent);background:color-mix(in srgb,var(--s4) 12%,transparent)}
.s-5{color:var(--s5);border-color:color-mix(in srgb,var(--s5) 40%,transparent);background:color-mix(in srgb,var(--s5) 12%,transparent)}
.s-o{color:var(--so);border-color:color-mix(in srgb,var(--so) 40%,transparent)}
/* Severidad = badge RELLENO con la palabra. Tratamiento visual distinto al
   chrome de marca (que es outline/texto), asi el rojo "critical" nunca se lee
   como un detalle de diseño. print-color-adjust conserva el color en el PDF. */
.badge.sev{text-transform:uppercase;color:#0a0d10;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.sev.critical{background:var(--crit);border-color:var(--crit);color:#fff}
.sev.high{background:var(--high);border-color:var(--high)}
.sev.medium{background:var(--med);border-color:var(--med)}
.sev.low{background:var(--low);border-color:var(--low);color:#fff}
.sev.info{background:transparent;color:var(--info);border-color:color-mix(in srgb,var(--info) 40%,transparent)}
table.nuclei tr.sev-critical td,table.nuclei tr.sev-high td{background:color-mix(in srgb,var(--crit) 5%,transparent)}

/* chips (subdomains) */
.chip-list{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:8px}
.chip-list li{font-family:var(--mono);font-size:12.5px;background:var(--elev);border:1px solid var(--border);
  border-radius:7px;padding:5px 10px}
.chip-list li a{color:var(--tx)}
.chip-list li:hover{border-color:var(--acc)}

/* cards (params) */
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:13px}
.card{background:var(--elev);border:1px solid var(--border);border-radius:11px;padding:13px;box-shadow:var(--shadow)}
.card-h{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.card-t{font-family:var(--mono);font-weight:700;color:var(--acc-y);text-transform:uppercase;font-size:12px;letter-spacing:.5px}
.card-n{font-family:var(--mono);background:var(--elev2);border:1px solid var(--border);border-radius:20px;
  padding:1px 9px;font-size:12px;color:var(--dim)}
.card-pre{font-family:var(--mono);font-size:11px;color:var(--dim);margin:0 0 8px;max-height:120px;
  overflow:auto;white-space:pre-wrap;word-break:break-all}
.card-link{font-family:var(--mono);font-size:12px}

/* raw blocks */
details.raw{margin:12px 0;border:1px solid var(--border);border-radius:10px;background:var(--elev);overflow:hidden}
details.raw>summary{cursor:pointer;list-style:none;padding:11px 14px;display:flex;align-items:center;
  justify-content:space-between;gap:12px;font-family:var(--mono);font-size:12.5px}
details.raw>summary::-webkit-details-marker{display:none}
details.raw>summary::before{content:"▸";color:var(--acc);margin-right:8px;transition:.15s}
details.raw[open]>summary::before{transform:rotate(90deg);display:inline-block}
.raw-name{font-weight:700}
.raw-meta{color:var(--faint);font-size:11.5px}
.raw-link{font-family:var(--mono)}
.raw-body{position:relative;border-top:1px solid var(--border)}
.raw-body pre{margin:0;padding:14px;overflow:auto;max-height:460px;font-family:var(--mono);
  font-size:12px;line-height:1.5;color:var(--dim);background:var(--bg2);white-space:pre;tab-size:4}
.copy{position:absolute;top:8px;right:8px;z-index:2;cursor:pointer;font-family:var(--mono);font-size:11px;
  background:var(--elev2);color:var(--dim);border:1px solid var(--border);border-radius:6px;padding:3px 9px}
.copy:hover{border-color:var(--acc);color:var(--acc)}
.trunc{color:var(--faint);font-size:11.5px;font-style:italic;padding:8px 14px;margin:0;background:var(--bg2)}

/* files table */
table.files td.mono{color:var(--tx)}

/* footer */
.foot{border-top:1px solid var(--border);margin-top:40px;padding:22px;text-align:center;
  color:var(--faint);font-size:12px;font-family:var(--mono);display:flex;flex-direction:column;gap:6px}
.foot b{color:var(--dim)}
.foot-note{font-family:var(--sans);font-style:italic}

@media(max-width:640px){
  .target{display:none}
  .stat .n{font-size:23px}
  body{font-size:14px}
}

/* ---- PDF / impresion --------------------------------------------------------
   El PDF SIEMPRE sale en claro (sin importar el tema de pantalla) y solo con lo
   importante: se ocultan controles, filtros, bloques crudos, URLs y apendice.
   Los badges de severidad/estado conservan color (print-color-adjust). */
@media print{
  html,html[data-theme="dark"],html[data-theme="light"]{
    --bg:#fff;--bg2:#fff;--elev:#fff;--elev2:#fff;--border:#c9d1d9;
    --tx:#111;--dim:#333;--faint:#666;--shadow:none;
  }
  body{background:#fff!important;color:#111;font-size:10.5px;background-image:none}
  .topbar{position:static;backdrop-filter:none;border-bottom:2px solid var(--acc);padding:0 0 10px}
  .topbar-actions,.tbl-tools,.copy,.raw-link{display:none!important}
  details.raw,#urls,#raw,.foot-note{display:none!important}
  .stats{grid-template-columns:repeat(4,1fr)}
  .stat,.card,.banner,.tbl-wrap,table,.chip-list li{box-shadow:none!important;break-inside:avoid}
  .block,section,.card{break-inside:avoid}
  .tbl-wrap{overflow:visible}
  a{color:#111}
  thead th{background:#eee!important;position:static}
  .badge,.sec-title::before{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  @page{margin:14mm}
}
</style></head><body>
CSSEOF

  # JS embebido (tema + filtros + copiar). Se guarda en var para inyectar al final
  read -r -d '' REPORT_JS <<'JSEOF' || true
(function(){
  var root=document.documentElement, KEY='l1r-theme';
  try{var s=localStorage.getItem(KEY); if(s) root.setAttribute('data-theme',s);
    else if(window.matchMedia&&matchMedia('(prefers-color-scheme: light)').matches) root.setAttribute('data-theme','light');
  }catch(e){}
  var btn=document.getElementById('theme');
  if(btn) btn.addEventListener('click',function(){
    var t=root.getAttribute('data-theme')==='light'?'dark':'light';
    root.setAttribute('data-theme',t); try{localStorage.setItem(KEY,t);}catch(e){}
  });
  // Exportar a PDF: el navegador imprime; @media print fuerza modo claro y deja
  // solo lo importante (ver CSS). Sin dependencias externas.
  var pdf=document.getElementById('pdf');
  if(pdf) pdf.addEventListener('click',function(){window.print();});
  // filtros de tabla / lista
  document.querySelectorAll('.filter').forEach(function(inp){
    var sel=inp.getAttribute('data-filter'), box=document.querySelector(sel);
    if(!box) return;
    var rows=box.matches('table')?box.querySelectorAll('tbody tr'):box.children;
    inp.addEventListener('input',function(){
      var q=inp.value.toLowerCase();
      Array.prototype.forEach.call(rows,function(r){
        var k=r.getAttribute('data-k')||r.textContent.toLowerCase();
        r.style.display=k.indexOf(q)>-1?'':'none';
      });
    });
  });
  // copiar bloques crudos
  document.querySelectorAll('[data-copy]').forEach(function(b){
    b.addEventListener('click',function(){
      var pre=b.parentNode.querySelector('pre'); if(!pre) return;
      navigator.clipboard.writeText(pre.innerText).then(function(){
        var o=b.textContent; b.textContent='copied'; setTimeout(function(){b.textContent=o;},1200);
      }).catch(function(){});
    });
  });
})();
JSEOF
}
