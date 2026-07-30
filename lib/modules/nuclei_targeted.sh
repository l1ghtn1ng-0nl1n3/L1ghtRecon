#!/usr/bin/env bash
# modules/nuclei_targeted.sh — Fase: nuclei dirigido (solo en modo --aggressive)
#
# A diferencia del pase pasivo, aca se corren templates activos por categoria de
# vulnerabilidad (auth, sqli, xss, ssrf, idor, lfi, rce) sobre los objetivos mas
# jugosos (las URLs con parametros descubiertas). Tambien admite una carpeta de
# templates propios (CUSTOM_TEMPLATES_DIR) para checks personales
#
# OJO: lanza pruebas activas contra el target. Solo corre en modo --aggressive
#
# Entrada: $OUT/params_*.txt (o urls_all.txt / httpx como fallback)
# Salida:  $OUT/nuclei_targeted.txt

mod_nuclei_targeted() {
  ui_section "Nuclei targeted scan" "$1"

  if ! have nuclei; then
    warn_missing_tool nuclei
    return 0
  fi

  # Construir la lista de objetivos: priorizamos las URLs con parametros (donde
  # viven la mayoria de las vulns inyectables). Si no hay, caemos a urls_all y
  # por ultimo a los hosts vivos
  local targets="$OUT/_nuclei_targeted_targets.txt"
  : > "$targets"
  local pf
  for pf in "$OUT"/params_*.txt; do
    [[ -f "$pf" ]] && cat "$pf" >> "$targets"
  done
  if [[ ! -s "$targets" ]]; then
    if [[ -s "$OUT/urls_all.txt" ]]; then
      cp "$OUT/urls_all.txt" "$targets"
    elif [[ -s "$OUT/httpx_results.txt" ]]; then
      cut -f1 "$OUT/httpx_results.txt" > "$targets"
    elif [[ -s "$OUT/subdomains_live.txt" ]]; then
      cp "$OUT/subdomains_live.txt" "$targets"
    fi
  fi
  sort -u "$targets" -o "$targets" 2>/dev/null || true

  if [[ ! -s "$targets" ]]; then
    log_warn "no targets for targeted nuclei, skipping"
    rm -f "$targets"
    return 0
  fi

  log_step "Running targeted nuclei on $(wc -l < "$targets") targets"

  local -a nuclei_args=(-silent -nc -o "$OUT/nuclei_targeted.txt")

  # Templates propios primero (si el usuario configuro una carpeta)
  if [[ -n "${CUSTOM_TEMPLATES_DIR:-}" ]] && [[ -d "$CUSTOM_TEMPLATES_DIR" ]]; then
    log_info "including custom templates from $CUSTOM_TEMPLATES_DIR"
    nuclei_args+=(-t "$CUSTOM_TEMPLATES_DIR")
  fi

  # Tags de categorias activas. nuclei resuelve estos tags contra los templates
  # instalados; funciona tanto con la carpeta configurada como con la default
  nuclei_args+=(-tags "auth,sqli,xss,ssrf,idor,lfi,rce,injection,cve")

  nuclei -l "$targets" "${nuclei_args[@]}" 2>>"$L1_TOOL_ERR" \
    || log_warn "nuclei finished with errors — partial results kept if any"

  rm -f "$targets"

  if [[ -s "$OUT/nuclei_targeted.txt" ]]; then
    log_ok "targeted scan complete → $OUT/nuclei_targeted.txt ($(wc -l < "$OUT/nuclei_targeted.txt") findings)"
  else
    log_ok "targeted scan complete → no findings"
  fi
}
