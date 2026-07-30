#!/usr/bin/env bash
# modules/nuclei_passive.sh — Fase: nuclei en modo pasivo/no intrusivo
#
# Corre nuclei sobre los servicios vivos con templates de bajo riesgo
# (exposures, misconfiguration, technologies). La idea es detectar hallazgos
# "seguros" —paneles expuestos, archivos de config, tech leaks— sin lanzar
# exploits activos. Los templates activos/ruidosos quedan para nuclei_targeted
# en modo --aggressive
#
# Entrada: $OUT/httpx_results.txt (o subdomains_live.txt como fallback)
# Salida:  $OUT/nuclei_passive.txt

mod_nuclei_passive() {
  ui_section "Nuclei passive scan" "$1"

  if ! have nuclei; then
    warn_missing_tool nuclei
    log_warn "nuclei is core for vulnerability detection — install it to enable this phase"
    return 0
  fi

  # Lista de objetivos: preferimos las URLs vivas de httpx
  local input
  if [[ -s "$OUT/httpx_results.txt" ]]; then
    cut -f1 "$OUT/httpx_results.txt" | sort -u > "$OUT/_nuclei_targets.txt"
    input="$OUT/_nuclei_targets.txt"
  elif [[ -s "$OUT/subdomains_live.txt" ]]; then
    input="$OUT/subdomains_live.txt"
  else
    log_warn "no live hosts for nuclei, skipping"
    return 0
  fi

  log_step "Running nuclei (passive templates) on $(wc -l < "$input") targets"

  # Categorias de bajo riesgo. Si NUCLEI_TEMPLATES_DIR esta configurado, se
  # apunta a esas subcarpetas; si no, se usa -tags (nuclei resuelve sus
  # templates por defecto). Asi funciona tanto con templates instalados en ruta
  # conocida como con la instalacion default de nuclei
  local -a nuclei_args=(-silent -nc -o "$OUT/nuclei_passive.txt")

  if [[ -n "${NUCLEI_TEMPLATES_DIR:-}" ]] && [[ -d "$NUCLEI_TEMPLATES_DIR" ]]; then
    log_info "using templates from $NUCLEI_TEMPLATES_DIR"
    local cat sub
    for cat in exposures misconfiguration technologies; do
      sub="$NUCLEI_TEMPLATES_DIR/http/$cat"
      [[ -d "$sub" ]] || sub="$NUCLEI_TEMPLATES_DIR/$cat"
      [[ -d "$sub" ]] && nuclei_args+=(-t "$sub")
    done
  else
    log_info "no templates dir configured — using nuclei default templates with low-risk tags"
    # Las comas son la sintaxis de -tags de nuclei (una sola arg), no separadores
    # de elementos de array: por eso se ignora SC2054
    # shellcheck disable=SC2054
    nuclei_args+=(-tags exposure,misconfig,tech)
  fi

  nuclei -l "$input" "${nuclei_args[@]}" 2>>"$L1_TOOL_ERR" \
    || log_warn "nuclei finished with errors — partial results kept if any"

  rm -f "$OUT/_nuclei_targets.txt"

  if [[ -s "$OUT/nuclei_passive.txt" ]]; then
    log_ok "passive scan complete → $OUT/nuclei_passive.txt ($(wc -l < "$OUT/nuclei_passive.txt") findings)"
  else
    log_ok "passive scan complete → no findings"
  fi
}
