#!/usr/bin/env bash
# modules/http_probe.sh — fase: sondeo HTTP/HTTPS
#
# corre httpx sobre los subdominios vivos para detectar codigos de estado,
# titulos, tecnologias y seguir redirecciones. guarda NDJSON (una entrada por
# linea, estructurada) y un resumen TSV legible
#
# Entrada: $OUT/subdomains_live.txt
# Salida:  $OUT/httpx_results.json, $OUT/httpx_results.txt

mod_http_probe() {
  ui_section "HTTP/HTTPS probing" "$1"
  local input="$OUT/subdomains_live.txt"

  if [[ ! -s "$input" ]]; then
    log_warn "no live subdomains to probe ($input is missing or empty), skipping"
    return 0
  fi
  if ! have httpx; then
    warn_missing_tool httpx
    log_warn "HTTP probing is the backbone of later phases — install httpx to get the most out of L1ghtRecon"
    return 0
  fi

  local json_out="$OUT/httpx_results.json"
  local txt_out="$OUT/httpx_results.txt"

  log_step "Probing $(wc -l < "$input") hosts with httpx"
  # -json: una entrada NDJSON por host; -silent: sin barra de progreso;
  # -timeout: corta peticiones lentas para no colgarse
  if ! httpx -l "$input" \
      -title -tech-detect -status-code \
      -follow-redirects -json -silent \
      -timeout "$HTTPX_TIMEOUT" \
      -o "$json_out" 2>>"$L1_TOOL_ERR"; then
    log_warn "httpx finished with errors — partial results kept if any"
  fi

  # resumen TSV legible a partir del JSON (si hay jq)
  if have jq && [[ -s "$json_out" ]]; then
    log_info "building human-readable summary"
    jq -r '[.url, (.status_code|tostring), (.title // "No title"), (.webserver // "Unknown"), ((.tech // []) | join(","))] | @tsv' \
      "$json_out" 2>/dev/null \
      | awk -F '\t' '{printf "%s\t[%s]\t%s\t%s\t%s\n", $1, $2, $3, $4, $5}' > "$txt_out" || true
  elif [[ -s "$json_out" ]]; then
    warn_missing_tool jq "the raw JSON only (no TSV summary)"
  fi

  if [[ -s "$json_out" ]]; then
    log_ok "HTTP probing complete → $json_out ($(wc -l < "$json_out") live services)"
  else
    log_warn "httpx produced no results"
  fi
}
