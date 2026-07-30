#!/usr/bin/env bash
# modules/ai_summary.sh — fase: resumen de la superficie de ataque
#
# junta lo mas relevante de todas las fases en un unico Markdown pensado para
# pegar en un LLM (o leer a ojo) y decidir por donde seguir a mano. NO llama a
# ninguna API: solo agrega y resume localmente lo que ya hay en $OUT. prioriza
# lo "jugoso" (palabras criticas en URLs/params) y hace un muestreo inteligente
# para no volcar 200k URLs
#
# Entrada: todos los artefactos de $OUT
# Salida:  $OUT/ai_input_summary.md

mod_ai_summary() {
  ui_section "Attack surface summary" "$1"
  local report="$OUT/ai_input_summary.md"
  log_step "Building attack-surface summary"

  # palabras que suelen marcar endpoints interesantes (admin, auth, pagos, APIs,
  # subida de archivos, debug...). se usan para destacar URLs prioritarias
  local critical='admin|login|auth|token|api|internal|debug|test|dev|staging|upload|file|account|user|password|reset|payment|billing|invoice|config|backup|graphql|oauth|sso|jwt|redirect|callback|webhook'

  {
    echo "# Attack Surface Summary — ${G_DOMAIN}"
    echo
    echo "> Generated locally by L1ghtRecon. No data left this machine."
    echo

    # --- Conteos rapidos por artefacto ------------------------------------
    echo "## Overview"
    echo
    _ai_count_line "Live subdomains"      "$OUT/subdomains_live.txt"
    _ai_count_line "Discovered URLs"      "$OUT/urls_all.txt"
    _ai_count_line "JavaScript files"     "$OUT/js_files.txt"
    _ai_count_line "JS endpoints"         "$OUT/js_endpoints.txt"
    _ai_count_line "Nuclei (passive)"     "$OUT/nuclei_passive.txt"
    _ai_count_line "Nuclei (targeted)"    "$OUT/nuclei_targeted.txt"
    _ai_count_line "Open ports"           "$OUT/ports_open.txt"
    echo

    if [[ -f "$OUT/WILDCARD_WARNING.txt" ]]; then
      echo "> ⚠ **Wildcard DNS detected** — treat the live-subdomain list with suspicion."
      echo
    fi

    # --- URLs prioritarias (por palabras criticas) ------------------------
    if [[ -s "$OUT/urls_all.txt" ]]; then
      echo "## High-value URLs (matched critical keywords)"
      echo
      echo '```'
      grep -Ei "$critical" "$OUT/urls_all.txt" 2>/dev/null | sort -u | head -n 60 || true
      echo '```'
      echo
    fi

    # --- Parametros por categoria -----------------------------------------
    local pf cat
    local any_params=false
    for pf in "$OUT"/params_*.txt; do
      [[ -f "$pf" ]] || continue
      any_params=true
      break
    done
    if [[ "$any_params" == true ]]; then
      echo "## Interesting parameters (by category)"
      echo
      for pf in "$OUT"/params_*.txt; do
        [[ -s "$pf" ]] || continue
        cat="$(basename "$pf" .txt)"; cat="${cat#params_}"
        echo "**${cat}** ($(wc -l < "$pf")):"
        echo '```'
        head -n 10 "$pf"
        echo '```'
      done
      echo
    fi

    # --- Hallazgos de nuclei ----------------------------------------------
    if [[ -s "$OUT/nuclei_passive.txt" ]] || [[ -s "$OUT/nuclei_targeted.txt" ]]; then
      echo "## Nuclei findings"
      echo
      echo '```'
      cat "$OUT/nuclei_passive.txt" "$OUT/nuclei_targeted.txt" 2>/dev/null | head -n 40 || true
      echo '```'
      echo
    fi

    # --- Muestreo inteligente de URLs -------------------------------------
    # para dar contexto sin volcar todo: una muestra aleatoria acotada del total
    if [[ -s "$OUT/urls_all.txt" ]]; then
      echo "## Random URL sample (context)"
      echo
      echo '```'
      if have shuf; then
        shuf -n 20 "$OUT/urls_all.txt" 2>/dev/null || head -n 20 "$OUT/urls_all.txt"
      else
        head -n 20 "$OUT/urls_all.txt"
      fi
      echo '```'
      echo
    fi

    echo "---"
    echo "_Review these manually. This summary highlights leads; it does not confirm vulnerabilities._"
  } > "$report"

  log_ok "attack-surface summary → $report"
}

# escribe "- <label>: <n>" contando lineas de un archivo (0 si no existe)
_ai_count_line() {
  local label="$1" file="$2" n=0
  [[ -s "$file" ]] && n="$(wc -l < "$file")"
  echo "- ${label}: ${n}"
}
