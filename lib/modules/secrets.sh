#!/usr/bin/env bash
# modules/secrets.sh — fase: busqueda de secretos filtrados
#
# dos frentes:
#   1. trufflehog / gitleaks sobre el filesystem de salida (por si algo del
#      recon guardo credenciales) y, si esta, sobre repos publicos del target
#   2. un escaneo por regex de los archivos JS descubiertos, buscando patrones
#      tipicos de claves (AWS, Google, GitHub, Stripe, JWT)
#
# la salida se ANEXA a secrets_candidates.txt: la fase de JS (SecretFinder) ya
# pudo haber escrito ahi, por eso no se pisa el archivo
#
# Entrada: $OUT/js_files.txt (para el regex scan)
# Salida:  $OUT/secrets_candidates.txt, $OUT/secrets_trufflehog.txt

mod_secrets() {
  ui_section "Secret scanning" "$1"

  local found_any=false

  # --- 1. trufflehog sobre el directorio de salida --------------------------
  # escanea los artefactos ya generados en busca de credenciales que se hayan
  # colado (respuestas, dumps, JS descargado). --duration/--concurrency vienen
  # del modo/speed para no eternizarse
  if have trufflehog; then
    log_step "Running trufflehog on the output directory"
    trufflehog filesystem "$OUT" \
      --no-update --concurrency "$SECRETS_CONCURRENCY" \
      > "$OUT/secrets_trufflehog.txt" 2>>"$L1_TOOL_ERR" \
      || log_warn "trufflehog finished with errors"
    if [[ -s "$OUT/secrets_trufflehog.txt" ]]; then
      log_ok "trufflehog output → $OUT/secrets_trufflehog.txt"
      found_any=true
    fi
  else
    warn_missing_tool trufflehog "regex-based JS scan only"
  fi

  # --- 2. gitleaks (opcional, alternativa a trufflehog) ---------------------
  if have gitleaks; then
    log_info "running gitleaks on the output directory"
    gitleaks detect --no-git --source "$OUT" \
      --report-path "$OUT/secrets_gitleaks.json" 2>>"$L1_TOOL_ERR" || true
    [[ -s "$OUT/secrets_gitleaks.json" ]] && found_any=true
  fi

  # --- 3. Escaneo por regex de los archivos JS ------------------------------
  # patrones de claves de alto valor. no pretende ser exhaustivo: complementa a
  # SecretFinder/trufflehog con un pase rapido y sin dependencias
  if [[ -s "$OUT/js_files.txt" ]]; then
    log_step "Regex-scanning $(wc -l < "$OUT/js_files.txt") JS files for key patterns"

    # AKIA...      -> AWS Access Key ID
    # AIza...      -> Google API Key
    # ghp_/gho_... -> GitHub token
    # sk_live_...  -> Stripe secret key
    # eyJ...       -> JWT (header base64 de '{"')
    local regex='AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|gh[pous]_[0-9A-Za-z]{36}|sk_live_[0-9A-Za-z]{24}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'

    local js body hit
    while read -r js; do
      # descargar el JS con timeout y buscar patrones. -L sigue redirecciones
      body="$(curl -sL --max-time 20 "$js" 2>/dev/null || true)"
      [[ -z "$body" ]] && continue
      hit="$(printf '%s' "$body" | grep -Eo "$regex" | sort -u || true)"
      if [[ -n "$hit" ]]; then
        {
          echo "### $js"
          echo "$hit"
          echo
        } >> "$OUT/secrets_candidates.txt"
        found_any=true
      fi
    done < "$OUT/js_files.txt"
    [[ -s "$OUT/secrets_candidates.txt" ]] && log_ok "regex candidates → $OUT/secrets_candidates.txt"
  else
    log_info "no js_files.txt from the JS phase — skipping regex scan"
  fi

  if [[ "$found_any" == true ]]; then
    log_warn "potential secrets found — review manually; many are false positives (example keys, expired tokens)"
  else
    log_ok "secret scanning complete → nothing flagged"
  fi
}
