#!/usr/bin/env bash
# modules/params.sh — fase: descubrimiento de parametros interesantes
#
# filtra las URLs descubiertas por categorias de posible vulnerabilidad usando
# los patrones de gf. si gf no esta, cae a expresiones regulares basicas por
# categoria. cada categoria se guarda en su propio archivo
#
# Entrada: $OUT/urls_all.txt
# Salida:  $OUT/params_<categoria>.txt

mod_params() {
  ui_section "Parameter discovery" "$1"
  local input="$OUT/urls_all.txt"

  if [[ ! -s "$input" ]]; then
    log_warn "no URLs to analyze ($input missing/empty), skipping"
    return 0
  fi

  # categorias (coinciden con los nombres de patrones de gf)
  local categories=(ssrf idor redirect sqli xss lfi rce debug secrets interestingparams)

  log_step "Filtering parameters across $(wc -l < "$input") URLs"

  local use_gf=false
  if have gf; then
    use_gf=true
    log_info "gf found — using gf patterns"
  else
    warn_missing_tool gf "basic regex patterns"
  fi

  local category outfile
  for category in "${categories[@]}"; do
    outfile="$OUT/params_${category}.txt"
    : > "$outfile"

    if [[ "$use_gf" == true ]]; then
      gf "$category" < "$input" > "$outfile" 2>>"$L1_TOOL_ERR" || true
    else
      _params_regex_fallback "$category" "$input" "$outfile"
    fi

    if [[ -s "$outfile" ]]; then
      sort -u "$outfile" -o "$outfile"
      log_info "  ${category}: $(wc -l < "$outfile") hits"
    else
      rm -f "$outfile"
    fi
  done

  log_ok "parameter discovery complete → $OUT/params_*.txt"
}

# fallback con grep cuando gf no esta instalado. patrones rudimentarios pero
# utiles para las categorias mas comunes
_params_regex_fallback() {
  local category="$1" input="$2" outfile="$3"
  case "$category" in
    ssrf)     grep -Ei '\?(url|uri|redirect|redirect_uri|redirect_url)=https?://' "$input" > "$outfile" || true ;;
    idor)     grep -Ei '\?(id|user_id|account_id|order_id|product_id)=[^&]+' "$input" > "$outfile" || true ;;
    redirect) grep -Ei '\?(redirect|return|next|url|destination)=https?://' "$input" > "$outfile" || true ;;
    sqli)     grep -Ei '\?(id|item|number|user)=[0-9]+' "$input" > "$outfile" || true ;;
    xss)      grep -Ei '\?(q|query|search|s)=[^&]+' "$input" > "$outfile" || true ;;
    lfi)      grep -Ei '\?(file|path|dir|filename)=\.\.' "$input" > "$outfile" || true ;;
    rce)      grep -Ei '\?(cmd|exec|execute|command)=[^&]+' "$input" > "$outfile" || true ;;
    debug)    grep -Ei '\?(debug|test|dev)=1' "$input" > "$outfile" || true ;;
    secrets)  grep -Ei '\?(api_key|apikey|token|secret|password|passwd|pwd|key)=[^&]+' "$input" > "$outfile" || true ;;
    interestingparams)
      grep -Ei '\?(callback|jsonp|next|data|load|template|page|view|doc|conf|config|host|port|domain|file|lang|ref|src|dest|target|to|from|out|output|format|type|action|method|func|function|url|uri)=[^&]+' "$input" > "$outfile" || true ;;
    *) : ;;
  esac
}
