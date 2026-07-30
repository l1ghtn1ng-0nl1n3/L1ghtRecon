#!/usr/bin/env bash
# modules/subdomains.sh — Fase: enumeracion de subdominios
#
# Combina varias fuentes OSINT pasivas y activas (subfinder, amass, assetfinder,
# findomain, chaos, crt.sh, github-subdomains), deduplica, limpia y resuelve con
# dnsx para quedarse con los subdominios vivos. Cada tool es opcional: si no
# esta, se avisa y se sigue con las demas
#
# Entrada: G_DOMAIN
# Salida:  $OUT/subdomains_all.txt, $OUT/subdomains_live.txt
#          $OUT/WILDCARD_WARNING.txt (si se detecta wildcard DNS)

mod_subdomains() {
  ui_section "Subdomain enumeration" "$1"

  # Target literal (IP o host:puerto): no hay nada que enumerar. Las fuentes
  # OSINT (crt.sh, subfinder, amass...) trabajan sobre un dominio registrado;
  # con una IP privada o un servicio en un puerto fijo devuelven vacio y, peor,
  # dejarian subdomains_live.txt sin escribir — que es la ENTRADA de http,
  # crawl, js y ports, con lo que TODO el pipeline se saltearia en silencio
  # Sembramos el target como unico host vivo y seguimos
  if [[ "${G_TARGET_LITERAL:-0}" -eq 1 ]]; then
    log_info "literal target (${G_DOMAIN}) — skipping OSINT enumeration, seeding it as the only live host"
    printf '%s\n' "$G_DOMAIN" > "$OUT/subdomains_all.txt"
    printf '%s\n' "$G_DOMAIN" > "$OUT/subdomains_live.txt"
    log_ok "subdomain phase complete → $OUT/subdomains_live.txt (1 live)"
    return 0
  fi

  local tmp_all="$OUT/_all_subdomains.tmp"
  : > "$tmp_all"

  log_step "Enumerating subdomains for ${G_DOMAIN}"

  # 1. subfinder (pasivo, rapido). Se envuelve en timeout: aunque suele terminar
  # en segundos, alguna de sus fuentes puede quedarse esperando la red y colgar
  # la fase entera. El -o escribe incremental, asi que un corte deja resultados
  # parciales igual
  if have subfinder; then
    log_info "running subfinder (capped at ${SUBENUM_TIMEOUT}s)"
    run_capped "$SUBENUM_TIMEOUT" subfinder -silent -d "$G_DOMAIN" -o "$OUT/sub_subfinder.txt" 2>>"$L1_TOOL_ERR" \
      || log_warn "subfinder errored or hit the time cap, continuing"
  else
    warn_missing_tool subfinder
  fi

  # 2. amass en modo pasivo (menos ruidoso). -oA reemplaza al viejo -o en
  # amass >=5.x. Se envuelve en timeout para no colgar la maquina en dominios
  # enormes
  if have amass; then
    log_info "running amass (passive, capped at 180s)"
    run_capped 180 amass enum -passive -nocolor -d "$G_DOMAIN" -oA "$OUT/sub_amass" 2>>"$L1_TOOL_ERR" \
      || log_warn "amass returned an error or hit the time cap, continuing"
  else
    warn_missing_tool amass
  fi

  # 3. assetfinder
  if have assetfinder; then
    log_info "running assetfinder"
    run_capped "$SUBENUM_TIMEOUT" assetfinder --subs-only "$G_DOMAIN" > "$OUT/sub_assetfinder.txt" 2>>"$L1_TOOL_ERR" || true
  else
    warn_missing_tool assetfinder
  fi

  # 4. findomain (opcional)
  if have findomain; then
    log_info "running findomain"
    run_capped "$SUBENUM_TIMEOUT" findomain -t "$G_DOMAIN" -q -u "$OUT/sub_findomain.txt" 2>>"$L1_TOOL_ERR" || true
  else
    warn_missing_tool findomain
  fi

  # 5. chaos: algunas instalaciones lo registran como 'chaos-client'. Se
  # prueban ambos nombres. Necesita la API key de ProjectDiscovery en la env var
  # PDCP_API_KEY (config_export_env la exporta) para dar resultados
  if have chaos; then
    log_info "running chaos"
    run_capped "$SUBENUM_TIMEOUT" chaos -d "$G_DOMAIN" -silent > "$OUT/sub_chaos.txt" 2>>"$L1_TOOL_ERR" || true
  elif have chaos-client; then
    log_info "running chaos-client"
    run_capped "$SUBENUM_TIMEOUT" chaos-client -d "$G_DOMAIN" -silent > "$OUT/sub_chaos.txt" 2>>"$L1_TOOL_ERR" || true
  else
    warn_missing_tool chaos
  fi

  # 6. crt.sh (Certificate Transparency logs) via curl + jq. crt.sh se pone
  # lento seguido: --max-time evita que la request quede colgada
  if have curl && have jq; then
    log_info "querying crt.sh"
    local crt_url="https://crt.sh/?q=%25.${G_DOMAIN}&output=json"
    if ! curl -s --max-time "$SUBENUM_TIMEOUT" "$crt_url" | jq -r '.[].name_value' 2>/dev/null \
         | sed 's/\*\.//g' > "$OUT/sub_crtsh.txt"; then
      log_warn "could not parse crt.sh response"
      rm -f "$OUT/sub_crtsh.txt"
    fi
  else
    warn_missing_tool "curl+jq" "the other sources"
  fi

  # 7. github-subdomains (necesita el binario y un GITHUB_TOKEN)
  if have github-subdomains && [[ -n "${GITHUB_TOKEN:-}" ]]; then
    log_info "running github-subdomains"
    run_capped "$SUBENUM_TIMEOUT" github-subdomains -d "$G_DOMAIN" -t "$GITHUB_TOKEN" -o "$OUT/sub_github.txt" 2>>"$L1_TOOL_ERR" || true
  elif have github-subdomains; then
    log_warn "github-subdomains present but GITHUB_TOKEN is empty, skipping"
  else
    warn_missing_tool github-subdomains
  fi

  # 8. Unir todas las listas parciales
  local f
  for f in "$OUT"/sub_*.txt; do
    [[ -f "$f" ]] && cat "$f" >> "$tmp_all"
  done

  if [[ ! -s "$tmp_all" ]]; then
    log_warn "no subdomains found with the available tools"
    rm -f "$tmp_all"
    return 0
  fi

  # 9. Deduplicar y filtrar entradas que no sean dominios validos (correos,
  # wildcards con asterisco, lineas vacias) y, sobre todo, RE-ACOTAR al scope
  #
  # El regex de forma valida la SINTAXIS de un dominio, no el scope: fuentes
  # como crt.sh devuelven todos los SAN del certificado, y un cert compartido
  # puede traer dominios ajenos (p.ej. 'm.testexample.com' al pedir por
  # 'example.com'). Sin anclar al dominio raiz esos hosts fuera de scope se
  # cuelan hasta katana y se termina crawleando algo que el programa no declaro
  # — violacion de ToS. El grep final deja solo el dominio raiz exacto y sus
  # subdominios: coincide 'example.com' y '*.example.com', descarta
  # 'testexample.com' y 'otro.com'
  log_info "cleaning, deduplicating and scoping to $G_DOMAIN"
  local dom_re="${G_DOMAIN//./\\.}"
  sort -u "$tmp_all" \
    | grep -v '@' \
    | grep -v '\*' \
    | grep -Ev '^[[:space:]]*$' \
    | sed 's/^[*.]\+//' \
    | grep -E '^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$' \
    | grep -iE "(^|\.)${dom_re}$" \
    > "$OUT/subdomains_all.txt" || true
  rm -f "$tmp_all"

  if [[ ! -s "$OUT/subdomains_all.txt" ]]; then
    log_warn "subdomain list is empty after cleanup"
    return 0
  fi
  log_ok "$(wc -l < "$OUT/subdomains_all.txt") unique subdomains collected"

  # 10. Resolver con dnsx para quedarse con los vivos. dnsx -o hace APPEND, por
  # eso se borra antes. Se usa -silent -nc (sin -resp) para obtener un hostname
  # limpio por linea; -resp mezcla tipo de registro y rompe httpx/katana aguas
  # abajo
  if have dnsx; then
    log_info "resolving with dnsx (this can take a while)"
    rm -f "$OUT/subdomains_live.txt"
    # stdout a /dev/null: solo interesa el archivo -o. Sin redirigir, dnsx
    # tambien imprime los hosts a consola sin salto entre corridas y se veian
    # pegados (p.ej. 'example.comwww.example.com')
    dnsx -silent -nc -o "$OUT/subdomains_live.txt" < "$OUT/subdomains_all.txt" >/dev/null 2>>"$L1_TOOL_ERR" || {
      log_warn "dnsx errored, falling back to the unresolved list"
      cp "$OUT/subdomains_all.txt" "$OUT/subdomains_live.txt"
    }

    # Reintento: bajo carga concurrente dnsx puede dar falsos negativos
    # transitorios (0 vivos pese a input valido que resuelve al reintentar a
    # mano). Si dio 0 con input valido, se reintenta una vez antes de reportar
    # "sin subdominios vivos"
    if [[ ! -s "$OUT/subdomains_live.txt" ]] && [[ -s "$OUT/subdomains_all.txt" ]]; then
      log_warn "dnsx returned 0 live hosts despite valid input — possible transient false negative, retrying once"
      sleep 3
      dnsx -silent -nc -o "$OUT/subdomains_live.txt" < "$OUT/subdomains_all.txt" >/dev/null 2>>"$L1_TOOL_ERR" || true
      if [[ -s "$OUT/subdomains_live.txt" ]]; then
        log_ok "retry succeeded: $(wc -l < "$OUT/subdomains_live.txt") live subdomains"
      else
        log_warn "second attempt also returned 0 — may be real (internal/no public DNS) or a dnsx issue; verify with dig/host before discarding"
      fi
    fi

    # Deteccion de wildcard DNS: se resuelve un subdominio inventado que no
    # deberia existir. Si dnsx le encuentra IP, el dominio tiene catch-all y
    # subdomains_live.txt va a estar lleno de falsos positivos: no confiar en
    # el conteo total, verificar host por host con dig
    local probe="nonexistent-$$-probe.${G_DOMAIN}"
    local probe_res
    probe_res=$(echo "$probe" | dnsx -silent -nc 2>>"$L1_TOOL_ERR" || true)
    if [[ -n "$probe_res" ]]; then
      log_warn "WILDCARD DNS detected on ${G_DOMAIN} — subdomains_live.txt may contain massive false positives; verify hosts of interest one by one with dig"
      {
        echo "${G_DOMAIN} has confirmed wildcard DNS (probe '${probe}' resolved via dnsx)."
        echo "Treat subdomains_live.txt with suspicion; confirm each host of interest with dig/host before reporting it."
      } > "$OUT/WILDCARD_WARNING.txt"
    fi
  else
    warn_missing_tool dnsx "the unresolved list (all discovered subdomains)"
    cp "$OUT/subdomains_all.txt" "$OUT/subdomains_live.txt"
  fi

  log_ok "subdomain enumeration complete → $OUT/subdomains_live.txt ($(wc -l < "$OUT/subdomains_live.txt" 2>/dev/null || echo 0) live)"
}
