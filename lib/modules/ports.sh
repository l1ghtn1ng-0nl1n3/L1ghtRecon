#!/usr/bin/env bash
# modules/ports.sh — Fase: escaneo de puertos (solo en modo --aggressive)
#
# Resuelve los subdominios vivos a IPs y escanea puertos abiertos. Usa naabu
# (rapido, SYN) para descubrir puertos y nmap (-sV) para identificar servicios
# en los que naabu encuentra. masscan es una alternativa opcional pero necesita
# root, asi que solo se usa si esta y hay privilegios
#
# OJO: esta fase genera trafico activo directo contra la infra del target. Solo
# corre en modo --aggressive y respetando el rate configurado
#
# Entrada: $OUT/subdomains_live.txt
# Salida:  $OUT/ports_open.txt, $OUT/ports_services.txt

mod_ports() {
  ui_section "Port scanning" "$1"
  local input="$OUT/subdomains_live.txt"

  if [[ ! -s "$input" ]]; then
    log_warn "no live hosts to scan ($input missing/empty), skipping"
    return 0
  fi

  # 1. Resolver hostnames a IPs unicas. Escanear por IP evita repetir trabajo
  # cuando varios subdominios apuntan a la misma maquina
  local ips="$OUT/_ips.txt"
  # Target literal: el host ya viene resuelto (IP) o es un hostname con puerto.
  # Pasarlo por dnsx no aporta y ademas rompe: dnsx no acepta 'host:puerto' y
  # devolveria 0 IPs, saltandose el escaneo entero
  if [[ "${G_TARGET_LITERAL:-0}" -eq 1 ]]; then
    log_step "Literal target — scanning ${G_TARGET_HOST} directly"
    printf '%s\n' "$G_TARGET_HOST" > "$ips"
  elif have dnsx; then
    log_step "Resolving hosts to IPs"
    dnsx -silent -a -resp-only < "$input" 2>>"$L1_TOOL_ERR" | sort -u > "$ips" || true
  else
    warn_missing_tool dnsx "scanning by hostname instead of IP"
    cp "$input" "$ips"
  fi

  if [[ ! -s "$ips" ]]; then
    log_warn "no IPs resolved, skipping port scan"
    rm -f "$ips"
    return 0
  fi
  log_info "$(wc -l < "$ips") unique IPs to scan"

  # 2. Descubrimiento de puertos con naabu (respeta NAABU_RATE del modo/speed)
  local open="$OUT/ports_open.txt"
  if have naabu; then
    log_step "Discovering open ports with naabu (rate=${NAABU_RATE})"
    naabu -silent -list "$ips" -rate "$NAABU_RATE" -o "$open" 2>>"$L1_TOOL_ERR" \
      || log_warn "naabu finished with errors"
  elif have masscan && [[ "$(id -u)" -eq 0 ]]; then
    # masscan necesita root. Solo se intenta si ya corremos como root (no se
    # eleva con sudo por sorpresa dentro del recon)
    log_step "Discovering open ports with masscan (rate=${NAABU_RATE})"
    masscan -iL "$ips" -p1-65535 --rate "$NAABU_RATE" -oL "$OUT/_masscan.txt" 2>>"$L1_TOOL_ERR" || true
    awk '/^open/ {print $4":"$3}' "$OUT/_masscan.txt" > "$open" 2>/dev/null || true
    rm -f "$OUT/_masscan.txt"
  else
    warn_missing_tool naabu "no port discovery (install naabu, or run masscan as root)"
    rm -f "$ips"
    return 0
  fi

  if [[ ! -s "$open" ]]; then
    log_warn "no open ports found"
    rm -f "$ips"
    return 0
  fi
  log_ok "$(wc -l < "$open") open host:port pairs → $open"

  # 3. Identificacion de servicios con nmap -sV sobre lo que naabu encontro.
  # -Pn: no hacer ping (muchos hosts filtran ICMP); --top-ports acota el -sV a
  # los puertos mas comunes para no eternizarse
  if have nmap; then
    log_step "Identifying services with nmap -sV (top ${NMAP_TOP_PORTS} ports)"
    nmap -sV -Pn --top-ports "$NMAP_TOP_PORTS" -iL "$ips" -oN "$OUT/ports_services.txt" 2>>"$L1_TOOL_ERR" \
      || log_warn "nmap finished with errors"
    log_ok "service detection → $OUT/ports_services.txt"
  else
    warn_missing_tool nmap "no service/version detection (open ports only)"
  fi

  rm -f "$ips"
  log_ok "port scanning complete"
}
