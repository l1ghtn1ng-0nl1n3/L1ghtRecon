<!-- English: README.md -->

# L1ghtRecon

Motor de reconocimiento en un solo script de bash, para bug bounty y pruebas
de seguridad autorizadas. Encadena en orden fijo las herramientas que uso
siempre durante el recon, guarda todo en una carpeta autocontenida por objetivo,
y termina con un reporte visual y un `.md`, útil para pasarle a un LLM.

Portable de entrada: dos instaladores (Arch y Debian/Ubuntu), sin rutas
hardcodeadas y sin ninguna API key pegada en el código — todo se lee de tu
config o del entorno. Nada que editar antes de que corra en tu máquina.

![Banner de L1ghtRecon y resumen de arranque de una corrida de ejemplo en la terminal](assets/banner.png)

---

## Por qué

Antes mi recon lo hacía repitiendo a mano la misma secuencia de comandos 
en cada programa, y sin poder compartir mi metodología con nadie (de una 
forma más portable). L1ghtRecon es esa rutina ordenada y llevada a un script
que corre en cualquier lado: cada ruta externa se autodetecta o se configura, 
cada herramienta es opcional (si falta, su fase se saltea o cae a un fallback,
la corrida nunca se cae), y el crawl siempre respeta un rate-limit para no 
romper nada en producción del objetivo.

## Cómo funciona

El motor corre las fases en orden. Cada fase lee la salida de la anterior
desde la carpeta del objetivo y escribe la suya, así todo queda dentro del
scope y es fácil de identificar.

| # | Fase | Qué hace | Herramientas clave |
|---|------|----------|--------------------|
| 1 | `subdomains` | Enumeración OSINT + resolución DNS, con detección de wildcard | subfinder, amass, assetfinder, findomain, chaos, github-subdomains, crt.sh, dnsx |
| 2 | `http` | Escanea hosts vivos: estado, título, tech, redirecciones | httpx, jq |
| 3 | `crawl` | Crawl activo (acotado) + URLs históricas | katana, waybackurls, gau, hakrawler, uro |
| 4 | `params` | Filtra URLs en categorías de parámetros interesantes | gf (fallback por regex) |
| 5 | `js` | Junta JS, extrae endpoints ocultos y secretos embebidos | LinkFinder, SecretFinder |
| 6 | `fingerprint` | Identifica el stack y el WAF/CDN | whatweb, webanalyze, wafw00f |
| 7 | `nuclei_passive` | Templates de bajo riesgo (exposures, misconfig, tech) | nuclei |
| 8 | `secrets` | Busca claves/tokens filtrados en la salida y el JS | trufflehog, gitleaks, regex |
| 9 | `ports` | Resuelve a IPs y escanea puertos/servicios *(aggressive)* | naabu, masscan, nmap |
| 10 | `dirfuzz` | Fuzzing de directorios/archivos *(aggressive)* | ffuf, feroxbuster |
| 11 | `nuclei_targeted` | Templates activos sobre URLs con parámetros *(aggressive)* | nuclei |
| 12 | `ai_summary` | Junta todo en `ai_input_summary.md` | — |

Las fases marcadas *(aggressive)* solo corren en modo `--aggressive`.

## Instalación

```bash
git clone https://github.com/l1ghtn1ng-0nl1n3/L1ghtRecon.git
cd L1ghtRecon

# Arch Linux (y derivadas)
./install/install-arch.sh

# Debian / Ubuntu / Kali Linux
./install/install-debian.sh
```

Los dos instaladores traen las mismas herramientas, solo cambian el gestor de
paquetes y un par de detalles de runtime. Al terminar, reabrí la terminal y
revisá qué quedó instalado:

```bash
./L1ghtRecon.sh --check-tools
```

El instalador no es obligatorio: si las herramientas ya están en tu `PATH`, el
motor las usa. Lo que falte se reporta y su fase se salta.

## Ejemplos de uso

> **Que la tabla larga de opciones no te asuste** — es todo opcional. En la
> práctica solo usás un puñado: el `domain` objetivo, un modo (`--passive` /
> `--normal` / `--aggressive`), `--report` para el reporte HTML, `-o` para una
> carpeta de salida propia y `--check-tools` para ver qué tenés instalado.

```bash
# Corrida por defecto (modo normal)
./L1ghtRecon.sh example.com

# Corrida completa, más rápida, carpeta de salida propia
./L1ghtRecon.sh example.com --aggressive --speed fast -o ~/recon

# Solo algunas fases
./L1ghtRecon.sh example.com --only subdomains,http,crawl

# Todo menos las fases activas ruidosas
./L1ghtRecon.sh example.com --skip ports,dirfuzz

# Un target literal (IP o host:puerto) — un host de lab/interno sin DNS
# público. Se saltea el OSINT de subdominios y se usa el target como host.
./L1ghtRecon.sh 10.0.0.5
./L1ghtRecon.sh 10.0.0.5:8080
```

Los resultados van a `<salida>/<dominio>/` - por ejemplo: l1ghtrecon-results/example.com/.
Para arrancar, abrí `ai_input_summary.md` ahí adentro: es el resumen pensado para 
leer primero (o pegarle a un LLM).

### Opciones

| Opción | Descripción |
|--------|-------------|
| `--passive` | Solo OSINT + recon liviano (sin escaneo activo) |
| `--normal` | Set pasivo + escaneo de secretos *(por defecto)* |
| `--aggressive` | Todo lo anterior + port scan, dir fuzz y nuclei dirigido |
| `--only <a,b,c>` | Corre solo estas fases |
| `--skip <a,b,c>` | Corre todo menos estas fases |
| `--report` | Genera un reporte HTML con los resultados |
| `--report-accent <color>` | Color principal del reporte (#hex o nombre CSS); por defecto rojo |
| `--no-report` | No genera el reporte aunque un perfil/config lo active |
| `--profile <name>` | Aplica un preset con nombre de la config (también como atajo `--<nombre>`) |
| `--speed <slow\|normal\|fast>` | Agresividad del crawl / timeouts |
| `-o, --output <dir>` | Carpeta base de salida |
| `--wordlist <file>` | Wordlist para el dir fuzz |
| `--nuclei-templates <dir>` | Carpeta de templates de nuclei |
| `--config <file>` | Usar un archivo de config alternativo |
| `--check-tools` | Muestra el inventario de tools + rutas resueltas |
| `--install` | Corre el instalador de la distro detectada |
| `--init-config` | Crea un archivo de config de ejemplo |
| `--list-modules` | Lista los nombres de las fases |
| `-y, --yes` | Asume "sí" en las confirmaciones (no interactivo) |
| `--debug` | Muestra el stderr real de cada tool en vez de descartarlo |
| `--no-color` | Desactiva el color |
| `-h, --help` | Ayuda |
| `--version` | Versión |

### Reportes

`--report` genera dos archivos dentro de la carpeta del dominio: un
`report.html` autocontenido (sin CDN ni requests externas — se puede abrir
offline o compartir como artifact) y un `report.md`.

El HTML tiene toggle de tema oscuro/claro, tablas filtrables y enlaza cada
archivo de salida crudo. Además tiene un botón "PDF" en la barra superior 
que exporta vía la impresión del navegador; el PDF solo incluye los
resultados importantes.

`report.md` contiene **todos** los resultados sin truncar — pensado para
pegarlo en un LLM y que lo analice.

El color de acento de marca (logo, barras de sección) es configurable con
`--report-accent` (por defecto es rojo).

```bash
# Corre el recon y arma el reporte al final
./L1ghtRecon.sh example.com --report 

# Regenera el reporte desde una corrida existente — sin re-escanear
./L1ghtRecon.sh example.com --only report
```

![Reporte HTML autocontenido de L1ghtRecon con el panel de superficie de ataque y los servicios HTTP vivos](assets/report.png)

## Perfiles

Un perfil es un preset con nombre definido en el archivo de config como una
función bash `profile_<nombre>()` que fija valores por defecto (MODE, SPEED,
WANT_REPORT, y más).

Se invoca con `--profile <nombre>` o el atajo `--<nombre>` (ej: `--deep`,
`--stealth`). Cualquier flag real que pases además **pisa** lo que fije el
perfil (los flags siempre ganan).

`L1_DEFAULT_PROFILE` en la config define cuál corre cuando no elegís ninguno
(incluida la invocación sin flags). El instalador crea la config con un perfil
`default` (modo normal, con reporte). Generá la plantilla comentada con
`--init-config`.

```bash
./L1ghtRecon.sh example.com --deep             # corre el perfil profile_deep
./L1ghtRecon.sh example.com --deep --passive   # perfil deep pero forzando modo passive
```

Precedencia: **flags > variables de entorno > archivo de config (incl. perfil) > autodetección/defaults.**

## Configuración
 
No hace falta configurar nada para arrancar: las rutas se autodetectan. Para
sobrescribir algo, dejá un archivo en `~/.config/l1ghtrecon/config` o exportá
variables de entorno. Generá la plantilla comentada con `--init-config`.
 
Las API keys son opcionales. Sin ellas, los pasos que las necesitan
simplemente se saltan:
 
- `GITHUB_TOKEN` — github-subdomains
- `PDCP_API_KEY` — chaos (ProjectDiscovery; se acepta `CHAOS_API_KEY` como alias)
`--check-tools` marca, al lado de cada tool, si la key que necesita está
cargada o no.

## Debugging

Por defecto el `stderr` de cada tool se descarta para dejar la salida limpia,
así que un paso que no produce nada se ve igual esté la tool sin instalar o
haya fallado (red, API key inválida/faltante, rate limit…). Corré con
`--debug` para mandar el `stderr` real de cada tool a la terminal y ver qué
pasó de verdad.

```bash
./L1ghtRecon.sh example.com --passive --debug
```

## Ejemplo de salida

```
l1ghtrecon-results/example.com/
├── subdomains_all.txt
├── subdomains_live.txt
├── httpx_results.json
├── urls_all.txt
├── params_*.txt
├── js_files.txt
├── js_endpoints.txt
├── tech_fingerprint.txt
├── nuclei_passive.txt
├── secrets_candidates.txt
└── ai_input_summary.md   <- empezá acá
```

## Licencia
 
[MIT](LICENSE) © l1ghtn1ng