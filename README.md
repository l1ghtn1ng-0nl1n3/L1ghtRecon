<!-- Español: README.es.md -->

# L1ghtRecon

A single-script Bash reconnaissance engine for bug bounty and authorized
security testing. It chains, in a fixed order, the tools I always reach for
during recon, saves everything into a self-contained per-target folder, and
finishes with a visual report plus a `.md` that's handy to feed to an LLM.

Portable out of the box: two installers (Arch and Debian/Ubuntu), no hardcoded
paths and no API key baked into the code — everything is read from your config
or the environment. Nothing to edit before it runs on your machine.

![L1ghtRecon banner and startup summary of an example run in the terminal](assets/banner.png)

---

## Why

I used to do my recon by hand, repeating the same sequence of commands on every
program, and with no way to share my methodology with anyone (in a more portable
form). L1ghtRecon is that routine, tidied up and turned into a script that runs
anywhere: every external path is autodetected or configured, every tool is
optional (if one is missing, its phase is skipped or falls back — the run never
crashes), and the crawl always respects a rate-limit so nothing breaks in the
target's production.

## How it works

The engine runs the phases in order. Each phase reads the previous one's output
from the target folder and writes its own, so everything stays within scope and
is easy to identify.

| # | Phase | What it does | Key tools |
|---|-------|--------------|-----------|
| 1 | `subdomains` | OSINT enumeration + DNS resolution, with wildcard detection | subfinder, amass, assetfinder, findomain, chaos, github-subdomains, crt.sh, dnsx |
| 2 | `http` | Probes live hosts: status, title, tech, redirects | httpx, jq |
| 3 | `crawl` | Active crawl (bounded) + historical URLs | katana, waybackurls, gau, hakrawler, uro |
| 4 | `params` | Filters URLs into interesting parameter categories | gf (regex fallback) |
| 5 | `js` | Gathers JS, extracts hidden endpoints and embedded secrets | LinkFinder, SecretFinder |
| 6 | `fingerprint` | Identifies the stack and the WAF/CDN | whatweb, webanalyze, wafw00f |
| 7 | `nuclei_passive` | Low-risk templates (exposures, misconfig, tech) | nuclei |
| 8 | `secrets` | Hunts for leaked keys/tokens in the output and the JS | trufflehog, gitleaks, regex |
| 9 | `ports` | Resolves to IPs and scans ports/services *(aggressive)* | naabu, masscan, nmap |
| 10 | `dirfuzz` | Directory/file fuzzing *(aggressive)* | ffuf, feroxbuster |
| 11 | `nuclei_targeted` | Active templates against parameterized URLs *(aggressive)* | nuclei |
| 12 | `ai_summary` | Pulls everything into `ai_input_summary.md` | — |

The phases marked *(aggressive)* only run in `--aggressive` mode.

## Install

```bash
git clone https://github.com/l1ghtn1ng-0nl1n3/L1ghtRecon.git
cd L1ghtRecon

# Arch Linux (and derivatives)
./install/install-arch.sh

# Debian / Ubuntu / Kali Linux
./install/install-debian.sh
```

Both installers bring the same tools; only the package manager and a couple of
runtime details differ. When it finishes, reopen your terminal and check what
ended up installed:

```bash
./L1ghtRecon.sh --check-tools
```

The installer isn't mandatory: if the tools are already on your `PATH`, the
engine uses them. Anything missing is reported and its phase is skipped.

## Usage

> **Don't let the long options table scare you** — it's all optional. In
> practice you only use a handful: the target `domain`, a mode (`--passive` /
> `--normal` / `--aggressive`), `--report` for the HTML report, `-o` for your
> own output folder, and `--check-tools` to see what you have installed.

```bash
# Default run (normal mode)
./L1ghtRecon.sh example.com

# Full run, faster, with your own output folder
./L1ghtRecon.sh example.com --aggressive --speed fast -o ~/recon

# Only a few phases
./L1ghtRecon.sh example.com --only subdomains,http,crawl

# Everything except the noisy active phases
./L1ghtRecon.sh example.com --skip ports,dirfuzz

# A literal target (IP or host:port) — a lab/internal host with no public
# DNS. Subdomain OSINT is skipped and the target is used as the host.
./L1ghtRecon.sh 10.0.0.5
./L1ghtRecon.sh 10.0.0.5:8080
```

Results go to `<output>/<domain>/` - for example: l1ghtrecon-results/example.com/.
To get started, open `ai_input_summary.md` in there: it's the summary meant to
be read first (or pasted into an LLM).

### Options

| Option | Description |
|--------|-------------|
| `--passive` | OSINT + light recon only (no active scanning) |
| `--normal` | Passive set + secrets scan *(default)* |
| `--aggressive` | All of the above + port scan, dir fuzz and targeted nuclei |
| `--only <a,b,c>` | Run only these phases |
| `--skip <a,b,c>` | Run everything except these phases |
| `--report` | Generate an HTML report with the results |
| `--report-accent <color>` | Report accent color (#hex or CSS name); red by default |
| `--no-report` | Don't generate the report even if a profile/config enables it |
| `--profile <name>` | Apply a named preset from the config (also as the `--<name>` shortcut) |
| `--speed <slow\|normal\|fast>` | Crawl aggressiveness / timeouts |
| `-o, --output <dir>` | Base output folder |
| `--wordlist <file>` | Wordlist for the dir fuzz |
| `--nuclei-templates <dir>` | Nuclei templates folder |
| `--config <file>` | Use an alternate config file |
| `--check-tools` | Show the tool inventory + resolved paths |
| `--install` | Run the installer for the detected distro |
| `--init-config` | Create an example config file |
| `--list-modules` | List the phase names |
| `-y, --yes` | Assume "yes" on confirmations (non-interactive) |
| `--debug` | Show each tool's real stderr instead of discarding it |
| `--no-color` | Disable color |
| `-h, --help` | Help |
| `--version` | Version |

### Reports

`--report` generates two files inside the domain folder: a self-contained
`report.html` (no CDN, no external requests — you can open it offline or share
it as an artifact) and a `report.md`.

The HTML has a dark/light theme toggle, filterable tables, and links to every
raw output file. It also has a "PDF" button in the top bar that exports via the
browser's print dialog; the PDF only includes the important results.

`report.md` contains **all** the results untruncated — meant to be pasted into
an LLM for analysis.

The brand accent color (logo, section bars) is configurable with
`--report-accent` (red by default).

```bash
# Run the recon and build the report at the end
./L1ghtRecon.sh example.com --report

# Regenerate the report from an existing run — without re-scanning
./L1ghtRecon.sh example.com --only report
```

![L1ghtRecon self-contained HTML report showing the attack-surface panel and live HTTP services](assets/report.png)

## Profiles

A profile is a named preset defined in the config file as a bash function
`profile_<name>()` that sets defaults (MODE, SPEED, WANT_REPORT, and more).

It's invoked with `--profile <name>` or the `--<name>` shortcut (e.g. `--deep`,
`--stealth`). Any real flag you also pass **overrides** whatever the profile
sets (flags always win).

`L1_DEFAULT_PROFILE` in the config defines which one runs when you don't pick
any (including the flagless invocation). The installer creates the config with a
`default` profile (normal mode, with report). Generate the commented template
with `--init-config`.

```bash
./L1ghtRecon.sh example.com --deep             # runs the profile_deep profile
./L1ghtRecon.sh example.com --deep --passive   # deep profile but forcing passive mode
```

Precedence: **flags > environment variables > config file (incl. profile) > autodetection/defaults.**

## Configuration

You don't need to configure anything to get started: paths are autodetected. To
override something, drop a file at `~/.config/l1ghtrecon/config` or export
environment variables. Generate the commented template with `--init-config`.

API keys are optional. Without them, the steps that need them are simply
skipped:

- `GITHUB_TOKEN` — github-subdomains
- `PDCP_API_KEY` — chaos (ProjectDiscovery; `CHAOS_API_KEY` is accepted as an alias)
`--check-tools` marks, next to each tool, whether the key it needs is loaded or
not.

## Debugging

By default each tool's `stderr` is discarded to keep the output clean, so a step
that produces nothing looks the same whether the tool isn't installed or it
failed (network, invalid/missing API key, rate limit…). Run with `--debug` to
send each tool's real `stderr` to the terminal and see what actually happened.

```bash
./L1ghtRecon.sh example.com --passive --debug
```

## Example output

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
└── ai_input_summary.md   <- start here
```

## License

[MIT](LICENSE) © l1ghtn1ng
