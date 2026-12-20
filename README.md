# InfoHunter

<img src="assets/infohunter-icon.svg" width="72" alt="InfoHunter icon">

[![Tests](https://github.com/feedphantom/InfoHunter/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/InfoHunter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

InfoHunter is a Python OSINT toolkit for analyzing public information about usernames, email addresses, and domains. It provides a command-line interface and a local Streamlit dashboard, and can create PDF reports.

Use it only for investigations you are authorized to perform. Findings from third-party sources may be incomplete or incorrect and should be independently verified.

![InfoHunter local OSINT dashboard](assets/infohunter-overview.png)

![InfoHunter second view](assets/infohunter-second-view.png)

## Part of the Hunter suite

InfoHunter is one of seven local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite
- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [DetectionHunter](https://github.com/feedphantom/DetectionHunter) — Windows/Sysmon log review and indicator matching
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence
- [ReverseHunter](https://github.com/feedphantom/ReverseHunter) — static triage of PE/ELF/Mach-O files and sandbox-report ingest; samples are never executed

See the [end-to-end demo](https://github.com/feedphantom/HunterSuite/tree/main/examples/demo) for a synthetic case that walks through all seven tools. Releases: [InfoHunter releases](https://github.com/feedphantom/InfoHunter/releases) · [HunterSuite releases](https://github.com/feedphantom/HunterSuite/releases).

On macOS/Linux, start it with `bash run.sh` (equivalent of `run.ps1` on Windows; `bash run.sh --install-only` only prepares `.venv`). It serves on `http://127.0.0.1:8504`. For a reproducible install of the pinned stack, `requirements-lock.txt` freezes the full dependency set (see the header of that file for the Python versions it covers); `requirements.txt` remains the direct-dependency list.

## Features

- Search usernames with Sherlock and Maigret.
- Check email addresses against breach and account-discovery services.
- Collect public domain information such as DNS, WHOIS, subdomains, and provider data.
- Run analyses from the CLI or local web dashboard.
- Generate and download PDF reports (domain/email/username) on one shared template: cover, contents, executive summary, consistent tables, header/footer with pagination and date, sources consulted with consultation time, limitations, and a visible unverified mark. All three are available in Spanish and English.
- Search recent news coverage for a term or APT name using the GDELT DOC API.
- Search recent public ransomware victim claims via Ransomwhere.org; matches are checked locally against its recent records.
- Query public IPv4/IPv6 reputation with AbuseIPDB, routing context with RIPEstat and BGPView, and observed ports/CPEs/vulnerabilities with Shodan InternetDB from the IP reputation dashboard section.
- Check a URL, domain or hash against abuse.ch URLhaus and ThreatFox, and match a URL locally against the OpenPhish community feed, from the same dashboard section.
- Pivot on infrastructure without a key: expansive crt.sh by domain or certificate organization (subdomains and sibling names), Wayback CDX and Common Crawl URL history, ASN/prefix expansion with announced ranges and BGP neighbours (BGPView + RIPEstat), and a direct favicon-hash/TLS-certificate probe of the exact host you enter.
- Optionally query VirusTotal and urlscan.io with their free keys (existing reports/past scans only — nothing is ever submitted) and CIRCL Passive DNS with CIRCL-approved credentials; without a key these sources are never queried.
- Export the same results as an unpublished MISP event (organisation-only distribution, undefined threat level, no IDS-flagged attributes) next to the STIX 2.1 export.
- See local cross-enrichment warnings when a domain, email, username or IP already appears in prior Hunter suite cases or findings.
- Export completed analyses, public-exposure results and IP reputation lookups as a STIX 2.1 bundle for CTI tools, with every finding labeled unverified (see [STIX 2.1 export](#stix-21-export)), and preview third-party STIX 2.1/MISP files as unverified bundles for case handoff (see [STIX 2.1 and MISP import](#stix-21-and-misp-import)).
- Keep a bounded local snapshot after each domain analysis and see what changed since the previous one: new or vanished subdomains, changed DNS records, and new, expired or vanished crt.sh certificates.

Some providers require API keys. Sources without configured keys report their own status while other sources can continue.

## IP reputation / Reputación IP

Open **Configuración / Settings** and save your **AbuseIPDB** key, then open **🛡️ Reputación IP / IP reputation**. Enter one public IPv4/IPv6 address, choose the provider and click **Consultar indicador elegido / Query selected indicator**. RIPEstat, BGPView and Shodan InternetDB do not need a key; AbuseIPDB uses `ABUSEIPDB_API_KEY` from InfoHunter's local `.env` or environment. Existing keys are never displayed. Other suite applications keep their own configuration.

[Shodan InternetDB](https://internetdb.shodan.io/) returns ports, CPEs, hostnames, tags and associated vulnerabilities from past scans without a key: a snapshot, not proof of current exposure or of who operates the host, and no data does not prove a host exposes nothing. [BGPView](https://bgpview.docs.apiary.io/) adds announced prefix/ASN and RIR allocation context without a key, next to RIPEstat; routing context is not ownership or reputation.

The same section checks one URL, domain or hash against [abuse.ch URLhaus](https://urlhaus-api.abuse.ch/) (malware-distribution listings, with dates, threat and payload family when known) and [ThreatFox](https://threatfox.abuse.ch/api/) (community IOCs with malware family and confidence level; the API only exposes IOCs from the last 6 months). Since 2025-06-30 abuse.ch requires a free Auth-Key from [auth.abuse.ch](https://auth.abuse.ch/) for both: save it as `ABUSECH_AUTH_KEY` in Settings or enter a temporary one; without it InfoHunter says so and does not query. A listing is a community report to review, absence does not establish safety, and the indicator URL is only sent as text to abuse.ch, never visited.

[OpenPhish](https://openphish.com/) needs no key: InfoHunter downloads the public community feed and matches the URL locally, so the queried URL is never sent to OpenPhish. The free feed is a small, delayed subset (a few hundred URLs) for personal/research use, so no match proves nothing; check OpenPhish's terms before any commercial use.

[AbuseIPDB CHECK](https://docs.abuseipdb.com/#check-endpoint) provides a community abuse score (0–100), report counts, last report and available country/network metadata. Choose 1–365 days of reports (30 by default). A zero score or no reports does not establish safety, and an IP's country does not attribute an attacker. Only a deliberate query sends the chosen IP; it does not resolve domains or submit abuse reports. A quota error is shown without automatic retries. No new dependencies are needed.

### Infrastructure pivots (no key) and keyed sources (opt-in)

The same section offers infrastructure pivots that need no key. Each runs only when you select it and click **Consultar indicador elegido / Query selected indicator**, sends only the selected indicator to the chosen service, and returns bounded, deduplicated evidence that joins the usual bundle/CaseHunter/STIX/MISP flow:

- **crt.sh domain expansion** queries Certificate Transparency for `%.domain` and the exact domain (deduplicated, 2 MiB response cap): subdomains, sibling names that share a certificate but sit outside the domain, and up to 100 certificates. **crt.sh organization expansion** (its own input below the indicator section) searches certificates by subject organization (`O=`, OV/EV certificates) and lists up to 200 hostnames. CT names are historical records: they do not prove current deployment, ownership or control, DV-only organizations will not appear in organization search, and absence proves nothing.
- **Wayback CDX** returns one collapsed row per archived URL under the domain (subdomains included), capped at 200 rows from the archive and 100 shown, with first-capture timestamps. The domain analysis keeps its existing bounded Wayback source. Archived URLs are history, not current exposure, and the archive is incomplete.
- **Common Crawl** reads the latest crawl index from `index.commoncrawl.org` (the returned index endpoint is pinned to that host before it is followed) and returns up to 200 indexed URLs under the domain, deduplicated to the latest capture per URL. One crawl only: absence proves nothing.
- **ASN expansion** starts from the BGPView prefix/ASN for a public IP and expands up to three origin ASNs with BGPView announced prefixes and peers plus RIPEstat announced prefixes and ASN neighbours, each list bounded (100 prefixes, 50 neighbours/peers) and degrading to partial results with the errors recorded if one endpoint fails or is too large. Routing context only: not ownership, reputation or attribution.
- **Favicon hash + TLS certificate (direct)** is the one explicit exception to "indicator URLs are never visited": it connects directly over HTTPS to the exact host you entered (a URL contributes only its host and port; the path is never requested), validates that DNS answers are public before connecting, refuses private/reserved/multicast addresses and `.onion`, sends one `GET /favicon.ico` (256 KiB cap), reports redirects without following them, and computes the Shodan-style favicon hash locally (MurmurHash3 of the RFC 2045 base64 encoding, pure Python, no new dependency; `http.favicon.hash:<value>`) plus MD5/SHA-256 of the icon and the TLS certificate SHA-256/SHA-1 fingerprint, subject/issuer, SANs and validity. That host will see your IP, so do not use it for hosts you do not want to touch directly; sites that redirect the apex to `www` will report the redirect — enter the `www` host explicitly if you want its icon. A shared favicon or certificate hash is a pivot lead, not proof of common ownership. **JARM is not included**: a faithful JARM fingerprint needs several crafted TLS ClientHellos with non-standard cipher/extension sets, which Python's standard library cannot emit safely or portably; the certificate fingerprint is offered instead.

Keyed sources are opt-in and are **never queried without their key** (the button stays disabled and the adapter refuses before any request). Save keys in **Configuración / Settings** or enter a temporary one; each key is sent only to its own provider, is redacted from evidence and errors, and a local in-process rate limit guards the free quotas (other processes using the same key are not coordinated):

- **VirusTotal** (`VT_API_KEY`, already used by the domain analysis) reads the existing report for a domain, IP, URL or file hash. Nothing is ever submitted for scanning or rescanning. The free public API allows about 4 requests/minute and 500/day, so InfoHunter enforces 15 seconds between VirusTotal lookups in this process; check VirusTotal's terms for your use (the public API is non-commercial). Engine counts are third-party opinions to review, not a verdict.
- **urlscan.io** (`URLSCAN_API_KEY`) searches past scans by domain, IP or exact URL (`page.domain:`/`page.ip:`/`page.url:`, 20 results shown). No new scan is ever submitted, so the indicator is not visited and nothing is published. Free accounts may only search recent history; absence proves nothing.
- **CIRCL Passive DNS** (`CIRCL_PDNS_USERNAME` + `CIRCL_PDNS_PASSWORD`) returns up to 100 historical passive-DNS records for a domain or IP, with CIRCL's active resolver disabled. Honest limit: this is **not a self-service free key** — CIRCL restricts Passive DNS to trusted partners approved after contacting them with affiliation and intended use. Without approved credentials the source simply stays off. Old resolutions do not prove current hosting or attribution.

Results can be downloaded as `hunter.bundle/v1`, indexed in HunterSuite and sent to a CaseHunter case with provenance and query time. API keys do not enter these results. The dedicated IP section is separate from the domain/email/username CLI analyses and their PDF reports.

## Requirements and setup

InfoHunter requires Python 3.11 or later. Dependencies are direct-only (no transitive freeze): `requirements.txt` is the slim core, and the heavyweight optional tools live in extras — `[osint-tools]` (`requirements-osint-tools.txt`: Sublist3r, pyhunter, shodan, intelx, Sherlock, Maigret and, on Python 3.14, theHarvester from a pinned upstream revision) and `[pdf]` (`requirements-pdf.txt`: ReportLab). See `pyproject.toml`. Install the core from the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

Create a local `.env` file from the example and add only the API keys for services you plan to use:

```bash
cp .env.example .env
```

On Windows, use `Copy-Item .env.example .env`. Keep `.env` private and never commit it.

For the full feature set also install the optional extras:

```bash
python -m pip install -r requirements-osint-tools.txt -r requirements-pdf.txt
```

Without them InfoHunter still runs: the affected sources report "not installed" with the exact install command instead of failing, and PDF generation asks for the `[pdf]` extra. A HunterSuite install installs core + both optional files automatically, so a suite install keeps every feature. With Python 3.14, the `[osint-tools]` extra also fetches theHarvester from a pinned GitHub revision; Git must be installed and available on `PATH`. Python 3.11–3.13 skip that dependency. Activate InfoHunter's virtual environment before running the app; its `Scripts` (Windows) or `bin` (macOS/Linux) directory then provides the commands these analyzers use. You can verify them with `sherlock --version`, `maigret --version`, and, on Python 3.14, `theHarvester -h`.

**Holehe was removed.** It checks whether an email is registered on a service by probing that service's password-recovery flow, which is not passive: it can trigger recovery emails to the target. That crosses InfoHunter's passive-OSINT line, so the dependency, the source and its dashboard entry are gone (a stub remains so old callers get an explicit error; legacy results still render). Passive alternatives already in the tool: Gravatar/OpenPGP/GitHub/GitLab/Keybase profile checks, disposable-domain and MX/SPF/DMARC checks, and opt-in WhatsMyName username profiles.

InfoHunter resolves the optional tools in its running Python environment first (`Scripts` on Windows or `bin` on Linux/macOS), then falls back to `PATH`. The analyzers use the resolved executable's absolute path, so launching InfoHunter with its virtual environment's Python works even when the parent terminal has another environment active. The Settings availability table uses the same resolution; an importable theHarvester also counts as available because its runner supports the Python package directly. The check does not execute the tools or contact their sources.

InfoHunter uses the operating system's certificate store for verified HTTPS requests. This lets it trust certificates managed by your organization when they are installed in the OS trust store; TLS verification remains enabled.

The current theHarvester release requires Python 3.14. On Python 3.14 it is installed from a pinned upstream revision by the `[osint-tools]` extra (`requirements-osint-tools.txt`); the official documentation also describes Kali and standalone source installation options.

Some theHarvester sources need provider credentials in its own `api-keys.yaml`. In **Configuración / Settings**, the **theHarvester · api-keys.yaml** editor can load, edit, create and select this file. InfoHunter's own provider keys remain separate from theHarvester's YAML.

1. Opening **Configuración / Settings** automatically loads the detected file or the saved custom path. The default user path is `%USERPROFILE%\.theHarvester\api-keys.yaml` on Windows or `~/.theHarvester/api-keys.yaml` on Linux; Linux also checks `/etc/theHarvester/` and `/usr/local/etc/theHarvester/`. It selects a provider with stored values when available. To edit another file, paste its complete path and click **Cargar archivo / Load file**. Paths may contain spaces and Unicode, use `~` or environment variables, and point to a different directory or filename. Use the native filesystem path on the computer running Streamlit. Relative paths start from the InfoHunter project directory. Automatic loading never changes the YAML or `.env`; if no file exists, it offers the creation controls. Loading occurs once when entering Settings, preserving unsaved inputs and conflict detection during ordinary reruns.
2. Select a provider. Saved credential values are never prefilled or sent to the browser. Type a replacement; a blank input keeps the saved value. **Eliminar valor / Clear value** clears only the selected field. Providers with multiple credentials, such as Tomba's `key` and `secret`, have separate inputs. Additional providers/fields can be added from the editor. Numeric configuration metadata such as `max_credits` is preserved.
3. Click **Guardar cambios y usar archivo / Save changes and use file**. This saves the selected provider's changes and persists the resolved path as `THEHARVESTER_API_KEYS_PATH` in InfoHunter's local `.env`, taking effect in subsequent analyses without a restart. **Usar esta ruta / Use this path** selects a loaded file without changing its YAML. **Usar detección automática / Use automatic discovery** removes the override without deleting the YAML.
4. If the file does not exist, the editor offers **Crear archivo y usarlo / Create and use file**. It creates the parent directories and starts from an empty template, using the installed upstream template when available. It never seeds a new file with existing provider credentials. The process needs write permission in the selected directory; protected system directories do not receive elevated permissions automatically.

The YAML loader rejects duplicate keys, unsafe constructors, recursive/excessively nested documents and files over 1 MiB. The editor preserves other providers, lists and unrelated metadata, but PyYAML normalizes formatting and removes comments. Saving uses a same-directory temporary file, an advisory lock, content fingerprint checks and atomic replacement; a file changed since loading must be reloaded. New files are created without overwriting a concurrently created file. POSIX files receive mode `0600`; new directories receive `0700`. Windows access follows the directory's ACLs.

For each analysis, InfoHunter gives theHarvester a validated copy of the selected YAML under a private temporary home directory. Only the child process receives that temporary `HOME` and `USERPROFILE`; the parent environment and global theHarvester configuration are not changed. This works with the importable package and an external executable on PATH. The copy is removed when the subprocess finishes or times out. If a custom file is missing or invalid, the source reports an error instead of silently using different credentials. No credential values are placed in command arguments, provider-status tables, reports or suite bundles by the editor.

Without an override, InfoHunter checks the usual user/system locations and installation-related candidates. The chosen existing file is used by the runner too. If no file exists, normal upstream discovery can create its default template in `~/.theHarvester/`. File paths can also be set before starting the CLI or dashboard:

```powershell
$env:THEHARVESTER_API_KEYS_PATH = 'D:\OSINT config\api-key.yaml'
```

```bash
export THEHARVESTER_API_KEYS_PATH='/home/user/config/theharvester/api-keys.yaml'
```

Keep populated credential files outside shared repositories. Common `api-key(s).yaml/.yml` names and editor temporary/lock files are ignored by this project; a custom filename in another repository is governed by that repository's ignore rules. The suite's exports and backup system do not collect this external credential file. See the official [API-key configuration guide](https://github.com/laramies/theHarvester/blob/master/docs/wiki/Configuration-and-API-Keys.md) for provider fields.

See the official projects for [Sherlock](https://github.com/sherlock-project/sherlock) and [Maigret](https://github.com/soxoj/maigret) for platform-specific options and troubleshooting.

### Adding dependencies to InfoHunter

Keep core packages (imported unconditionally) in `requirements.txt` and in `pyproject.toml` `[project] dependencies`; put heavyweight or single-source packages in an optional extra (`[osint-tools]`, `[pdf]`, …) mirrored in `requirements-<extra>.txt`, import them lazily, and make the source report "not installed" with the install command when absent. Only direct dependencies are pinned — never paste a full `pip freeze` into these files. When adding one, check that its supported Python versions match the version above.

Tools that InfoHunter runs as separate commands belong in the `[osint-tools]` extra when their dependencies are compatible. Check supported Python versions, use environment markers when a tool only supports some of them, and test the command integration. Handle missing executables and timeouts, and add or update tests for command arguments and output parsing. Tools that trigger account-recovery or registration flows (the reason Holehe was removed) do not belong in InfoHunter.

## Project structure

- `main.py` shares one validation/execution/report flow for interactive and argument-driven CLI use. `app.py` starts Streamlit; `dashboard.py` renders its analysis, configuration, report, and recent-news views.
- `osint/config.py` is the single provider-key lookup and status surface; `osint/news.py` contains the GDELT and public-advisory adapters, and `osint/ransomwhere.py` contains the Ransomwhere.org metadata lookup.
- `osint/results.py` defines the normalized `SourceResult` contract; `osint/concurrency.py` applies it to source execution.
- Domain, email, and username analyzers support structured results for the dashboard and keep legacy payloads for existing CLI/report callers.
- `osint/stix_export.py` builds the STIX 2.1 bundle and `osint/misp_export.py` the MISP event, both from a redacted hunter bundle.
- `hunter_osint.py` holds the explicit indicator providers (keyless pivots, abuse.ch, VirusTotal, urlscan.io, CIRCL Passive DNS) behind one click-to-query UI; nothing queries at import or startup.
- `osint/domain_snapshots.py` normalizes domain results into bounded local snapshots and diffs successive analyses (subdomains, DNS, certificates) without any network access.
- `hunter_common.py` and `hunter_bridge.py` are thin local compatibility shims re-exporting from the shared `hunter-shared` package (v0.3.0, pinned by full commit SHA `4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` in `requirements.txt`, `requirements-lock.txt` and `pyproject.toml`); new code imports `hunter_shared` directly.
- `osint/report_template.py` is the shared PDF template (still copied per suite repo) and `osint/tlp.py` the TLP classification; `osint/pdf_common.py` keeps low-level helpers. The username, email, and domain renderers live in separate modules; `osint/report_generator.py` remains the compatibility import surface.
- `tests/` contains offline unit tests. External providers and CLIs are mocked so the suite does not make network requests.

## CLI usage

Run the interactive menu:

```bash
python main.py
```

Or start an analysis directly:

```bash
python main.py --username johndoe
python main.py --email user@example.com
python main.py --domain example.com
```

Use one analysis option per command. Each provider reports missing API keys or unavailable optional tools individually.

## Local web dashboard

Start the dashboard from the repository root:

```bash
streamlit run app.py
```

The dashboard follows the APTHunter layout with a persistent sidebar for **Análisis**, **Configuración**, **Informes**, **Noticias**, and **Exposición pública**, plus summary cards. The interface and all PDF reports (domain, email and username) can be switched between Spanish and English. Exports offer a TLP classification selector (TLP:CLEAR/GREEN/AMBER/RED, default TLP:AMBER): banner/watermark and metadata in the PDF, metadata in the hunter bundle, and a STIX marking definition on every object (TLP:CLEAR maps to the STIX 2.1 `white` value). TLP is a sharing instruction, not encryption. InfoHunter has no HTML report export. It lets you choose which sources to run, shows per-source progress and results, manages local PDF reports, and searches recent news coverage on demand. In **Configuración**, provider API keys can be added, replaced, or removed; the form masks values and stores them in the Git-ignored local `.env` file. Treat that file as a secret and do not share it. **Noticias** sends its search term to GDELT and displays article metadata and links; it does not fetch article bodies or verify incidents and attributions. **Exposición pública** searches no-key public feeds from CERT-EU (advisories, guidance, and threat intelligence), CISA, CERT-FR (alerts, advisories, threat intelligence, indicators, and news), CERT.at (warnings and roundups), CERT Polska, and the UK NCSC. It also reads the public INCIBE-CERT alert listing, queries GDELT for related news, and compares the search term locally against Ransomwhere.org's recent public ransomware victim claims. Ransomwhere results are cached for two minutes and attributed to Ransomwhere.org/Ransomware.live; a listed claim is not a verified breach. The app does not connect to `.onion` sites or download leaked files. GDELT results are cached for five minutes and requests are rate limited. The app has no authentication and is intended for localhost use; do not expose it to the Internet or shared networks.

The repository's `.streamlit/config.toml` binds InfoHunter to `127.0.0.1:8504`, so the command above needs no port flag. The suite uses separate local ports:

| Application | Default local URL |
| --- | --- |
| APTHunter | http://127.0.0.1:8501 |
| InfoHunter | http://127.0.0.1:8504 |
| WatchHunter | http://127.0.0.1:8510 |
| DetectionHunter | http://127.0.0.1:8511 |
| CaseHunter | http://127.0.0.1:8512 |

Start each application separately from its own repository and environment. The sidebar's **Aplicaciones de la suite / Suite applications** section links to the other four applications; it does not start them. To override their destinations, set `APTHUNTER_URL`, `WATCHHUNTER_URL`, `DETECTIONHUNTER_URL`, or `CASEHUNTER_URL` in the environment or local `.env` before starting InfoHunter. Only HTTP(S) URLs without embedded credentials are shown.

APTHunter's **Noticias** button opens InfoHunter with the selected group's name and aliases prefilled. You still start the search yourself in InfoHunter.

Analysis results remain in the current Streamlit session. PDF reports are stored in the project’s `reports/` directory. Domain report filenames include the domain and generation date; email and username report filenames use random identifiers to avoid exposing personal identifiers in filesystem listings.

## Public sources and HunterSuite case exchange

These additional basic sources require neither keys nor external command-line tools:

| Source selector | Behavior | Primary documentation |
| --- | --- | --- |
| `google_doh` (domain) | A single Google Public DNS A query over HTTPS. Includes returned names, addresses, TTL, DNS response code and DNSSEC validation flag; NXDOMAIN is an empty result and truncated replies are partial. This does not enumerate every DNS record or confirm ownership or exposed services. | [Google DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json) |
| `github_profile` (username) | Exact public GitHub handle lookup, retaining account ID, handle, type, public repository/follower counts and dates. Email and arbitrary profile fields are omitted. A handle match does not establish identity across accounts. | [GitHub REST users](https://docs.github.com/en/rest/users/users#get-a-user) |
| `gitlab_profile` / `keybase_profile` (username) | Exact public GitLab handle and Keybase account with its self-published proofs, allowlisted fields only. A handle match does not establish identity. | [GitLab users API](https://docs.gitlab.com/api/users/) · [Keybase API](https://keybase.io/docs/api/1.0) |
| `whatsmyname_profiles` (username, opt-in) | Bounded slice (150 sites, 8 workers, 6 s timeouts) of the public WhatsMyName dataset, cached locally for a week. The username is sent as a profile-page GET to each checked site; nothing is registered and no recovery is triggered. Detection rules can false-positive on login walls and false-negative on bot checks, so matches are leads to review. Not selected by default. | [WhatsMyName](https://whatsmyname.app/) |
| `gravatar_profile` (email) | Gravatar profile by MD5 hash; the email itself is never sent in clear, though the hash is dictionary-reversible. | [Gravatar profiles](https://docs.gravatar.com/api/profiles/) |
| `openpgp_key` (email) | Whether keys.openpgp.org publishes a public key for the email; only presence and size are retained, not key material. | [keys.openpgp.org API](https://keys.openpgp.org/about/api) |
| `github_email` (email) | Public GitHub user search by email, unauthenticated and heavily rate-limited; only accounts that publish that email can match, and no match proves nothing. | [GitHub search users](https://docs.github.com/en/rest/search/search#search-users) |
| `disposable_domain` (email) | The domain is matched locally against the cached public disposable-domains blocklist; the email is never sent anywhere. | [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) |
| `email_dns` (email) | MX/SPF/DMARC of the email domain via Google Public DNS; only the domain is sent. Describes mail setup, not the mailbox owner. | [Google DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json) |

Select these in **Análisis** and run the analysis explicitly; the tab states what each source sends before you run it. Their documentation is linked in **Configuración**. They use verified HTTPS, bounded responses and timeouts, and refuse redirects. Queried emails and usernames are not stored by the sources; they appear only in results you choose to export. Holehe-style registration/recovery probing is deliberately not part of the keyless set. Failures and provider rate limits remain isolated source results. They never fetch at import or dashboard startup. HTTP 200 was verified on 2026-12-02 for `example.com` (Google, 328 bytes) and `octocat` (GitHub, 1,216 bytes); public quotas and availability may change.

Completed analyses and matching **Exposición pública** references now offer **Añadir al expediente / Add to case** and a `hunter.bundle/v1` download. The bundle preserves source, observation date, stable IDs and structured evidence. Breach providers export only matching state and numeric counts; credential fields, provider secrets and raw breach previews are excluded. Fallback recent advisories are not exported as search matches. News remains coverage metadata and ransomware entries remain unverified claims. The existing PDF templates retain their previous fields; use the bundle for these new-source results.

Results are indexed in the local HunterSuite exchange, defaulting to the sibling `HunterSuite/data` directory (`HUNTER_SUITE_DIR` overrides it). Choose an existing open CaseHunter case and send explicitly; queued delivery survives app restarts and is imported when CaseHunter is running. The **HunterSuite** sidebar link opens `http://127.0.0.1:8500`, configurable with `HUNTERSUITE_URL`. These links do not launch the other apps. Automated tests isolate exchange data in temporary directories.

When you analyze a domain, email or username, or enter an IP in the IP reputation section, InfoHunter also checks that shared index for prior mentions of the same entity and warns in the dashboard, naming the producing tool, the case (when recorded) and the finding. Matching is exact after normalization (case, defanged forms such as `example[.]com` or `user[at]example.com`, `@handle` markers, trailing dots and IP canonicalization), so lookalikes such as `evil-example.com` do not match `example.com`. The check is read-only and local: it never creates the exchange database, makes no network requests, and silently reports no prior mentions if the index is absent or unreadable. A prior match does not establish identity or attribution; verify the original context in the producing tool.

## STIX 2.1 export

Wherever the dashboard offers a `hunter.bundle/v1` download — a completed
domain/email/username analysis, **Exposición pública** results, and the IP
reputation section — it also offers **Descargar STIX 2.1 / Download STIX
2.1**. The STIX bundle is built locally from the same redacted hunter bundle,
with no new dependency and no network access: an `InfoHunter` system
`identity` creates a `report` (published at export time) referencing one
`note` per finding (title, summary, source, provenance, dates, and bounded
redacted evidence), an `observed-data` object when the finding mentions
mappable observables, the observables themselves (`domain-name`,
`ipv4-addr`, `ipv6-addr`, `url`, `email-addr`, `user-account`, `file` by
hash), and an `indicator` with a STIX pattern for each observable target.

Limits, deliberately:

- **Everything is unverified.** InfoHunter makes no analyst assessment, so
  findings carry the `unverified` and `confidence-unassessed` labels and no
  STIX `confidence` value; the report is labeled
  `contains-unverified-findings`. News stays coverage metadata and
  ransomware entries stay unverified public claims (kind label preserved).
- **No invented attribution or maliciousness.** Indicators use
  `indicator_types: ["unknown"]`: a public source returning data about a
  domain, email, username or IP does not establish that it is malicious or
  compromised, and a matching handle does not establish identity. No
  `attributed-to` or `indicates` relationship is generated.
- **Same redaction as the hunter bundle, plus a second pass.** Breach
  sources contribute only state and counts; provider secrets, credential
  fields and raw breach previews never enter the export. Evidence embedded
  in finding notes is additionally scrubbed of sensitive keys,
  credential-looking values and local-path-looking text, and bounded in
  size. Fallback recent advisories are not exported as search matches.
- **Deterministic IDs.** SCO ids follow the STIX 2.1 UUIDv5
  contributing-properties algorithm; other ids are UUIDv5 values derived
  from the stable finding ids and patterns, so re-exporting the same
  results yields the same object ids (some validators warn that SDO ids are
  not UUIDv4 — that is the trade-off for stable ids). External references
  carry no `hashes`, because InfoHunter does not fetch the referenced
  content for the export.
- **TLP marking.** The analyst-selected TLP level (default
  TLP:AMBER, inherited from bundle metadata when present) is applied
  as a marking definition to every object.

## STIX 2.1 and MISP import

**📥 Importar CTI / Import CTI** reads a third-party STIX 2.1 bundle or
MISP event export locally (maximum 10 MiB, 5,000 objects/attributes) and
previews it as a `hunter.bundle/v1` bundle: entities and findings tables,
redaction/skip counts and warnings, then the usual case handoff to
CaseHunter or a bundle download. InfoHunter stores nothing from the file
beyond the shared search index entry the handoff creates.

Trust is not imported: **everything is unverified with unassessed
confidence**, whatever the file claims — STIX `confidence`/labels and MISP
`to_ids`/distribution/published state are kept only as source-declared
provenance, and actor/malware names stay source labels, never attribution.
Local paths and credential-looking values are redacted, URLs with embedded
credentials are dropped and never downloaded, unknown/custom properties
are not copied, revoked/deleted records are skipped, and MISP attachment
payloads are never imported. Review provenance before sending anything to
a case or acting on an indicator.

## MISP export

Wherever the dashboard offers the STIX 2.1 download it also offers **Descargar MISP / Download MISP**: a MISP event JSON built locally from the same redacted hunter bundle, with no network access and no contact with any MISP instance. Entities become attributes (`domain`, `ip-dst`, `url`, `email-src`, `md5`/`sha1`/`sha256`, all in their usual MISP categories; usernames and organizations stay plain `text` context), and each finding becomes an `External analysis` `text` attribute (title, summary, provenance and bounded redacted evidence) plus a `link` attribute for its source reference when one exists.

Limits, deliberately:

- **Unpublished and organisation-only.** The event is created with `published: false`, `distribution: "0"` (your organisation only), `threat_level_id: "4"` (undefined) and `analysis: "0"` (initial), tagged `infohunter:unverified`. Review it in MISP and set distribution/tags deliberately before sharing; InfoHunter applies no TLP marking.
- **No invented attribution or maliciousness.** No attribute is marked `to_ids`, and no threat-actor, campaign or galaxy data is generated: a public source returning data about an entity does not establish that it is malicious or attributable to any actor.
- **Same redaction as the hunter bundle, plus a second pass**, exactly as in the STIX export: provider secrets, credential fields, breach previews and local paths never enter the event, and evidence is bounded.
- **Deterministic UUIDs.** Event and attribute uuids are UUIDv5 values derived from the stable finding ids and attribute values, so re-exporting the same results yields the same uuids — re-importing into the same MISP instance may collide with the earlier import instead of duplicating it. It is a one-way export: InfoHunter does not import MISP events.

## Domain snapshots and diff

After a domain analysis in the dashboard or CLI, InfoHunter saves a local snapshot of what the selected sources reported — subdomains (crt.sh, Sublist3r, theHarvester), DNS records (resolver and Google DoH A answers) and certificate-transparency certificates from the new `certificates_crtsh` source, which shares one crt.sh response with the subdomain source. On the next analysis of the same domain, the dashboard shows **Cambios desde el último análisis / Changes since the last analysis**: subdomains that appeared or vanished, DNS records added or removed per type, and certificates that are new, expired since the previous snapshot, or no longer listed. The CLI prints a one-line summary of the same diff.

Snapshots live in `data/domain-snapshots/` (Git-ignored; `INFOHUNTER_SNAPSHOT_DIR` overrides the location, `INFOHUNTER_DOMAIN_SNAPSHOTS=0` disables them). Storage is bounded: at most 20 snapshots per domain and 100 domains, with the oldest pruned, and each history file is named by the SHA-256 of the domain so a directory listing does not reveal targets. No snapshot is stored when an analysis produced no comparable section, and a section that a source failed to produce (or that was not selected) is reported as not comparable instead of showing every entry as removed. When the selected sources differ between analyses, the dashboard warns that part of the change may reflect the selection.

A diff is evidence of what the selected sources returned at two moments, not proof of what changed on the domain: certificate-transparency logs are append-only and may lag, subdomain enumeration is incomplete, and DNS answers can vary by resolver. Verify the original context before acting on a change; a new subdomain or certificate does not by itself establish ownership, compromise or attribution.

## Query history and comparison

Every dashboard analysis (domain, email, username) and IP-reputation lookup is also recorded in a local, deletable query history (`osint/query_history.py`), extending the domain-snapshot idea to the other indicator kinds. Each entry stores bounded comparable facts per source — flattened `path=value` scalars from the result already produced; secret-shaped keys are never stored and source errors are recorded as state, not facts. After an analysis the dashboard summarizes changes since the previous query of the same indicator, and the **Historial / History** view lists recent queries, compares any two analyses of the same indicator per source (sources present in only one are reported as not comparable, with a warning when the selected sources differ), and deletes one query, one indicator's history, or everything (with confirmation).

History lives in `data/query-history/` (Git-ignored; `INFOHUNTER_QUERY_HISTORY_DIR` overrides, `INFOHUNTER_QUERY_HISTORY=0` disables recording). Storage is bounded (50 entries per indicator, 200 indicators, oldest pruned) and files are named by the SHA-256 of kind+target so a directory listing does not reveal targets — but the target is stored inside the file so the History view can show it, which is exactly why it is deletable. A change reflects what the selected sources reported at two moments, not proof the indicator changed; a matching username or email record never proves identity.

The saved queries are also searchable from HunterSuite's global search: each history entry is projected into the shared index under the `info-history:` namespace (bounded facts, no keys, all local) by the suite refresh or by the **Index history in the global search** action in the History view, and deleting history entries retires their index rows. Pruning is skipped — never guessed — when the history directory is absent, a file is corrupt, or the enumeration hits its cap.


## Data and privacy

InfoHunter sends search terms to the providers and tools selected by each analyzer. The News tab sends its query to GDELT, which returns recent coverage references; read the linked publisher's report and do not treat a search result as confirmation. The Ransomwhere.org lookup downloads a cached list of recent public claims and matches the query locally; the query itself is not sent to that service. Review provider policies before use. Results can contain sensitive personal information; protect generated reports and delete them when they are no longer needed. Breach checks report exposure indicators without storing or displaying recovered password values.

## Contributing

Pull requests and bug reports are welcome. For a new source integration, add its selection entry to the dashboard and analyzer, document its external tool or API key requirements, report progress and isolated failures, and test its structured output without network access.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full ground rules (local-first, no automatic attribution, synthetic data only, ES/EN strings) and PR checklist. Security reports follow [SECURITY.md](SECURITY.md): private first, synthetic reproducers only.

## Quality checks / Comprobaciones de calidad

Lint (ruff) and a coverage threshold (60%, a ratchet set
below the measured baseline) are configured in `pyproject.toml`; the
bundle contract tests (`tests/test_bundle_contract.py`, synthetic and
offline) check that this tool's `hunter.bundle/v1` output is accepted by
CaseHunter/HunterSuite. Dev tools: `python -m pip install -r
requirements-dev.txt`, then `python -m ruff check .` and
`python -m coverage run -m unittest discover -s tests &&
python -m coverage report`. Details, limits (E501/`ruff format` not yet
enforced) and the applied CI workflow: [docs/quality.md](docs/quality.md).

Lint (ruff) y umbral de cobertura (60%, trinquete por
debajo de la línea base medida) están en `pyproject.toml`; los tests de
contrato del bundle (`tests/test_bundle_contract.py`, sintéticos y sin
red) comprueban que la salida `hunter.bundle/v1` de esta herramienta la
aceptan CaseHunter/HunterSuite. Detalle y workflow exacto pendiente de
aplicar por la web de GitHub: [docs/quality.md](docs/quality.md).

## License

MIT License. See [LICENSE](LICENSE).
