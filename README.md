<<<<<<< HEAD
# InfoHunter 🕵️‍♂️

InfoHunter is a Python OSINT toolkit for analyzing public information about usernames, email addresses, and domains. It provides a command-line interface and a local Streamlit dashboard, and can create PDF reports.

Use it only for investigations you are authorized to perform. Findings from third-party sources may be incomplete or incorrect and should be independently verified.

## ✨ Features

- Search usernames with Sherlock and Maigret.
- Check email addresses against breach and account-discovery services.
- Collect public domain information such as DNS, WHOIS, subdomains, and provider data.
- Run analyses from the CLI or local web dashboard.
- Generate and download PDF reports.
- Search recent news coverage for a term or APT name using the GDELT DOC API.
- Search recent public ransomware victim claims via Ransomwhere.org; matches are checked locally against its recent records.
- Query public IPv4/IPv6 reputation with AbuseIPDB and routing context with RIPEstat from the IP reputation dashboard section.

Some providers require API keys. Sources without configured keys report their own status while other sources can continue.

## IP reputation / Reputación IP

Open **Configuración / Settings** and save your **AbuseIPDB** key, then open **🛡️ Reputación IP / IP reputation**. Enter one public IPv4/IPv6 address, choose the provider and click **Consultar indicador elegido / Query selected indicator**. RIPEstat does not need a key; AbuseIPDB uses `ABUSEIPDB_API_KEY` from InfoHunter's local `.env` or environment. Existing keys are never displayed. Other suite applications keep their own configuration.

[AbuseIPDB CHECK](https://docs.abuseipdb.com/#check-endpoint) provides a community abuse score (0–100), report counts, last report and available country/network metadata. Choose 1–365 days of reports (30 by default). A zero score or no reports does not establish safety, and an IP's country does not attribute an attacker. Only a deliberate query sends the chosen IP; it does not resolve domains or submit abuse reports. A quota error is shown without automatic retries. No new dependencies are needed.

Results can be downloaded as `hunter.bundle/v1`, indexed in HunterSuite and sent to a CaseHunter case with provenance and query time. API keys do not enter these results. The dedicated IP section is separate from the domain/email/username CLI analyses and their PDF reports.

## 🚀 Requirements and setup

InfoHunter requires Python 3.11 or later. The pinned NumPy dependency does not support Python 3.9 or 3.10. Python 3.14 also installs theHarvester automatically from its pinned upstream revision; Python 3.11–3.13 skip that dependency. Install the Python dependencies from the repository root:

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

The requirements install Sherlock, Maigret, and Holehe from Python package distributions, so you do not need to clone or download their repositories separately. With Python 3.14, pip also fetches and installs theHarvester from a pinned GitHub revision as part of the same command; Git must be installed and available on `PATH`. Python 3.11–3.13 skip the theHarvester dependency. Activate InfoHunter's virtual environment before running the app; its `Scripts` (Windows) or `bin` (macOS/Linux) directory then provides the commands these analyzers use. You can verify them with `sherlock --version`, `maigret --version`, `holehe --help`, and, on Python 3.14, `theHarvester -h`.

InfoHunter resolves the optional tools in its running Python environment first (`Scripts` on Windows or `bin` on Linux/macOS), then falls back to `PATH`. The analyzers use the resolved executable's absolute path, so launching InfoHunter with its virtual environment's Python works even when the parent terminal has another environment active. The Settings availability table uses the same resolution; an importable theHarvester also counts as available because its runner supports the Python package directly. The check does not execute the tools or contact their sources.

InfoHunter uses the operating system's certificate store for verified HTTPS requests. This lets it trust certificates managed by your organization when they are installed in the OS trust store; TLS verification remains enabled.

The current theHarvester release requires Python 3.14. On Python 3.14 it is installed from a pinned upstream revision by `requirements.txt`; the official documentation also describes Kali and standalone source installation options.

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

See the official projects for [Sherlock](https://github.com/sherlock-project/sherlock), [Maigret](https://github.com/soxoj/maigret), and [Holehe](https://github.com/megadose/holehe) for platform-specific options and troubleshooting.

### 📦 Adding dependencies to InfoHunter

Keep Python packages imported by InfoHunter in `requirements.txt`. When adding one, update that file, check that its supported Python versions match the version above, and keep the CI workflow installing the full requirements.

Tools that InfoHunter runs as separate commands can be distributed as Python packages in `requirements.txt` when their dependencies are compatible. Check supported Python versions, use environment markers when a tool only supports some of them, resolve the complete requirements, and test the command integration. Handle missing executables and timeouts, and add or update tests for command arguments and output parsing.

## 🗂️ Project structure

- `main.py` shares one validation/execution/report flow for interactive and argument-driven CLI use. `app.py` starts Streamlit; `dashboard.py` renders its analysis, configuration, report, and recent-news views.
- `osint/config.py` is the single provider-key lookup and status surface; `osint/news.py` contains the GDELT and public-advisory adapters, and `osint/ransomwhere.py` contains the Ransomwhere.org metadata lookup.
- `osint/results.py` defines the normalized `SourceResult` contract; `osint/concurrency.py` applies it to source execution.
- Domain, email, and username analyzers support structured results for the dashboard and keep legacy payloads for existing CLI/report callers.
- `osint/pdf_common.py` contains shared PDF layout helpers. The username, email, and domain renderers live in separate modules; `osint/report_generator.py` remains the compatibility import surface.
- `tests/` contains offline unit tests. External providers and CLIs are mocked so the suite does not make network requests.

## 💻 CLI usage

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

## 🖥️ Local web dashboard

Start the dashboard from the repository root:

```bash
streamlit run app.py
```

The dashboard follows the APTHunter layout with a persistent sidebar for **Análisis**, **Configuración**, **Informes**, **Noticias**, and **Exposición pública**, plus summary cards. The interface and domain PDF reports can be switched between Spanish and English. It lets you choose which sources to run, shows per-source progress and results, manages local PDF reports, and searches recent news coverage on demand. In **Configuración**, provider API keys can be added, replaced, or removed; the form masks values and stores them in the Git-ignored local `.env` file. Treat that file as a secret and do not share it. **Noticias** sends its search term to GDELT and displays article metadata and links; it does not fetch article bodies or verify incidents and attributions. **Exposición pública** searches no-key public feeds from CERT-EU (advisories, guidance, and threat intelligence), CISA, CERT-FR (alerts, advisories, threat intelligence, indicators, and news), CERT.at (warnings and roundups), CERT Polska, and the UK NCSC. It also reads the public INCIBE-CERT alert listing, queries GDELT for related news, and compares the search term locally against Ransomwhere.org's recent public ransomware victim claims. Ransomwhere results are cached for two minutes and attributed to Ransomwhere.org/Ransomware.live; a listed claim is not a verified breach. The app does not connect to `.onion` sites or download leaked files. GDELT results are cached for five minutes and requests are rate limited. The app has no authentication and is intended for localhost use; do not expose it to the Internet or shared networks.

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

Two additional basic sources require neither keys nor external command-line tools:

| Source selector | Behavior | Primary documentation |
| --- | --- | --- |
| `google_doh` (domain) | A single Google Public DNS A query over HTTPS. Includes returned names, addresses, TTL, DNS response code and DNSSEC validation flag; NXDOMAIN is an empty result and truncated replies are partial. This does not enumerate every DNS record or confirm ownership or exposed services. | [Google DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json) |
| `github_profile` (username) | Exact public GitHub handle lookup, retaining account ID, handle, type, public repository/follower counts and dates. Email and arbitrary profile fields are omitted. A handle match does not establish identity across accounts. | [GitHub REST users](https://docs.github.com/en/rest/users/users#get-a-user) |

Select these in **Análisis** and run the analysis explicitly. Their documentation is linked in **Configuración**. Both use verified HTTPS, a 256 KB response limit, 5-second connect and 12-second read timeouts, elapsed-time checks while streaming, and refuse redirects. Google receives the selected domain (EDNS client subnet is disabled); GitHub receives the selected handle. Failures and provider rate limits remain isolated source results. They never fetch at import or dashboard startup. HTTP 200 was verified on 2026-12-02 for `example.com` (Google, 328 bytes) and `octocat` (GitHub, 1,216 bytes); public quotas and availability may change.

Completed analyses and matching **Exposición pública** references now offer **Añadir al expediente / Add to case** and a `hunter.bundle/v1` download. The bundle preserves source, observation date, stable IDs and structured evidence. Breach providers export only matching state and numeric counts; credential fields, provider secrets and raw breach previews are excluded. Fallback recent advisories are not exported as search matches. News remains coverage metadata and ransomware entries remain unverified claims. The existing PDF templates retain their previous fields; use the bundle for these new-source results.

Results are indexed in the local HunterSuite exchange, defaulting to the sibling `HunterSuite/data` directory (`HUNTER_SUITE_DIR` overrides it). Choose an existing open CaseHunter case and send explicitly; queued delivery survives app restarts and is imported when CaseHunter is running. The **HunterSuite** sidebar link opens `http://127.0.0.1:8500`, configurable with `HUNTERSUITE_URL`. These links do not launch the other apps. Automated tests isolate exchange data in temporary directories.

## 🔒 Data and privacy

InfoHunter sends search terms to the providers and tools selected by each analyzer. The News tab sends its query to GDELT, which returns recent coverage references; read the linked publisher's report and do not treat a search result as confirmation. The Ransomwhere.org lookup downloads a cached list of recent public claims and matches the query locally; the query itself is not sent to that service. Review provider policies before use. Results can contain sensitive personal information; protect generated reports and delete them when they are no longer needed. Breach checks report exposure indicators without storing or displaying recovered password values.

## 🤝 Contributing

Pull requests and bug reports are welcome. For a new source integration, add its selection entry to the dashboard and analyzer, document its external tool or API key requirements, report progress and isolated failures, and test its structured output without network access.

## 📄 License

MIT License. See [LICENSE](LICENSE).
=======
# InfoHunter 🕵️‍♂️

InfoHunter is a Python OSINT toolkit for analyzing public information about usernames, email addresses, and domains. It provides a command-line interface and a local Streamlit dashboard, and can create PDF reports.

Use it only for investigations you are authorized to perform. Findings from third-party sources may be incomplete or incorrect and should be independently verified.

## ✨ Features

- Search usernames with Sherlock and Maigret.
- Check email addresses against breach and account-discovery services.
- Collect public domain information such as DNS, WHOIS, subdomains, and provider data.
- Run analyses from the CLI or local web dashboard.
- Generate and download PDF reports.

Some providers require API keys. Sources without configured keys report their own status while other sources can continue.

## 🚀 Requirements and setup

InfoHunter requires Python 3.11 or later. The pinned NumPy dependency does not support Python 3.9 or 3.10. Install the Python dependencies from the repository root:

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

The username, email, and domain analyzers call optional command-line tools. They are not installed by `requirements.txt`. Install only the tools you need, and make sure their commands are available on your `PATH`. Keeping them isolated with `pipx` avoids dependency conflicts with InfoHunter.

Install pipx for your operating system:

```bash
# macOS (Homebrew)
brew install pipx
pipx ensurepath

# Ubuntu/Debian Linux
sudo apt update
sudo apt install pipx
pipx ensurepath
```

On Windows PowerShell:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
```

Restart the terminal after `pipx ensurepath`, then install the optional tools you need:

```bash
pipx install sherlock-project
pipx install maigret
pipx install holehe
```

On Linux distributions other than Ubuntu/Debian, install pipx with the system package manager when available. See the [pipx installation guide](https://pipx.pypa.io/latest/how-to/install-pipx.html) for Fedora, Scoop, and other options.

Verify that the commands are available with `sherlock --version`, `maigret --version`, and `holehe --help`. InfoHunter invokes those commands directly, so the `pipx` executable directory must be on `PATH`.

Install [theHarvester](https://github.com/laramies/theHarvester/wiki/Installation) separately and follow its current official instructions. Its current release requires Python 3.14, while InfoHunter itself supports Python 3.11+, so avoid installing it into InfoHunter's virtual environment. The official instructions also describe Kali packages and source installation.

Some theHarvester sources need provider credentials in its own `api-keys.yaml`; InfoHunter's `.env` keys are not forwarded to it. On first run, theHarvester creates a template under `~/.theHarvester/`. Edit `~/.theHarvester/api-keys.yaml`, fill only the providers you plan to use, and restrict access to the file (for example, `chmod 600 ~/.theHarvester/api-keys.yaml`). Keep real keys out of the repository. See the official [API-key configuration guide](https://github.com/laramies/theHarvester/blob/master/docs/wiki/Configuration-and-API-Keys.md) for provider fields and alternate config locations.

See the official projects for [Sherlock](https://github.com/sherlock-project/sherlock), [Maigret](https://github.com/soxoj/maigret), and [Holehe](https://github.com/megadose/holehe) for platform-specific options and troubleshooting.

### 📦 Adding dependencies to InfoHunter

Keep Python packages imported by InfoHunter in `requirements.txt`. When adding one, update that file, check that its supported Python versions match the version above, and keep the CI workflow installing the full requirements.

Tools that InfoHunter runs as separate commands belong in the optional-tools setup above, not in `requirements.txt`. Install the tool separately, call its executable from the analyzer, handle a missing executable and timeout, and add or update tests for its command arguments and output parsing. This keeps optional tools isolated from InfoHunter's Python environment.

## 🗂️ Project structure

- `main.py` shares one validation/execution/report flow for interactive and argument-driven CLI use. `app.py` starts Streamlit; `dashboard.py` renders its analysis, configuration, and report views.
- `osint/config.py` is the single provider-key lookup and status surface.
- `osint/results.py` defines the normalized `SourceResult` contract; `osint/concurrency.py` applies it to source execution.
- Domain, email, and username analyzers support structured results for the dashboard and keep legacy payloads for existing CLI/report callers.
- `osint/pdf_common.py` contains shared PDF layout helpers. The username, email, and domain renderers live in separate modules; `osint/report_generator.py` remains the compatibility import surface.
- `tests/` contains offline unit tests. External providers and CLIs are mocked so the suite does not make network requests.

## 💻 CLI usage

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

## 🖥️ Local web dashboard

Start the dashboard from the repository root:

```bash
streamlit run app.py
```

The dashboard lets you choose which sources to run, shows per-source progress and results, reports optional tool and configuration status, and manages local PDF reports. It does not display or edit secret values. It has no authentication and is intended for localhost use; do not expose it to the Internet or shared networks.

Analysis results remain in the current Streamlit session. PDF reports are stored in the project’s `reports/` directory. Filenames use random identifiers instead of the analyzed email, username, or domain.

## 🔒 Data and privacy

InfoHunter sends search terms to the providers and tools selected by each analyzer. Review those services’ policies before use. Results can contain sensitive personal information; protect generated reports and delete them when they are no longer needed. Breach checks report exposure indicators without storing or displaying recovered password values.

## 🤝 Contributing

Pull requests and bug reports are welcome. For a new source integration, add its selection entry to the dashboard and analyzer, document its external tool or API key requirements, report progress and isolated failures, and test its structured output without network access.

## 📄 License

MIT License. See [LICENSE](LICENSE).
>>>>>>> origin/main
