<<<<<<< HEAD
import json
import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import requests
import whois
import dns.resolver
from shodan import Shodan
import sublist3r

from osint.config import get_api_key
from osint.concurrency import run_sources
from osint.harvester_config import CONFIG_PATH_ENV, HarvesterConfigError, resolve_config_path, subprocess_environment
from osint.tool_runner import require_tool
from pyhunter import PyHunter

# ANSI color codes for colored output
RESET = "\033[0m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
MAGENTA = "\033[35m"
BOLD = "\033[1m"


# --- WHOIS ---
def get_whois(domain):
    """
    Retrieves WHOIS information for the domain.
    """
    print(f"{CYAN}[INFO] Getting WHOIS for {domain}...{RESET}")
    try:
        w = whois.whois(domain)
        print(f"{GREEN}[SUCCESS] WHOIS data retrieved.{RESET}")
        return dict(w)
    except Exception as e:
        print(f"{RED}[ERROR] WHOIS failed: {e}{RESET}")
        return {"error": str(e)}


# --- DNS lookup ---
def get_dns(domain):
    """
    Retrieves A, MX, NS, TXT DNS records for the domain.
    """
    print(f"{CYAN}[INFO] Performing DNS lookup for {domain}...{RESET}")
    records = {}
    for record_type in ["A", "MX", "NS", "TXT"]:
        try:
            answers = dns.resolver.resolve(domain, record_type)
            records[record_type] = [r.to_text() for r in answers]
            print(f"{GREEN}[SUCCESS] DNS {record_type} records found.{RESET}")
        except Exception:
            records[record_type] = []
            print(f"{YELLOW}[WARN] No DNS {record_type} records found.{RESET}")
    return records


# --- Subdomain enumeration (Sublist3r) ---
def get_subdomains_sublist3r(domain):
    """
    Uses Sublist3r to enumerate subdomains.
    """
    print(f"{CYAN}[INFO] Enumerating subdomains with Sublist3r for {domain}...{RESET}")
    try:
        subdomains = sublist3r.main(
            domain,
            40,
            None,
            ports=None,
            silent=True,
            verbose=False,
            enable_bruteforce=False,
            engines=None,
        )
        print(f"{GREEN}[SUCCESS] Sublist3r found {len(subdomains)} subdomains.{RESET}")
        return subdomains
    except Exception as e:
        print(f"{RED}[ERROR] Sublist3r failed: {e}{RESET}")
        return {"error": str(e)}


# --- crt.sh for certificate transparency ---
def get_crtsh_subdomains(domain):
    """
    Retrieves subdomains from crt.sh certificate transparency logs.
    """
    print(f"{CYAN}[INFO] Querying crt.sh for {domain}...{RESET}")
    url = "https://crt.sh/"
    try:
        r = requests.get(url, params={"q": f"%.{domain}", "output": "json"}, timeout=15)
        if r.status_code == 200:
            data = r.json()
            subs = set()
            for entry in data:
                name = entry.get("name_value")
                if name:
                    for sub in name.split("\n"):
                        if domain in sub:
                            subs.add(sub.strip())
            print(f"{GREEN}[SUCCESS] crt.sh found {len(subs)} subdomains.{RESET}")
            return list(subs)
        else:
            print(f"{YELLOW}[WARN] crt.sh returned status {r.status_code}.{RESET}")
            return []
    except Exception as e:
        print(f"{RED}[ERROR] crt.sh failed: {e}{RESET}")
        return {"error": str(e)}


# --- PyHunter (Hunter.io) ---
def hunter_domain_search(domain):
    """
    Uses Hunter.io to search for public emails associated with a domain.
    """
    print(f"{CYAN}[INFO] Searching Hunter.io for emails on {domain}...{RESET}")
    api_key = get_api_key("HUNTER_API_KEY")
    if not api_key:
        print(f"{RED}[ERROR] HUNTER_API_KEY not set in environment variables.{RESET}")
        return {"error": "HUNTER_API_KEY not set in environment variables."}
    hunter = PyHunter(api_key)
    try:
        results = hunter.domain_search(domain, limit=50)
        emails = []
        for email in results.get("emails", []):
            emails.append(
                {
                    "value": email.get("value"),
                    "type": email.get("type"),
                    "confidence": email.get("confidence"),
                    "first_name": email.get("first_name"),
                    "last_name": email.get("last_name"),
                    "position": email.get("position"),
                    "department": email.get("department"),
                    "linkedin": email.get("linkedin"),
                }
            )
        print(f"{GREEN}[SUCCESS] Hunter.io found {len(emails)} emails.{RESET}")
        return {"found": len(emails) > 0, "emails": emails, "raw": results}
    except Exception as e:
        print(f"{RED}[ERROR] Hunter.io failed: {e}{RESET}")
        return {"error": str(e)}


# --- theHarvester ---
def _theharvester_warnings(output):
    """Summarize common source failures without exposing provider secrets."""
    text = (output or "").casefold()
    warnings = []
    if "certificate_verify_failed" in text or "certificate verify failed" in text:
        warnings.append(
            "Una o más fuentes fallaron la verificación TLS; comprueba el almacén de certificados del sistema."
        )
    if any(token in text for token in ("missing credential", "missing api key", "missing apikey")):
        warnings.append(
            "Una o más fuentes requieren claves en el api-keys.yaml de theHarvester; las claves de InfoHunter no se comparten."
        )
    return warnings


def theharvester_search(domain, sources="all", limit=100, config_path=None):
    """Run theHarvester in a private temporary directory with a hard timeout."""
    try:
        with tempfile.TemporaryDirectory(prefix="infohunter-harvester-") as temp_dir:
            explicit_config = config_path or os.environ.get(CONFIG_PATH_ENV, "").strip()
            selected_config = resolve_config_path(explicit_config or None)
            child_options = {}
            if explicit_config or selected_config.is_file():
                child_options["env"] = subprocess_environment(selected_config, temp_dir)
            output_prefix = os.path.join(temp_dir, "results")
            output_file = output_prefix + ".json"
            arguments = [
                "-d", domain,
                "-b", sources,
                "-l", str(limit),
                "-f", output_prefix,
            ]
            if importlib.util.find_spec("theHarvester") is not None:
                # The CLI runs in a child process, so bootstrap the system CA
                # store there too; the parent process's SSL context is separate.
                bootstrap = (
                    "import truststore; truststore.inject_into_ssl(); "
                    "from theHarvester.theHarvester import main; main()"
                )
                command = [sys.executable, "-c", bootstrap, *arguments]
            else:
                command = [require_tool("theHarvester"), *arguments]

            process = subprocess.run(
                command,
                check=False,
                timeout=180,
                cwd=temp_dir,
                capture_output=True,
                text=True,
                **child_options,
            )
            output = f"{process.stdout or ''}\n{process.stderr or ''}"
            warnings = _theharvester_warnings(output)
            if not os.path.isfile(output_file):
                if process.returncode:
                    reason = " ".join(warnings) or "No se generó el informe JSON."
                    return {
                        "error": f"theHarvester terminó con código {process.returncode}. {reason}",
                        "warnings": warnings,
                    }
                return {
                    "error": "theHarvester no generó el informe JSON.",
                    "warnings": warnings,
                }
            with open(output_file, "r", encoding="utf-8") as handle:
                data = json.load(handle)

        results = {
            "emails": data.get("emails", []),
            "hosts": data.get("hosts", []),
            "subdomains": data.get("subdomains", []),
            "ips": data.get("ips", []),
            "asn": data.get("asn", []),
            "raw": data,
        }
        if warnings:
            results["warnings"] = warnings
        elif not any(results[key] for key in ("emails", "hosts", "subdomains", "ips", "asn")):
            results["warnings"] = [
                "theHarvester terminó sin resultados; comprueba las fuentes disponibles y sus claves."
            ]
        if process.returncode and not warnings:
            results.setdefault("warnings", []).append(
                f"theHarvester terminó con código {process.returncode}; se conservaron los resultados parciales."
            )
        return results
    except HarvesterConfigError as error:
        return {"error": str(error)}
    except subprocess.TimeoutExpired:
        print("[ERROR] theHarvester exceeded its 180-second limit.")
        return {"error": "theHarvester timed out after 180 seconds."}
    except FileNotFoundError:
        print("[ERROR] theHarvester is not installed or not on PATH.")
        return {"error": "theHarvester is not installed or not on PATH."}
    except json.JSONDecodeError:
        print("[ERROR] theHarvester generated an invalid JSON report.")
        return {"error": "theHarvester generated an invalid JSON report."}
    except OSError as error:
        print(f"[ERROR] theHarvester could not read its report ({type(error).__name__}).")
        return {"error": f"theHarvester could not read its report ({type(error).__name__})."}
    except Exception as error:
        print(f"[ERROR] theHarvester failed ({type(error).__name__}).")
        return {"error": f"theHarvester failed ({type(error).__name__})."}


def theharvester_cleanup():
    """Kept for compatibility; output is isolated and cleaned in a temp directory."""
    return None


# --- Shodan (requires API key) ---
def shodan_dns_resolve(domain, api_key):
    """
    Resolves a domain to IP using Shodan's DNS resolve API endpoint.
    """
    url = "https://api.shodan.io/dns/resolve"
    try:
        response = requests.get(url, params={"hostnames": domain, "key": api_key}, timeout=20)
        response.raise_for_status()
        data = response.json()
        return data.get(domain, None)
    except Exception as e:
        print(f"{RED}[ERROR] Shodan DNS resolve failed: {e}{RESET}")
        return None


def shodan_scan(domain):
    """
    Uses Shodan to scan for exposed services related to the domain.
    """
    print(f"{CYAN}[INFO] Scanning with Shodan for {domain}...{RESET}")
    api_key = get_api_key("SHODAN_API_KEY")
    if not api_key:
        print(f"{YELLOW}[WARN] SHODAN_API_KEY not set in environment variables.{RESET}")
        return {"error": "SHODAN_API_KEY not set in environment variables."}
    try:
        from shodan import Shodan

        ip = shodan_dns_resolve(domain, api_key)
        if not ip:
            print(f"{YELLOW}[WARN] Could not resolve domain to IP via Shodan.{RESET}")
            return {"error": "Could not resolve domain to IP via Shodan."}
        api = Shodan(api_key)
        shodan_data = api.host(ip)
        print(f"{GREEN}[SUCCESS] Shodan scan complete for {ip}.{RESET}")
        return shodan_data
    except Exception as e:
        print(f"{RED}[ERROR] Shodan scan failed: {e}{RESET}")
        return {"error": str(e)}


# --- VirusTotal (requires API key) ---
def vt_domain_report(domain):
    """
    Uses VirusTotal to get domain reputation and relations.
    """
    print(f"{CYAN}[INFO] Querying VirusTotal for {domain}...{RESET}")
    api_key = get_api_key("VT_API_KEY")
    if not api_key:
        print(f"{YELLOW}[WARN] VT_API_KEY not set in environment variables.{RESET}")
        return {"error": "VT_API_KEY not set in environment variables."}
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": api_key}
    try:
        r = requests.get(url, headers=headers, timeout=20)
        r.raise_for_status()
        print(f"{GREEN}[SUCCESS] VirusTotal query complete.{RESET}")
        return r.json()
    except Exception as e:
        print(f"{RED}[ERROR] VirusTotal query failed: {e}{RESET}")
        return {"error": str(e)}


# --- Wayback Machine (historical snapshots) ---
def get_wayback_snapshots(domain):
    """
    Retrieves historical snapshots from the Wayback Machine.
    """
    print(f"{CYAN}[INFO] Querying Wayback Machine for {domain}...{RESET}")
    url = "https://web.archive.org/cdx/search/cdx"
    try:
        r = requests.get(url, params={"url": domain, "output": "json"}, timeout=20)
        if r.status_code == 200:
            data = r.json()
            print(
                f"{GREEN}[SUCCESS] Wayback Machine returned {len(data)-1} snapshots.{RESET}"
            )
            return data[1:] if len(data) > 1 else []
        print(f"{YELLOW}[WARN] Wayback Machine returned status {r.status_code}.{RESET}")
        return []
    except Exception as e:
        print(f"{RED}[ERROR] Wayback Machine query failed: {e}{RESET}")
        return {"error": str(e)}


# --- Main analysis function ---
def analyze(domain, selected_sources=None, progress_callback=None, structured=False):
    """Analyze selected sources for this domain.

    Set structured=True to receive SourceResult objects. The default preserves
    the legacy payload shape used by the CLI and report generators.
    """
    print(f"{MAGENTA}{BOLD}=== Starting OSINT Domain Analysis for {domain} ==={RESET}")
    from osint.public_sources import google_doh
    results = run_sources({
        "google_doh": lambda: google_doh(domain),
        "whois": lambda: get_whois(domain),
        "dns": lambda: get_dns(domain),
        "subdomains_sublist3r": lambda: get_subdomains_sublist3r(domain),
        "subdomains_crtsh": lambda: get_crtsh_subdomains(domain),
        "hunter": lambda: hunter_domain_search(domain),
        "theharvester": lambda: theharvester_search(domain),
        "wayback": lambda: get_wayback_snapshots(domain),
        "shodan": lambda: shodan_scan(domain),
        "virustotal": lambda: vt_domain_report(domain),
    }, max_workers=4, selected_sources=selected_sources, on_source_done=progress_callback, structured=structured)
    print(f"{MAGENTA}{BOLD}=== Domain Analysis Complete ==={RESET}")

    # Clean up any temporary files created by theHarvester
    return results
=======
import json
import os
import socket
import subprocess
import tempfile
import requests
import whois
import dns.resolver
from shodan import Shodan
import sublist3r

from osint.config import get_api_key
from osint.concurrency import run_sources
from pyhunter import PyHunter

# ANSI color codes for colored output
RESET = "\033[0m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
MAGENTA = "\033[35m"
BOLD = "\033[1m"


# --- WHOIS ---
def get_whois(domain):
    """
    Retrieves WHOIS information for the domain.
    """
    print(f"{CYAN}[INFO] Getting WHOIS for {domain}...{RESET}")
    try:
        w = whois.whois(domain)
        print(f"{GREEN}[SUCCESS] WHOIS data retrieved.{RESET}")
        return dict(w)
    except Exception as e:
        print(f"{RED}[ERROR] WHOIS failed: {e}{RESET}")
        return {"error": str(e)}


# --- DNS lookup ---
def get_dns(domain):
    """
    Retrieves A, MX, NS, TXT DNS records for the domain.
    """
    print(f"{CYAN}[INFO] Performing DNS lookup for {domain}...{RESET}")
    records = {}
    for record_type in ["A", "MX", "NS", "TXT"]:
        try:
            answers = dns.resolver.resolve(domain, record_type)
            records[record_type] = [r.to_text() for r in answers]
            print(f"{GREEN}[SUCCESS] DNS {record_type} records found.{RESET}")
        except Exception:
            records[record_type] = []
            print(f"{YELLOW}[WARN] No DNS {record_type} records found.{RESET}")
    return records


# --- Subdomain enumeration (Sublist3r) ---
def get_subdomains_sublist3r(domain):
    """
    Uses Sublist3r to enumerate subdomains.
    """
    print(f"{CYAN}[INFO] Enumerating subdomains with Sublist3r for {domain}...{RESET}")
    try:
        subdomains = sublist3r.main(
            domain,
            40,
            None,
            ports=None,
            silent=True,
            verbose=False,
            enable_bruteforce=False,
            engines=None,
        )
        print(f"{GREEN}[SUCCESS] Sublist3r found {len(subdomains)} subdomains.{RESET}")
        return subdomains
    except Exception as e:
        print(f"{RED}[ERROR] Sublist3r failed: {e}{RESET}")
        return {"error": str(e)}


# --- crt.sh for certificate transparency ---
def get_crtsh_subdomains(domain):
    """
    Retrieves subdomains from crt.sh certificate transparency logs.
    """
    print(f"{CYAN}[INFO] Querying crt.sh for {domain}...{RESET}")
    url = "https://crt.sh/"
    try:
        r = requests.get(url, params={"q": f"%.{domain}", "output": "json"}, timeout=15)
        if r.status_code == 200:
            data = r.json()
            subs = set()
            for entry in data:
                name = entry.get("name_value")
                if name:
                    for sub in name.split("\n"):
                        if domain in sub:
                            subs.add(sub.strip())
            print(f"{GREEN}[SUCCESS] crt.sh found {len(subs)} subdomains.{RESET}")
            return list(subs)
        else:
            print(f"{YELLOW}[WARN] crt.sh returned status {r.status_code}.{RESET}")
            return []
    except Exception as e:
        print(f"{RED}[ERROR] crt.sh failed: {e}{RESET}")
        return {"error": str(e)}


# --- PyHunter (Hunter.io) ---
def hunter_domain_search(domain):
    """
    Uses Hunter.io to search for public emails associated with a domain.
    """
    print(f"{CYAN}[INFO] Searching Hunter.io for emails on {domain}...{RESET}")
    api_key = get_api_key("HUNTER_API_KEY")
    if not api_key:
        print(f"{RED}[ERROR] HUNTER_API_KEY not set in environment variables.{RESET}")
        return {"error": "HUNTER_API_KEY not set in environment variables."}
    hunter = PyHunter(api_key)
    try:
        results = hunter.domain_search(domain, limit=50)
        emails = []
        for email in results.get("emails", []):
            emails.append(
                {
                    "value": email.get("value"),
                    "type": email.get("type"),
                    "confidence": email.get("confidence"),
                    "first_name": email.get("first_name"),
                    "last_name": email.get("last_name"),
                    "position": email.get("position"),
                    "department": email.get("department"),
                    "linkedin": email.get("linkedin"),
                }
            )
        print(f"{GREEN}[SUCCESS] Hunter.io found {len(emails)} emails.{RESET}")
        return {"found": len(emails) > 0, "emails": emails, "raw": results}
    except Exception as e:
        print(f"{RED}[ERROR] Hunter.io failed: {e}{RESET}")
        return {"error": str(e)}


# --- theHarvester ---
def theharvester_search(domain, sources="all", limit=100):
    """Run theHarvester in a private temporary directory with a hard timeout."""
    try:
        with tempfile.TemporaryDirectory(prefix="infohunter-harvester-") as temp_dir:
            output_prefix = os.path.join(temp_dir, "results")
            output_file = output_prefix + ".json"
            cmd = [
                "theHarvester",
                "-d", domain,
                "-b", sources,
                "-l", str(limit),
                "-f", output_prefix,
            ]
            subprocess.run(
                cmd,
                check=True,
                timeout=180,
                cwd=temp_dir,
                capture_output=True,
                text=True,
            )
            with open(output_file, "r", encoding="utf-8") as handle:
                data = json.load(handle)

        return {
            "emails": data.get("emails", []),
            "hosts": data.get("hosts", []),
            "subdomains": data.get("subdomains", []),
            "ips": data.get("ips", []),
            "asn": data.get("asn", []),
            "raw": data,
        }
    except subprocess.TimeoutExpired:
        print("[ERROR] theHarvester exceeded its 180-second limit.")
        return {"error": "theHarvester timed out after 180 seconds."}
    except FileNotFoundError:
        print("[ERROR] theHarvester is not installed or not on PATH.")
        return {"error": "theHarvester is not installed or not on PATH."}
    except Exception as error:
        print(f"[ERROR] theHarvester failed ({type(error).__name__}).")
        return {"error": f"theHarvester failed ({type(error).__name__})."}


def theharvester_cleanup():
    """Kept for compatibility; output is isolated and cleaned in a temp directory."""
    return None


# --- Shodan (requires API key) ---
def shodan_dns_resolve(domain, api_key):
    """
    Resolves a domain to IP using Shodan's DNS resolve API endpoint.
    """
    url = "https://api.shodan.io/dns/resolve"
    try:
        response = requests.get(url, params={"hostnames": domain, "key": api_key}, timeout=20)
        response.raise_for_status()
        data = response.json()
        return data.get(domain, None)
    except Exception as e:
        print(f"{RED}[ERROR] Shodan DNS resolve failed: {e}{RESET}")
        return None


def shodan_scan(domain):
    """
    Uses Shodan to scan for exposed services related to the domain.
    """
    print(f"{CYAN}[INFO] Scanning with Shodan for {domain}...{RESET}")
    api_key = get_api_key("SHODAN_API_KEY")
    if not api_key:
        print(f"{YELLOW}[WARN] SHODAN_API_KEY not set in environment variables.{RESET}")
        return {"error": "SHODAN_API_KEY not set in environment variables."}
    try:
        from shodan import Shodan

        ip = shodan_dns_resolve(domain, api_key)
        if not ip:
            print(f"{YELLOW}[WARN] Could not resolve domain to IP via Shodan.{RESET}")
            return {"error": "Could not resolve domain to IP via Shodan."}
        api = Shodan(api_key)
        shodan_data = api.host(ip)
        print(f"{GREEN}[SUCCESS] Shodan scan complete for {ip}.{RESET}")
        return shodan_data
    except Exception as e:
        print(f"{RED}[ERROR] Shodan scan failed: {e}{RESET}")
        return {"error": str(e)}


# --- VirusTotal (requires API key) ---
def vt_domain_report(domain):
    """
    Uses VirusTotal to get domain reputation and relations.
    """
    print(f"{CYAN}[INFO] Querying VirusTotal for {domain}...{RESET}")
    api_key = get_api_key("VT_API_KEY")
    if not api_key:
        print(f"{YELLOW}[WARN] VT_API_KEY not set in environment variables.{RESET}")
        return {"error": "VT_API_KEY not set in environment variables."}
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": api_key}
    try:
        r = requests.get(url, headers=headers, timeout=20)
        r.raise_for_status()
        print(f"{GREEN}[SUCCESS] VirusTotal query complete.{RESET}")
        return r.json()
    except Exception as e:
        print(f"{RED}[ERROR] VirusTotal query failed: {e}{RESET}")
        return {"error": str(e)}


# --- Wayback Machine (historical snapshots) ---
def get_wayback_snapshots(domain):
    """
    Retrieves historical snapshots from the Wayback Machine.
    """
    print(f"{CYAN}[INFO] Querying Wayback Machine for {domain}...{RESET}")
    url = "https://web.archive.org/cdx/search/cdx"
    try:
        r = requests.get(url, params={"url": domain, "output": "json"}, timeout=20)
        if r.status_code == 200:
            data = r.json()
            print(
                f"{GREEN}[SUCCESS] Wayback Machine returned {len(data)-1} snapshots.{RESET}"
            )
            return data[1:] if len(data) > 1 else []
        print(f"{YELLOW}[WARN] Wayback Machine returned status {r.status_code}.{RESET}")
        return []
    except Exception as e:
        print(f"{RED}[ERROR] Wayback Machine query failed: {e}{RESET}")
        return {"error": str(e)}


# --- Main analysis function ---
def analyze(domain, selected_sources=None, progress_callback=None, structured=False):
    """Analyze selected sources for this domain.

    Set structured=True to receive SourceResult objects. The default preserves
    the legacy payload shape used by the CLI and report generators.
    """
    print(f"{MAGENTA}{BOLD}=== Starting OSINT Domain Analysis for {domain} ==={RESET}")
    results = run_sources({
        "whois": lambda: get_whois(domain),
        "dns": lambda: get_dns(domain),
        "subdomains_sublist3r": lambda: get_subdomains_sublist3r(domain),
        "subdomains_crtsh": lambda: get_crtsh_subdomains(domain),
        "hunter": lambda: hunter_domain_search(domain),
        "theharvester": lambda: theharvester_search(domain),
        "wayback": lambda: get_wayback_snapshots(domain),
        "shodan": lambda: shodan_scan(domain),
        "virustotal": lambda: vt_domain_report(domain),
    }, max_workers=4, selected_sources=selected_sources, on_source_done=progress_callback, structured=structured)
    print(f"{MAGENTA}{BOLD}=== Domain Analysis Complete ==={RESET}")

    # Clean up any temporary files created by theHarvester
    return results
>>>>>>> origin/main
