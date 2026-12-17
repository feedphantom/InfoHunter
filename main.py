"""Command-line entry point; the analyzers and reports remain reusable modules."""

import argparse

import osint.tls  # Load the system CA store before importing request clients.
from dotenv import load_dotenv

from osint import domain_analyzer, email_analyzer, report_generator, username_analyzer
from osint.input_validation import validate_target


BANNER = r"""

#### ##    ## ########  #######  ##     ## ##     ## ##    ## ######## ######## ########  
 ##  ###   ## ##       ##     ## ##     ## ##     ## ###   ##    ##    ##       ##     ## 
 ##  ####  ## ##       ##     ## ##     ## ##     ## ####  ##    ##    ##       ##     ## 
 ##  ## ## ## ######   ##     ## ######### ##     ## ## ## ##    ##    ######   ########  
 ##  ##  #### ##       ##     ## ##     ## ##     ## ##  ####    ##    ##       ##   ##   
 ##  ##   ### ##       ##     ## ##     ## ##     ## ##   ###    ##    ##       ##    ##  
#### ##    ## ##        #######  ##     ##  #######  ##    ##    ##    ######## ##     ##                                                          
                                                              
                                                                OSINT Intelligence Suite
                                                                    by SweetNight19 🕵️‍♂️

"""


MENU = """
What type of analysis do you want to perform? 🤔

1️⃣  Analyze username on social networks
2️⃣  Check email breach exposure
3️⃣  Collect public information about a domain/company
4️⃣  Exit

Select an option (1-4): """


ANALYZERS = {
    "Usuario": username_analyzer.analyze,
    "Email": email_analyzer.analyze,
    "Dominio": domain_analyzer.analyze,
}
REPORTERS = {
    "Usuario": report_generator.show_results_username,
    "Email": report_generator.show_results_email,
    "Dominio": report_generator.show_results_domain,
}


def _report_domain_snapshot(target, results):
    """Save the local domain snapshot and summarize the diff, if any."""
    try:
        from osint.domain_snapshots import record_snapshot

        summary = record_snapshot(target, results)
    except Exception as error:  # noqa: BLE001 - the analysis result stands
        print(f"⚠️  Domain snapshot could not be saved ({type(error).__name__}).")
        return
    if not summary["saved"]:
        if summary["reason"] == "no_comparable_data":
            print("ℹ️  No domain snapshot saved: no comparable subdomains, "
                  "DNS or certificates in this analysis.")
        return
    diff = summary["diff"]
    if diff is None:
        counts = summary["counts"]
        print(f"💾 First local domain snapshot saved "
              f"({counts['subdomains']} subdomains, "
              f"{counts['certificates']} certificates). "
              "The next analysis will show changes.")
        return
    dns_changes = sum(len(change["added"]) + len(change["removed"])
                      for change in diff["dns"].values())
    print(f"💾 Domain snapshot saved. Changes since {diff['previous_at']}: "
          f"+{len(diff['subdomains']['added'])}/"
          f"-{len(diff['subdomains']['removed'])} subdomains, "
          f"{dns_changes} DNS record change(s), "
          f"{len(diff['certificates']['new'])} new certificate(s), "
          f"{len(diff['certificates']['expired'])} expired.")
    if diff["not_comparable"]:
        print("ℹ️  Not compared (missing in one analysis): "
              + ", ".join(diff["not_comparable"]) + ".")


def run_analysis(kind, value):
    """Validate, execute, and report through the shared CLI workflow."""
    target = validate_target(kind, value)
    results = ANALYZERS[kind](target)
    REPORTERS[kind](results, target)
    if kind == "Dominio":
        _report_domain_snapshot(target, results)
    return results


def analyze_by_params(args):
    """Run the analysis requested by argparse, if one was supplied."""
    for attribute, kind in (
        ("username", "Usuario"),
        ("email", "Email"),
        ("domain", "Dominio"),
    ):
        target = getattr(args, attribute, None)
        if target:
            try:
                run_analysis(kind, target)
            except ValueError as error:
                print(f"❌ {error}")
                raise SystemExit(2) from error
            return
    print("❌ No valid parameter provided. Use -h for help.")


def _build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "InfoHunter OSINT Suite\n\n"
            "Examples:\n"
            "  python main.py -d example.com\n"
            "  python main.py -e user@example.com\n"
            "  python main.py -u johndoe\n"
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-u", "--username", help="Username to analyze on social networks")
    group.add_argument("-e", "--email", help="Email address to search for breaches")
    group.add_argument("-d", "--domain", help="Domain or company to collect public information")
    return parser


def main():
    load_dotenv()
    args = _build_parser().parse_args()
    if args.username or args.email or args.domain:
        analyze_by_params(args)
        return

    print(BANNER)
    while True:
        try:
            choice = input(MENU).strip()
            if choice == "4":
                print("👋 See you soon!")
                return
            if choice not in {"1", "2", "3"}:
                print("❌ Invalid option. Please try again.\n")
                continue

            kind, prompt = {
                "1": ("Usuario", "🔎 Enter the username to analyze: "),
                "2": ("Email", "📧 Enter the email address to search: "),
                "3": ("Dominio", "🌐 Enter the domain or company: "),
            }[choice]
            run_analysis(kind, input(prompt))
        except ValueError as error:
            print(f"❌ {error}")
        except KeyboardInterrupt:
            print("\n👋 Interrupted by user. Exiting...")
            return
        except Exception as error:
            print(f"⚠️  Analysis failed ({type(error).__name__}).")


if __name__ == "__main__":
    main()
