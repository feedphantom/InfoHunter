# Security policy — InfoHunter

InfoHunter is a local-first tool in the Hunter suite. It is meant to run on
`127.0.0.1` under the analyst's control; the Streamlit interface has no
authentication and must not be exposed to the internet or shared networks.
That deployment assumption is documented, not a vulnerability.

## Reporting a vulnerability

Please report privately first:

1. Use GitHub's **Report a vulnerability** button under this repository's
   **Security** tab (private vulnerability reporting) if it is available.
2. If it is not available, open a minimal public issue titled
   `Security contact request` with **no** exploit details, indicators or
   personal data, and the maintainer will arrange a private channel.

Include: affected version/commit, a synthetic reproducer (invented data
only — never real case data, credentials, samples or live indicators),
impact, and any suggested fix. This is a personal open-source project:
reports are handled on a best-effort basis, with no bug bounty and no
guaranteed response time. Please allow a reasonable window to fix before
public disclosure.

## Scope

In scope: code in this repository — parsers of untrusted input, export
redaction, local storage handling, and anything that could leak analyst
data or credentials, execute untrusted content, or escape the local data
directory. API keys live in the local `.env` / theHarvester YAML and must never enter bundles, PDFs, logs or issues. Reports about key leakage into exports are especially welcome.

Out of scope: the documented localhost/no-auth deployment, third-party
source data quality (public OSINT/feeds can be wrong — findings are
unverified by design), and vulnerabilities in upstream dependencies
without a InfoHunter-specific impact (Dependabot tracks those; a heads-up is
still welcome).

## Supported versions

Only the latest release and `main` receive fixes. There are no backports.
