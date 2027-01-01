# Changelog

All notable changes to InfoHunter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut; tags and GitHub Releases are published on GitHub.

## [Unreleased]

### Fixed

- Changelog check: corrected the grep pattern so added `Unreleased`
  entries are detected.

### Changed

- Release automation documented: a monthly workflow prepares the
  release PR from the `Unreleased` changelog entries (merge to
  publish; nothing is auto-merged), and a changelog check requires
  every PR to add its `Unreleased` entry (`no-changelog` label for
  docs/CI-only changes). `RELEASING.md` and the PR template updated
  to match; `release.yml` already creates the tag and GitHub
  Release on merge.

### Added

- Global-search coverage for the local query history (tanda 3):
  `osint/history_index.py` projects every saved domain/email/
  username/IP query into the shared Hunter index under the stable
  `info-history:` namespace (bounded facts per source, secret-shaped
  paths filtered again, no network), instead of the suite refresh
  only seeing PDF report names. The History view gains an explicit
  "index history" action, and deleting a query/indicator/all history
  also retires its index rows. Pruning only happens against a
  complete enumeration: a missing history directory, a corrupt file
  or the 5,000-finding cap indexes what exists but skips pruning,
  and rows from other routes (`report:`, `osint:`, case deliveries)
  are never pruned. Limit: only what the history recorded is
  searchable — analyses run with `INFOHUNTER_QUERY_HISTORY=0`, or
  before the history existed, are not recovered.

### Changed

- `hunter-shared` pin bumped to v0.3.0 (full commit SHA): FTS5 search
  engine in the shared index (multi-term/phrase/prefix queries, accent
  folding, BM25 ranking, snippets, severity/kind/entity-type/case/date
  filters, facets and index pruning helpers). No behaviour change in
  this tool beyond the shared search index.

## [0.3.0] - 2026-12-19

### Changed

- `ui_states.py` moved into `hunter-shared` v0.2.0
  (`hunter_shared.ui_states`, pin bumped by full commit SHA); the
  local file is now a thin compatibility shim re-exporting it,
  like `hunter_common.py` / `hunter_bridge.py`. No behaviour
  change.

- Documentation cleanup after the `hunter-shared` migration:
  `RELEASING.md`, `CONTRIBUTING.md`, `README.md`, `docs/` and the pull
  request template no longer describe the retired
  `shared_code_manifest.json` / vendored `hunter_common.py` copies;
  they now document the thin local shims and the `hunter-shared`
  v0.1.1 pin by full commit SHA.

- Migration to the shared `hunter-shared` package (v0.1.1, pinned by
  full commit SHA in `requirements.txt`, `requirements-lock.txt` and
  `pyproject.toml`), following the DetectionHunter pilot:
  `hunter_common.py` and `hunter_bridge.py` are now thin
  compatibility shims re-exporting from `hunter_shared.common` /
  `hunter_shared.bridge` / `hunter_shared.ui`, including the suite
  branding helpers (`setup_page`, brand header/footer, icon/version
  resolution via this checkout as `base_dir`), so
  `shared_code_manifest.json` is retired in favour of a pin test.
  Optional extras (`requirements-osint-tools.txt`,
  `requirements-pdf.txt`) unchanged. Bundle/index contract unchanged;
  rollback is reverting this change.

- Suite visual polish: common dark theme, header/footer with version and suite link, and a per-tool SVG icon/favicon (shared crosshair system). README corrected to seven tools with release links; `run.sh` added for macOS/Linux plus `run.ps1` and `requirements-lock.txt` added.

### Added

- Infrastructure pivots in the IP/indicator section, no key needed:
  expansive crt.sh by domain (subdomains, sibling names on shared
  certificates, bounded certificates) and by certificate organization,
  Wayback CDX URL history (collapsed, capped; the domain-analysis Wayback
  source is bounded the same way), Common Crawl latest-index URL history,
  ASN/prefix expansion with announced ranges and BGP neighbours through
  BGPView + RIPEstat (partial degradation recorded), and a direct
  favicon-hash (Shodan-style mmh3, pure Python) + TLS-certificate probe of
  the exact entered host over HTTPS with no redirects followed and
  private/reserved resolution refused. JARM is documented as not included.
- Opt-in keyed sources, never queried without their key and rate-limited
  locally: VirusTotal existing reports for domain/IP/URL/hash (nothing
  submitted; the domain-analysis source shares the limiter and redacts its
  key from errors), urlscan.io past-scan search (no scan ever submitted),
  and CIRCL Passive DNS historical records with the active resolver
  disabled (CIRCL-approved credentials, not a self-service free key).
  New Settings fields `URLSCAN_API_KEY`, `CIRCL_PDNS_USERNAME` and
  `CIRCL_PDNS_PASSWORD`; keys are redacted from evidence and errors.
- MISP event export next to every STIX 2.1 download: unpublished,
  organisation-only distribution, undefined threat level, no IDS-flagged
  attributes, deterministic UUIDv5 ids, same redaction as the bundle.

- **📥 Importar CTI / Import CTI** section: preview a third-party STIX 2.1
  bundle or MISP event (10 MiB / 5,000-object caps) as an unverified
  `hunter.bundle/v1` bundle with provenance, redaction/skip reporting and
  the usual CaseHunter handoff; declared confidence/`to_ids` are never
  adopted and MISP attachment payloads are never imported.
- `CONTRIBUTING.md`, `SECURITY.md` (private reporting via GitHub's Security
  tab, synthetic reproducers only) and issue/PR templates.

- Local, deletable query history and comparison for domain, email,
  username and IP analyses (**Historial / History** view, ES/EN):
  bounded per-source facts (no secret-shaped keys, errors as state),
  change summary after each analysis, per-source comparison of any two
  queries of the same indicator with not-comparable sources called out,
  and deletion of one query, one indicator or the whole history.
  `INFOHUNTER_QUERY_HISTORY=0` disables recording. Domain snapshots
  remain the detailed domain view.

- Unified PDF template for domain/email/username reports: cover,
  contents, executive summary, consistent tables, header/footer with
  pagination and date, sources consulted with consultation time,
  limitations and a visible unverified mark, in Spanish and English
  (email/username were English-only canvas reports). Email reports
  include breach metadata/counts only: credential values and
  Intelligence X previews are omitted.
- TLP classification selector (CLEAR/GREEN/AMBER/RED, default AMBER)
  for analysis and public-exposure exports: banner/watermark and
  metadata in the PDF, `tlp`/`classification` bundle metadata, and a
  STIX 2.1 marking definition on every object. Sharing instruction
  only; files are not encrypted.
- Keyless email/username sources in **Análisis**: GitLab and Keybase public
  profiles and an opt-in, bounded WhatsMyName site check (150 sites,
  cached dataset, username sent as profile-page GET, no registrations or
  recoveries) for usernames; Gravatar by email hash (never in clear),
  keys.openpgp.org published-key presence, GitHub public email search,
  local disposable-domain matching against a cached public list, and
  MX/SPF/DMARC of the email domain for emails. The tab states what each
  source sends; matching handles never establish identity.

- Keyless OSINT sources in the IP/indicator section: Shodan InternetDB
  (observed ports, CPEs, tags and associated vulnerabilities for a public
  IP) and BGPView (announced prefix/ASN and RIR context, next to the
  existing RIPEstat), plus OpenPhish community-feed matching for a URL,
  downloaded and compared locally so the URL is never sent to OpenPhish.
- abuse.ch URLhaus and ThreatFox lookups for a URL, domain, IP or hash,
  with dates, threat/malware family and confidence when available.
  abuse.ch has required a free Auth-Key since 2025-06-30, so these two
  use `ABUSECH_AUTH_KEY` (Settings or temporary) and say so clearly
  instead of querying without one. Listings stay unverified community
  reports; absence never establishes safety and indicator URLs are
  never visited.

## [0.2.0] - 2026-12-17

### Added

- STIX 2.1 export next to every `hunter.bundle/v1` download (analysis,
  public exposure and IP reputation): identity, report, observables and
  `unknown`-type indicators, and finding notes with bounded redacted
  evidence. Every finding is labeled unverified with no confidence
  assessment, ids are deterministic, and provider secrets, breach previews
  and local paths stay out. No automatic attribution and no TLP marking;
  see the README for the exact limits.

- Versioned-release groundwork: `VERSION`, this changelog and
  `RELEASING.md`, so HunterSuite can pin known-good combinations of the
  suite once tags are published.
- Shared-code divergence check: `shared_code_manifest.json` pins the
  SHA-256 of `hunter_common.py` and `hunter_bridge.py` (copied across the
  suite) and `tests/test_shared_code_manifest.py` enforces it in the
  existing CI, with any pre-existing divergence recorded explicitly.

- Domain snapshots with a diff since the last analysis of the same domain.
- Cross-enrichment warning when an entity already appears in the shared local index (prior mentions, read-only and local-only; a prior mention does not establish identity or attribution).
- Shared code unified across the suite: every repository now carries
  the same `hunter_common.py` (suite sidebar includes ReverseHunter)
  and the same `hunter_bridge.py` (including the prior-mentions
  helpers), with `shared_code_manifest.json` back to `canonical`
  for both files. No behaviour change beyond the sidebar entry and
  the newly available bridge helpers.

### Changed

- Dependencies updated through Dependabot's minor-and-patch group,
  including Streamlit 1.50 to 1.68. Conditional pins in
  `requirements.txt` keep installs resolvable on Python 3.11 and 3.14
  (older `contourpy`/`numpy` below 3.12; split `certifi`/`PyYAML` pins
  below vs. from 3.14).

## [0.1.0] - baseline (not yet tagged)

- Baseline recorded for the existing local-first application, before the
  first published release. Where the package already defined
  `__version__`, `VERSION` matches it.
