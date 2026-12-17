# Changelog

All notable changes to InfoHunter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut; no tag or GitHub Release has
been published yet.

## [Unreleased]

### Added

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

## [0.1.0] - baseline (not yet tagged)

- Baseline recorded for the existing local-first application, before the
  first published release. Where the package already defined
  `__version__`, `VERSION` matches it.
