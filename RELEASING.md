# Releasing

This repository is versioned with [Semantic Versioning](https://semver.org/)
and its history is recorded in `CHANGELOG.md`
([Keep a Changelog](https://keepachangelog.com/) format). The current
version lives in the `VERSION` file; where a package defines
`__version__`, keep it in sync with `VERSION`.

No release has been published yet. `VERSION` records the pre-release
baseline and the `## [X.Y.Z] - baseline (not yet tagged)` changelog
section is history, not a published release: the first published tag
will be the version chosen in step 2 below, never the baseline itself.

## Cutting a release (maintainer checklist)

A release is a mechanical step once `Unreleased` is up to date; every
user-visible change should already have added its changelog entry in
the pull request that introduced it.

1. Preflight on `main`: CI green; `CHANGELOG.md` `Unreleased` lists
   every user-visible change since the baseline/last tag (honest
   limits included, synthetic/demo data labelled as such);
   `shared_code_manifest.json` shows `canonical` for both shared
   files, or any `known-divergence` is explicitly accepted in the
   release notes.
2. Choose the version: patch for fixes only, minor for added
   features (the usual case while `Unreleased` has an `Added`
   section), major for a breaking bundle/index/schema change. While
   the baseline is `0.x`, a breaking change bumps the minor instead.
3. Open one release pull request that only: bumps `VERSION` (and
   `__version__` if present) to the chosen version, moves the
   `Unreleased` entries under `## [X.Y.Z] - YYYY-MM-DD`, and leaves a
   fresh empty `## [Unreleased]` section above it. CI must be green
   (the manifest test also checks `VERSION` against the changelog).
4. Merge it, then in the GitHub web UI create tag `vX.Y.Z` on the
   merge commit and a GitHub Release from that tag, using the
   `## [X.Y.Z]` changelog section verbatim as the notes. Never move
   or reuse a published tag; a mistake means a new patch release.
5. After publishing, update HunterSuite's pinned known-good suite
   combination to this version and re-run its end-to-end demo before
   announcing the combination as tested.

## Shared code

`hunter_common.py` and `hunter_bridge.py` are copied into every Hunter
repository. `shared_code_manifest.json` pins their SHA-256 hashes and
`tests/test_shared_code_manifest.py` enforces them in the existing CI.
Changing a shared file therefore requires updating the manifest here and
propagating the same change (and canonical hash) to the other
repositories, or recording a `known-divergence` entry with a reason.
The longer-term shared-package proposal lives in HunterSuite
(`docs/shared-package-proposal.md`); until it is adopted, vendoring
plus this manifest is the supported mechanism.
