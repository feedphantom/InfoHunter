# Releasing

This repository is versioned with [Semantic Versioning](https://semver.org/)
and its history is recorded in `CHANGELOG.md`
([Keep a Changelog](https://keepachangelog.com/) format). The current
version lives in the `VERSION` file; where a package defines
`__version__`, keep it in sync with `VERSION`.

No release has been published yet: `VERSION` records the pre-release
baseline so the first tag is a deliberate, reviewed step.

## Cutting a release (maintainer, in the GitHub web UI)

1. Move the `Unreleased` entries in `CHANGELOG.md` under a new
   `## [X.Y.Z] - YYYY-MM-DD` heading and bump `VERSION` (and
   `__version__` if present) in the same pull request. CI must be green.
2. After merging, create a tag `vX.Y.Z` on the merge commit and a GitHub
   Release from that tag, using the changelog section as the notes.
3. HunterSuite should pin the combination of suite versions it was tested
   with, so a known-good set can be installed together.

## Shared code

`hunter_common.py` and `hunter_bridge.py` are copied into every Hunter
repository. `shared_code_manifest.json` pins their SHA-256 hashes and
`tests/test_shared_code_manifest.py` enforces them in the existing CI.
Changing a shared file therefore requires updating the manifest here and
propagating the same change (and canonical hash) to the other
repositories, or recording a `known-divergence` entry with a reason.
