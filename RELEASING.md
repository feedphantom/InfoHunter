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
   limits included, synthetic/demo data labelled as such); the
   `hunter-shared` pin is the intended release (v0.1.1, full commit
   SHA `62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8` in `requirements.txt`,
   `requirements-lock.txt` and `pyproject.toml`), or any pin bump is
   explicitly accepted in the release notes.
2. Choose the version: patch for fixes only, minor for added
   features (the usual case while `Unreleased` has an `Added`
   section), major for a breaking bundle/index/schema change. While
   the baseline is `0.x`, a breaking change bumps the minor instead.
3. Open one release pull request that only: bumps `VERSION` (and
   `__version__` if present) to the chosen version, moves the
   `Unreleased` entries under `## [X.Y.Z] - YYYY-MM-DD`, and leaves a
   fresh empty `## [Unreleased]` section above it. CI must be green
   (the `hunter-shared` pin test also checks the installed package
   version, the full-SHA pin and `VERSION` against the changelog).
4. Merge it, then in the GitHub web UI create tag `vX.Y.Z` on the
   merge commit and a GitHub Release from that tag, using the
   `## [X.Y.Z]` changelog section verbatim as the notes. Never move
   or reuse a published tag; a mistake means a new patch release.
5. After publishing, update HunterSuite's pinned known-good suite
   combination to this version and re-run its end-to-end demo before
   announcing the combination as tested.

## Shared code

The suite's shared contract lives in the `hunter-shared` package,
pinned here at v0.1.1 by full commit SHA
`62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8` in `requirements.txt`,
`requirements-lock.txt` and `pyproject.toml`.
`hunter_common.py` and `hunter_bridge.py` are thin local compatibility
shims re-exporting from `hunter_shared.common` / `hunter_shared.bridge`
/ `hunter_shared.ui`; new code should import `hunter_shared` directly.
`tests/test_hunter_shared_pin.py` enforces the pin (installed version
and full 40-hex SHA) in the existing CI. Bumping the pin is a reviewed
pull request that updates both requirements files, `pyproject.toml`,
the pinned version in that test and the changelog in the same round;
shared-code changes themselves land in `hunter-shared` first and are
never copied into this repository.
