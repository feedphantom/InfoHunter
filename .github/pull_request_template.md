## What changes

<!-- One coherent change. Link the issue/improvement it implements. -->

## Limits and honesty checks

<!-- What does this deliberately NOT do? Any new network call, data leaving
     the machine, or assessment wording? Imported/source data must stay
     unverified; no automatic attribution. -->

## Changelog

<!-- Add your line to CHANGELOG.md under *Unreleased* (Added/Changed/
     Fixed) in this same PR: the monthly release PR mounts itself from
     those entries. Docs/CI-only change? Apply the `no-changelog`
     label instead. The changelog check enforces this. -->

## Tests

- [ ] New/changed behaviour covered by synthetic, offline tests
- [ ] Full suite passes locally (`python -m unittest discover -s tests -q`)
- [ ] `CHANGELOG.md` updated under *Unreleased*
- [ ] README updated if behaviour/limits/setup changed
- [ ] New UI strings in ES and EN
- [ ] No real indicators, case data, credentials or samples anywhere
- [ ] If the `hunter-shared` pin changed: both requirements files,
      `pyproject.toml`, `tests/test_hunter_shared_pin.py` and the
      changelog updated in the same PR (full commit SHA, no tag)
