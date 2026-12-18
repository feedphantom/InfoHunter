## What changes

<!-- One coherent change. Link the issue/improvement it implements. -->

## Limits and honesty checks

<!-- What does this deliberately NOT do? Any new network call, data leaving
     the machine, or assessment wording? Imported/source data must stay
     unverified; no automatic attribution. -->

## Tests

- [ ] New/changed behaviour covered by synthetic, offline tests
- [ ] Full suite passes locally (`python -m unittest discover -s tests -q`)
- [ ] `CHANGELOG.md` updated under *Unreleased*
- [ ] README updated if behaviour/limits/setup changed
- [ ] New UI strings in ES and EN
- [ ] No real indicators, case data, credentials or samples anywhere
- [ ] If `hunter_common.py`/`hunter_bridge.py` changed: replicated in the
      other repos and shared-code manifest updated
