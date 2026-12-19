# Contributing to InfoHunter

InfoHunter is on-demand OSINT for domains, emails and usernames, part of the [Hunter suite](https://github.com/feedphantom/HunterSuite):
seven local-first CTI tools that exchange findings as `hunter.bundle/v1`
bundles. The suite's ground rules apply here too:

- **Local-first.** No telemetry, no accounts, and no network calls except
  the documented, user-triggered source queries.
- **No automatic attribution.** Observations, scores and source labels are
  presented as unverified until an analyst assesses them.
- **Synthetic data only** in tests, screenshots, demos and issues
  (`example.test`, `192.0.2.0/24`, invented names). Never commit real
  indicators, case data, credentials or samples.
- **ES/EN interface.** New user-facing strings ship in Spanish and English.

## Development setup

Requires Python 3.11 or later.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m unittest discover -s tests -q
```

Run the app locally with Streamlit on localhost only (the interface has no
authentication):

```bash
python -m streamlit run app.py --server.address 127.0.0.1
```

## Repository notes

- Dependencies are heavy (Sherlock, Maigret, Holehe, theHarvester on Python 3.14); install into a virtual environment and expect the full test suite to need them in CI.
- Never add a source that triggers password-recovery or account-registration flows, and state in the UI exactly what datum each source receives.
- Matching handles do not establish identity; keep that wording in new UI copy (ES/EN via `i18n.py`).

The suite's shared contract lives in the `hunter-shared` package
(v0.2.0, pinned by full commit SHA `f3da90318bef125f8499b62f547b0c02551b5ea0`
in `requirements.txt`, `requirements-lock.txt` and `pyproject.toml`).
`hunter_common.py` and `hunter_bridge.py` are thin local compatibility
shims re-exporting from `hunter_shared`; new code should import
`hunter_shared` directly, and shared-code changes land in
`hunter-shared` first. Bumping the pin is a reviewed PR that updates
both requirements files, `pyproject.toml`,
`tests/test_hunter_shared_pin.py` and the changelog in the same round,
or the pin check will fail.

## Pull requests

- Keep each PR to one coherent change, based on `main`, with tests for new
  behaviour (synthetic, offline) and a `CHANGELOG.md` entry under
  *Unreleased*.
- Update the README when behaviour, limits or setup change; state limits
  plainly instead of implying coverage that does not exist.
- CI (Ubuntu + Windows) must be green. Dependabot minor/patch updates
  auto-merge after green CI; major updates are reviewed manually.
- Security fixes: see [SECURITY.md](SECURITY.md) — please do not open a
  public issue with exploit details or real data.

By contributing you agree that your contribution is licensed under the
project's MIT license.
