# Calidad y contrato del bundle / Quality and bundle contract

## ES

- **Lint**: `ruff` con la configuración de `pyproject.toml`
  (`F`, `I`, `UP`, `B`; `E501` y `ruff format --check` aún no se exigen
  porque los textos ES/EN largos y el formato heredado necesitan una
  pasada mecánica aparte). Comando: `python -m ruff check .`
- **Cobertura**: umbral mínimo (`fail_under = 60`) en
  `pyproject.toml`, unos puntos por debajo de la línea base medida el
  2026-12-18. Es un trinquete: se sube cuando mejora, no se baja para
  poner la CI en verde. Comandos:
  `python -m coverage run -m unittest discover -s tests` y
  `python -m coverage report`.
- **Herramientas de desarrollo**: `python -m pip install -r requirements-dev.txt`
  (equivale al extra `[dev]` de `pyproject.toml`).
- **Contrato del bundle** (`hunter.bundle/v1`):
  `tests/test_bundle_contract.py` genera un bundle sintético con el
  productor real de esta herramienta, lo valida contra el contrato que
  CaseHunter exige al importar (tipos de entidad, severidades, campos
  obligatorios) y lo indexa/encola con el shim local de
  `hunter_bridge.py` (que re-exporta `hunter_shared.bridge`, del
  paquete `hunter-shared` v0.1.1 pinneado por SHA completo) en un
  directorio temporal. Sin red. El contrato
  entre repos de verdad (generar en cada herramienta e importar en
  CaseHunter/HunterSuite) vive en `HunterSuite/contract/bundle_contract.py`
  y necesita el job de workflow de abajo.

### Workflow pendiente de aplicar por la web de GitHub

El token de la app de GitHub no tiene permiso `workflows`, así que
`.github/workflows/tests.yml` no se puede subir por el conector. Este es
el contenido exacto a aplicar en la web (en APTHunter sustituye a
`ci.yml`, que hay que borrar en el mismo paso web para unificar nombre y
matriz con el resto de la suite):

```yaml
name: Tests

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  unit-tests:
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, windows-latest]
        python-version: ["3.11", "3.12", "3.13", "3.14"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - name: Install project dependencies
        run: python -m pip install -r requirements.txt
      - name: Install optional extras (osint-tools + pdf)
        run: python -m pip install -r requirements-osint-tools.txt -r requirements-pdf.txt
      - name: Install dev tools (ruff + coverage)
        run: python -m pip install -r requirements-dev.txt
      - name: Lint (ruff)
        run: python -m ruff check .
      - name: Run unit tests with coverage threshold
        run: |
          python -m coverage run -m unittest discover -s tests -v
          python -m coverage report
```

## EN

- **Lint**: `ruff` configured in `pyproject.toml` (`F`, `I`, `UP`, `B`;
  `E501` and `ruff format --check` are not enforced yet because the long
  ES/EN strings and legacy formatting need a separate mechanical pass).
  Command: `python -m ruff check .`
- **Coverage**: minimum threshold (`fail_under = 60`) in
  `pyproject.toml`, a few points below the baseline measured on
  2026-12-18. It is a ratchet: raise it as coverage improves, never
  lower it to go green. Commands:
  `python -m coverage run -m unittest discover -s tests` and
  `python -m coverage report`.
- **Dev tools**: `python -m pip install -r requirements-dev.txt`
  (same as the `[dev]` extra in `pyproject.toml`).
- **Bundle contract** (`hunter.bundle/v1`):
  `tests/test_bundle_contract.py` builds a synthetic bundle with this
  tool's real producer, validates it against the contract CaseHunter
  enforces on import (entity types, severities, required fields) and
  indexes/queues it through the local `hunter_bridge.py` shim
  (re-exporting `hunter_shared.bridge` from the `hunter-shared`
  v0.1.1 package, pinned by full commit SHA) in a temporary
  directory. No network. The true cross-repo contract
  (generate in every tool, import into CaseHunter/HunterSuite) lives in
  `HunterSuite/contract/bundle_contract.py` and needs the workflow job
  above.

### Workflow still to apply through the GitHub web UI

The GitHub App token lacks the `workflows` permission, so
`.github/workflows/tests.yml` cannot be pushed through the connector.
The exact content to apply on the web is in the Spanish section above
(in APTHunter it replaces `ci.yml`, which must be deleted in the same
web step to unify the name and matrix with the rest of the suite).
