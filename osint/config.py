<<<<<<< HEAD
"""Application settings and secret lookup in one place."""

from dataclasses import dataclass, field
import os
from pathlib import Path
from typing import Mapping

from dotenv import set_key, unset_key


API_KEYS = {
    "HIBP_API_KEY": "Have I Been Pwned",
    "BREACHDIRECTORY_API_KEY": "BreachDirectory",
    "INTELX_KEY": "Intelligence X",
    "SHODAN_API_KEY": "Shodan",
    "VT_API_KEY": "VirusTotal",
    "HUNTER_API_KEY": "Hunter.io",
    "ABUSEIPDB_API_KEY": "AbuseIPDB",
}


@dataclass(frozen=True)
class Settings:
    """Environment-backed settings; secret values are never included in repr."""

    _api_keys: Mapping[str, str] = field(repr=False)

    @classmethod
    def from_environment(cls, environ=None) -> "Settings":
        environment = os.environ if environ is None else environ
        return cls({
            name: str(environment.get(name, "")).strip()
            for name in API_KEYS
        })

    def api_key(self, name: str) -> str | None:
        if name not in API_KEYS:
            raise KeyError(f"Unknown API key setting: {name}")
        return self._api_keys.get(name) or None

    def api_key_status(self) -> list[dict[str, str]]:
        return [
            {
                "Servicio": label,
                "Estado": "Configurada" if self._api_keys.get(name) else "No configurada",
            }
            for name, label in API_KEYS.items()
        ]


def get_api_key(name: str) -> str | None:
    """Read one known provider secret without caching environment state."""
    return Settings.from_environment().api_key(name)


def save_api_keys(values: Mapping[str, str], remove=(), env_path=None) -> Path:
    """Save only recognized provider keys to the local, gitignored .env file.

    Empty values leave existing keys untouched. Keys listed in ``remove`` are deleted.
    """
    keys_to_remove = set(remove)
    unknown = (set(values) | keys_to_remove) - set(API_KEYS)
    if unknown:
        raise KeyError(f"Unknown API key setting: {sorted(unknown)[0]}")

    path = Path(env_path) if env_path is not None else Path(__file__).resolve().parents[1] / ".env"
    path.parent.mkdir(parents=True, exist_ok=True)
    for name in keys_to_remove:
        unset_key(str(path), name, quote_mode="never")
    for name, value in values.items():
        normalized = str(value).strip()
        if not normalized or name in keys_to_remove:
            continue
        if "\n" in normalized or "\r" in normalized:
            raise ValueError("API keys must fit on a single line.")
        set_key(str(path), name, normalized, quote_mode="auto")

    try:
        path.chmod(0o600)
    except OSError:
        # Windows access is governed by ACLs; chmod is best effort across platforms.
        pass
    return path


def save_harvester_config_path(value, env_path=None) -> Path:
    """Persist only the selected YAML path; credentials stay in their YAML file."""
    from osint.harvester_config import CONFIG_PATH_ENV, resolve_config_path
    selected = resolve_config_path(value)
    if any(char in str(selected) for char in ("\n", "\r", "\x00")):
        raise ValueError("The configuration path must fit on one line.")
    path = Path(env_path) if env_path is not None else Path(__file__).resolve().parents[1] / ".env"
    path.parent.mkdir(parents=True, exist_ok=True)
    set_key(str(path), CONFIG_PATH_ENV, str(selected), quote_mode="always")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    os.environ[CONFIG_PATH_ENV] = str(selected)
    return selected


def clear_harvester_config_path(env_path=None) -> None:
    """Return to normal discovery without changing the configured credential file."""
    from osint.harvester_config import CONFIG_PATH_ENV
    path = Path(env_path) if env_path is not None else Path(__file__).resolve().parents[1] / ".env"
    if path.exists():
        unset_key(str(path), CONFIG_PATH_ENV, quote_mode="never")
    os.environ.pop(CONFIG_PATH_ENV, None)
=======
"""Application settings and secret lookup in one place."""

from dataclasses import dataclass, field
import os
from typing import Mapping


API_KEYS = {
    "HIBP_API_KEY": "Have I Been Pwned",
    "BREACHDIRECTORY_API_KEY": "BreachDirectory",
    "INTELX_KEY": "Intelligence X",
    "SHODAN_API_KEY": "Shodan",
    "VT_API_KEY": "VirusTotal",
    "HUNTER_API_KEY": "Hunter.io",
}


@dataclass(frozen=True)
class Settings:
    """Environment-backed settings; secret values are never included in repr."""

    _api_keys: Mapping[str, str] = field(repr=False)

    @classmethod
    def from_environment(cls, environ=None) -> "Settings":
        environment = os.environ if environ is None else environ
        return cls({
            name: str(environment.get(name, "")).strip()
            for name in API_KEYS
        })

    def api_key(self, name: str) -> str | None:
        if name not in API_KEYS:
            raise KeyError(f"Unknown API key setting: {name}")
        return self._api_keys.get(name) or None

    def api_key_status(self) -> list[dict[str, str]]:
        return [
            {
                "Servicio": label,
                "Estado": "Configurada" if self._api_keys.get(name) else "No configurada",
            }
            for name, label in API_KEYS.items()
        ]


def get_api_key(name: str) -> str | None:
    """Read one known provider secret without caching environment state."""
    return Settings.from_environment().api_key(name)
>>>>>>> origin/main
