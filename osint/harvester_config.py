"""Safe editing and subprocess selection of theHarvester's separate YAML keys.

No secret values are exposed by the snapshots returned to the dashboard. YAML
updates preserve unrelated data, but PyYAML normalizes formatting and comments.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import shutil
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

import yaml
from filelock import FileLock, Timeout

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH_ENV = "THEHARVESTER_API_KEYS_PATH"
MISSING_FINGERPRINT = "missing"
MAX_CONFIG_BYTES = 1024 * 1024
MAX_CONFIG_NODES = 10_000


class HarvesterConfigError(ValueError):
    """A safe error code/message, without YAML excerpts or credential values."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class ConfigField:
    path: tuple[str, ...]
    label: str
    configured: bool


@dataclass(frozen=True)
class ConfigSnapshot:
    path: Path
    exists: bool
    fingerprint: str
    fields: tuple[ConfigField, ...]


class _UniqueSafeLoader(yaml.SafeLoader):
    pass


def _unique_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            if key in result:
                raise yaml.YAMLError("Duplicate mapping key")
            result[key] = loader.construct_object(value_node, deep=deep)
        except TypeError:
            raise yaml.YAMLError("Invalid mapping key") from None
    return result


_UniqueSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping
)


def _native_path(value) -> Path:
    text = os.fspath(value).strip()
    if not text or "\x00" in text:
        raise HarvesterConfigError("invalid_path", "Specify a configuration file path.")
    # Accept both familiar variable spellings on either OS, without translating
    # absolute paths for an OS on which they cannot refer to the same file.
    text = re.sub(r"%([^%]+)%", lambda match: os.environ.get(match[1], match[0]), text)
    text = os.path.expandvars(os.path.expanduser(text))
    if (os.name != "nt" and PureWindowsPath(text).drive) or (
        os.name == "nt" and text.startswith("/") and not text.startswith("//")
    ):
        raise HarvesterConfigError("invalid_path", "Use an absolute path for this operating system.")
    try:
        path = Path(text)
        return (path if path.is_absolute() else ROOT / path).resolve()
    except (OSError, ValueError, RuntimeError):
        raise HarvesterConfigError("invalid_path", "The configuration file path is invalid.") from None


def _package_template() -> Path | None:
    try:
        spec = importlib.util.find_spec("theHarvester")
        if spec is not None and spec.origin:
            return Path(spec.origin).parent / "data" / "api-keys.yaml"
    except (ImportError, ValueError, AttributeError):
        pass
    return None


def config_candidates() -> list[Path]:
    """Discover native locations; an explicit configured path always comes first."""
    paths = []
    if os.environ.get(CONFIG_PATH_ENV, "").strip():
        paths.append(_native_path(os.environ[CONFIG_PATH_ENV]))
    paths.append(Path.home() / ".theHarvester" / "api-keys.yaml")
    if os.name != "nt":
        paths.extend((Path("/etc/theHarvester/api-keys.yaml"),
                      Path("/usr/local/etc/theHarvester/api-keys.yaml")))
    template = _package_template()
    if template is not None:
        paths.append(template)
    executable = shutil.which("theHarvester")
    if executable:
        executable_dir = Path(executable).resolve().parent
        paths.extend((executable_dir / "api-keys.yaml",
                      executable_dir.parent / "theHarvester" / "data" / "api-keys.yaml",
                      executable_dir.parent / "share" / "theHarvester" / "api-keys.yaml"))
    return list(dict.fromkeys(path.resolve() for path in paths))


def resolve_config_path(value=None) -> Path:
    """Expand a selected native path; relative paths are based on the app root."""
    if value is not None and str(value).strip():
        return _native_path(value)
    if os.environ.get(CONFIG_PATH_ENV, "").strip():
        return _native_path(os.environ[CONFIG_PATH_ENV])
    candidates = [path.resolve() for path in config_candidates()]
    # The bundled template supplies new-file fields, not the default write target.
    template = _package_template()
    template = template.resolve() if template is not None else None
    return next((path for path in candidates if path != template and path.is_file()), candidates[0])


def _parse(contents: bytes) -> dict:
    if len(contents) > MAX_CONFIG_BYTES:
        raise HarvesterConfigError("invalid_structure", "The configuration file exceeds the 1 MiB size limit.")
    try:
        config = yaml.load(contents.decode("utf-8-sig"), Loader=_UniqueSafeLoader)
    except (yaml.YAMLError, UnicodeError, RecursionError):
        raise HarvesterConfigError("invalid_yaml", "The configuration is not valid YAML or has duplicate keys.") from None
    if not isinstance(config, dict) or not isinstance(config.get("apikeys"), dict):
        raise HarvesterConfigError("invalid_structure", "The YAML must contain an apikeys mapping.")
    # Materialize aliases as independent values with a visit budget, so neither
    # recursive nor exponentially expanding aliases can exhaust the dashboard.
    visited = 0
    def independent(node, ancestors=frozenset(), depth=0):
        nonlocal visited
        visited += 1
        if visited > MAX_CONFIG_NODES or depth > 32 or id(node) in ancestors:
            raise HarvesterConfigError("invalid_structure", "The YAML configuration is too deeply nested or recursive.")
        if isinstance(node, dict):
            if any(not isinstance(key, str) for key in node):
                raise HarvesterConfigError("invalid_structure", "Configuration mapping names must be strings.")
            return {key: independent(value, ancestors | {id(node)}, depth + 1)
                    for key, value in node.items()}
        if isinstance(node, list):
            return [independent(value, ancestors | {id(node)}, depth + 1) for value in node]
        return node
    return independent(config)


def _template() -> dict:
    path = _package_template()
    if path is not None:
        try:
            config = _parse(path.read_bytes())
            # A template never seeds a new file with an accidentally populated key.
            def empty(node):
                if isinstance(node, dict):
                    return {key: empty(value) for key, value in node.items()}
                if isinstance(node, list):
                    return [empty(value) for value in node]
                return None if isinstance(node, str) or node is None else node
            return {"apikeys": empty(config["apikeys"])}
        except (OSError, HarvesterConfigError):
            pass
    return {"apikeys": {provider: {"key": None} for provider in (
        "github", "hunter", "shodan", "virustotal", "securityTrails", "intelx"
    )} | {"censys": {"token": None, "organization_id": None},
         "tomba": {"key": None, "secret": None}}}


def _fields(config, credential_paths=()) -> dict[tuple[str, ...], ConfigField]:
    result = {}
    def walk(node, path=()):
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, (*path, key))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, (*path, str(index)))
        elif path and (isinstance(node, str) or node is None or path in credential_paths):
            # A YAML number/bool in a known credential slot is still present and
            # must be replaceable/clearable, without returning its plaintext.
            configured = bool(node.strip()) if isinstance(node, str) else node is not None
            result[path] = ConfigField(path, " / ".join(path), configured)
    walk(config["apikeys"])
    return result


def _read_bytes(path: Path) -> bytes | None:
    try:
        with path.open("rb") as handle:
            contents = handle.read(MAX_CONFIG_BYTES + 1)
        if len(contents) > MAX_CONFIG_BYTES:
            raise HarvesterConfigError("invalid_structure", "The configuration file exceeds the 1 MiB size limit.")
        return contents
    except FileNotFoundError:
        return None
    except OSError:
        raise HarvesterConfigError("unreadable", "The configuration file cannot be read.") from None


def _fingerprint(contents) -> str:
    return MISSING_FINGERPRINT if contents is None else hashlib.sha256(contents).hexdigest()


def _snapshot(path, contents, config=None) -> ConfigSnapshot:
    fields = _fields(_template())
    if config is not None:
        # Upstream accepts case-insensitive provider aliases. Keep actual file
        # spelling in editable paths and avoid a second empty template provider.
        providers = config["apikeys"]
        remapped = {}
        for field_path in fields:
            provider = field_path[0]
            if provider not in providers:
                aliases = [name for name in providers if name.casefold() == provider.casefold()]
                if len(aliases) == 1:
                    provider = aliases[0]
            actual_path = (provider, *field_path[1:])
            remapped[actual_path] = ConfigField(actual_path, " / ".join(actual_path), False)
        fields = remapped
        fields.update(_fields(config, fields))
    return ConfigSnapshot(path, contents is not None, _fingerprint(contents), tuple(fields.values()))


def read_config(path=None) -> ConfigSnapshot:
    """Read configuration metadata only; missing files have an empty template."""
    selected = resolve_config_path(path)
    contents = _read_bytes(selected)
    return _snapshot(selected, contents, _parse(contents) if contents is not None else None)


def _set_field(config, path, value):
    if not isinstance(path, tuple) or not path or any(not isinstance(part, str) or not part for part in path):
        raise HarvesterConfigError("invalid_change", "A credential field path is invalid.")
    current = config["apikeys"]
    for index, part in enumerate(path):
        last = index == len(path) - 1
        if isinstance(current, dict):
            if last:
                if isinstance(current.get(part), (dict, list)):
                    break
                current[part] = value
                return
            if part not in current or current[part] is None:
                current[part] = {}
            current = current[part]
        elif isinstance(current, list) and part.isdecimal() and int(part) < len(current):
            if last:
                if isinstance(current[int(part)], (dict, list)):
                    break
                current[int(part)] = value
                return
            current = current[int(part)]
        else:
            break
    raise HarvesterConfigError("invalid_change", "The credential field is not an editable scalar.")


def update_config(path, changes: Mapping[tuple[str, ...], str] | None = None,
                  clear: Iterable[tuple[str, ...]] = (), *, expected_fingerprint: str,
                  create: bool = False) -> ConfigSnapshot:
    """Apply explicit replacements/clears atomically, rejecting stale snapshots.

    Blank replacements leave keys untouched. Clearing is always explicit. New
    files and missing parent directories require explicit create=True and the
    fingerprint='missing'. Newly created directories have mode 0700 on POSIX.
    """
    selected = resolve_config_path(path)
    temporary_path = None
    try:
        if create:
            missing_directories = []
            current = selected.parent
            while not current.exists():
                missing_directories.append(current)
                current = current.parent
            for directory in reversed(missing_directories):
                directory.mkdir(mode=0o700, exist_ok=True)
        with FileLock(str(selected) + ".infohunter.lock", timeout=3):
            contents = _read_bytes(selected)
            if _fingerprint(contents) != expected_fingerprint:
                raise HarvesterConfigError("conflict", "The configuration changed. Reload it before saving.")
            if contents is None and not create:
                raise HarvesterConfigError("missing", "Create the missing configuration file explicitly before saving.")
            config = _parse(contents) if contents is not None else _template()
            cleared = set(clear)
            for field_path in cleared:
                _set_field(config, field_path, None)
            for field_path, value in (changes or {}).items():
                if not isinstance(value, str) or "\n" in value or "\r" in value or "\x00" in value:
                    raise HarvesterConfigError("invalid_change", "Credential values must be single-line text.")
                if value.strip() and field_path not in cleared:
                    _set_field(config, field_path, value.strip())
            serialized = yaml.safe_dump(config, allow_unicode=True, sort_keys=False).encode("utf-8")
            with tempfile.NamedTemporaryFile(mode="wb", dir=selected.parent,
                                             prefix=".infohunter-keys-", delete=False) as handle:
                temporary_path = Path(handle.name)
                if os.name != "nt":
                    os.chmod(temporary_path, 0o600)
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            if _fingerprint(_read_bytes(selected)) != expected_fingerprint:
                raise HarvesterConfigError("conflict", "The configuration changed. Reload it before saving.")
            if contents is None:
                # Atomic create without clobbering a file created concurrently.
                try:
                    os.link(temporary_path, selected)
                except FileExistsError:
                    raise HarvesterConfigError("conflict", "The configuration changed. Reload it before saving.") from None
            else:
                os.replace(temporary_path, selected)
            return _snapshot(selected, serialized, config)
    except HarvesterConfigError:
        raise
    except (OSError, Timeout, yaml.YAMLError):
        raise HarvesterConfigError("write_failed", "The configuration could not be saved. Check its directory and permissions.") from None
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def subprocess_environment(config_path, runtime_directory) -> dict[str, str]:
    """Stage selected keys in the pinned upstream loader's home for one child.

    Upstream has no arbitrary-file CLI flag. POSIX Path.expanduser uses HOME;
    Windows uses USERPROFILE. Neither variable is changed in this process.
    The private directory also isolates theHarvester's history database.
    """
    selected = resolve_config_path(config_path)
    contents = _read_bytes(selected)
    if contents is None:
        raise HarvesterConfigError("missing", "The selected theHarvester configuration file does not exist.")
    _parse(contents)
    child_home = Path(runtime_directory).resolve() / "home"
    config_directory = child_home / ".theHarvester"
    config_directory.mkdir(parents=True, mode=0o700)
    staged = config_directory / "api-keys.yaml"
    descriptor = os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(contents)
    return {**os.environ, "HOME": str(child_home), "USERPROFILE": str(child_home)}
