"""Compatibility shim: the shared contract now lives in hunter-shared.

Existing imports keep working during the migration; new code should
import from ``hunter_shared.common`` / ``hunter_shared.ui`` directly.
The suite branding helpers also come from ``hunter_shared.ui`` since
v0.1.1; the wrappers below pass this checkout's root as ``base_dir``
so the tool resolves its ``assets/infohunter-icon.svg`` and
``VERSION`` file. The shim is removed once every tool imports the
package directly.
"""
from pathlib import Path

from hunter_shared.common import (  # noqa: F401
    MAX_BUNDLE_BYTES,
    MAX_FINDINGS,
    SCHEMA,
    SEVERITIES,
    SUITE_APPS,
    load_bundle,
    make_bundle,
    safe_web_url,
    utc_now,
)
from hunter_shared.ui import BRAND, SUITE_URL, brand_css, t  # noqa: F401
from hunter_shared.ui import app_version as _app_version
from hunter_shared.ui import brand_icon_path as _brand_icon_path
from hunter_shared.ui import render_brand_footer as _render_brand_footer
from hunter_shared.ui import render_brand_header as _render_brand_header
from hunter_shared.ui import setup_page as _setup_page

BASE_DIR = Path(__file__).resolve().parent


def brand_icon_path(name: str):
    """Path to this app's SVG icon, or None when the asset is missing."""
    return _brand_icon_path(name, base_dir=BASE_DIR)


def app_version() -> str:
    """Version from the VERSION file in this checkout ('' if unreadable)."""
    return _app_version(base_dir=BASE_DIR)


def render_brand_header(name: str, subtitle: str) -> None:
    """Common header: eyebrow, title, subtitle, version + suite link."""
    _render_brand_header(name, subtitle, base_dir=BASE_DIR)


def render_brand_footer(name: str) -> None:
    """Common footer. Call once at the end of the page."""
    _render_brand_footer(name, base_dir=BASE_DIR)


def setup_page(name: str, subtitle: str, icon: str = "🔎") -> None:
    """Branded page setup for this checkout (icon/VERSION via base_dir)."""
    _setup_page(name, subtitle, icon, base_dir=BASE_DIR)


__all__ = [
    "SCHEMA", "MAX_BUNDLE_BYTES", "MAX_FINDINGS", "SEVERITIES", "SUITE_APPS",
    "utc_now", "safe_web_url", "load_bundle", "make_bundle",
    "t", "BRAND", "SUITE_URL", "brand_icon_path", "app_version",
    "brand_css", "render_brand_header", "render_brand_footer", "setup_page",
]
