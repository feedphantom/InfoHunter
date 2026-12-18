"""Streamlit editor which never sends saved credential values to the browser."""
from __future__ import annotations

import hashlib
from pathlib import Path

import streamlit as st

from i18n import translate as tr
from osint.config import clear_harvester_config_path, save_harvester_config_path
from osint.harvester_config import HarvesterConfigError, read_config, resolve_config_path, update_config

ENV_PATH = Path(__file__).resolve().parents[1] / ".env"
_SNAPSHOT = "hv_loaded_config"
_PATH = "hv_editor_path"
_SCOPE = "hv_editor_scope"
_PENDING_PATH = "hv_editor_pending_path"
_FLASH = "hv_editor_flash"
_AUTOLOAD = "hv_editor_autoload"
_SECRET_PREFIXES = ("hv_value_", "hv_clear_", "hv_extra_")


def _clear_inputs():
    for key in list(st.session_state):
        if key.startswith(_SECRET_PREFIXES):
            del st.session_state[key]


def _safe_error(error):
    code = getattr(error, "code", "write_failed")
    messages = {
        "invalid_path": "La ruta no es válida para este sistema operativo.",
        "unreadable": "No se puede leer el archivo. Revisa la ruta y los permisos.",
        "invalid_yaml": "El YAML no es válido o contiene claves duplicadas. Corrige el archivo y vuelve a cargarlo.",
        "invalid_structure": "Se necesita un objeto YAML con la sección apikeys y una estructura válida.",
        "conflict": "El archivo cambió desde que lo cargaste. Vuelve a cargarlo antes de guardar.",
        "missing": "El archivo no existe. Puedes crearlo con la plantilla del editor.",
        "invalid_change": "El valor o el campo no es válido. Introduce una credencial en una sola línea.",
        "write_failed": "No se pudo guardar. Revisa la carpeta y los permisos de escritura.",
    }
    return tr(messages.get(code, messages["write_failed"]))


def _load(path):
    snapshot = read_config(path)
    _clear_inputs()
    st.session_state[_SNAPSHOT] = snapshot
    st.session_state.pop(_SCOPE, None)
    return snapshot


def _use(snapshot):
    try:
        save_harvester_config_path(snapshot.path, env_path=ENV_PATH)
        return True
    except (OSError, ValueError):
        st.warning(tr("El YAML está disponible, pero no se pudo guardar su ruta en .env. Revisa los permisos de InfoHunter."))
        return False


def _save(snapshot, changes, clear):
    try:
        updated = update_config(snapshot.path, changes, clear, expected_fingerprint=snapshot.fingerprint, create=not snapshot.exists)
    except (HarvesterConfigError, OSError) as error:
        st.error(_safe_error(error))
        return
    st.session_state[_SNAPSHOT] = updated
    if _use(updated):
        st.session_state[_FLASH] = tr("Archivo de theHarvester guardado y seleccionado para los próximos análisis.")
    else:
        st.session_state[_FLASH] = tr("YAML guardado. Selecciona de nuevo la ruta cuando puedas escribir en .env.")
    # Reset before widgets are instantiated on the next run. Do not retain typed keys.
    st.session_state["hv_editor_reset"] = True
    st.rerun()


def render_harvester_editor():
    # Read once on entry, not on every Streamlit rerun: keep unsaved inputs and
    # the original fingerprint so concurrent changes still reject stale saves.
    requested_autoload = bool(st.session_state.pop(_AUTOLOAD, False))
    fresh_entry = _PATH not in st.session_state
    if st.session_state.pop("hv_editor_reset", False):
        _clear_inputs()
    if _PENDING_PATH in st.session_state:
        st.session_state[_PATH] = st.session_state.pop(_PENDING_PATH)
    if message := st.session_state.pop(_FLASH, None):
        st.success(message)

    st.markdown("#### theHarvester · api-keys.yaml")
    st.caption(tr("El archivo detectado se carga automáticamente al abrir Configuración. Puedes indicar otra ruta. Los valores guardados no se muestran; dejar un campo vacío conserva su valor."))
    active_valid = True
    try:
        active = resolve_config_path()
    except (HarvesterConfigError, OSError) as error:
        active_valid = False
        active = Path.home() / ".theHarvester" / "api-keys.yaml"
        st.warning(_safe_error(error))
    st.caption(tr("Archivo utilizado en los análisis de InfoHunter:" if active_valid else "Ruta sugerida para este equipo:"))
    st.code(str(active), language=None)
    if _PATH not in st.session_state:
        st.session_state[_PATH] = str(active)
    entry = st.text_input(tr("Ruta del YAML de theHarvester"), key=_PATH,
                          help=tr("Admite rutas absolutas, espacios, ~ y variables de entorno. Las rutas relativas parten de la carpeta de InfoHunter."))
    st.caption(tr("Windows: C:\\Users\\usuario\\.theHarvester\\api-keys.yaml · Linux: /home/usuario/.theHarvester/api-keys.yaml"))
    try:
        selected = resolve_config_path(entry) if entry.strip() else None
    except (HarvesterConfigError, OSError):
        selected = None
    snapshot = st.session_state.get(_SNAPSHOT)
    if snapshot is not None and snapshot.path != selected:
        _clear_inputs()
        st.session_state.pop(_SNAPSHOT, None)
        st.session_state.pop(_SCOPE, None)
        snapshot = None

    if (fresh_entry or requested_autoload) and active_valid and selected == active:
        try:
            snapshot = _load(active)
        except (HarvesterConfigError, OSError) as error:
            st.session_state.pop(_SNAPSHOT, None)
            _clear_inputs()
            st.error(_safe_error(error))
            snapshot = None

    load_col, use_col, auto_col = st.columns(3)
    if load_col.button(tr("Cargar archivo"), key="hv_load", disabled=selected is None, width="stretch"):
        try:
            snapshot = _load(selected)
        except (HarvesterConfigError, OSError) as error:
            st.session_state.pop(_SNAPSHOT, None)
            _clear_inputs()
            st.error(_safe_error(error))
            snapshot = None
    if use_col.button(tr("Usar esta ruta"), key="hv_use", disabled=snapshot is None or not snapshot.exists, width="stretch"):
        try:
            current = read_config(snapshot.path)
            if not current.exists:
                raise HarvesterConfigError("missing", "Missing file")
            if _use(current):
                st.session_state[_SNAPSHOT] = current
                st.session_state[_FLASH] = tr("Ruta de theHarvester guardada para los próximos análisis.")
                st.session_state["hv_editor_reset"] = True
                st.rerun()
        except (HarvesterConfigError, OSError) as error:
            st.error(_safe_error(error))
    if auto_col.button(tr("Usar detección automática"), key="hv_auto", width="stretch"):
        try:
            clear_harvester_config_path(env_path=ENV_PATH)
            _clear_inputs()
            st.session_state.pop(_SNAPSHOT, None)
            st.session_state.pop(_SCOPE, None)
            st.session_state[_PENDING_PATH] = str(resolve_config_path())
            st.session_state[_AUTOLOAD] = True
            st.rerun()
        except (HarvesterConfigError, OSError) as error:
            st.error(_safe_error(error))
    snapshot = st.session_state.get(_SNAPSHOT)
    if snapshot is None:
        st.caption(tr("Pulsa Cargar archivo para editar sus proveedores. Puedes indicar también un archivo que todavía no exista."))
        return
    if not snapshot.exists:
        st.info(tr("El archivo no existe. Guardar creará el archivo y las carpetas necesarias con una plantilla vacía."))
    st.caption(tr("Al guardar se conservan los valores y campos no editados. El formato y los comentarios YAML se normalizan."))
    providers = sorted({field.path[0] for field in snapshot.fields}, key=str.casefold)
    if providers:
        provider_key = "hv_editor_provider"
        if st.session_state.get(provider_key) not in providers:
            configured = {field.path[0] for field in snapshot.fields if field.configured}
            st.session_state[provider_key] = next((name for name in providers if name in configured), providers[0])
        provider = st.selectbox(tr("Proveedor de theHarvester"), providers, key=provider_key)
        scope = (str(snapshot.path), snapshot.fingerprint, provider)
        if st.session_state.get(_SCOPE) != scope:
            _clear_inputs()
            st.session_state[_SCOPE] = scope
        chosen = [field for field in snapshot.fields if field.path[0] == provider]
        with st.form("hv_provider_form", clear_on_submit=False):
            changes, cleared = {}, []
            for field in chosen:
                token = hashlib.sha256(repr((str(snapshot.path), field.path)).encode()).hexdigest()[:20]
                name_col, value_col, clear_col = st.columns([1.3, 2.2, 1])
                name_col.text(" / ".join(field.path[1:]) or provider)
                name_col.caption(tr("Valor guardado" if field.configured else "Sin valor"))
                changes[field.path] = value_col.text_input(tr("Nuevo valor"), type="password", value="", key="hv_value_"+token,
                    placeholder=tr("Vacío: conservar valor"), label_visibility="collapsed")
                if clear_col.checkbox(tr("Eliminar valor"), key="hv_clear_"+token, disabled=not field.configured):
                    cleared.append(field.path)
            saved = st.form_submit_button(tr("Guardar cambios y usar archivo" if snapshot.exists else "Crear archivo y usarlo"), type="primary")
        if saved:
            _save(snapshot, changes, cleared)
    with st.expander(tr("Añadir proveedor o campo")):
        with st.form("hv_extra_form", clear_on_submit=False):
            provider = st.text_input(tr("Nombre del proveedor"), key="hv_extra_provider", max_chars=120)
            field = st.text_input(tr("Nombre del campo"), value="key", key="hv_extra_field", max_chars=120)
            value = st.text_input(tr("Valor del campo nuevo"), type="password", key="hv_extra_value")
            add = st.form_submit_button(tr("Añadir y guardar campo"))
        if add:
            if not provider.strip() or not field.strip() or not value.strip():
                st.warning(tr("Completa proveedor, campo y valor para añadirlo."))
            else:
                _save(snapshot, {(provider.strip(), field.strip()): value}, ())
