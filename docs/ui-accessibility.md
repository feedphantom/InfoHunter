# UI states, accessibility and appearance

Shared by the seven Hunter tools. The implementation is `hunter_shared.ui_states` in
the `hunter-shared` package; `ui_states.py` here is a thin compatibility
shim re-exporting it. The shared contract and suite branding
likewise come from
the `hunter-shared` package (v0.3.0, pinned by full commit SHA
`4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e`), with `hunter_common.py` as a thin local
compatibility shim re-exporting `hunter_shared.common` /
`hunter_shared.ui`.

## States (same language everywhere, ES/EN)

Use the catalogue instead of ad-hoc `st.info`/`st.error` text at the edges:

| Situation | Helper |
| --- | --- |
| Nothing yet / main action not run | `not_started_state()` |
| No results | `empty_state()` |
| No results for the current filters | `empty_state(filtered=True)` |
| A source failed, others fine | `source_unavailable(source, detail)` |
| A source answered with no records | `source_empty(source)` |
| Optional API key not configured (source not queried) | `missing_key("EXAMPLE_API_KEY")` |
| Waiting on a source | `with loading(source): ...` / `source_progress(done, total, source)` |
| Truncated / capped result | `partial_state(detail)` |
| Failure | `error_state(detail)` — says what failed and what to do next |

State boxes carry `role="status"`/`role="alert"` with `aria-live`, an icon
and text, so meaning never depends on colour alone. Messages follow the
suite rule: a valid-but-empty answer never claims absence of threats, and
a missing key means the source was not queried at all.

## Accessibility

- Palettes in `ui_states.PALETTES` are contrast-checked in
  `tests/test_ui_states.py` (WCAG 2.1 AA, ≥ 4.5:1 text, ≥ 3:1 focus).
  The old accent `#ff4b62` under white button text was 3.26:1, so
  `primaryColor` is now `#d92b47` (4.79:1) and links get their own
  per-theme `linkColor`.
- `:focus-visible` gets a 3px outline in a colour checked against both
  surfaces; `prefers-reduced-motion` disables animation/transitions.
- Tables should pass `alt=` (accessible name) and
  `row_height=table_row_height()` to `st.dataframe`; charts keep a text
  caption or table equivalent next to them.

### Keyboard shortcuts

Also listed in the sidebar (🎨 Appearance and accessibility → ⌨️).

| Keys | Action |
| --- | --- |
| Tab / Shift+Tab | Move between controls |
| Enter / Space | Activate the focused control |
| Esc | Close dialogs and dropdowns |
| Arrow keys | Move inside radio groups, selectors and tables |
| Ctrl/Cmd+Enter | Primary action of the view (search, analyse, poll) |
| Ctrl/Cmd+Shift+E | Main export of the view |
| R | Rerun the app (Streamlit built-in, when not typing) |
| C | Clear the cache (Streamlit built-in, when not typing) |

`R` and `C` are reserved by Streamlit and cannot be rebound. Render at
most one Ctrl/Cmd+Enter button per view so the shortcut is unambiguous.

## Light/dark and density — what Streamlit allows

Validated against Streamlit 1.68:

- **Light/dark is viable, but only through Streamlit's own switch.**
  `.streamlit/config.toml` defines `[theme.light]` and `[theme.dark]`;
  the viewer picks in the app menu (⋮ → Settings → Choose app theme) and
  Streamlit persists that choice in the browser. There is no Python API
  to change the theme at runtime, so the app cannot offer its own theme
  toggle that also recolours native widgets and dataframes — a CSS-only
  toggle would leave those behind and look broken. The sidebar caption
  tells the user where the real switch is, and `st.context.theme.type`
  lets our custom CSS follow the active theme.
- **Density is ours.** The sidebar selector (comfortable/compact) is
  persisted in the `?ui_density=` query parameter, so it survives reloads
  and can be bookmarked per tool; it is not shared across tools or
  browsers. Compact reduces spacing via CSS and row height via
  `st.dataframe(row_height=...)`; native widget internals (inputs,
  dataframe canvas) keep Streamlit's own sizing.
