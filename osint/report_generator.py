"""Public compatibility facade for all PDF report helpers.

ReportLab is an optional extra ([pdf] / requirements-pdf.txt): importing
this module must not require it. The PDF generators raise a clear error
when it is missing; the console ``show_results_*`` helpers are part of the
same modules, so they share the requirement.
"""

_INSTALL_HINT = (
    "PDF reports need the optional [pdf] extra: "
    "pip install -r requirements-pdf.txt / Los informes PDF necesitan el "
    "extra opcional [pdf]: pip install -r requirements-pdf.txt"
)


def _load(module, name):
    try:
        import importlib

        return getattr(importlib.import_module(module), name)
    except ImportError as error:
        raise RuntimeError(_INSTALL_HINT) from error


def _delegate(module, name):
    def call(*args, **kwargs):
        return _load(module, name)(*args, **kwargs)

    call.__name__ = name
    return call


_fit_pdf_line = _delegate("osint.pdf_common", "_fit_pdf_line")
_report_path = _delegate("osint.pdf_common", "_report_path")
col_widths = _delegate("osint.pdf_common", "col_widths")
generate_osint_pdf_username = _delegate("osint.pdf_username", "generate_osint_pdf_username")
show_results_username = _delegate("osint.pdf_username", "show_results_username")
generate_osint_pdf_email = _delegate("osint.pdf_email", "generate_osint_pdf_email")
show_results_email = _delegate("osint.pdf_email", "show_results_email")
format_whois_date = _delegate("osint.pdf_domain", "format_whois_date")
generate_osint_pdf_domain = _delegate("osint.pdf_domain", "generate_osint_pdf_domain")
show_results_domain = _delegate("osint.pdf_domain", "show_results_domain")
