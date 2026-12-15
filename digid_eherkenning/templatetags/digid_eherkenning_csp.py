"""
Optional Content-Security-Policy nonce support for our templates.

Supports both Django's built-in CSP (Django >= 6.0,
``django.middleware.csp.ContentSecurityPolicyMiddleware``) and the third party
`django-csp <https://pypi.org/project/django-csp/>`_ package. When neither is
installed/active, the tags render nothing.
"""

from importlib.util import find_spec

from django import template
from django.http import HttpRequest
from django.utils.html import format_html

try:  # Django >= 6.0
    from django.middleware.csp import get_nonce as _get_django_nonce
except ImportError:  # pragma: no cover - depends on the Django version
    _get_django_nonce = None

# Whether the optional django-csp package (the ``csp`` extra) is installed. This does
# not mean its middleware is active, so the request attribute is still checked.
HAS_DJANGO_CSP = find_spec("csp") is not None

register = template.Library()


def _get_csp_nonce(request: HttpRequest | None) -> str:
    """
    Return the CSP nonce for this request, or an empty string if there is none.

    Evaluating the (lazy) nonce is what signals the CSP middleware to include it in
    the response header, so only call this when the nonce will actually be rendered.
    """
    if request is None:
        return ""

    # django-csp sets a lazy ``request.csp_nonce`` in its middleware.
    if HAS_DJANGO_CSP and (nonce := getattr(request, "csp_nonce", None)) is not None:
        return str(nonce)

    # Django's built-in CSP middleware.
    if (
        _get_django_nonce is not None
        and (nonce := _get_django_nonce(request)) is not None
    ):
        return str(nonce)

    return ""


@register.simple_tag(takes_context=True)
def csp_nonce_attr(context: template.Context) -> str:
    """
    Render a ``nonce="..."`` attribute, or nothing at all.

    Usage::

        {% load digid_eherkenning_csp %}
        <script {% csp_nonce_attr %} src="..."></script>
    """
    request = getattr(context, "request", None) or context.get("request")
    if not (nonce := _get_csp_nonce(request)):
        return ""

    return format_html('nonce="{}"', nonce)
