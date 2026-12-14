import importlib
import re
import sys

from django.shortcuts import render
from django.template.loader import render_to_string
from django.test import RequestFactory
from django.urls import reverse

import pytest

from digid_eherkenning.templatetags import digid_eherkenning_csp

TEMPLATES = [
    "digid_eherkenning/post_binding.html",
    "digid_eherkenning/mock/base.html",
]

NONCE_ATTR_RE = re.compile(r'nonce="([^"]+)"')
HEADER_NONCE_RE = re.compile(r"'nonce-([^']+)'")


def _render(request, template_name):
    return render(request, template_name, {"url": "https://example.com", "form": ""})


@pytest.mark.parametrize("template_name", TEMPLATES)
def test_no_csp_renders_without_nonce(rf: RequestFactory, template_name):
    response = _render(rf.get("/"), template_name)

    assert b"nonce=" not in response.content


@pytest.mark.parametrize("template_name", TEMPLATES)
def test_render_without_request(template_name):
    content = render_to_string(
        template_name, {"url": "https://example.com", "form": ""}
    )

    assert "nonce=" not in content


@pytest.mark.parametrize("template_name", TEMPLATES)
def test_request_nonce_attribute_is_rendered(
    rf: RequestFactory, monkeypatch, template_name
):
    monkeypatch.setattr(digid_eherkenning_csp, "HAS_DJANGO_CSP", True)
    request = rf.get("/")
    request.csp_nonce = "s3cr3t"

    response = _render(request, template_name)

    nonces = NONCE_ATTR_RE.findall(response.content.decode())
    assert nonces
    assert set(nonces) == {"s3cr3t"}


@pytest.fixture
def django_csp_not_installed(monkeypatch):
    """
    Simulate django-csp not being installed.
    """
    monkeypatch.setitem(sys.modules, "csp", None)
    importlib.reload(digid_eherkenning_csp)
    assert not digid_eherkenning_csp.HAS_DJANGO_CSP
    yield
    monkeypatch.undo()
    importlib.reload(digid_eherkenning_csp)


@pytest.mark.usefixtures("django_csp_not_installed")
@pytest.mark.parametrize("template_name", TEMPLATES)
def test_request_nonce_attribute_ignored_without_django_csp(
    rf: RequestFactory, template_name
):
    request = rf.get("/")
    request.csp_nonce = "s3cr3t"

    response = _render(request, template_name)

    assert b"nonce=" not in response.content


def _assert_header_matches_template(response):
    body_nonces = set(NONCE_ATTR_RE.findall(response.content.decode()))
    header_nonces = set(HEADER_NONCE_RE.findall(response["Content-Security-Policy"]))
    assert len(body_nonces) == 1
    assert body_nonces == header_nonces


@pytest.fixture(params=["django-builtin", "django-csp"])
def csp_middleware(request, settings):
    """
    Enable a nonce-based CSP, using either Django's built-in CSP or django-csp.
    """
    match request.param:
        case "django-builtin":
            pytest.importorskip("django.middleware.csp")
            from django.utils.csp import CSP

            middleware = "django.middleware.csp.ContentSecurityPolicyMiddleware"
            settings.SECURE_CSP = {"script-src": [CSP.SELF, CSP.NONCE]}
        case "django-csp":
            pytest.importorskip("csp.middleware")
            from csp.constants import NONCE, SELF

            middleware = "csp.middleware.CSPMiddleware"
            settings.CONTENT_SECURITY_POLICY = {
                "DIRECTIVES": {"script-src": [SELF, NONCE]}
            }

    settings.MIDDLEWARE = [*settings.MIDDLEWARE, middleware]


@pytest.mark.django_db
@pytest.mark.usefixtures("csp_middleware")
@pytest.mark.parametrize(
    ("url_name", "config_fixture"),
    [("digid:login", "digid_config"), ("eherkenning:login", "eherkenning_config")],
)
def test_login_views_render_nonce(client, request, url_name, config_fixture):
    """
    The login views must render the POST binding template with the request, otherwise
    the nonce is silently lost.
    """
    request.getfixturevalue(config_fixture)

    response = client.get(reverse(url_name))

    assert response.status_code == 200
    _assert_header_matches_template(response)


@pytest.mark.usefixtures("csp_middleware")
def test_mock_idp_login_view_renders_nonce(client, settings):
    settings.ROOT_URLCONF = "tests.project.mock_urls"
    settings.DIGID_MOCK_APP_TITLE = "Mock app"

    response = client.get(
        reverse("digid-mock:login"),
        {"acs": "/acs", "next": "/next", "cancel": "/cancel"},
    )

    assert response.status_code == 200
    _assert_header_matches_template(response)
