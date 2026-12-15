.. _settings:

=============
Configuration
=============

Security considerations
-----------------------

**Client IP address**

django-digid-eherkenning extracts the client IP address from the ``X-Forwarded-For``
HTTP request header. This is a common and popular header for reverse-proxy
configurations, however, it **can** be spoofed by the end-user.

Users of this library are responsible for sanitizing the value of this header. If
possible, configure your web-server to set this header rather than append to it,
or apply other sanitations to drop untrusted entries/parts.

If this header is not set or empty, we instead get the value from ``REMOTE_ADDR``.

.. note:: django-ipware is **not** suitable for security-sensitive usage as it does a
   best-effort attempt at obtaining the client IP.

**Protecting metadata endpoints**

The metadata URLs are open by design to facilitate sharing these URLs with identity
providers or other interested parties. Because the metadata is generated on the fly,
there is a Denial-of-Service risk. We recommend to protect these URLs at the web-server
level by:

* applying an IP address allow-list
* applying HTTP Basic Auth
* setting up rate-limiting

This concerns the following paths:

* ``reverse("metadata:digid")``
* ``reverse("metadata:eherkenning")``
* ``reverse("metadata:eh-dienstcatalogus")``

**Content Security Policy (CSP)**

The ``<script>`` tags in the templates shipped with this
library (the SAML POST-binding auto-submit page and the DigiD mock pages) get a
``nonce`` attribute when a CSP nonce is available for the request. Both
`django-csp <https://pypi.org/project/django-csp/>`_ (``request.csp_nonce``) and the
built-in CSP support of Django 6.0+ (``ContentSecurityPolicyMiddleware``) are supported.
Neither is required: without a CSP middleware, no ``nonce`` attribute is rendered.
For django-csp, install the ``csp`` extra to get a supported version (4.0 or newer):

.. code-block:: bash

    pip install django-digid-eherkenning[csp]

.. note:: The scripts are served from your own ``STATIC_URL``, so a
   policy allowing ``'self'`` (or your static files host) already permits them. The
   nonce is only needed for stricter policies that don't, for example nonce-based
   policies using ``'strict-dynamic'``, where browsers ignore ``'self'`` and host
   allowlists.

To make use of it, add the nonce source to your policy, e.g. with django-csp:

.. code-block:: python

    from csp.constants import NONCE, SELF

    CONTENT_SECURITY_POLICY = {
        "DIRECTIVES": {
            "script-src": [SELF, NONCE],
        },
    }

or with Django's built-in CSP:

.. code-block:: python

    from django.utils.csp import CSP

    SECURE_CSP = {
        "script-src": [CSP.SELF, CSP.NONCE],
    }

You can use the same mechanism in your own (overridden) templates:

.. code-block:: django

    {% load digid_eherkenning_csp %}
    <script {% csp_nonce_attr %} src="..."></script>


Django settings
---------------

.. warning:: Before 0.5.0, django-digid-eherkenning was settings driven. This has been
   moved to database configuration. The ``DIGID`` and ``EHERKENNING`` settings have been
   removed.


``DIGID_SESSION_AGE``
  Maximum duration that a session is valid for when authenticating with DigiD, in
  seconds. Defaults to 900 (15 minutes).

  DigiD requires sessions to expire after 15 minutes or less of inactivity.

  .. note:: This setting is a last resort and it will expire after 15 minutes even if
     there is user activity. Typically you want to define a middleware in your project
     to extend the session duration while there is still activity.
