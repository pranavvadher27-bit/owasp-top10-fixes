"""
Flaw #5 (OWASP A05:2021 - Security Misconfiguration): the app shipped
with debug mode forced on (which exposes an interactive debugger and
stack traces) and a hardcoded session secret committed to source
control. Fixed: debug is off unless FLASK_DEBUG=1, and the secret key
comes from the environment or is randomly generated.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module


def test_debug_mode_is_off_by_default():
    assert app_module.app.debug is False


def test_secret_key_is_not_the_old_hardcoded_value():
    assert app_module.app.secret_key != "super-secret-key-123"
    assert len(app_module.app.secret_key) >= 32


def test_no_hardcoded_secret_in_source():
    source = open(app_module.__file__).read()
    assert "super-secret-key-123" not in source
