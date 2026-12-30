from __future__ import annotations

import pytest

from core_os.hitl import PublicBindForbiddenError, validate_review_bind


@pytest.mark.parametrize("host", ["127.0.0.1", "100.64.0.0", "100.64.0.1", "100.100.100.100", "100.127.255.255"])
def test_allowed_private_binds(host):
    assert validate_review_bind(host, 8443) == (host, 8443)


@pytest.mark.parametrize("host", [
    "0.0.0.0", "::", "8.8.8.8", "1.1.1.1", "203.0.113.7",       # wildcard and public
    "100.63.255.255", "100.128.0.0",                           # just outside 100.64.0.0/10
    "10.0.0.5", "172.16.0.1", "192.168.1.10", "169.254.1.1",   # LAN / link-local: not the review net
    "127.0.0.2", "::1", "::ffff:127.0.0.1", "2001:db8::1",     # only IPv4 127.0.0.1 is loopback-allowed
    "localhost", "review.example.com", "", " 127.0.0.1", "127.0.0.1 ",
])
def test_everything_else_is_refused(host):
    with pytest.raises(PublicBindForbiddenError):
        validate_review_bind(host, 8443)


@pytest.mark.parametrize("host", [None, 127001])
def test_non_string_host_refused(host):
    with pytest.raises(PublicBindForbiddenError):
        validate_review_bind(host, 8443)


@pytest.mark.parametrize("port", [0, 65536, -1, True, "8443", 8443.0])
def test_bad_port(port):
    with pytest.raises(ValueError):
        validate_review_bind("127.0.0.1", port)


def test_public_bind_error_is_a_core_os_error():
    from core_os.errors import CoreOSError
    assert issubclass(PublicBindForbiddenError, CoreOSError)
