from __future__ import annotations

import hashlib
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from core_os.dr_storage.errors import StorageConfigError, StorageError, StorageHttpError
from core_os.dr_storage.r2_s3_transport import R2Transport, sign
from core_os.dr_storage.wire import Request, call, encode
from core_os.secret_broker import redact

from core_os.dr_storage.stdlib_http import http_call
from .support import NOW, R2_ENV, FakeR2

# AWS's published SigV4 examples for S3. The access key ID is not part of the signature, so it is replaced here.
AWS = {"access_key": "test-id", "secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "region": "us-east-1",
       "now": datetime(2013, 5, 24, tzinfo=timezone.utc)}
HOST = "examplebucket.s3.amazonaws.com"


@pytest.mark.parametrize("path,query,headers,signature", [
    ("/test.txt", {}, {"Range": "bytes=0-9"}, "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"),
    ("/", {"lifecycle": ""}, {}, "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"),
    ("/", {"max-keys": "2", "prefix": "J"}, {}, "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"),
])
def test_signature_matches_published_aws_vectors(path, query, headers, signature):
    _, signed = sign("GET", HOST, path, query, headers, b"", **AWS)
    assert signed["authorization"].endswith(f"Signature={signature}")


def test_put_vector_covers_body_and_key_encoding():
    headers = {"Date": "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY"}
    _, signed = sign("PUT", HOST, "/test$file.text", {}, headers, b"Welcome to Amazon S3.", **AWS)
    assert signed["authorization"].endswith("98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd")
    assert encode("a b/ü~", "/") == "a%20b/%C3%BC~"


def make(http=None):
    http = http or FakeR2()
    return R2Transport.from_env(R2_ENV, http, now=lambda: NOW), http


def test_round_trip_paged_listing_and_delete():
    r2, http = make()
    for n in range(5):
        r2.put(f"AMB/{n}", bytes([n]))
    r2.put("BDB/x", b"x")
    assert r2.names("AMB/") == [f"AMB/{n}" for n in range(5)] and len(r2.names("")) == 6
    assert r2.get("AMB/3") == b"\x03"
    r2.delete("AMB/3")
    assert "AMB/3" not in http.objects


def test_request_shape():
    r2, http = make()
    r2.put("AMB/a", b"body")
    sent = http.requests[0]
    assert sent.url == f"https://{'0' * 32}.r2.cloudflarestorage.com/test-bucket/AMB/a"
    assert sent.headers["x-amz-content-sha256"] == hashlib.sha256(b"body").hexdigest()
    assert sent.headers["x-amz-date"] == "20261231T020000Z" and "/auto/s3/aws4_request" in sent.headers["authorization"]


def test_never_overwrites():
    r2, http = make()
    r2.put("AMB/a", b"1")
    with pytest.raises(StorageHttpError, match="412"):
        r2.put("AMB/a", b"2")
    assert http.objects["AMB/a"] == b"1"


@pytest.mark.parametrize("name", list(R2_ENV))
def test_any_missing_setting_fails_closed(name):
    for bad in ({**R2_ENV, name: ""}, {k: v for k, v in R2_ENV.items() if k != name}):
        with pytest.raises(StorageConfigError, match=name):
            R2Transport.from_env(bad, FakeR2())


@pytest.mark.parametrize("change", [{"R2_ACCOUNT_ID": "evil.example/x"}, {"R2_BUCKET": "../other"}])
def test_malformed_settings_cannot_change_the_host_or_path(change):
    with pytest.raises(StorageConfigError):
        R2Transport.from_env({**R2_ENV, **change}, FakeR2())


@pytest.mark.parametrize("name", ["", "../x", "/x", "a/../b", "a//b", "a?b"])
def test_unsafe_object_names_send_nothing(name):
    r2, http = make()
    for action in (lambda: r2.put(name, b""), lambda: r2.get(name), lambda: r2.delete(name)):
        with pytest.raises(StorageError, match="unsafe"):
            action()
    assert http.requests == []


def test_failures_are_errors_and_carry_no_details():
    def boom(request, timeout_s):
        raise TimeoutError(f"{request.url} {request.headers}")
    r2, _ = make(boom)
    with pytest.raises(StorageError) as caught:
        r2.get("AMB/a")
    assert str(caught.value) == "r2 unreachable (TimeoutError)"
    r2, http = make()
    http.force = 403
    with pytest.raises(StorageHttpError) as denied:
        r2.names("")
    assert denied.value.status == 403


@pytest.mark.parametrize("body", [b"", b"<x>", b"<R/>", b"<R><IsTruncated>true</IsTruncated></R>"])
def test_incomplete_listing_is_an_error_not_an_empty_list(body):
    from core_os.dr_storage.wire import Response
    r2, _ = make(lambda request, timeout_s: Response(200, body))
    with pytest.raises(StorageError):
        r2.names("")


def test_secret_is_never_shown():
    r2, http = make()
    r2.put("AMB/a", b"1")
    text = repr(r2) + repr(http.requests[0]) + redact("k=" + R2_ENV["R2_SECRET_ACCESS_KEY"])
    assert R2_ENV["R2_SECRET_ACCESS_KEY"] not in text and "Signature" not in text


class Handler(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):
        self.seen.append((self.path, self.headers.get("x-test"), self.rfile.read(int(self.headers["content-length"]))))
        if self.path == "/slow":
            time.sleep(1)
        self.send_response({"/moved": 302, "/denied": 403}.get(self.path, 200))
        self.send_header("Location", "/stolen")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture()
def server(monkeypatch):
    from core_os.dr_storage import stdlib_http
    monkeypatch.setattr(stdlib_http, "ALLOW_LOOPBACK_HTTP", True)  # local test server only
    Handler.seen = []
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    thread.join()
    httpd.server_close()


def test_network_client_over_a_real_socket(server):
    good = call(http_call, "x", Request("POST", server + "/a", {"x-test": "1"}, b"hi"))
    assert good.body == b"ok" and Handler.seen == [("/a", "1", b"hi")]
    for path, status in (("/denied", 403), ("/moved", 302)):
        with pytest.raises(StorageHttpError) as caught:
            call(http_call, "x", Request("POST", server + path, {}, b"hi"))
        assert caught.value.status == status
    assert "/stolen" not in [path for path, _, _ in Handler.seen]  # redirects are not followed


def test_network_client_honours_the_timeout(server):
    with pytest.raises(OSError):
        http_call(Request("POST", server + "/slow", {}, b"hi"), 0.05)


# ---------------- C1 network fixes ----------------
@pytest.mark.parametrize("url", ["http://storage.example/x", "http://127.0.0.1:1/x", "ftp://storage.example/x"])
def test_network_client_speaks_https_only(url):
    with pytest.raises(ValueError):
        http_call(Request("GET", url, {"authorization": "secret"}, b""), 1)


def test_network_client_ignores_proxy_variables(server, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")  # a proxy would see the credentials
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    assert call(http_call, "x", Request("POST", server + "/a", {"x-test": "1"}, b"hi")).body == b"ok"


def test_network_client_refuses_an_oversized_answer(server, monkeypatch):
    from core_os.dr_storage import stdlib_http
    monkeypatch.setattr(stdlib_http, "MAX_ANSWER_BYTES", 1)
    with pytest.raises(StorageError):
        call(http_call, "x", Request("POST", server + "/a", {"x-test": "1"}, b"hi"))
