import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from kube_guestpass import report
from kube_guestpass.report import Log, Proxy, describe


@pytest.mark.parametrize("method, path, want", [
    ("GET", "/api/v1/namespaces/shop/pods", ("list", "pods", "in shop")),
    ("GET", "/api/v1/pods?limit=500", ("list", "pods", "")),
    ("GET", "/api/v1/namespaces/shop/pods/web/log?follow=true", ("get", "pods/log", "shop/web")),
    ("GET", "/api/v1/namespaces/shop/pods?watch=true", ("watch", "pods", "in shop")),
    ("GET", "/api/v1/namespaces", ("list", "namespaces", "")),
    ("GET", "/api/v1/namespaces/shop", ("get", "namespaces", "shop")),
    ("PUT", "/api/v1/namespaces/shop/finalize", ("update", "namespaces/finalize", "shop")),
    ("DELETE", "/apis/apps/v1/namespaces/shop/deployments/web", ("delete", "deployments", "shop/web")),
    ("DELETE", "/api/v1/namespaces/shop/pods", ("delete all", "pods", "in shop")),
    ("POST", "/api/v1/namespaces/shop/pods/web/exec?command=sh", ("create", "pods/exec", "shop/web")),
    ("GET", "/apis/apps/v1", None),
    ("GET", "/openapi/v3", None),
    ("GET", "/", None),
])  # fmt: skip
def test_describe(method, path, want):
    assert describe(method, path) == want


def test_report_text():
    log = Log()
    for _ in range(3):
        log.add("GET", "/api/v1/pods", 200)
    log.add("DELETE", "/apis/apps/v1/namespaces/shop/deployments/web", 403)
    log.add("DELETE", "/apis/apps/v1/namespaces/shop/deployments/web", 403)
    log.add("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", 201)
    log.add("GET", "/api/v1/pods", 503)
    text = log.text("staging")
    assert "3 requests: pods 3" in text and "delete deployments shop/web  (x2)" in text
    assert "changed  nothing" in text and "failed   1" in text
    log.add("DELETE", "/api/v1/namespaces/shop/pods/web", 200)
    assert "CHANGED  delete pods shop/web" in log.text("staging")


def test_control_characters_do_not_reach_the_terminal():
    log = Log()
    log.add("DELETE", "/api/v1/namespaces/shop/pods/a\x1b[2Jb", 403)
    assert "\x1b" not in log.text("staging")


class Cluster(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = None
    release = threading.Event()

    def log_message(self, *_):
        pass

    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.seen.append((self.command, self.path, dict(self.headers), body))
        self.send_response(200)
        if "watch" in self.path:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"5\r\nfirst\r\n")
            self.release.wait(5)
            self.wfile.write(b"4\r\nlast\r\n0\r\n\r\n")
            return
        self.send_header("Content-Length", "2")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b"ok")
        self.close_connection = "drop" in self.path

    do_POST = do_HEAD = do_GET


@pytest.fixture
def proxy(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Cluster)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Cluster.seen, Cluster.release = [], threading.Event()

    def plain(self):
        link = http.client.HTTPConnection("127.0.0.1", server.server_port)
        link.connect()
        link.auto_open = 0
        return link

    monkeypatch.setattr(report.Upstream, "connect", plain)
    made = Proxy({"server": "https://x/base"}, lambda: "GUEST")
    made.log = Log()
    yield made
    made.close()
    server.shutdown()
    server.server_close()


def client(proxy):
    return http.client.HTTPConnection("127.0.0.1", proxy.server.server_port, timeout=5)


def test_forwards_with_the_guest_token(proxy):
    link = client(proxy)
    link.request(
        "POST", proxy.key + "/api/v1/pods?x=1", b"body", {"Authorization": "Bearer MINE", "X-A": "1"}
    )
    assert link.getresponse().read() == b"ok"
    command, path, headers, body = Cluster.seen[0]
    assert (command, path, body) == ("POST", "/base/api/v1/pods?x=1", b"body")
    assert headers["Authorization"] == "Bearer GUEST" and headers["X-A"] == "1"


@pytest.mark.parametrize("path", ["/api/v1/pods", "/wrong/api/v1/pods", "/"])
def test_without_the_key_nothing_is_forwarded(proxy, path):
    link = client(proxy)
    link.request("GET", path)
    assert link.getresponse().status == 404 and Cluster.seen == []


def test_streams_before_the_response_ends(proxy):
    link = client(proxy)
    link.request("GET", proxy.key + "/api/v1/pods?watch=1")
    answer = link.getresponse()
    assert answer.read1() == b"first"
    Cluster.release.set()
    assert answer.read() == b"last"


def test_connection_reuse_head_and_dropped_upstream(proxy):
    link = client(proxy)
    for method, path in [("GET", "/a"), ("HEAD", "/b"), ("GET", "/drop"), ("GET", "/c"), ("POST", "/d")]:
        link.request(method, proxy.key + path)
        answer = link.getresponse()
        assert answer.status == 200 and answer.read() == (b"" if method == "HEAD" else b"ok")


def test_chunked_request_is_refused(proxy):
    link = client(proxy)
    link.request("POST", proxy.key + "/api/v1/pods", iter([b"a"]), encode_chunked=True)
    assert link.getresponse().status == 411 and Cluster.seen == []


@pytest.mark.parametrize(
    "cluster", [{"server": "http://x"}, {"server": "https://x", "proxy-url": "http://p"}]
)
def test_unsupported_clusters(cluster):
    with pytest.raises(ValueError, match="--report"):
        report.Upstream(cluster)
