"""A local proxy that passes the agent's requests to the cluster and counts them."""

import base64
import http.client
import secrets
import socket
import ssl
import threading
import time
from collections import Counter
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .checks import SELF_REVIEWS

VERBS = {"POST": "create", "PUT": "update", "PATCH": "patch", "DELETE": "delete"}
HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade",
}  # fmt: skip
SHOWN = 12


def describe(method: str, target: str) -> tuple[str, str, str] | None:
    """Turn a request into (verb, resource, where), or None for API discovery and health pages."""
    url = urlsplit(target)
    parts = [p for p in url.path.split("/") if p]
    if parts[:1] == ["api"]:
        rest = parts[2:]
    elif parts[:1] == ["apis"]:
        rest = parts[3:]
    else:
        return None
    if not rest:
        return None
    namespace = ""
    if rest[0] == "namespaces" and len(rest) > 2 and rest[2] not in ("status", "finalize"):
        namespace, rest = rest[1], rest[2:]
    resource, name, sub = rest[0], "/".join(rest[1:2]), rest[2] if len(rest) > 2 else ""
    verb = VERBS.get(method)
    if verb is None:
        watching = parse_qs(url.query).get("watch", ["0"])[-1] in ("1", "true")
        verb = "watch" if watching else "get" if name else "list"
    elif verb == "delete" and not name:
        verb = "delete all"
    where = f"{namespace}/{name}" if namespace and name else name or (f"in {namespace}" if namespace else "")
    return verb, f"{resource}/{sub}" if sub else resource, where


def _plain(text: str) -> str:
    """Paths come from the agent, so keep control characters out of the terminal."""
    return "".join(c if " " <= c <= "~" else "?" for c in text)[:160]


class Log:
    def __init__(self):
        self.started = time.time()
        self.reads, self.refused, self.changed = Counter(), Counter(), Counter()
        self.failed = 0
        self._lock = threading.Lock()

    def add(self, method: str, target: str, status: int) -> None:
        action = describe(method, target)
        if action is None or action[1] in SELF_REVIEWS:
            return
        verb, resource, where = action
        with self._lock:
            if status == 403:
                self.refused[_plain(f"{verb} {resource} {where}".strip())] += 1
            elif status == 401 or status >= 500:
                self.failed += 1
            elif method in VERBS:
                if status < 300:
                    self.changed[_plain(f"{verb} {resource} {where}".strip())] += 1
            else:
                self.reads[_plain(resource)] += 1

    def text(self, context: str) -> str:
        minutes, seconds = divmod(int(time.time() - self.started), 60)
        with self._lock:
            reads = ", ".join(f"{name} {n}" for name, n in self.reads.most_common(SHOWN))
            more = len(self.reads) - SHOWN
            total = self.reads.total()
            lines = [f"session report for {context}, {minutes}m {seconds}s"]
            lines.append(f"  read     {total} request{'s' * (total != 1)}" + (f": {reads}" if reads else ""))
            if more > 0:
                lines[-1] += f" and {more} more kinds"
            lines += self._list("refused", self.refused)
            lines += self._list("CHANGED", self.changed) if self.changed else ["  changed  nothing"]
            if self.failed:
                lines.append(f"  failed   {self.failed} (login expired or cluster error)")
        return "\n".join(lines)

    @staticmethod
    def _list(title: str, counts: Counter) -> list[str]:
        if not counts:
            return [f"  {title}  nothing"]
        rows = [what + (f"  (x{n})" if n > 1 else "") for what, n in counts.most_common(SHOWN)]
        if len(counts) > SHOWN:
            rows.append(f"and {len(counts) - SHOWN} more")
        return [f"  {title if i == 0 else '':7}  {row}" for i, row in enumerate(rows)]


class Upstream:
    """Opens connections to the real API server, from a kubeconfig cluster entry."""

    def __init__(self, cluster: dict):
        url = urlsplit(cluster["server"])
        if url.scheme != "https":
            raise ValueError("--report needs a cluster address that starts with https")
        if cluster.get("proxy-url"):
            raise ValueError("--report does not support clusters behind a proxy-url")
        self.host, self.port, self.prefix = url.hostname, url.port or 443, url.path.rstrip("/")
        self.name = cluster.get("tls-server-name") or self.host
        data = cluster.get("certificate-authority-data")
        self.tls = ssl.create_default_context(cadata=base64.b64decode(data).decode() if data else None)
        # Python 3.13 rejects the CA certificates of some managed clusters without this.
        self.tls.verify_flags &= ~ssl.VERIFY_X509_STRICT
        if cluster.get("insecure-skip-tls-verify"):
            self.tls.check_hostname = False
            self.tls.verify_mode = ssl.CERT_NONE

    def connect(self) -> http.client.HTTPSConnection:
        raw = socket.create_connection((self.host, self.port), timeout=30)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        link = http.client.HTTPSConnection(self.host, self.port, context=self.tls)
        link.sock = self.tls.wrap_socket(raw, server_hostname=self.name)
        link.sock.settimeout(None)  # watches and `logs -f` can be quiet for a long time
        link.auto_open = 0
        return link


class Proxy:
    def __init__(self, cluster: dict, token: Callable[[], str]):
        self.upstream, self.token = Upstream(cluster), token
        self.log: Log | None = None
        # kubectl sends no credentials over plain http, so a secret path keeps other local users out.
        self.key = f"/{secrets.token_urlsafe(24)}"
        proxy = self

        class Handler(_Handler):
            owner = proxy

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.block_on_close = False
        self.address = f"http://127.0.0.1:{self.server.server_port}{self.key}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _Handler(BaseHTTPRequestHandler):
    owner: Proxy
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    link: http.client.HTTPSConnection | None = None

    def log_message(self, *_args) -> None:
        pass

    def handle(self) -> None:
        try:
            super().handle()
        except (ConnectionError, TimeoutError):
            pass
        finally:
            if self.link:
                self.link.close()

    def _fail(self, status: int, message: str) -> None:
        self.close_connection = True
        self.send_error(status, message)

    def _send(self, target: str, body: bytes | None) -> http.client.HTTPResponse:
        skip = HOP_HEADERS | {"host", "authorization", "content-length"}
        named = {h.strip().lower() for h in self.headers.get("Connection", "").split(",")}
        headers = {}
        for key, value in self.headers.items():
            if key.lower() not in skip | named:
                headers[key] = f"{headers[key]}, {value}" if key in headers else value
        headers["Authorization"] = f"Bearer {self.owner.token()}"
        # An idle connection may have been closed by the server. Only reads are safe to send twice.
        if self.link and self.command == "GET":
            try:
                self.link.request(self.command, target, body, headers)
                return self.link.getresponse()
            except (OSError, http.client.HTTPException):
                pass
        if self.link:
            self.link.close()
        self.link = self.owner.upstream.connect()
        self.link.request(self.command, target, body, headers)
        return self.link.getresponse()

    def _forward(self) -> None:
        key = self.owner.key
        if not secrets.compare_digest(self.path[: len(key) + 1].encode(), f"{key}/".encode()):
            return self._fail(404, "Not Found")
        if self.headers.get("Transfer-Encoding"):
            return self._fail(411, "Length Required")
        length = self.headers.get("Content-Length", "0")
        if not length.isdigit():
            return self._fail(400, "Bad Request")
        body = self.rfile.read(int(length)) if int(length) else None
        target = self.path[len(key) :]
        try:
            answer = self._send(self.owner.upstream.prefix + target, body)
        except (OSError, http.client.HTTPException) as err:
            if self.owner.log:
                self.owner.log.add(self.command, target, 502)
            return self._fail(502, f"cluster not reachable: {type(err).__name__}")
        if self.owner.log:
            self.owner.log.add(self.command, target, answer.status)
        self._relay(answer)

    def _relay(self, answer: http.client.HTTPResponse) -> None:
        if answer.status == 101:
            self.link.close()
            self.link = None
            return self._fail(502, "Upgraded connections are not supported")
        bodyless = self.command == "HEAD" or answer.status in (204, 304)
        chunked = not bodyless and answer.getheader("Content-Length") is None
        self.send_response_only(answer.status, answer.reason)
        for key, value in answer.getheaders():
            if key.lower() not in HOP_HEADERS:
                self.send_header(key, value)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            while not bodyless and (data := answer.read1(65536)):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data) if chunked else data)
        except http.client.HTTPException:
            self.close_connection = True
            return
        if chunked:
            self.wfile.write(b"0\r\n\r\n")
        answer.close()

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _forward
