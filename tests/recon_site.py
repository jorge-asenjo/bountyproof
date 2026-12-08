"""A small fake SPA on 127.0.0.1 for the recon and evidence tests. No other network is touched.

Every request it receives is recorded (method, path, headers), so a test can check that nothing
out of scope was asked for and that every request carried the UA tag and the required header.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

# Built at runtime so no secret-shaped literal sits in the repository.
FAKE_AWS_KEY = "AKIA" + "QZ7XRT2PLM4WN8VD"
FAKE_JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dozjgNryP4J3jVmNHl0w5N"

INDEX = """<!doctype html><html><head><title>Acme Board</title>
<script src="/static/main.abc123.js"></script>
<script src="http://cdn.thirdparty.example/lib.js"></script>
</head><body><app-root></app-root>
<a href="/profile?id=5">profile</a> <a href="/out">partner</a> <a href="/logout">bye</a>
<form action="/login" method="post"><input name="email"><input type="password" name="password"></form>
</body></html>"""

BUNDLE = """!function(){var api="/api/v1/orders?order_id=1";
fetch("/api/users/"+id);var f=`/api/files/${name}`;
var ext="https://api.partner.example/v2/data";
var idn="http://ｅvil.example/x";var puny="http://xn--80ak6aa92e.com/y";
var local="http://localhost:9/internal";
var key="KEY";var go="/redirect?url=x";var r="/api/coupons/redeem";
var gql="/graphql";
this.http.post(`${this.hostServer}/rest/basket/${t}/checkout`,{couponData:i,"orderDetails":n});var cards="/api/Cards";
}();
//# sourceMappingURL=main.abc123.js.map
""".replace("KEY", FAKE_AWS_KEY)


class Site:
    def __init__(self, spa: bool = False) -> None:
        self.spa = spa  # unknown paths answer 200 with the index page, as an SPA's server does
        self.requests: list[dict] = []
        handler = self._handler()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> Site:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:  # noqa: ANN002
        self.server.shutdown()
        self.server.server_close()

    def paths(self) -> list[str]:
        return [r["path"] for r in self.requests]

    def _handler(self):  # noqa: ANN202
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a) -> None:  # noqa: ANN002
                pass

            def _send(self, code: int, body: str = "", ctype: str = "text/html", headers: dict | None = None) -> None:
                data = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def do_HEAD(self) -> None:  # noqa: N802
                self.do_GET()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8") if length else ""
                site.requests.append({"method": "POST", "path": self.path, "headers": dict(self.headers), "body": body})
                self._send(200, json.dumps({"ok": True, "echo": body}), "application/json")

            def do_GET(self) -> None:  # noqa: N802
                site.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers)})
                u = urlsplit(self.path)
                q = parse_qs(u.query)
                p = u.path
                if p == "/":
                    return self._send(
                        200, INDEX, headers={"X-Powered-By": "Express", "Set-Cookie": "connect.sid=s%3Aabc; Path=/"}
                    )
                if p == "/static/main.abc123.js":
                    return self._send(200, BUNDLE, "application/javascript")
                if p == "/robots.txt":
                    return self._send(200, "User-agent: *\nDisallow: /admin\n", "text/plain")
                if p == "/out":
                    return self._send(302, headers={"Location": "http://evil.example/landing"})
                if p == "/idn":
                    return self._send(302, headers={"Location": "http://évil.example/"})
                if p == "/hop":
                    return self._send(302, headers={"Location": "/"})
                if p == "/api/users/1":
                    return self._send(200, json.dumps({"id": 1, "email": "bob@corp.example", "token": FAKE_JWT}),
                                      "application/json", {"Set-Cookie": "sid=supersecret; HttpOnly"})  # fmt: skip
                if p == "/search":
                    term = q.get("q", [""])[0]
                    return self._send(200, f"<p>Results for {term}</p>")
                if p == "/api/search":
                    term = q.get("q", [""])[0]
                    return self._send(200, json.dumps({"q": term}), "application/json")
                if p == "/file":
                    return self._send(200, "root:x:0:0:root:/root:/bin/sh\n", "text/plain")
                if p == "/redirect":
                    return self._send(302, headers={"Location": q.get("url", ["/"])[0]})
                if p == "/item":
                    return self._send(500, "SQLSTATE[42000]: Syntax error near '''")
                if p == "/api-docs/swagger.json":
                    spec = {"openapi": "3.0.0", "paths": {"/api/Products/{id}": {"get": {}},
                            "/b2b/v2/orders": {"post": {"requestBody": {"content": {"application/json": {
                                "schema": {"properties": {"orderLinesData": {}, "cid": {}}}}}}}}}}  # fmt: skip
                    return self._send(200, json.dumps(spec), "application/json")
                if p == "/actuator/info":  # what a Spring app shows; the recon asks it only in white-box
                    info = {"build": {"version": "1.6.0", "name": "acme"}}
                    return self._send(200, json.dumps(info), "application/json")
                if site.spa:
                    return self._send(200, INDEX)
                if p == "/api/Cards":
                    return self._send(401, json.dumps({"error": "no token"}), "application/json")
                return self._send(404, "Cannot GET " + p)

        return H
