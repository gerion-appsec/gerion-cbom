# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Serve the single viewer file and the given CBOMs from 127.0.0.1.

``gerion-cbom view`` serves the same ``gerion-cbom-viewer.html`` that works from
``file://``. Nothing is generated per CBOM: the viewer fetches ``cboms/index.json``
and the listed files when it is opened from this server. A random path token and
a Host check keep other local pages and DNS rebinding out.
"""

import json
import secrets
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from threading import Thread
from typing import Any

VIEWER_FILE = "gerion-cbom-viewer.html"


def viewer_html() -> bytes:
    """Return the bundled single-file viewer."""
    return (files("gerion_cbom") / VIEWER_FILE).read_bytes()


class ViewerHandler(BaseHTTPRequestHandler):
    """Serve the viewer and the CBOMs under a secret path prefix, to local hosts only."""

    server_version = "gerion-cbom"
    sys_version = ""

    def __init__(self, *args: Any, cboms: list[Path], token: str, **kwargs: Any) -> None:
        """Remember the CBOMs and the path token, then let the base class handle the request.

        Args:
            *args: The request, client address and server, as ``socketserver`` passes them.
            cboms: The CBOM files, served by position.
            token: The secret first path segment.
            **kwargs: Passed to the base class.
        """
        self.cboms = cboms
        self.token = token
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: object) -> None:
        """Keep the terminal quiet; the CLI prints the URL once."""

    def send_body(self, body: bytes, content_type: str) -> None:
        """Send a 200 response with the security headers and the given body."""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def allowed_host(self) -> bool:
        """Accept only requests addressed to ``127.0.0.1`` or ``localhost`` on our port."""
        address = self.server.server_address
        if not isinstance(address, tuple):
            return False
        port = address[1]
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self) -> None:
        """Route ``GET`` requests; everything outside the token prefix is a 404."""
        prefix = f"/{self.token}/"
        if not self.allowed_host() or not self.path.startswith(prefix):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        route = self.path.removeprefix(prefix).split("?", 1)[0]
        if route in ("", VIEWER_FILE):
            self.send_body(viewer_html(), "text/html; charset=utf-8")
        elif route == "cboms/index.json":
            index = [{"name": path.name, "url": f"cboms/{i}"} for i, path in enumerate(self.cboms)]
            self.send_body(json.dumps(index).encode(), "application/json")
        elif route.startswith("cboms/") and route.removeprefix("cboms/").isdigit():
            position = int(route.removeprefix("cboms/"))
            if position >= len(self.cboms):
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            try:
                body = self.cboms[position].read_bytes()
            except OSError:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            self.send_body(body, "application/json")
        else:
            self.send_error(HTTPStatus.NOT_FOUND)


class ViewerServer:
    """A viewer server on 127.0.0.1 with a random port and path token."""

    def __init__(self, cboms: list[Path], port: int = 0) -> None:
        """Bind the server; it does not serve until :meth:`start` or :meth:`serve_forever`.

        Args:
            cboms: The CBOM files to list in the viewer.
            port: The port on 127.0.0.1, or 0 for a free one.

        Raises:
            OSError: If the port cannot be bound.
        """
        self.token = secrets.token_urlsafe(16)
        handler = partial(ViewerHandler, cboms=[path.resolve() for path in cboms], token=self.token)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)

    @property
    def url(self) -> str:
        """The URL that opens the viewer, including the path token."""
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/{self.token}/"

    def serve_forever(self) -> None:
        """Serve requests in the calling thread until interrupted."""
        self.httpd.serve_forever()

    def start(self) -> Thread:
        """Serve requests in a daemon thread and return it."""
        thread = Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()
        return thread

    def close(self) -> None:
        """Stop serving and release the port."""
        self.httpd.shutdown()
        self.httpd.server_close()
