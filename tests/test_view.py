# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Acceptance row "Serve locally": ``gerion-cbom view`` serves the one-file viewer."""

import http.client
import json
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

import gerion_cbom
import pytest
from gerion_cbom.serve import ViewerServer
from typer.testing import CliRunner

FIXTURES = Path(__file__).parent / "fixtures" / "policy"
VIEWER_HTML = Path(__file__).parents[1] / "viewer" / "dist" / "gerion-cbom-viewer.html"


@pytest.fixture
def server() -> Iterator[ViewerServer]:
    viewer = ViewerServer([FIXTURES / "clean.cbom.json", FIXTURES / "mixed.cbom.json"])
    viewer.start()
    yield viewer
    viewer.close()


def get(server: ViewerServer, path: str, host: str | None = None) -> http.client.HTTPResponse:
    address = urlsplit(server.url)
    connection = http.client.HTTPConnection("127.0.0.1", address.port, timeout=5)
    connection.putrequest("GET", path, skip_host=True)
    connection.putheader("Host", host or address.netloc)
    connection.endheaders()
    return connection.getresponse()


def test_serves_the_packaged_viewer_and_the_given_cboms(server: ViewerServer) -> None:
    base = urlsplit(server.url).path
    assert server.url.startswith("http://127.0.0.1:")
    page = get(server, base)
    assert page.status == 200
    assert page.getheader("Content-Type") == "text/html; charset=utf-8"
    assert page.getheader("Cache-Control") == "no-store"
    assert page.read() == VIEWER_HTML.read_bytes()

    index = get(server, base + "cboms/index.json")
    assert json.loads(index.read()) == [
        {"name": "clean.cbom.json", "url": "cboms/0"},
        {"name": "mixed.cbom.json", "url": "cboms/1"},
    ]
    assert get(server, base + "cboms/1").read() == (FIXTURES / "mixed.cbom.json").read_bytes()


@pytest.mark.parametrize(
    "path",
    ["/", "/cboms/0", "/wrong-token/", "{base}cboms/2", "{base}cboms/-1", "{base}../etc/passwd"],
)
def test_unknown_paths_are_not_found(server: ViewerServer, path: str) -> None:
    response = get(server, path.format(base=urlsplit(server.url).path))
    assert response.status == 404


@pytest.mark.parametrize("host", ["evil.example:80", "127.0.0.1", "localhost.evil.example"])
def test_other_hosts_are_refused(server: ViewerServer, host: str) -> None:
    """A DNS-rebinding page cannot read the served CBOMs under another Host."""
    assert get(server, urlsplit(server.url).path, host=host).status == 404


def test_localhost_host_is_accepted(server: ViewerServer) -> None:
    address = urlsplit(server.url)
    assert get(server, address.path, host=f"localhost:{address.port}").status == 200


def test_view_rejects_missing_files(tmp_path: Path) -> None:
    result = CliRunner().invoke(gerion_cbom.app, ["view", str(tmp_path / "missing.json")])
    assert result.exit_code == 2
