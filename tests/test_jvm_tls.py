# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""TLS connections opened through a JVM library: Apache HttpClient, Netty and
`HttpsURLConnection`. Kotlin and Java give the same lines, and a class of the same name from
elsewhere reports nothing.
"""

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

SCHEMAS = [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]

HTTPCLIENT = "pkg:maven/org.apache.httpcomponents/httpclient"
HTTPCLIENT5 = "pkg:maven/org.apache.httpcomponents.client5/httpclient5"
JCE = "pkg:maven/java/jce"
NETTY = "pkg:maven/io.netty/netty-handler"

CLIENTS_KOTLIN = """\
import io.netty.handler.ssl.SslContext
import io.netty.handler.ssl.SslContextBuilder
import io.netty.handler.ssl.SslHandler
import java.net.URLConnection
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import org.apache.http.conn.ssl.SSLConnectionSocketFactory
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder

class Clients {
    fun apache(ctx: SSLContext) {
        val a = SSLConnectionSocketFactory(ctx)
        val b = SSLConnectionSocketFactory(ctx, arrayOf("TLSv1.2"), null, verifier)
        val c = SSLConnectionSocketFactoryBuilder.create().build()
    }
    fun jdk(ctx: SSLContext, connection: URLConnection) {
        HttpsURLConnection.setDefaultSSLSocketFactory(ctx.socketFactory)
        (connection as HttpsURLConnection).setSSLSocketFactory(ctx.socketFactory)
    }
    fun netty(engine: SSLEngine, shared: SslContext) {
        val h = SslHandler(engine)
        shared.newHandler(alloc)
        val own = SslContextBuilder.forClient().trustManager(trust).protocols("TLSv1.3").build()
        own.newHandler(alloc)
    }
}
"""

CLIENTS_JAVA = """\
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import java.net.URLConnection;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder;

class Clients {
    void apache(SSLContext ctx) {
        var a = new SSLConnectionSocketFactory(ctx);
        var b = new SSLConnectionSocketFactory(ctx, new String[] {"TLSv1.2"}, null, verifier);
        var c = SSLConnectionSocketFactoryBuilder.create().build();
    }
    void jdk(SSLContext ctx, URLConnection connection) {
        HttpsURLConnection.setDefaultSSLSocketFactory(ctx.getSocketFactory());
        ((HttpsURLConnection) connection).setSSLSocketFactory(ctx.getSocketFactory());
    }
    void netty(SSLEngine engine, SslContext shared) throws Exception {
        var h = new SslHandler(engine);
        shared.newHandler(alloc);
        var own = SslContextBuilder.forClient().trustManager(trust).protocols("TLSv1.3").build();
        own.newHandler(alloc);
    }
}
"""

# Same names, other classes; imports without a use; and a receiver of unknown type.
FOREIGN_KOTLIN = """\
import com.example.SSLConnectionSocketFactory
import com.example.SslContext
import io.netty.handler.ssl.SslHandler

class Foreign {
    fun run(pipeline: Pipeline, ctx: SslContext, handler: SslHandler) {
        SSLConnectionSocketFactory(null)
        ctx.newHandler(null)
        pipeline.newHandler(handler)
        pipeline.setSSLSocketFactory(null)
    }
}
"""

FOREIGN_JAVA = """\
import com.example.SSLConnectionSocketFactory;
import com.example.SslContext;
import io.netty.handler.ssl.SslHandler;

class Foreign {
    void run(Pipeline pipeline, SslContext ctx, SslHandler handler) {
        new SSLConnectionSocketFactory(null);
        ctx.newHandler(null);
        pipeline.newHandler(handler);
        pipeline.setSSLSocketFactory(null);
    }
}
"""


def _protocols(tmp_path: Path, name: str, source: str, version: str) -> tuple[dict, dict]:
    """Protocol name -> occurrence lines, and library PURL -> names of what it provides."""
    (tmp_path / name).write_text(source)
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(dict(SCHEMAS)[version]).validate_str(raw) is None
    bom = json.loads(raw)
    names = {c["bom-ref"]: c["name"] for c in bom["components"]}
    lines = {
        c["name"]: sorted(o["line"] for o in c["evidence"]["occurrences"])
        for c in bom["components"]
        if c["type"] == "cryptographic-asset"
    }
    provides = {
        d["ref"]: {names[p] for p in d.get("provides", [])}
        for d in bom["dependencies"]
        if d.get("provides")
    }
    return lines, provides


@pytest.mark.parametrize("version", ["1.6", "1.7"])
@pytest.mark.parametrize(
    ("name", "source"), [("Clients.kt", CLIENTS_KOTLIN), ("Clients.java", CLIENTS_JAVA)]
)
def test_tls_opened_through_a_library(tmp_path: Path, name: str, source: str, version: str) -> None:
    lines, provides = _protocols(tmp_path, name, source, version)
    assert lines == {
        "TLS": [13, 15, 18, 19, 22, 23, 24, 25],
        "TLSv1.2": [14],
        "TLSv1.3": [24],
    }
    assert "TLSv1.2" in provides[HTTPCLIENT]
    assert "TLSv1.3" in provides[NETTY]
    assert all("TLS" in provides[purl] for purl in (HTTPCLIENT, HTTPCLIENT5, JCE, NETTY))


@pytest.mark.parametrize(
    ("name", "source"), [("Foreign.kt", FOREIGN_KOTLIN), ("Foreign.java", FOREIGN_JAVA)]
)
def test_tls_names_of_other_classes_report_nothing(tmp_path: Path, name: str, source: str) -> None:
    lines, _ = _protocols(tmp_path, name, source, "1.7")
    assert lines == {}


def test_kotlin_property_opens_tls(tmp_path: Path) -> None:
    source = (
        "import javax.net.ssl.HttpsURLConnection\n"
        "fun open(connection: Any, factory: Any) {\n"
        "    (connection as HttpsURLConnection).sslSocketFactory = factory\n"
        "}\n"
    )
    lines, _ = _protocols(tmp_path, "Open.kt", source, "1.7")
    assert lines == {"TLS": [3]}


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ('SSLConnectionSocketFactoryBuilder.create().setTlsVersions("TLSv1")', {"TLSv1.0"}),
        ("SSLConnectionSocketFactoryBuilder.create().setSslContext(c).setTlsVersions(TLS.V_1_2, TLS.V_1_3)", {"TLSv1.2", "TLSv1.3"}),
        ("ClientTlsStrategyBuilder.create().setTlsVersions(TLS.V_1_1)", {"TLSv1.1"}),
        ('SslContextBuilder.forClient().protocols(Arrays.asList("TLSv1.2"))', {"TLSv1.2"}),
        ('SslContextBuilder.forClient().protocols(new String[] {"TLSv1.2"})', {"TLSv1.2"}),
        ("SslContextBuilder.forClient().protocols(SslProtocols.TLS_v1_2)", {"TLSv1.2"}),
        ("SslContextBuilder.forClient().protocols(chosen)", set()),
    ],
)  # fmt: skip
def test_versions_a_builder_sets(tmp_path: Path, call: str, expected: set[str]) -> None:
    source = (
        "import io.netty.handler.ssl.SslContextBuilder;\n"
        "import io.netty.handler.ssl.SslProtocols;\n"
        "import java.util.Arrays;\n"
        "import org.apache.hc.client5.http.ssl.*;\n"
        "import org.apache.hc.core5.http.ssl.TLS;\n"
        f"class A {{ Object o = {call}.build(); }}\n"
    )
    lines, _ = _protocols(tmp_path, "A.java", source, "1.7")
    assert set(lines) == {"TLS"} | expected


def test_grpc_netty_is_its_own_library(tmp_path: Path) -> None:
    source = (
        "import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;\n"
        "class A { Object o = SslContextBuilder.forClient().build(); }\n"
    )
    _, provides = _protocols(tmp_path, "A.java", source, "1.7")
    assert provides == {"pkg:maven/io.grpc/grpc-netty-shaded": {"TLS"}}


def test_a_nested_class_wins_over_a_wildcard_import(tmp_path: Path) -> None:
    source = "import io.netty.handler.ssl.*\nclass SslHandler(x: Any)\nval h = SslHandler(1)\n"
    lines, _ = _protocols(tmp_path, "A.kt", source, "1.7")
    assert lines == {}
