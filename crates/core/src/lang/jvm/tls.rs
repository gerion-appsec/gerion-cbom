// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! TLS connections opened through a library, without naming a JCA protocol.
//!
//! - Apache `HttpClient` 4 and 5: `SSLConnectionSocketFactory` and its builders.
//! - Netty: `SslContextBuilder`, `SslContext` and `SslHandler`, also as gRPC repackages them.
//! - The JDK's `HttpsURLConnection`, when it is given a socket factory.
//!
//! Each is TLS, or the versions the call itself lists. `OkHttp` is in `okhttp`.

use super::{CallSite, JvmAnalysis, JvmSyntax};
use crate::ecosystem::maven;
use crate::lang::semantic::{CoreAccess, Value};
use tree_sitter::Node;

/// A package that declares TLS classes, with the PURL of its library.
type TlsPackage = (&'static str, &'static str);

const HTTPCLIENT: &[TlsPackage] = &[
    ("org.apache.http.conn.ssl", maven::HTTPCLIENT),
    ("org.apache.hc.client5.http.ssl", maven::HTTPCLIENT5),
];
const JSSE: &[TlsPackage] = &[("javax.net.ssl", maven::JCE)];
const NETTY: &[TlsPackage] = &[
    ("io.netty.handler.ssl", maven::NETTY),
    ("io.grpc.netty.shaded.io.netty.handler.ssl", maven::NETTY),
];

/// The packages of `class` when its `method` (empty for a constructor) opens or configures TLS.
fn tls_packages(class: &str, method: &str) -> Option<&'static [TlsPackage]> {
    match (class, method) {
        ("SSLConnectionSocketFactory", "" | "getSocketFactory" | "getSystemSocketFactory")
        | ("SSLConnectionSocketFactoryBuilder" | "ClientTlsStrategyBuilder", "create")
        | ("DefaultClientTlsStrategy", "") => Some(HTTPCLIENT),
        ("HttpsURLConnection", "setSSLSocketFactory" | "setDefaultSSLSocketFactory") => Some(JSSE),
        ("SslContextBuilder", "forClient" | "forServer" | "protocols")
        | ("SslContext", "newHandler" | "newClientContext" | "newServerContext")
        | ("SslHandler", "") => Some(NETTY),
        _ => None,
    }
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// A call that opens or configures TLS through a library. `None` for any other call.
    pub(super) fn handle_tls_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
        class: &str,
    ) -> Option<Value> {
        // A Netty builder call returns the builder, whatever it sets, and `build` the context.
        let result = match (class, call.method) {
            ("SslContextBuilder", "build") => class_path
                .strip_suffix("Builder")
                .map_or(Value::Unknown, |context| Value::Path(context.into())),
            ("SslContextBuilder", _) => Value::Path(class_path.into()),
            _ => Value::Unknown,
        };
        let Some((_, purl)) = tls_packages(class, call.method).and_then(|packages| {
            packages
                .iter()
                .find(|(package, _)| self.is_class_of(class_path, package))
        }) else {
            return (result != Value::Unknown).then_some(result);
        };
        let symbol = if call.constructor {
            class.to_string()
        } else {
            format!("{class}.{}", call.method)
        };
        let provider = Some((*purl).to_string());
        let versions: Vec<(Node, String)> = if call.method == "protocols" {
            self.literals(&call.args)
        } else if call.constructor
            && let Some(items) = call
                .args
                .get(1)
                .and_then(|a| S::array_items(*a, self.core.code))
        {
            self.literals(&items)
        } else {
            Vec::new()
        };
        if versions.is_empty() && call.method != "protocols" {
            let site = call.name.unwrap_or(target);
            self.core.emit_protocol(site, "TLS", &symbol, provider);
        } else {
            for (node, version) in versions {
                self.core
                    .emit_protocol(node, &version, &symbol, provider.clone());
            }
        }
        Some(result)
    }

    /// The string literals among `nodes`, each with its node.
    pub(super) fn literals<'t>(&self, nodes: &[Node<'t>]) -> Vec<(Node<'t>, String)> {
        nodes
            .iter()
            .filter_map(|n| match self.value(*n) {
                Value::Literal(s) => Some((*n, s)),
                _ => None,
            })
            .collect()
    }
}
