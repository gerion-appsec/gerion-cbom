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
/// The package of the version constants `HttpClient` 5 takes.
const HTTPCORE: &[TlsPackage] = &[("org.apache.hc.core5.http.ssl", maven::HTTPCLIENT5)];
const JSSE: &[TlsPackage] = &[("javax.net.ssl", maven::JCE)];
const NETTY: &[TlsPackage] = &[
    ("io.netty.handler.ssl", maven::NETTY),
    (
        "io.grpc.netty.shaded.io.netty.handler.ssl",
        maven::GRPC_NETTY_SHADED,
    ),
];

/// The packages of `class` when its `method` (empty for a constructor) opens or configures TLS.
fn tls_packages(class: &str, method: &str) -> Option<&'static [TlsPackage]> {
    match (class, method) {
        ("SSLConnectionSocketFactory", "" | "getSocketFactory" | "getSystemSocketFactory")
        | (
            "SSLConnectionSocketFactoryBuilder" | "ClientTlsStrategyBuilder",
            "create" | "setTlsVersions",
        )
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
        // A builder call returns the builder, whatever it sets, and Netty's `build` the context.
        let result = match (class, call.method) {
            ("SslContextBuilder", "build") => class_path
                .strip_suffix("Builder")
                .map_or(Value::Unknown, |context| Value::Path(context.into())),
            ("SslContextBuilder", _) => Value::Path(class_path.into()),
            ("SSLConnectionSocketFactoryBuilder" | "ClientTlsStrategyBuilder", method)
                if method != "build" =>
            {
                Value::Path(class_path.into())
            }
            _ => Value::Unknown,
        };
        let known = tls_packages(class, call.method).and_then(|packages| {
            packages
                .iter()
                .find(|(package, _)| self.is_class_of(class_path, package))
        });
        let Some((_, purl)) = known.filter(|_| !self.declares_type(target, class_path)) else {
            return (result != Value::Unknown).then_some(result);
        };
        let symbol = if call.constructor {
            class.to_string()
        } else {
            format!("{class}.{}", call.method)
        };
        let provider = Some((*purl).to_string());
        // These calls change a connection that the builder's creation already reports.
        let sets_versions = matches!(call.method, "protocols" | "setTlsVersions");
        let versions = if sets_versions {
            self.tls_versions(&call.args)
        } else if call.constructor {
            self.tls_versions(call.args.get(1).map_or(&[], std::slice::from_ref))
        } else {
            Vec::new()
        };
        if versions.is_empty() && !sets_versions {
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

    /// The TLS versions among `nodes`, each with its node: strings, lists of strings and the
    /// version constants of the libraries.
    fn tls_versions<'t>(&self, nodes: &[Node<'t>]) -> Vec<(Node<'t>, String)> {
        nodes
            .iter()
            .flat_map(|n| {
                if let Some(items) = S::array_items(*n, self.core.code) {
                    return self.tls_versions(&items);
                }
                let versions = match self.value(*n) {
                    Value::Literal(version) => vec![version],
                    Value::LiteralSet(versions) => versions,
                    Value::Path(path) => self.version_constant(&path).into_iter().collect(),
                    _ => Vec::new(),
                };
                versions.into_iter().map(|version| (*n, version)).collect()
            })
            .collect()
    }

    /// The protocol name of `TLS.V_1_2` (Apache) or `SslProtocols.TLS_v1_2` (Netty).
    fn version_constant(&self, path: &str) -> Option<String> {
        let (class_path, constant) = path.rsplit_once('.')?;
        let class = class_path.rsplit('.').next().unwrap_or(class_path);
        let (packages, prefix) = match class {
            "TLS" => (HTTPCORE, "V_"),
            "SslProtocols" => (NETTY, "TLS_v"),
            _ => return None,
        };
        let version = constant.strip_prefix(prefix)?;
        packages
            .iter()
            .any(|(package, _)| self.is_class_of(class_path, package))
            .then(|| format!("TLSv{}", version.replace('_', ".")))
    }
}
