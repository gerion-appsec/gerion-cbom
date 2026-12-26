// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Python call handlers of the semantic pass: `cryptography`, `hashlib`, `hmac`, `PyCryptodome`,
//! JOSE libraries, passlib, Django hashers, `PyNaCl`, `oqs` and others, plus the import handling.
//!
//! Each handler interprets one call against the current `PythonAnalysis` bindings and emits
//! findings in source order. Pending sites that need other files are recorded for
//! `python_project`.

use super::python_project::{PendingPyKind, PendingPySite, PycaPendingKind};
use super::{
    AlgorithmSpec, CoreAccess, Emission, Grammar, InstanceKind, KeySpec, PythonAnalysis,
    UnresolvedSpec, Value, provider_purl_for_path,
};
use crate::catalog::{CryptoType, lookup_algorithm};
use crate::ecosystem::pypi;
use crate::finding::{Confidence, FileLocation, Finding, FindingKind};
use crate::identifiers::{StandardIdentifier, lookup_jwa};
use crate::lang::python::syntax::PythonGrammar;
use crate::model::{AlgorithmProperties, CryptoProperties};
use crate::utils::parse_jca_string;
use tree_sitter::Node;

/// A JWA identifier for `PythonAnalysis::emit_jwa`: `raw` found at API `symbol`, used for
/// `function`.
struct PyJwaSpec<'s> {
    symbol: &'s str,
    raw: &'s str,
    function: &'s str,
    bits: Option<u32>,
    provider: Option<String>,
}

impl PythonAnalysis<'_> {
    pub(super) fn py_import(&mut self, n: Node) {
        let module = n.child_by_field_name("module_name").map(|m| self.text(m));
        if module == Some("cryptography.hazmat.primitives.asymmetric.rsa")
            && n.named_children(&mut n.walk())
                .any(|c| c.kind() == "wildcard_import")
        {
            for name in [
                "RSAPublicNumbers",
                "RSAPrivateNumbers",
                "generate_private_key",
            ] {
                self.core.bindings.insert(
                    name.into(),
                    Value::Path(format!(
                        "cryptography.hazmat.primitives.asymmetric.rsa.{name}"
                    )),
                );
            }
        }
        let is_module_level = self.py.class_stack.is_empty() && self.py.fn_depth == 0;
        let mut cursor = n.walk();
        for entry in n.children_by_field_name("name", &mut cursor) {
            let item = entry.child_by_field_name("name").unwrap_or(entry);
            let name = self.text(item);
            let path = module
                .map(|m| {
                    if m.ends_with('.') {
                        format!("{m}{name}")
                    } else {
                        format!("{m}.{name}")
                    }
                })
                .unwrap_or_else(|| name.into());
            let (local, qualified) = if let Some(alias) = entry.child_by_field_name("alias") {
                (self.text(alias), path)
            } else if module.is_some() {
                (name, path)
            } else {
                let first = name.split('.').next().unwrap();
                (first, first.into())
            };
            self.core
                .bindings
                .insert(local.into(), Value::Path(qualified.clone()));
            self.core.binding_confidence.remove(local);
            if is_module_level {
                self.py
                    .project
                    .module_reexports
                    .insert(local.into(), qualified);
            }
        }
    }

    fn pending_loc(&self, node: Node, symbol: &str) -> FileLocation {
        let pos = node.start_position();
        FileLocation {
            symbol: Some(symbol.into()),
            confidence: Confidence::Resolved,
            path: self.core.path.into(),
            line: pos.row + 1,
            offset: pos.column,
            snippet: Some(self.text(node).into()),
        }
    }

    fn pending_path(&self, node: Node) -> Option<String> {
        match self.value(node) {
            Value::Path(p) if !p.is_empty() => Some(p),
            _ => None,
        }
    }

    /// Whether an asset was already emitted inside `node`, e.g. `hashes.SHA256()` in an argument.
    fn has_finding_within(&self, node: Node) -> bool {
        let (start, end) = (node.start_position(), node.end_position());
        self.core.findings.iter().any(|f| {
            f.location.path == self.core.path && {
                let pos = (f.location.line - 1, f.location.offset);
                pos >= (start.row, start.column) && pos < (end.row, end.column)
            }
        })
    }

    fn resolved_node_confidence(&self, node: Node) -> Confidence {
        if let Some(&c) = self.core.node_confidence.get(&node.id()) {
            return c;
        }
        if matches!(node.kind(), "string" | "integer") {
            Confidence::Direct
        } else {
            Confidence::Resolved
        }
    }

    fn kw_or_pos<'t>(&self, args: &[Node<'t>], key: &str, pos: usize) -> Option<Node<'t>> {
        args.iter()
            .find(|n| {
                n.child_by_field_name("name")
                    .is_some_and(|k| self.text(k) == key)
            })
            .and_then(|n| n.child_by_field_name("value"))
            .or_else(|| {
                args.iter()
                    .take_while(|n| {
                        !matches!(
                            n.kind(),
                            "keyword_argument" | "list_splat" | "dictionary_splat"
                        )
                    })
                    .nth(pos)
                    .copied()
            })
    }

    fn kw_arg<'t>(&self, args: &[Node<'t>], key: &str) -> Option<Node<'t>> {
        args.iter()
            .find(|n| {
                n.child_by_field_name("name")
                    .is_some_and(|k| self.text(k) == key)
            })
            .and_then(|n| n.child_by_field_name("value"))
    }

    fn int_val(&self, node: Node) -> Option<u32> {
        match self.value(node) {
            Value::Integer(i) => Some(i),
            _ => super::super::python::integer_literal(node, self.core.code),
        }
    }

    fn resolve_digest_arg(&self, node: Node) -> Option<String> {
        match self.value(node) {
            Value::Literal(s) => Some(s),
            Value::Algorithm(a) => Some(a),
            Value::Path(p) => p
                .strip_prefix("hashlib.")
                .or_else(|| p.strip_prefix("cryptography.hazmat.primitives.hashes."))
                .or_else(|| p.strip_prefix("Crypto.Hash."))
                .or_else(|| p.strip_prefix("Cryptodome.Hash."))
                .map(str::to_string),
            _ => None,
        }
    }

    fn emit_hmac_from_digest(
        &mut self,
        f: Node,
        symbol: &str,
        digest_node: Option<Node>,
        default_digest: Option<&str>,
        provider: Option<String>,
    ) -> Value {
        if let Some(arg) = digest_node {
            self.consume_refs_in(arg);
        }
        let resolved = digest_node
            .and_then(|arg| self.resolve_digest_arg(arg))
            .or_else(|| default_digest.map(str::to_string));

        let Some(raw) = resolved else {
            let fallback = self.algorithm(
                f,
                AlgorithmSpec::new(symbol, "HMAC", "mac").provider(provider.clone()),
            );
            if let Some(arg) = digest_node
                && let Some(target_path) = self.pending_path(arg)
            {
                self.py.project.pending.push(PendingPySite {
                    loc: self.pending_loc(f, symbol),
                    provider,
                    kind: PendingPyKind::HmacDigest {
                        target_path,
                        symbol: symbol.into(),
                        replace_fallback_name: "HMAC".into(),
                    },
                });
            }
            return fallback;
        };

        let clean = raw.to_ascii_uppercase().replace('_', "-");
        let compact = format!("HMAC{}", clean.replace('-', ""));
        let hyphenated = format!("HMAC{clean}");
        let parsed = parse_jca_string(&compact)
            .filter(|(_, p)| {
                p.algorithm_properties
                    .as_ref()
                    .and_then(|a| a.primitive.as_deref())
                    == Some("mac")
            })
            .or_else(|| {
                parse_jca_string(&hyphenated).filter(|(_, p)| {
                    p.algorithm_properties
                        .as_ref()
                        .and_then(|a| a.primitive.as_deref())
                        == Some("mac")
                })
            });

        // Read before emitting: the digest argument's confidence adjusts the new finding, which
        // keeps `self` mutably borrowed.
        let digest_conf =
            digest_node.and_then(|arg| self.core.node_confidence.get(&arg.id()).copied());
        let digest_grounded = digest_conf.is_none()
            && digest_node.is_some_and(|arg| {
                arg.kind() == "identifier"
                    && matches!(self.value(arg), Value::Literal(_) | Value::Algorithm(_))
            });
        let (result, finding) = if let Some((canonical, props)) = parsed {
            let finding = self.emit(
                f,
                Emission {
                    symbol,
                    name: canonical.clone(),
                    props,
                    parent: None,
                    provider: provider.clone(),
                },
            );
            (Value::Algorithm(canonical), finding)
        } else if let Some((hash_name, _)) = lookup_algorithm(&clean) {
            let canonical = format!("HMAC-{hash_name}");
            self.algorithm_asset(
                f,
                AlgorithmSpec::new(symbol, &canonical, "mac").provider(provider.clone()),
            )
        } else {
            self.algorithm_asset(
                f,
                AlgorithmSpec::new(symbol, "HMAC", "mac").provider(provider.clone()),
            )
        };
        if let Some(conf) = digest_conf {
            finding.location.confidence = finding.location.confidence.min(conf);
        } else if digest_grounded {
            finding.location.confidence = Confidence::Resolved;
        }

        if let Some(arg) = digest_node {
            // If `default_digest` was used because `arg` is an unresolved Path (e.g. `pyotp.TOTP(s, digest=ALG)`),
            // allow the project pass to replace the fallback finding.
            if self.resolve_digest_arg(arg).is_none()
                && let Some(target_path) = self.pending_path(arg)
            {
                let fallback_name = self.core.findings.last().unwrap().name.clone();
                self.py.project.pending.push(PendingPySite {
                    loc: self.pending_loc(f, symbol),
                    provider,
                    kind: PendingPyKind::HmacDigest {
                        target_path,
                        symbol: symbol.into(),
                        replace_fallback_name: fallback_name,
                    },
                });
            }
        }
        result
    }

    fn emit_kdf_with_catalog(
        &mut self,
        f: Node,
        symbol: &str,
        base_key: &str,
        full_name: String,
        confidence: Confidence,
        provider: Option<String>,
    ) -> &mut Finding {
        let props = lookup_algorithm(base_key)
            .map(|(_, entry)| entry.into_properties())
            .unwrap_or_else(|| CryptoProperties {
                asset_type: "algorithm".into(),
                oid: None,
                related_crypto_material_properties: None,
                protocol_properties: None,
                certificate_properties: None,
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: Some("kdf".into()),
                    ..Default::default()
                }),
            });
        let finding = self.emit(
            f,
            Emission {
                symbol,
                name: full_name,
                props,
                parent: None,
                provider,
            },
        );
        finding.location.confidence = confidence;
        finding
    }

    /// Step 3.3 — stdlib `hmac.new`, `hmac.HMAC`, `hmac.digest`.
    fn stdlib_hmac(
        &mut self,
        f: Node,
        path: &str,
        args: &[Node],
        provider: Option<String>,
    ) -> Value {
        let digest_arg = self
            .kw_arg(args, "digestmod")
            .or_else(|| self.kw_arg(args, "digest"))
            .or_else(|| {
                args.iter()
                    .take_while(|n| {
                        !matches!(
                            n.kind(),
                            "keyword_argument" | "list_splat" | "dictionary_splat"
                        )
                    })
                    .nth(2)
                    .copied()
            });
        self.emit_hmac_from_digest(f, path, digest_arg, None, provider)
    }

    /// Step 3.4 — stdlib `ssl.SSLContext`, `ssl.create_default_context`,
    /// `ssl._create_unverified_context`, `ssl.wrap_socket`.
    fn stdlib_ssl(
        &mut self,
        f: Node,
        path: &str,
        rest: &str,
        args: &[Node],
        provider: Option<String>,
    ) -> Value {
        let proto_str = match rest {
            "create_default_context" | "_create_unverified_context" => "TLS",
            "SSLContext" => {
                let arg = self.kw_or_pos(args, "protocol", 0);
                self.ssl_protocol_name(arg)
            }
            "wrap_socket" => {
                let arg = self.kw_arg(args, "ssl_version");
                self.ssl_protocol_name(arg)
            }
            _ => return Value::Unknown,
        };
        self.emit_protocol(f, proto_str, path, provider.clone());
        Value::Instance(InstanceKind::SslContext, proto_str.into(), provider)
    }

    /// `SSLContext.set_ciphers` enables cipher suites; `load_cert_chain`
    /// loads a PEM certificate chain and key.
    fn ssl_context_method(
        &mut self,
        f: Node,
        method: &str,
        args: &[Node],
        provider: Option<String>,
    ) {
        match method {
            "set_ciphers" => {
                let Some(Value::Literal(spec)) = args.first().map(|a| self.value(*a)) else {
                    return;
                };
                let entries: Vec<String> = spec.split(':').map(String::from).collect();
                if crate::config_files::enabled_entries(&entries).is_empty() {
                    return;
                }
                let props = crate::config_files::protocol_properties("TLS", &entries);
                self.emit(
                    f,
                    Emission {
                        symbol: "SSLContext.set_ciphers",
                        name: "TLS".into(),
                        props,
                        parent: None,
                        provider,
                    },
                );
            }
            "load_cert_chain" => {
                // A TLS credential: the certificate chain and its private key.
                let files: Vec<Node> = ["certfile", "keyfile"]
                    .into_iter()
                    .enumerate()
                    .filter_map(|(pos, key)| self.kw_or_pos(args, key, pos))
                    .collect();
                self.py_loaded_material(
                    f,
                    "SSLContext.load_cert_chain",
                    crate::material::TLS_CREDENTIAL.into(),
                    crate::material::credential_properties(),
                    &files,
                    provider,
                );
            }
            "load_verify_locations" => {
                // Trust anchors: linked to the certificates of the file, never a component.
                if let Some(cafile) = self.kw_or_pos(args, "cafile", 0)
                    && let Some(path) = self.py_source_path(cafile)
                {
                    self.emit(
                        f,
                        Emission {
                            symbol: "SSLContext.load_verify_locations",
                            name: "trust-anchors".into(),
                            props: crate::material::trust_anchor_properties(),
                            parent: None,
                            provider,
                        },
                    );
                    if let Some(finding) = self.core.findings.last_mut() {
                        finding.location.snippet = Some(format!(
                            "{}{path}",
                            crate::pipeline::loaded_files::LOADS_PREFIX
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    /// A keystore of `store` type loaded at `f`. When `source` names the file with a
    /// path-like literal (a string, `open("...")`, `open(...).read()`, `Path("...")`
    /// or `Path("...").read_bytes()`), the context is `loads <path>`.
    fn py_keystore(
        &mut self,
        f: Node,
        symbol: &str,
        store: &str,
        source: Option<Node>,
        provider: Option<String>,
    ) {
        let props = crate::material::keystore_properties(Some(store));
        let name = crate::material::keystore_name(Some(store));
        let files: Vec<Node> = source.into_iter().collect();
        self.py_loaded_material(f, symbol, name, props, &files, provider);
    }

    /// Material loaded at `f` from `files`: the path-like literals among them become the
    /// context `loads <path>[, <path>]`.
    fn py_loaded_material(
        &mut self,
        f: Node,
        symbol: &str,
        name: String,
        props: CryptoProperties,
        files: &[Node],
        provider: Option<String>,
    ) {
        self.emit(
            f,
            Emission {
                symbol,
                name,
                props,
                parent: None,
                provider,
            },
        );
        let paths: Vec<String> = files
            .iter()
            .filter_map(|n| self.py_source_path(*n))
            .collect();
        if !paths.is_empty()
            && let Some(finding) = self.core.findings.last_mut()
        {
            finding.location.snippet = Some(format!(
                "{}{}",
                crate::pipeline::loaded_files::LOADS_PREFIX,
                paths.join(crate::pipeline::loaded_files::LOADS_SEPARATOR)
            ));
        }
    }

    /// The file a loader argument reads, from its path argument only: never from
    /// other arguments such as the mode of `open` or a password.
    fn py_source_path(&self, n: Node) -> Option<String> {
        match n.kind() {
            "string" => match self.value(n) {
                Value::Literal(s) if crate::material::is_path_literal(&s) => Some(s),
                _ => None,
            },
            "parenthesized_expression" => self.py_source_path(n.named_child(0)?),
            "call" => {
                let function = n.child_by_field_name("function")?;
                let args = n.child_by_field_name("arguments")?;
                let mut cursor = args.walk();
                let arguments: Vec<Node> = args.named_children(&mut cursor).collect();
                let callee = self.text(function);
                let callee = callee.rsplit('.').next().unwrap_or(callee);
                match (function.kind(), callee) {
                    ("attribute", "read" | "read_bytes" | "read_text") => {
                        self.py_source_path(function.child_by_field_name("object")?)
                    }
                    (_, "open" | "Path" | "PurePath") => self
                        .kw_or_pos(&arguments, "file", 0)
                        .and_then(|a| self.py_source_path(a)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn ssl_protocol_name(&self, arg: Option<Node>) -> &'static str {
        let Some(node) = arg else { return "TLS" };
        let Value::Path(p) = self.value(node) else {
            return "TLS";
        };
        match p.rsplit('.').next().unwrap_or("") {
            "PROTOCOL_SSLv2" => "SSLv2",
            "PROTOCOL_SSLv3" => "SSLv3",
            "PROTOCOL_TLSv1" => "TLSv1.0",
            "PROTOCOL_TLSv1_1" => "TLSv1.1",
            "PROTOCOL_TLSv1_2" => "TLSv1.2",
            _ => "TLS",
        }
    }

    /// Step 3.5 — `PyCryptodome` / `PyCryptodomex` (`Crypto.*` and `Cryptodome.*`).
    fn pycryptodome(
        &mut self,
        f: Node,
        path: &str,
        crypto: &str,
        args: &[Node],
        provider: Option<String>,
    ) -> Value {
        if let Some(rest) = crypto.strip_prefix("Cipher.") {
            let Some((module, method)) = rest.split_once('.') else {
                return Value::Unknown;
            };
            if method != "new" {
                return Value::Unknown;
            }
            let (algo_name, base_prim) = match module {
                "AES" => ("AES", "block-cipher"),
                "DES" => ("DES", "block-cipher"),
                "DES3" => ("3DES", "block-cipher"),
                "Blowfish" => ("BLOWFISH", "block-cipher"),
                "CAST" => ("CAST5", "block-cipher"),
                "ARC2" => ("RC2", "block-cipher"),
                "ARC4" => ("RC4", "stream-cipher"),
                "ChaCha20" => ("CHACHA20", "stream-cipher"),
                "Salsa20" => ("Salsa20", "stream-cipher"),
                "ChaCha20_Poly1305" => ("ChaCha20-Poly1305", "ae"),
                "PKCS1_OAEP" => ("RSA-OAEP", "pke"),
                "PKCS1_v1_5" => ("RSA-PKCS1-1.5", "pke"),
                _ => return Value::Unknown,
            };
            let mode_arg = self.kw_or_pos(args, "mode", 1);
            let (mode, upgrade_ae) = match mode_arg.map(|m| self.value(m)) {
                Some(Value::Path(m)) => {
                    if m.ends_with(".MODE_GCM") {
                        (Some("gcm"), true)
                    } else if m.ends_with(".MODE_CCM") {
                        (Some("ccm"), true)
                    } else if m.ends_with(".MODE_EAX")
                        || m.ends_with(".MODE_OCB")
                        || m.ends_with(".MODE_SIV")
                    {
                        (Some("other"), true)
                    } else if m.ends_with(".MODE_CBC") {
                        (Some("cbc"), false)
                    } else if m.ends_with(".MODE_ECB") {
                        (Some("ecb"), false)
                    } else if m.ends_with(".MODE_CFB") {
                        (Some("cfb"), false)
                    } else if m.ends_with(".MODE_OFB") {
                        (Some("ofb"), false)
                    } else if m.ends_with(".MODE_CTR") {
                        (Some("ctr"), false)
                    } else {
                        (None, false)
                    }
                }
                _ => (None, false),
            };
            let effective_prim = if upgrade_ae && base_prim == "block-cipher" {
                "ae"
            } else {
                base_prim
            };
            let key_bits = self
                .kw_or_pos(args, "key", 0)
                .and_then(|k| match self.value(k) {
                    Value::Bytes(n) => n.checked_mul(8),
                    Value::Key(_, size) => size,
                    _ => None,
                });
            let finding = self.algorithm_finding(
                f,
                AlgorithmSpec::new(path, algo_name, effective_prim)
                    .mode(mode)
                    .provider(provider),
            );
            if let Some(bits) = key_bits {
                finding.apply_key_size(bits);
            }
            return self.operation_receiver(module);
        }

        if let Some(rest) = crypto.strip_prefix("Hash.") {
            let Some((module, method)) = rest.split_once('.') else {
                return Value::Unknown;
            };
            if method != "new" {
                return Value::Unknown;
            }
            if module == "HMAC" {
                let digest_arg = self.kw_arg(args, "digestmod").or_else(|| {
                    // Accept either positional 2 (key, msg, digestmod) or positional 1 (key, digestmod).
                    let p2 = self.kw_or_pos(args, "__pos2", 2);
                    let p1 = self.kw_or_pos(args, "__pos1", 1);
                    p2.filter(|n| self.resolve_digest_arg(*n).is_some())
                        .or_else(|| p1.filter(|n| self.resolve_digest_arg(*n).is_some()))
                        .or(p2)
                        .or(p1)
                });
                return self.emit_hmac_from_digest(f, path, digest_arg, None, provider);
            }
            if module == "CMAC" {
                let cipher_arg = self.kw_arg(args, "ciphermod").or_else(|| {
                    self.kw_or_pos(args, "__pos2", 2)
                        .or_else(|| self.kw_or_pos(args, "__pos1", 1))
                });
                let cipher_name = cipher_arg.and_then(|c| {
                    self.consume_refs_in(c);
                    match self.value(c) {
                        Value::Path(p) => {
                            p.rsplit_once(".Cipher.").map(|(_, name)| name.to_string())
                        }
                        _ => None,
                    }
                });
                let mac_name = cipher_name.map_or_else(|| "CMAC".into(), |c| format!("CMAC-{c}"));
                return self.algorithm(
                    f,
                    AlgorithmSpec::new(path, &mac_name, "mac").provider(provider),
                );
            }
            if module == "Poly1305" {
                return self.algorithm(
                    f,
                    AlgorithmSpec::new(path, "POLY1305", "mac").provider(provider),
                );
            }
            let normalized = match module {
                "SHA256" | "SHA384" | "SHA512" | "SHA224" | "SHA1" | "MD5" | "MD2" | "MD4"
                | "RIPEMD160" | "SHA3_224" | "SHA3_256" | "SHA3_384" | "SHA3_512" | "BLAKE2b"
                | "BLAKE2s" => module.replace('_', "-"),
                "SHAKE128" | "SHAKE256" => module.to_string(),
                _ => return Value::Unknown,
            };
            let prim = if normalized.starts_with("SHAKE") {
                "xof"
            } else {
                "hash"
            };
            return self.algorithm(
                f,
                AlgorithmSpec::new(path, &normalized, prim).provider(provider),
            );
        }

        if let Some(rest) = crypto.strip_prefix("PublicKey.") {
            match rest {
                "RSA.generate" => {
                    let bits_arg = self.kw_or_pos(args, "bits", 0);
                    let bits = bits_arg.and_then(|n| self.int_val(n));
                    let res = self.key(
                        f,
                        KeySpec {
                            symbol: path,
                            kind: "private-key",
                            function: Some("keygen"),
                            size: bits,
                            algorithm: "RSA",
                            primitive: "pke",
                            curve: None,
                            provider: provider.clone(),
                        },
                    );
                    if bits.is_none()
                        && let Some(arg) = bits_arg
                        && let Some(target_path) = self.pending_path(arg)
                    {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider,
                            kind: PendingPyKind::KeySize { target_path },
                        });
                    }
                    return res;
                }
                "DSA.generate" => {
                    let bits_arg = self.kw_or_pos(args, "bits", 0);
                    let bits = bits_arg.and_then(|n| self.int_val(n));
                    let res = self.key(
                        f,
                        KeySpec {
                            symbol: path,
                            kind: "private-key",
                            function: Some("keygen"),
                            size: bits,
                            algorithm: "DSA",
                            primitive: "signature",
                            curve: None,
                            provider: provider.clone(),
                        },
                    );
                    if bits.is_none()
                        && let Some(arg) = bits_arg
                        && let Some(target_path) = self.pending_path(arg)
                    {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider,
                            kind: PendingPyKind::KeySize { target_path },
                        });
                    }
                    return res;
                }
                "ECC.generate" => {
                    let curve_arg = self.kw_or_pos(args, "curve", 0);
                    let (alg, prim, curve) = match curve_arg.map(|n| self.value(n)) {
                        Some(Value::Literal(c)) => {
                            lookup_pycryptodome_ecc_curve(&c).unwrap_or(("EC", "pke", None))
                        }
                        _ => ("EC", "pke", None),
                    };
                    let res = self.key(
                        f,
                        KeySpec {
                            symbol: path,
                            kind: "private-key",
                            function: Some("keygen"),
                            size: None,
                            algorithm: alg,
                            primitive: prim,
                            curve,
                            provider: provider.clone(),
                        },
                    );
                    if let Some(arg) = curve_arg
                        && let Some(target_path) = self.pending_path(arg)
                    {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider,
                            kind: PendingPyKind::EccCurve {
                                target_path,
                                symbol: path.into(),
                            },
                        });
                    }
                    return res;
                }
                "RSA.import_key" | "RSA.importKey" => {
                    return self.key(
                        f,
                        KeySpec {
                            symbol: path,
                            kind: "key",
                            function: None,
                            size: None,
                            algorithm: "RSA",
                            primitive: "pke",
                            curve: None,
                            provider,
                        },
                    );
                }
                "DSA.import_key" | "DSA.importKey" => {
                    return self.key(
                        f,
                        KeySpec {
                            symbol: path,
                            kind: "key",
                            function: None,
                            size: None,
                            algorithm: "DSA",
                            primitive: "signature",
                            curve: None,
                            provider,
                        },
                    );
                }
                "ECC.import_key" => {
                    return self.key(
                        f,
                        KeySpec {
                            symbol: path,
                            kind: "key",
                            function: None,
                            size: None,
                            algorithm: "EC",
                            primitive: "pke",
                            curve: None,
                            provider,
                        },
                    );
                }
                _ => {}
            }
        }

        if let Some(rest) = crypto.strip_prefix("Protocol.KDF.") {
            match rest {
                "PBKDF2" => {
                    let count_arg = self.kw_or_pos(args, "count", 3);
                    let count = count_arg.and_then(|n| self.int_val(n));
                    let name = match count {
                        Some(n) => format!("PBKDF2-{n}"),
                        None => "PBKDF2".into(),
                    };
                    self.emit_kdf_with_catalog(
                        f,
                        path,
                        "PBKDF2",
                        name,
                        Confidence::Direct,
                        provider.clone(),
                    );
                    if count.is_none()
                        && let Some(arg) = count_arg
                        && let Some(target_path) = self.pending_path(arg)
                    {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider,
                            kind: PendingPyKind::PyCryptodomePbkdf2 { target_path },
                        });
                    }
                }
                "scrypt" => {
                    let n_arg = self.kw_or_pos(args, "N", 3);
                    let r_arg = self.kw_or_pos(args, "r", 4);
                    let p_arg = self.kw_or_pos(args, "p", 5);
                    let n = n_arg.and_then(|v| self.int_val(v));
                    let r = r_arg.and_then(|v| self.int_val(v));
                    let p = p_arg.and_then(|v| self.int_val(v));
                    let name = match (n, r, p) {
                        (Some(n), Some(r), Some(p)) => format!("scrypt-{n}-{r}-{p}"),
                        _ => "scrypt".into(),
                    };
                    self.emit_kdf_with_catalog(
                        f,
                        path,
                        "SCRYPT",
                        name,
                        Confidence::Direct,
                        provider.clone(),
                    );
                    if (n.is_none() || r.is_none() || p.is_none())
                        && (n_arg.and_then(|v| self.pending_path(v)).is_some()
                            || r_arg.and_then(|v| self.pending_path(v)).is_some()
                            || p_arg.and_then(|v| self.pending_path(v)).is_some())
                    {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider,
                            kind: PendingPyKind::Scrypt {
                                n_target: n_arg.and_then(|v| self.pending_path(v)),
                                resolved_n: n,
                                r_target: r_arg.and_then(|v| self.pending_path(v)),
                                resolved_r: r,
                                p_target: p_arg.and_then(|v| self.pending_path(v)),
                                resolved_p: p,
                            },
                        });
                    }
                }
                "HKDF" => {
                    self.emit_kdf_with_catalog(
                        f,
                        path,
                        "HKDF",
                        "HKDF".into(),
                        Confidence::Direct,
                        provider,
                    );
                }
                "bcrypt" => {
                    let cost_arg = self.kw_or_pos(args, "cost", 1);
                    let cost = cost_arg.and_then(|v| self.int_val(v));
                    let name = match cost {
                        Some(c) => format!("bcrypt-{c}"),
                        None => "bcrypt".into(),
                    };
                    self.emit_kdf_with_catalog(
                        f,
                        path,
                        "BCRYPT",
                        name,
                        Confidence::Direct,
                        provider.clone(),
                    );
                    if cost.is_none()
                        && let Some(arg) = cost_arg
                        && let Some(target_path) = self.pending_path(arg)
                    {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider,
                            kind: PendingPyKind::BcryptCost { target_path },
                        });
                    }
                }
                _ => {}
            }
        }

        Value::Unknown
    }

    /// Step 3.6 — `PyJWT` (`jwt.encode` / `jwt.decode`) and `python-jose`
    /// (`jose.jwt.encode` / `jose.jwt.decode` / `jose.jws.sign` / `jose.jws.verify`).
    fn emit_jwa(&mut self, call_node: Node, value_node: Node, jwa: PyJwaSpec<'_>) {
        let PyJwaSpec {
            symbol,
            raw,
            function,
            bits,
            provider,
        } = jwa;
        if raw.eq_ignore_ascii_case("none") {
            self.emit_metadata_property(
                call_node,
                "gerion:cbom:jws-none",
                symbol,
                "Unsigned JWS (algorithm=none)",
            );
            return;
        }
        let Some(id) = lookup_jwa(raw) else {
            return;
        };
        let confidence = self.resolved_node_confidence(value_node);
        let idx = self.emit_standard_identifier(call_node, symbol, raw, id, confidence, provider);
        let snippet: String = self.text(value_node).into();
        let finding = &mut self.core.findings[idx];
        finding.location.snippet = Some(snippet);
        finding.observe(function);
        if let Some(size) = bits {
            finding.apply_key_size(size);
        }
    }

    fn emit_unresolved_jws(
        &mut self,
        call_node: Node,
        expr_node: Node,
        symbol: &str,
        function: &str,
        provider: Option<String>,
    ) {
        let props = CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some("signature".into()),
                crypto_functions: vec![function.into()],
                observed_functions: true,
                ..Default::default()
            }),
        };
        let snippet: String = self.text(expr_node).into();
        let finding = self.emit(
            call_node,
            Emission {
                symbol,
                name: format!("{}signature", crate::finding::UNRESOLVED_PREFIX),
                props,
                parent: None,
                provider,
            },
        );
        finding.location.confidence = Confidence::Proximity;
        finding.location.snippet = Some(snippet);
    }

    fn jwt(&mut self, f: Node, path: &str, args: &[Node], provider: Option<String>) {
        // Suppress standalone standard-identifier ref findings inside JWT call args.
        for arg in args {
            self.consume_refs_in(*arg);
        }

        let encode = matches!(path, "jwt.encode" | "jose.jwt.encode" | "jose.jws.sign");
        let function = if encode { "sign" } else { "verify" };

        let options = self.kw_arg(args, "options");
        let verify_false = self
            .kw_arg(args, "verify")
            .is_some_and(|v| v.kind() == "false");
        let options_unverified = options.is_some_and(|dict| {
            dict.kind() == "dictionary"
                && dict.named_children(&mut dict.walk()).any(|pair| {
                    pair.child_by_field_name("key").is_some_and(|key| {
                        self.value(key) == Value::Literal("verify_signature".into())
                    }) && pair
                        .child_by_field_name("value")
                        .is_some_and(|v| v.kind() == "false")
                })
        });
        if !encode && (options_unverified || verify_false) {
            self.emit_metadata_property(
                f,
                "gerion:cbom:jws-unverified",
                path,
                "JWS decode with verify_signature=False",
            );
            return;
        }

        let key = self.kw_or_pos(args, "key", 1);
        let bits = key.and_then(|n| match self.value(n) {
            Value::Key(_, bits) => bits,
            _ => None,
        });

        let argument = if encode {
            self.kw_or_pos(args, "algorithm", 2)
        } else {
            self.kw_arg(args, "algorithms")
                .or_else(|| self.kw_or_pos(args, "algorithm", 2))
        };

        let Some(arg) = argument else {
            // PyJWT's default when `algorithm` is omitted in `encode` is HS256 (confidence 0.8).
            if path == "jwt.encode"
                && let Some(id) = lookup_jwa("HS256")
            {
                let idx = self.emit_standard_identifier(
                    f,
                    path,
                    "HS256",
                    id,
                    Confidence::Resolved,
                    provider,
                );
                let snippet: String = self.text(f).into();
                let finding = &mut self.core.findings[idx];
                finding.location.snippet = Some(snippet);
                finding.observe("sign");
            }
            return;
        };

        let values = if !encode && matches!(arg.kind(), "list" | "tuple" | "set") {
            arg.named_children(&mut arg.walk()).collect::<Vec<_>>()
        } else {
            vec![arg]
        };

        for value in values {
            match self.value(value) {
                Value::Literal(id) => {
                    self.emit_jwa(
                        f,
                        value,
                        PyJwaSpec {
                            symbol: path,
                            raw: &id,
                            function,
                            bits,
                            provider: provider.clone(),
                        },
                    );
                }
                Value::LiteralSet(ids) if !encode => {
                    for id in ids {
                        self.emit_jwa(
                            f,
                            value,
                            PyJwaSpec {
                                symbol: path,
                                raw: &id,
                                function,
                                bits,
                                provider: provider.clone(),
                            },
                        );
                    }
                }
                Value::Path(target_path) => {
                    self.emit_unresolved_jws(f, value, path, function, provider.clone());
                    self.py.project.pending.push(PendingPySite {
                        loc: self.pending_loc(f, path),
                        provider: provider.clone(),
                        kind: PendingPyKind::Jwt {
                            target_path,
                            expr_text: self.text(value).into(),
                            symbol: path.into(),
                            function: function.into(),
                            bits,
                        },
                    });
                }
                _ => {
                    self.emit_unresolved_jws(f, value, path, function, provider.clone());
                }
            }
        }
    }

    /// Step 3.7 — `hashlib.pbkdf2_hmac` and `hashlib.scrypt`.
    fn hashlib_kdf(
        &mut self,
        f: Node,
        path: &str,
        name: &str,
        args: &[Node],
        provider: Option<String>,
    ) -> Value {
        if name == "pbkdf2_hmac" {
            let hash_arg = self.kw_or_pos(args, "hash_name", 0);
            let iter_arg = self.kw_or_pos(args, "iterations", 3);
            let hash_name = hash_arg.and_then(|h| {
                if let Value::Literal(s) = self.value(h) {
                    let clean = s.to_ascii_uppercase().replace('_', "-");
                    lookup_algorithm(&clean).map(|(canonical, _)| canonical)
                } else {
                    None
                }
            });
            let iterations = iter_arg.and_then(|n| self.int_val(n));
            let full = match (&hash_name, iterations) {
                (Some(h), Some(i)) => format!("PBKDF2-{h}-{i}"),
                (Some(h), None) => format!("PBKDF2-{h}"),
                (None, Some(i)) => format!("PBKDF2-{i}"),
                (None, None) => "PBKDF2".into(),
            };
            let mut confidence = hash_arg
                .map(|n| self.resolved_node_confidence(n))
                .unwrap_or(Confidence::Direct);
            if let Some(i_node) = iter_arg
                && iterations.is_some()
            {
                confidence = confidence.min(self.resolved_node_confidence(i_node));
            }
            self.emit_kdf_with_catalog(
                f,
                path,
                "PBKDF2",
                full.clone(),
                confidence,
                provider.clone(),
            );
            let hash_target = if hash_name.is_none() {
                hash_arg.and_then(|n| self.pending_path(n))
            } else {
                None
            };
            let iter_target = if iterations.is_none() {
                iter_arg.and_then(|n| self.pending_path(n))
            } else {
                None
            };
            if hash_target.is_some() || iter_target.is_some() {
                self.py.project.pending.push(PendingPySite {
                    loc: self.pending_loc(f, path),
                    provider,
                    kind: PendingPyKind::Pbkdf2Hmac {
                        hash_target,
                        resolved_hash: hash_name,
                        iter_target,
                        resolved_iter: iterations,
                        symbol: path.into(),
                    },
                });
            }
            return Value::Algorithm(full);
        }
        if name == "scrypt" {
            let n_arg = self.kw_arg(args, "n");
            let r_arg = self.kw_arg(args, "r");
            let p_arg = self.kw_arg(args, "p");
            let n = n_arg.and_then(|v| self.int_val(v));
            let r = r_arg.and_then(|v| self.int_val(v));
            let p = p_arg.and_then(|v| self.int_val(v));
            let full = match (n, r, p) {
                (Some(n), Some(r), Some(p)) => format!("scrypt-{n}-{r}-{p}"),
                _ => "scrypt".into(),
            };
            let mut conf = Confidence::Direct;
            for (arg, val) in [(n_arg, n), (r_arg, r), (p_arg, p)] {
                if val.is_some()
                    && let Some(node) = arg
                {
                    conf = conf.min(self.resolved_node_confidence(node));
                }
            }
            self.emit_kdf_with_catalog(f, path, "SCRYPT", full.clone(), conf, provider.clone());
            let n_target = if n.is_none() {
                n_arg.and_then(|v| self.pending_path(v))
            } else {
                None
            };
            let r_target = if r.is_none() {
                r_arg.and_then(|v| self.pending_path(v))
            } else {
                None
            };
            let p_target = if p.is_none() {
                p_arg.and_then(|v| self.pending_path(v))
            } else {
                None
            };
            if (n.is_none() || r.is_none() || p.is_none())
                && (n_target.is_some() || r_target.is_some() || p_target.is_some())
            {
                self.py.project.pending.push(PendingPySite {
                    loc: self.pending_loc(f, path),
                    provider,
                    kind: PendingPyKind::Scrypt {
                        n_target,
                        resolved_n: n,
                        r_target,
                        resolved_r: r,
                        p_target,
                        resolved_p: p,
                    },
                });
            }
            return Value::Algorithm(full);
        }
        Value::Unknown
    }

    /// Step 3.8 — `argon2.PasswordHasher`, `argon2.low_level.hash_secret[_raw]`.
    fn argon2(&mut self, f: Node, path: &str, args: &[Node], provider: Option<String>) -> Value {
        if has_unpacked_argument(args) {
            return Value::Unknown;
        }
        let low_level = matches!(
            path,
            "argon2.low_level.hash_secret" | "argon2.low_level.hash_secret_raw"
        );
        let (time_idx, mem_idx, par_idx, type_idx) = if low_level {
            (2, 3, 4, 6)
        } else {
            (0, 1, 2, 6)
        };
        let configured_type = self.kw_or_pos(args, "type", type_idx);
        let base = match configured_type.map(|ty| self.value(ty)) {
            None => "Argon2id",
            Some(Value::Path(p)) => match p.as_str() {
                "argon2.Type.ID" | "argon2.low_level.Type.ID" => "Argon2id",
                "argon2.Type.I" | "argon2.low_level.Type.I" => "Argon2i",
                "argon2.Type.D" | "argon2.low_level.Type.D" => "Argon2d",
                _ => return Value::Unknown,
            },
            _ => return Value::Unknown,
        };
        let time_arg = self.kw_or_pos(args, "time_cost", time_idx);
        let mem_arg = self.kw_or_pos(args, "memory_cost", mem_idx);
        let par_arg = self.kw_or_pos(args, "parallelism", par_idx);
        let time_cost = time_arg.and_then(|n| self.int_val(n));
        let memory_cost = mem_arg.and_then(|n| self.int_val(n));
        let parallelism = par_arg.and_then(|n| self.int_val(n));

        let (base_name, entry) = lookup_algorithm(&base.to_ascii_uppercase()).unwrap();
        let name = if let (Some(memory), Some(passes), Some(lanes)) =
            (memory_cost, time_cost, parallelism)
        {
            format!("{base_name}-{memory}-{passes}-{lanes}")
        } else {
            base_name.clone()
        };
        let finding = self.emit(
            f,
            Emission {
                symbol: path,
                name,
                props: entry.into_properties(),
                parent: None,
                provider: provider.clone(),
            },
        );
        finding.observe("digest");
        if configured_type.is_none() {
            finding.location.confidence = Confidence::ConfigurationDefault;
        }
        let mem_target = if memory_cost.is_none() {
            mem_arg.and_then(|n| self.pending_path(n))
        } else {
            None
        };
        let time_target = if time_cost.is_none() {
            time_arg.and_then(|n| self.pending_path(n))
        } else {
            None
        };
        let par_target = if parallelism.is_none() {
            par_arg.and_then(|n| self.pending_path(n))
        } else {
            None
        };
        if (memory_cost.is_none() || time_cost.is_none() || parallelism.is_none())
            && (mem_target.is_some() || time_target.is_some() || par_target.is_some())
        {
            self.py.project.pending.push(PendingPySite {
                loc: self.pending_loc(f, path),
                provider,
                kind: PendingPyKind::Argon2Params {
                    base_name,
                    mem_target,
                    resolved_mem: memory_cost,
                    time_target,
                    resolved_time: time_cost,
                    par_target,
                    resolved_par: parallelism,
                },
            });
        }
        if low_level {
            Value::Unknown
        } else {
            self.operation_receiver("PasswordHasher")
        }
    }

    /// Step 3.8 & 3.11.5 — `bcrypt.gensalt`, `bcrypt.hashpw`, `bcrypt.checkpw`, `bcrypt.kdf`.
    fn bcrypt(
        &mut self,
        call: Node,
        f: Node,
        path: &str,
        args: &[Node],
        provider: Option<String>,
    ) -> Value {
        match path {
            "bcrypt.gensalt" => {
                let rounds_arg = self.kw_or_pos(args, "rounds", 0);
                let rounds = rounds_arg.and_then(|n| self.int_val(n));
                let (name, conf, tag) = match (rounds_arg, rounds) {
                    (Some(arg), Some(r)) => (
                        format!("bcrypt-{r}"),
                        self.resolved_node_confidence(arg),
                        r.to_string(),
                    ),
                    (None, _) => (
                        "bcrypt-12".into(),
                        Confidence::ConfigurationDefault,
                        "12".into(),
                    ),
                    (Some(_), None) => ("bcrypt".into(), Confidence::Direct, String::new()),
                };
                self.emit_kdf_with_catalog(f, path, "BCRYPT", name, conf, provider.clone());
                let idx = self.core.findings.len() - 1;
                self.record_ref_finding(call, idx);
                if rounds.is_none()
                    && let Some(arg) = rounds_arg
                    && let Some(target_path) = self.pending_path(arg)
                {
                    self.py.project.pending.push(PendingPySite {
                        loc: self.pending_loc(f, path),
                        provider: provider.clone(),
                        kind: PendingPyKind::BcryptCost { target_path },
                    });
                }
                Value::Instance(InstanceKind::BcryptSalt, tag, provider)
            }
            "bcrypt.hashpw" => {
                let salt_arg = self.kw_or_pos(args, "salt", 1);
                let rounds = salt_arg.and_then(|s| {
                    self.consume_refs_in(s);
                    match self.value(s) {
                        Value::Instance(InstanceKind::BcryptSalt, r, _) if !r.is_empty() => Some(r),
                        _ => None,
                    }
                });
                let name = match rounds {
                    Some(r) => format!("bcrypt-{r}"),
                    None => "bcrypt".into(),
                };
                self.emit_kdf_with_catalog(f, path, "BCRYPT", name, Confidence::Direct, provider)
                    .observe("digest");
                Value::Unknown
            }
            "bcrypt.checkpw" => {
                self.emit_kdf_with_catalog(
                    f,
                    path,
                    "BCRYPT",
                    "bcrypt".into(),
                    Confidence::Direct,
                    provider,
                )
                .observe("verify");
                Value::Unknown
            }
            "bcrypt.kdf" => {
                let rounds_arg = self.kw_or_pos(args, "rounds", 3);
                let rounds = rounds_arg.and_then(|n| self.int_val(n));
                let name = match rounds {
                    Some(r) => format!("bcrypt-{r}"),
                    None => "bcrypt".into(),
                };
                let conf = rounds_arg
                    .filter(|_| rounds.is_some())
                    .map(|a| self.resolved_node_confidence(a))
                    .unwrap_or(Confidence::Direct);
                self.emit_kdf_with_catalog(f, path, "BCRYPT", name, conf, provider.clone())
                    .observe("keyderive");
                if rounds.is_none()
                    && let Some(arg) = rounds_arg
                    && let Some(target_path) = self.pending_path(arg)
                {
                    self.py.project.pending.push(PendingPySite {
                        loc: self.pending_loc(f, path),
                        provider,
                        kind: PendingPyKind::BcryptCost { target_path },
                    });
                }
                Value::Unknown
            }
            _ => Value::Unknown,
        }
    }

    /// Step 3.8 — `passlib.context.CryptContext` and `passlib.hash.<scheme>.*`.
    fn emit_passlib_scheme(
        &mut self,
        f: Node,
        symbol: &str,
        scheme: &str,
        function: Option<&str>,
        provider: Option<String>,
    ) {
        let mapped: Option<(&str, &str, &str, Confidence)> = match scheme {
            "bcrypt" | "bcrypt_sha256" => Some(("BCRYPT", "bcrypt", "kdf", Confidence::Direct)),
            "argon2" => Some(("ARGON2ID", "Argon2id", "kdf", Confidence::Direct)),
            "scrypt" => Some(("SCRYPT", "scrypt", "kdf", Confidence::Direct)),
            "pbkdf2_sha256" => Some(("PBKDF2", "PBKDF2-SHA-256", "kdf", Confidence::Direct)),
            "pbkdf2_sha512" => Some(("PBKDF2", "PBKDF2-SHA-512", "kdf", Confidence::Direct)),
            "pbkdf2_sha1" => Some(("PBKDF2", "PBKDF2-SHA-1", "kdf", Confidence::Direct)),
            "sha512_crypt" => Some((
                "SHA-512",
                "SHA-512",
                "hash",
                Confidence::ConfigurationDefault,
            )),
            "sha256_crypt" => Some((
                "SHA-256",
                "SHA-256",
                "hash",
                Confidence::ConfigurationDefault,
            )),
            "sha1_crypt" | "ldap_sha1" => Some(("SHA-1", "SHA-1", "hash", Confidence::Direct)),
            "md5_crypt" | "apr_md5_crypt" | "ldap_md5" => {
                Some(("MD5", "MD5", "hash", Confidence::Direct))
            }
            "des_crypt" | "bsdi_crypt" | "bigcrypt" | "crypt16" => {
                Some(("DES", "DES", "block-cipher", Confidence::Direct))
            }
            _ => None,
        };
        let Some((catalog_key, name, prim, conf)) = mapped else {
            return;
        };
        let finding = if prim == "kdf" {
            self.emit_kdf_with_catalog(f, symbol, catalog_key, name.into(), conf, provider)
        } else {
            let finding = self
                .algorithm_finding(f, AlgorithmSpec::new(symbol, name, prim).provider(provider));
            finding.location.confidence = conf;
            finding
        };
        if let Some(op) = function {
            finding.observe(op);
        }
    }

    fn passlib(&mut self, f: Node, path: &str, args: &[Node], provider: Option<String>) -> Value {
        for arg in args {
            self.consume_refs_in(*arg);
        }
        if path == "passlib.context.CryptContext" {
            let Some(schemes_arg) = self.kw_or_pos(args, "schemes", 0) else {
                return Value::Unknown;
            };
            let elems = if matches!(schemes_arg.kind(), "list" | "tuple" | "set") {
                schemes_arg
                    .named_children(&mut schemes_arg.walk())
                    .collect::<Vec<_>>()
            } else {
                vec![schemes_arg]
            };
            for elem in elems {
                let conf = self.resolved_node_confidence(elem);
                match self.value(elem) {
                    Value::Literal(scheme) => {
                        self.emit_passlib_scheme(f, path, &scheme, None, provider.clone());
                        if let Some(last) = self.core.findings.last_mut() {
                            last.location.confidence = last.location.confidence.min(conf);
                        }
                    }
                    Value::LiteralSet(schemes) => {
                        for scheme in schemes {
                            self.emit_passlib_scheme(f, path, &scheme, None, provider.clone());
                            if let Some(last) = self.core.findings.last_mut() {
                                last.location.confidence = last.location.confidence.min(conf);
                            }
                        }
                    }
                    Value::Path(target_path) => {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider: provider.clone(),
                            kind: PendingPyKind::PasslibScheme {
                                target_path,
                                symbol: path.into(),
                                function: None,
                            },
                        });
                    }
                    _ => {}
                }
            }
            return Value::Unknown;
        }
        if let Some(rest) = path.strip_prefix("passlib.hash.")
            && let Some((scheme, method)) = rest.split_once('.')
        {
            let function = match method {
                "hash" | "encrypt" => Some("digest"),
                "verify" => Some("verify"),
                "using" | "identify" => None,
                _ => return Value::Unknown,
            };
            self.emit_passlib_scheme(f, path, scheme, function, provider);
            if method == "using" {
                return self.operation_receiver("passlib.hash");
            }
        }
        Value::Unknown
    }

    /// Step 3.9 — `pyotp.TOTP` / `pyotp.HOTP`.
    fn pyotp(&mut self, f: Node, path: &str, args: &[Node], provider: Option<String>) -> Value {
        let digest_arg = self.kw_or_pos(args, "digest", 2);
        self.emit_hmac_from_digest(f, path, digest_arg, Some("sha1"), provider)
    }

    /// Step 3.11.5 — `PyNaCl` (`nacl.*`).
    fn pynacl(&mut self, f: Node, path: &str, provider: Option<String>) -> Value {
        match path {
            "nacl.signing.SigningKey" | "nacl.signing.SigningKey.generate" => self.key(
                f,
                KeySpec {
                    symbol: path,
                    kind: "private-key",
                    function: path.ends_with(".generate").then_some("keygen"),
                    size: None,
                    algorithm: "Ed25519",
                    primitive: "signature",
                    curve: None,
                    provider,
                },
            ),
            "nacl.signing.VerifyKey" => self.key(
                f,
                KeySpec {
                    symbol: path,
                    kind: "public-key",
                    function: None,
                    size: None,
                    algorithm: "Ed25519",
                    primitive: "signature",
                    curve: None,
                    provider,
                },
            ),
            "nacl.public.PrivateKey" | "nacl.public.PrivateKey.generate" => self.key(
                f,
                KeySpec {
                    symbol: path,
                    kind: "private-key",
                    function: path.ends_with(".generate").then_some("keygen"),
                    size: None,
                    algorithm: "X25519",
                    primitive: "key-agree",
                    curve: None,
                    provider,
                },
            ),
            "nacl.public.PublicKey" => self.key(
                f,
                KeySpec {
                    symbol: path,
                    kind: "public-key",
                    function: None,
                    size: None,
                    algorithm: "X25519",
                    primitive: "key-agree",
                    curve: None,
                    provider,
                },
            ),
            "nacl.public.Box" | "nacl.public.SealedBox" => {
                self.algorithm(
                    f,
                    AlgorithmSpec::new(path, "X25519", "key-agree").provider(provider.clone()),
                );
                self.algorithm(
                    f,
                    AlgorithmSpec::new(path, "XSALSA20", "stream-cipher")
                        .provider(provider.clone()),
                );
                self.algorithm(
                    f,
                    AlgorithmSpec::new(path, "POLY1305", "mac").provider(provider),
                );
                self.operation_receiver("Box")
            }
            "nacl.secret.SecretBox" => {
                self.algorithm(
                    f,
                    AlgorithmSpec::new(path, "XSALSA20", "stream-cipher")
                        .provider(provider.clone()),
                );
                let op = self.operation_receiver("SecretBox");
                self.algorithm(
                    f,
                    AlgorithmSpec::new(path, "POLY1305", "mac").provider(provider),
                );
                op
            }
            "nacl.secret.Aead" => {
                self.algorithm(
                    f,
                    AlgorithmSpec::new(path, "ChaCha20-Poly1305", "ae").provider(provider),
                );
                self.operation_receiver("Aead")
            }
            "nacl.hash.sha256" => self.algorithm(
                f,
                AlgorithmSpec::new(path, "SHA-256", "hash").provider(provider),
            ),
            "nacl.hash.sha512" => self.algorithm(
                f,
                AlgorithmSpec::new(path, "SHA-512", "hash").provider(provider),
            ),
            "nacl.hash.blake2b" => self.algorithm(
                f,
                AlgorithmSpec::new(path, "BLAKE2B", "hash").provider(provider),
            ),
            "nacl.pwhash.argon2id.str"
            | "nacl.pwhash.argon2id.kdf"
            | "nacl.pwhash.argon2id.verify" => {
                let finding = self.emit_kdf_with_catalog(
                    f,
                    path,
                    "ARGON2ID",
                    "Argon2id".into(),
                    Confidence::Direct,
                    provider,
                );
                if path.ends_with(".verify") {
                    finding.observe("verify");
                }
                Value::Unknown
            }
            "nacl.pwhash.argon2i.str"
            | "nacl.pwhash.argon2i.kdf"
            | "nacl.pwhash.argon2i.verify" => {
                let finding = self.emit_kdf_with_catalog(
                    f,
                    path,
                    "ARGON2I",
                    "Argon2i".into(),
                    Confidence::Direct,
                    provider,
                );
                if path.ends_with(".verify") {
                    finding.observe("verify");
                }
                Value::Unknown
            }
            "nacl.pwhash.scrypt.str" | "nacl.pwhash.scrypt.kdf" | "nacl.pwhash.scrypt.verify" => {
                let finding = self.emit_kdf_with_catalog(
                    f,
                    path,
                    "SCRYPT",
                    "scrypt".into(),
                    Confidence::Direct,
                    provider,
                );
                if path.ends_with(".verify") {
                    finding.observe("verify");
                }
                Value::Unknown
            }
            "nacl.utils.random" => {
                self.emit_strong_random(f, path, "nacl.utils.random", provider);
                Value::Unknown
            }
            _ => Value::Unknown,
        }
    }

    /// python-ecdsa (`ecdsa.*`): signing and verifying keys on their curve, and `ECDH`.
    fn python_ecdsa(
        &mut self,
        f: Node,
        path: &str,
        args: &[Node],
        provider: Option<String>,
    ) -> Value {
        let mut names = path.rsplit('.');
        let (member, owner) = (names.next().unwrap_or(path), names.next().unwrap_or(""));
        // The position of the curve argument; a PEM or DER key carries its own curve.
        let (kind, curve_at) = match (owner, member) {
            (_, "ECDH") => (None, Some(0)),
            ("SigningKey", "generate") => (Some("private-key"), Some(0)),
            ("SigningKey", "from_string" | "from_secret_exponent") => {
                (Some("private-key"), Some(1))
            }
            ("SigningKey", "from_pem" | "from_der") => (Some("private-key"), None),
            ("VerifyingKey", "from_string" | "from_public_point") => (Some("public-key"), Some(1)),
            ("VerifyingKey", "from_pem" | "from_der") => (Some("public-key"), None),
            _ => return Value::Unknown,
        };
        let curve_arg = curve_at.and_then(|at| self.kw_or_pos(args, "curve", at));
        let curve_name = match curve_arg.map(|arg| self.value(arg)) {
            Some(Value::Path(p)) if p.starts_with("ecdsa.") => {
                p.rsplit('.').next().map(str::to_string)
            }
            // The library's default curve, unless an unpacked argument may hold another.
            None if curve_at.is_some() && kind.is_some() && !has_unpacked_argument(args) => {
                Some("NIST192p".into())
            }
            _ => None,
        };
        let curve = curve_name
            .as_deref()
            .and_then(ecdsa_curve)
            .map(str::to_string);
        let Some(kind) = kind else {
            return self.algorithm(
                f,
                AlgorithmSpec::new(path, "ECDH", "key-agree")
                    .curve(curve)
                    .provider(provider),
            );
        };
        let algorithm = curve_name
            .as_deref()
            .filter(|name| matches!(*name, "Ed25519" | "Ed448"))
            .unwrap_or("ECDSA");
        self.key(
            f,
            KeySpec {
                symbol: path,
                kind,
                function: (member == "generate").then_some("keygen"),
                size: None,
                algorithm,
                primitive: "signature",
                curve,
                provider,
            },
        )
    }

    /// LibOQS-Python (`oqs.KeyEncapsulation`, `oqs.Signature`, `oqs.StatefulSignature`, `oqs.randombytes`).
    fn liboqs(&mut self, f: Node, path: &str, args: &[Node], provider: Option<String>) -> Value {
        match path {
            "oqs.KeyEncapsulation" => {
                let alg_arg = self.kw_or_pos(args, "alg", 0);
                match alg_arg.map(|n| self.value(n)) {
                    Some(Value::Literal(alg)) if is_known_pqc_algorithm(&alg) => {
                        let confidence = alg_arg.map(|arg| self.resolved_node_confidence(arg));
                        let finding = self.algorithm_finding(
                            f,
                            AlgorithmSpec::new(path, &alg, "kem").provider(provider),
                        );
                        if let Some(confidence) = confidence {
                            finding.location.confidence = confidence;
                        }
                        self.operation_receiver("oqs.KeyEncapsulation")
                    }
                    Some(Value::Path(target_path)) => {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider,
                            kind: PendingPyKind::LibOqs {
                                target_path,
                                symbol: path.into(),
                                primitive: "kem".into(),
                            },
                        });
                        Value::Unknown
                    }
                    _ => Value::Unknown,
                }
            }
            "oqs.Signature" | "oqs.StatefulSignature" => {
                let alg_arg = self.kw_or_pos(args, "alg", 0);
                match alg_arg.map(|n| self.value(n)) {
                    Some(Value::Literal(alg)) if is_known_pqc_algorithm(&alg) => {
                        let confidence = alg_arg.map(|arg| self.resolved_node_confidence(arg));
                        let finding = self.algorithm_finding(
                            f,
                            AlgorithmSpec::new(path, &alg, "signature").provider(provider),
                        );
                        if let Some(confidence) = confidence {
                            finding.location.confidence = confidence;
                        }
                        self.operation_receiver("oqs.Signature")
                    }
                    Some(Value::Path(target_path)) => {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, path),
                            provider,
                            kind: PendingPyKind::LibOqs {
                                target_path,
                                symbol: path.into(),
                                primitive: "signature".into(),
                            },
                        });
                        Value::Unknown
                    }
                    _ => Value::Unknown,
                }
            }
            "oqs.randombytes" => {
                self.emit_strong_random(f, path, "oqs.randombytes", provider);
                Value::Unknown
            }
            _ => Value::Unknown,
        }
    }

    fn emit_strong_random(&mut self, f: Node, symbol: &str, name: &str, provider: Option<String>) {
        let props = CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some("drbg".into()),
                crypto_functions: vec!["generate".into()],
                observed_functions: true,
                ..Default::default()
            }),
        };
        self.emit(
            f,
            Emission {
                symbol,
                name: name.into(),
                props,
                parent: None,
                provider,
            },
        );
    }

    /// pyca `x509.<name>(...)`: loading or building a certificate, and drawing a serial number
    /// from `os.urandom`. A certificate request is not a certificate.
    fn pyca_x509(&mut self, f: Node, symbol: &str, name: &str, provider: Option<String>) {
        match name {
            "load_pem_x509_certificate"
            | "load_pem_x509_certificates"
            | "load_der_x509_certificate"
            | "CertificateBuilder" => {
                self.emit_certificate(f, "X.509", symbol, provider);
            }
            "random_serial_number" => self.emit_strong_random(f, symbol, "os.urandom", provider),
            _ => {}
        }
    }

    /// Handle `key.sign(...)`, `key.verify(...)`, `key.encrypt(...)`, `key.decrypt(...)`
    /// when pyca padding / ECDSA scheme arguments identify the asymmetric algorithm even
    /// if the receiver `key` is a parameter or attribute.
    fn pyca_key_method(
        &mut self,
        f: Node,
        operation: &str,
        args: &[Node],
        receiver_key: Option<(usize, Option<u32>)>,
    ) -> bool {
        let scheme = args.iter().find_map(|arg| {
            if let Value::Instance(kind, val, prov) = self.value(*arg)
                && matches!(
                    kind,
                    InstanceKind::RsaPss
                        | InstanceKind::RsaPkcs1v15
                        | InstanceKind::RsaOaep
                        | InstanceKind::Ecdsa
                )
            {
                Some((*arg, kind, val, prov))
            } else {
                None
            }
        });
        let Some((scheme_node, kind, inner_hash, provider)) = scheme else {
            return false;
        };
        let extra_hash = self.argument_algorithm(args);
        let hash = extra_hash.or_else(|| (!inner_hash.is_empty()).then_some(inner_hash));
        let symbol = self.text(f);

        match kind {
            InstanceKind::RsaPss if matches!(operation, "sign" | "verify") => {
                let name = match hash.as_deref() {
                    Some(h) => format!("RSA-PSS-{h}"),
                    None => "RSASSA-PSS".into(),
                };
                let finding = self.algorithm_finding(
                    f,
                    AlgorithmSpec::new(symbol, &name, "signature").provider(provider),
                );
                finding.observe(operation);
                if let Some((_, Some(bits))) = receiver_key {
                    finding.apply_key_size(bits);
                }
                true
            }
            InstanceKind::RsaPkcs1v15 if matches!(operation, "sign" | "verify") => {
                let name = match hash.as_deref() {
                    Some(h) => format!("RSA-PKCS1-1.5-{h}"),
                    None => "RSASSA-PKCS1".into(),
                };
                let finding = self.algorithm_finding(
                    f,
                    AlgorithmSpec::new(symbol, &name, "signature").provider(provider),
                );
                finding.observe(operation);
                if let Some((_, Some(bits))) = receiver_key {
                    finding.apply_key_size(bits);
                }
                true
            }
            InstanceKind::RsaPkcs1v15 if matches!(operation, "encrypt" | "decrypt") => {
                let finding = self.algorithm_finding(
                    f,
                    AlgorithmSpec::new(symbol, "RSA-PKCS1-1.5", "pke").provider(provider),
                );
                finding.observe(operation);
                if let Some((_, Some(bits))) = receiver_key {
                    finding.apply_key_size(bits);
                }
                true
            }
            InstanceKind::RsaOaep if matches!(operation, "encrypt" | "decrypt") => {
                let name = match hash.as_deref() {
                    Some(h) => format!("RSA-OAEP-{h}"),
                    None => "RSA-OAEP".into(),
                };
                let finding = self.algorithm_finding(
                    f,
                    AlgorithmSpec::new(symbol, &name, "pke").provider(provider),
                );
                finding.observe(operation);
                if let Some((_, Some(bits))) = receiver_key {
                    finding.apply_key_size(bits);
                }
                true
            }
            InstanceKind::Ecdsa if matches!(operation, "sign" | "verify") => {
                self.consume_refs_in(scheme_node);
                let curve = receiver_key.and_then(|(origin, _)| {
                    self.core.findings[origin]
                        .properties
                        .as_ref()
                        .and_then(|p| p.algorithm_properties.as_ref())
                        .and_then(|a| a.elliptic_curve.clone())
                });
                let name = match (curve.as_deref(), hash.as_deref()) {
                    (Some("nist/P-256"), Some("SHA-256")) => "ECDSA-P-256-SHA-256",
                    (Some("nist/P-384"), Some("SHA-384")) => "ECDSA-P-384-SHA-384",
                    (Some("nist/P-521"), Some("SHA-512")) => "ECDSA-P-521-SHA-512",
                    (Some("secg/secp256k1"), Some("SHA-256")) => "ECDSA-secp256k1-SHA-256",
                    // The exporter adds a known curve to the name (`ECDSA-P-384-SHA-256`).
                    (_, Some(hash)) => &format!("ECDSA-{hash}"),
                    (_, None) => "ECDSA",
                };
                self.algorithm_finding(
                    f,
                    AlgorithmSpec::new(symbol, name, "signature")
                        .curve(curve)
                        .provider(provider),
                )
                .observe(operation);
                true
            }
            _ => false,
        }
    }

    fn fernet(&mut self, f: Node, generate: bool, provider: Option<&str>) -> Value {
        let mut aes = lookup_algorithm("AES-128").unwrap().1.into_properties();
        let properties = aes.algorithm_properties.as_mut().unwrap();
        properties.padding = Some("pkcs7".into());
        properties.mode = Some("cbc".into());
        let (mac, hmac) = lookup_algorithm("HMACSHA256").unwrap();
        for (name, props) in [("AES-128-CBC".into(), aes), (mac, hmac.into_properties())] {
            let finding = self.emit(
                f,
                Emission {
                    symbol: "Fernet",
                    name: name.clone(),
                    props,
                    parent: None,
                    provider: provider.map(str::to_string),
                },
            );
            if generate {
                finding.observe("keygen");
                // Fernet splits its generated key into two 128-bit subkeys.
                let mut material = CryptoProperties::from_material("secret-key");
                material
                    .related_crypto_material_properties
                    .as_mut()
                    .unwrap()
                    .size = Some(128);
                self.emit(
                    f,
                    Emission {
                        symbol: "Fernet",
                        name: "secret-key".into(),
                        props: material,
                        parent: Some(name),
                        provider: None,
                    },
                );
            }
        }
        Value::Unknown
    }

    pub(super) fn py_call(&mut self, n: Node) -> Value {
        let Some(f) = n.child_by_field_name("function") else {
            return Value::Unknown;
        };
        self.py_record_security_call(n, f);
        let args = PythonGrammar::arguments(n);
        if let Some(obj) = f
            .child_by_field_name("object")
            .filter(|o| o.kind() == "identifier")
            && let Some(binding) = self.core.bindings.get(self.text(obj))
        {
            // Step 3.2 & 3.10: compare the fully resolved import path, never the short name.
            let recognized = matches!(
                binding,
                Value::Path(p)
                    if p.starts_with("cryptography.")
                        || p == "hashlib" || p.starts_with("hashlib.")
                        || p == "hmac" || p.starts_with("hmac.")
                        || p == "ssl" || p.starts_with("ssl.")
                        || p.starts_with("Crypto.") || p.starts_with("Cryptodome.")
                        || p == "jwt" || p.starts_with("jwt.")
                        || p == "jose" || p.starts_with("jose.")
                        || p == "argon2" || p.starts_with("argon2.")
                        || p == "bcrypt" || p.starts_with("bcrypt.")
                        || p == "passlib" || p.starts_with("passlib.")
                        || p == "pyotp" || p.starts_with("pyotp.")
                        || p == "nacl" || p.starts_with("nacl.")
                        || p == "oqs" || p.starts_with("oqs.")
                        || p == "ecdsa" || p.starts_with("ecdsa.")
                        || (p == self.text(obj) && matches!(p.as_str(), "random" | "os" | "secrets"))
            );
            if !recognized {
                self.replace(f);
                if let Some(attr) = f.child_by_field_name("attribute") {
                    self.replace(attr);
                }
                if let Some(arg) = args.first().filter(|_| self.text(obj) == "hashlib") {
                    self.replace(*arg);
                }
                if matches!(
                    self.text(obj),
                    "jwt"
                        | "hmac"
                        | "hashlib"
                        | "ssl"
                        | "secrets"
                        | "random"
                        | "bcrypt"
                        | "argon2"
                        | "passlib"
                        | "pyotp"
                        | "jose"
                        | "oqs"
                        | "nacl"
                        | "Crypto"
                        | "Cryptodome"
                        | "hashes"
                        | "algorithms"
                ) {
                    for arg in &args {
                        self.consume_refs_in(*arg);
                    }
                }
            }
        }

        // Method calls on non-Path receivers (Operation, Key, Instance, or unknown key parameters).
        let Value::Path(path) = self.value(f) else {
            if let Some(object) = f.child_by_field_name("object")
                && let Some(attr) = f.child_by_field_name("attribute")
            {
                let method = self.text(attr);
                match self.value(object) {
                    Value::Operation { origin, class, .. } => {
                        #[expect(
                            clippy::match_same_arms,
                            reason = "arms are grouped by library; merging them would scatter each library across the match"
                        )]
                        let function = match (class.as_str(), method) {
                            ("PasswordHasher", "hash") => Some("digest"),
                            ("PasswordHasher", "verify") => Some("verify"),
                            ("passlib.hash", "hash" | "encrypt") => Some("digest"),
                            ("passlib.hash", "verify") => Some("verify"),
                            ("oqs.KeyEncapsulation", "encap_secret") => Some("encapsulate"),
                            ("oqs.KeyEncapsulation", "decap_secret") => Some("decapsulate"),
                            ("oqs.KeyEncapsulation" | "oqs.Signature", "generate_keypair") => {
                                self.operation(
                                    f,
                                    origin,
                                    &format!("{class}.{method}"),
                                    "keygen",
                                    None,
                                );
                                let alg_name = self.core.findings[origin].name.clone();
                                let mat = CryptoProperties::from_material("private-key");
                                self.emit(
                                    f,
                                    Emission {
                                        symbol: &format!("{class}.{method}"),
                                        name: "private-key".into(),
                                        props: mat,
                                        parent: Some(alg_name),
                                        provider: None,
                                    },
                                );
                                return Value::Key(origin, None);
                            }
                            ("oqs.Signature", "sign") => Some("sign"),
                            ("oqs.Signature", "verify") => Some("verify"),
                            (_, "encryptor" | "encrypt") => Some("encrypt"),
                            (_, "decryptor" | "decrypt") => Some("decrypt"),
                            _ => None,
                        };
                        if let Some(function) = function {
                            self.operation(f, origin, &format!("{class}.{method}"), function, None);
                        }
                        return Value::Unknown;
                    }
                    Value::Key(origin, bits) => {
                        if matches!(method, "public_key" | "get_verifying_key") {
                            return Value::Key(origin, bits);
                        }
                        if matches!(method, "sign" | "verify" | "encrypt" | "decrypt")
                            && self.pyca_key_method(f, method, &args, Some((origin, bits)))
                        {
                            return Value::Unknown;
                        }
                        let function = match method {
                            "sign" | "verify" | "encrypt" | "decrypt" | "encapsulate"
                            | "decapsulate" => Some(method),
                            "exchange" => Some("keyderive"),
                            _ => None,
                        };
                        if let Some(op) = function {
                            self.operation(f, origin, self.text(f), op, None);
                        }
                        return Value::Unknown;
                    }
                    Value::Instance(kind, _, provider) => {
                        if kind == InstanceKind::SslContext {
                            self.ssl_context_method(f, method, &args, provider);
                            return Value::Unknown;
                        }
                        if kind == InstanceKind::DhParameters && method == "generate_private_key" {
                            let Value::Instance(_, alg, _) = self.value(object) else {
                                unreachable!()
                            };
                            return self.key(
                                f,
                                KeySpec {
                                    symbol: "generate_private_key",
                                    kind: "private-key",
                                    function: Some("keygen"),
                                    size: None,
                                    algorithm: &alg,
                                    primitive: "key-agree",
                                    curve: None,
                                    provider,
                                },
                            );
                        }
                        if kind == InstanceKind::PyJwt && matches!(method, "encode" | "decode") {
                            let symbol = format!("jwt.{method}");
                            self.jwt(f, &symbol, &args, provider);
                            return Value::Unknown;
                        }
                        if matches!(method, "sign" | "verify" | "encrypt" | "decrypt") {
                            self.pyca_key_method(f, method, &args, None);
                        }
                        return Value::Unknown;
                    }
                    _ => {
                        if matches!(method, "sign" | "verify" | "encrypt" | "decrypt") {
                            self.pyca_key_method(f, method, &args, None);
                        }
                    }
                }
            }
            return Value::Unknown;
        };

        let bound_root = self.bound_root_path::<PythonGrammar>(f).or_else(|| {
            self.py
                .grounded_paths
                .contains(&f.id())
                .then(|| path.clone())
        });
        let provider = bound_root
            .as_deref()
            .and_then(|p| provider_purl_for_path(&pypi::PyPi, p));
        let call_fn_conf = self.core.node_confidence.get(&f.id()).copied();

        // Python builtins `staticmethod(fn)` / `classmethod(fn)` unwrap their argument.
        if matches!(path.as_str(), "staticmethod" | "classmethod")
            && bound_root.is_none()
            && let Some(arg) = args.first()
        {
            let v = self.value(*arg);
            if self.py.grounded_paths.contains(&arg.id()) {
                self.py.grounded_paths.insert(n.id());
            }
            if let Some(&c) = self.core.node_confidence.get(&arg.id()) {
                self.core.node_confidence.insert(n.id(), c);
            }
            return v;
        }

        // Pydantic `Field(default=...)` / `Field("RS256")` inside settings classes.
        if (path == "Field" || path.ends_with(".Field"))
            && self.in_py_class_body()
            && let Some(default_arg) = self.kw_or_pos(&args, "default", 0)
        {
            let v = self.value(default_arg);
            if v != Value::Unknown {
                if self.py.grounded_paths.contains(&default_arg.id()) {
                    self.py.grounded_paths.insert(n.id());
                }
                self.core
                    .node_confidence
                    .insert(n.id(), Confidence::ConfigurationDefault);
                return v;
            }
        }

        // `getattr(passlib.hash, scheme_arg)`
        if path == "getattr"
            && bound_root.is_none()
            && args.len() >= 2
            && self.value(args[0]) == Value::Path("passlib.hash".into())
        {
            let scheme_arg = args[1];
            match self.value(scheme_arg) {
                Value::Literal(scheme) => {
                    let conf = self.resolved_node_confidence(scheme_arg);
                    self.emit_passlib_scheme(
                        f,
                        "passlib.hash",
                        &scheme,
                        None,
                        Some(pypi::PASSLIB.into()),
                    );
                    if let Some(last) = self.core.findings.last_mut() {
                        last.location.confidence = last.location.confidence.min(conf);
                    }
                    return self.operation_receiver("passlib.hash");
                }
                Value::Path(target_path) => {
                    self.py.project.pending.push(PendingPySite {
                        loc: self.pending_loc(f, "passlib.hash"),
                        provider: Some(pypi::PASSLIB.into()),
                        kind: PendingPyKind::PasslibScheme {
                            target_path,
                            symbol: "passlib.hash".into(),
                            function: None,
                        },
                    });
                }
                _ => {}
            }
            return Value::Unknown;
        }

        // Step 3.12 — `random.SystemRandom` (strong); non-cryptographic `random.*` only at a
        // security use.
        if let Some(method) = path.strip_prefix("random.") {
            if method == "SystemRandom" {
                self.replace(f);
                if let Some(attr) = f.child_by_field_name("attribute") {
                    self.replace(attr);
                }
                self.emit_strong_random(f, &path, "random.SystemRandom", provider.clone());
                return Value::Instance(InstanceKind::SystemRandom, "drbg".into(), provider);
            }
            if matches!(
                method,
                "random"
                    | "randint"
                    | "choice"
                    | "randrange"
                    | "getrandbits"
                    | "randbytes"
                    | "choices"
                    | "sample"
                    | "uniform"
            ) {
                self.replace(f);
                if let Some(attr) = f.child_by_field_name("attribute") {
                    self.replace(attr);
                }
                self.py_random_draw(n, f, &path);
                return Value::Unknown;
            }
        }

        // Step 3.3 — stdlib `hmac`
        if let Some(method) = path.strip_prefix("hmac.")
            && matches!(method, "new" | "HMAC" | "digest")
        {
            return self.stdlib_hmac(f, &path, &args, provider);
        }

        // pyOpenSSL PKCS#12 stores.
        if path == "OpenSSL.crypto.load_pkcs12" {
            let buffer = self.kw_or_pos(&args, "buffer", 0);
            self.py_keystore(f, &path, "PKCS12", buffer, provider);
            return Value::Unknown;
        }

        // Step 3.4 — stdlib `ssl`
        if let Some(rest) = path.strip_prefix("ssl.")
            && matches!(
                rest,
                "create_default_context"
                    | "_create_unverified_context"
                    | "SSLContext"
                    | "wrap_socket"
            )
        {
            return self.stdlib_ssl(f, &path, rest, &args, provider);
        }

        // Step 3.5 — PyCryptodome / PyCryptodomex
        if bound_root.is_some()
            && let Some(crypto) = path
                .strip_prefix("Crypto.")
                .or_else(|| path.strip_prefix("Cryptodome."))
        {
            return self.pycryptodome(f, &path, crypto, &args, provider);
        }

        // Step 3.6 — PyJWT & python-jose
        if bound_root.is_some() {
            if matches!(path.as_str(), "jwt.PyJWT" | "jwt.PyJWS") {
                return Value::Instance(InstanceKind::PyJwt, path, provider);
            }
            if matches!(
                path.as_str(),
                "jwt.encode"
                    | "jwt.decode"
                    | "jose.jwt.encode"
                    | "jose.jwt.decode"
                    | "jose.jws.sign"
                    | "jose.jws.verify"
            ) {
                self.jwt(f, &path, &args, provider);
                return Value::Unknown;
            }
        }

        // Step 3.8 — Password hashing (`argon2`, `bcrypt`, `passlib`)
        if bound_root.is_some() {
            if matches!(
                path.as_str(),
                "argon2.PasswordHasher"
                    | "argon2.low_level.hash_secret"
                    | "argon2.low_level.hash_secret_raw"
            ) {
                return self.argon2(f, &path, &args, provider);
            }
            if path.starts_with("bcrypt.") {
                return self.bcrypt(n, f, &path, &args, provider);
            }
            if path.starts_with("passlib.") {
                return self.passlib(f, &path, &args, provider);
            }
            // Step 3.9 — pyotp
            if matches!(path.as_str(), "pyotp.TOTP" | "pyotp.HOTP") {
                return self.pyotp(f, &path, &args, provider);
            }
            // Step 3.11.5 — PyNaCl
            if path.starts_with("nacl.") {
                return self.pynacl(f, &path, provider);
            }
            // python-ecdsa
            if path.starts_with("ecdsa.") {
                return self.python_ecdsa(f, &path, &args, provider);
            }
            // gRPC channels and servers over TLS
            if matches!(
                path.as_str(),
                "grpc.ssl_channel_credentials" | "grpc.ssl_server_credentials"
            ) {
                self.emit_protocol(f, "TLS", &path, None);
                return Value::Unknown;
            }
            // LibOQS-Python
            if path.starts_with("oqs.") {
                return self.liboqs(f, &path, &args, provider);
            }
        }

        if path.starts_with("secrets.") {
            if let Some(purl) = provider {
                self.attribute(f, purl);
            }
            return Value::Unknown;
        }

        // Step 3.7 & existing stdlib `hashlib`
        let first_finding = self.core.findings.len();
        let leaf = path.rsplit('.').next().unwrap();
        if let Some(name) = path.strip_prefix("hashlib.") {
            if matches!(name, "pbkdf2_hmac" | "scrypt") {
                return self.hashlib_kdf(f, &path, name, &args, provider);
            }
            let new_arg = if name == "new" {
                self.kw_or_pos(&args, "name", 0)
            } else {
                None
            };
            if let Some(arg) = new_arg {
                self.replace(arg);
            }
            let algorithm = if name == "new" {
                new_arg.and_then(|n| {
                    if let Value::Literal(l) = self.value(n) {
                        Some(python_hash_name(&l))
                    } else {
                        None
                    }
                })
            } else {
                Some(python_hash_name(name))
            };
            if let Some(a) = algorithm.filter(|a| {
                matches!(
                    lookup_algorithm(&a.to_uppercase()),
                    Some((
                        _,
                        CryptoType::Algorithm {
                            primitive: "hash" | "xof",
                            ..
                        }
                    ))
                )
            }) {
                self.replace(f);
                if let Some(attr) = f.child_by_field_name("attribute") {
                    self.replace(attr);
                }
                let prim = if a.to_ascii_uppercase().starts_with("SHAKE") {
                    "xof"
                } else {
                    "hash"
                };
                let arg_conf = new_arg.map(|arg| self.resolved_node_confidence(arg));
                let (result, finding) =
                    self.algorithm_asset(f, AlgorithmSpec::new(&path, &a, prim).provider(provider));
                if let Some(c) = arg_conf {
                    finding.location.confidence = finding.location.confidence.min(c);
                }
                if let Some(c) = call_fn_conf {
                    finding.location.confidence = finding.location.confidence.min(c);
                }
                return result;
            }
            if name == "new"
                && let Some(arg) = new_arg
            {
                if let Value::LiteralSet(items) = self.value(arg) {
                    let conf = self.resolved_node_confidence(arg);
                    let mut emitted = false;
                    for a in items {
                        let Some((canonical, CryptoType::Algorithm { primitive, .. })) =
                            lookup_algorithm(&a.replace('_', "-").to_uppercase())
                        else {
                            continue;
                        };
                        if !matches!(primitive, "hash" | "xof") {
                            continue;
                        }
                        self.algorithm_finding(
                            f,
                            AlgorithmSpec::new(&path, &canonical, primitive)
                                .provider(provider.clone()),
                        )
                        .location
                        .confidence = conf;
                        emitted = true;
                    }
                    if emitted {
                        return Value::Unknown;
                    }
                }
                if !matches!(self.value(arg), Value::Literal(_)) {
                    self.unresolved(
                        f,
                        arg,
                        UnresolvedSpec {
                            symbol: &path,
                            role: "hash",
                            primitive: "hash",
                            function: None,
                            provider: provider.clone(),
                        },
                    );
                }
                if let Some(target_path) = self.pending_path(arg) {
                    self.py.project.pending.push(PendingPySite {
                        loc: self.pending_loc(f, &path),
                        provider,
                        kind: PendingPyKind::HashlibNew {
                            target_path,
                            symbol: path,
                        },
                    });
                }
            }

            return Value::Unknown;
        }

        // Existing + Step 3.11.3 / 3.11.4 `pyca/cryptography`
        let Some(pyca) = path.strip_prefix("cryptography.") else {
            // Unbound receiver (e.g. `self.key.sign(...)` or `key.sign(...)`) may still pass
            // pyca padding / ECDSA objects that uniquely identify the scheme.
            if matches!(leaf, "sign" | "verify" | "encrypt" | "decrypt") {
                self.pyca_key_method(f, leaf, &args, None);
            }
            // Cross-file constant holding a `passlib.hash.<scheme>` object: `HASHER.hash(pw)`.
            if matches!(leaf, "hash" | "verify" | "encrypt" | "using" | "identify")
                && let Some((recv, _)) = path.rsplit_once('.')
                && (bound_root.is_some() || recv.starts_with('.'))
            {
                self.py.project.pending.push(PendingPySite {
                    loc: self.pending_loc(f, self.text(f)),
                    provider: Some(pypi::PASSLIB.into()),
                    kind: PendingPyKind::PasslibHasherCall {
                        target_path: recv.into(),
                        method: leaf.into(),
                        symbol: self.text(f).into(),
                    },
                });
            }
            // Cross-file constant holding a hash/algorithm object: `HASH_FN(data)`.
            if !path.starts_with("os.")
                && !path.starts_with("sys.")
                && args.len() <= 2
                && (bound_root.is_some() || path.starts_with('.'))
                && !self.py.classes_done.contains_key(&path)
                && !self.py.class_factories.contains_key(&path)
            {
                self.py.project.pending.push(PendingPySite {
                    loc: self.pending_loc(f, self.text(f)),
                    provider: None,
                    kind: PendingPyKind::AlgorithmCall {
                        target_path: path.clone(),
                        symbol: self.text(f).into(),
                    },
                });
            }
            // Class instantiation or factory call: `Settings()`, `get_settings()`, `core.config.Settings()`.
            if let Some(factory_cls) = self.py.class_factories.get(&path) {
                return Value::Instance(InstanceKind::PyClass, factory_cls.clone(), None);
            }
            if self.py.classes_done.contains_key(&path)
                || ((bound_root.is_some() || path.starts_with('.'))
                    && leaf.starts_with(|c: char| c.is_ascii_uppercase()))
            {
                return Value::Instance(InstanceKind::PyClass, path, None);
            }
            return Value::Unknown;
        };
        let primitive_path = pyca.strip_prefix("hazmat.primitives.").unwrap_or(pyca);
        let symbol = primitive_path;
        let key_bits = args.first().and_then(|arg| match self.value(*arg) {
            Value::Bytes(n) => n.checked_mul(8),
            Value::Key(_, size) => size,
            _ => None,
        });
        let arg_algo = self.argument_algorithm(&args);
        let curve = args.iter().find_map(|n| match self.value(*n) {
            Value::Curve(c) => Some(c),
            _ => None,
        });
        let named_int = |key: &str| {
            args.iter()
                .find_map(|arg| {
                    (arg.child_by_field_name("name")
                        .is_some_and(|n| self.text(n) == key))
                    .then(|| self.value(*arg))
                })
                .and_then(|v| {
                    if let Value::Integer(i) = v {
                        Some(i)
                    } else {
                        None
                    }
                })
        };
        let bits = named_int("bit_length").or_else(|| named_int("key_size"));
        let int_at = |i| {
            args.iter()
                .take_while(|n| {
                    !matches!(
                        n.kind(),
                        "keyword_argument" | "list_splat" | "dictionary_splat"
                    )
                })
                .nth(i)
                .and_then(|n| {
                    if let Value::Integer(v) = self.value(*n) {
                        Some(v)
                    } else {
                        None
                    }
                })
        };
        let result = if primitive_path.starts_with("ciphers.modes.") {
            Value::Mode(leaf.into())
        } else if primitive_path.starts_with("asymmetric.ec.SECP") {
            match leaf {
                "SECP192R1" => Value::Curve("nist/P-192".into()),
                "SECP224R1" => Value::Curve("nist/P-224".into()),
                "SECP256R1" => Value::Curve("nist/P-256".into()),
                "SECP384R1" => Value::Curve("nist/P-384".into()),
                "SECP521R1" => Value::Curve("nist/P-521".into()),
                "SECP256K1" => Value::Curve("secg/secp256k1".into()),
                _ => Value::Unknown,
            }
        } else if primitive_path == "asymmetric.utils.Prehashed" {
            arg_algo.map(Value::Algorithm).unwrap_or_default()
        } else if primitive_path == "asymmetric.padding.MGF1" {
            Value::Instance(InstanceKind::Mgf1, arg_algo.unwrap_or_default(), provider)
        } else if primitive_path == "asymmetric.padding.PSS" {
            let mgf_hash = args
                .iter()
                .find_map(|a| match self.value(*a) {
                    Value::Instance(InstanceKind::Mgf1, h, _) if !h.is_empty() => Some(h),
                    _ => None,
                })
                .unwrap_or_default();
            Value::Instance(InstanceKind::RsaPss, mgf_hash, provider)
        } else if primitive_path == "asymmetric.padding.PKCS1v15" {
            Value::Instance(InstanceKind::RsaPkcs1v15, String::new(), provider)
        } else if primitive_path == "asymmetric.padding.OAEP" {
            let hash = arg_algo
                .or_else(|| {
                    args.iter().find_map(|a| match self.value(*a) {
                        Value::Instance(InstanceKind::Mgf1, h, _) if !h.is_empty() => Some(h),
                        _ => None,
                    })
                })
                .unwrap_or_default();
            Value::Instance(InstanceKind::RsaOaep, hash, provider)
        } else if let Some(name) = primitive_path.strip_prefix("x509.") {
            self.pyca_x509(f, symbol, name, provider);
            Value::Unknown
        } else if let Some(load_fn) = primitive_path.strip_prefix("serialization.")
            && matches!(
                load_fn,
                "load_pem_private_key"
                    | "load_der_private_key"
                    | "load_ssh_private_key"
                    | "load_pem_public_key"
                    | "load_der_public_key"
                    | "load_ssh_public_key"
            )
        {
            let kind = if load_fn.ends_with("private_key") {
                "private-key"
            } else {
                "public-key"
            };
            let props = CryptoProperties::from_material(kind);
            self.emit(
                f,
                Emission {
                    symbol,
                    name: kind.into(),
                    props,
                    parent: None,
                    provider,
                },
            );
            Value::Unknown
        } else if matches!(
            primitive_path,
            "serialization.pkcs12.load_key_and_certificates" | "serialization.pkcs12.load_pkcs12"
        ) {
            let data = self.kw_or_pos(&args, "data", 0);
            self.py_keystore(f, symbol, "PKCS12", data, provider);
            Value::Unknown
        } else if primitive_path == "hashes.Hash" {
            if let Some(arg) = self.kw_or_pos(&args, "algorithm", 0)
                && !matches!(self.value(arg), Value::Algorithm(_))
                && !self.has_finding_within(arg)
            {
                self.unresolved(
                    f,
                    arg,
                    UnresolvedSpec {
                        symbol,
                        role: "hash",
                        primitive: "hash",
                        function: None,
                        provider,
                    },
                );
            }
            Value::Unknown
        } else if primitive_path.starts_with("hashes.") && leaf != "Hash" {
            let normalized = python_hash_name(leaf);
            if crate::catalog::lookup_algorithm(&normalized.to_uppercase()).is_none() {
                return Value::Unknown;
            }
            self.algorithm(
                f,
                AlgorithmSpec::new(
                    symbol,
                    &normalized,
                    if normalized.starts_with("SHAKE") {
                        "xof"
                    } else {
                        "hash"
                    },
                )
                .provider(provider),
            )
        } else if primitive_path.starts_with("ciphers.algorithms.")
            || pyca.starts_with("hazmat.decrepit.ciphers.algorithms.")
        {
            if !matches!(
                leaf,
                "AES"
                    | "AES128"
                    | "AES256"
                    | "Camellia"
                    | "TripleDES"
                    | "SM4"
                    | "ChaCha20"
                    | "ARC4"
                    | "CAST5"
                    | "SEED"
                    | "Blowfish"
                    | "IDEA"
                    | "RC2"
            ) {
                return Value::Unknown;
            }
            let primitive = if matches!(leaf, "ChaCha20" | "ARC4") {
                "stream-cipher"
            } else {
                "block-cipher"
            };
            let finding = self.algorithm_finding(
                f,
                AlgorithmSpec::new(symbol, leaf, primitive).provider(provider),
            );
            if let Some(bits) = key_bits {
                finding.apply_key_size(bits);
            }
            let name = finding.name.clone();
            // `Cipher(algorithms.AES(key), modes.CBC(iv))` reports the cipher once, with its mode.
            let idx = self.core.findings.len() - 1;
            self.record_ref_finding(f, idx);
            Value::Algorithm(name)
        } else if primitive_path == "ciphers.Cipher" {
            let Some(name) = arg_algo else {
                return Value::Unknown;
            };
            for arg in &args {
                if matches!(self.value(*arg), Value::Algorithm(_)) {
                    self.consume_refs_in(*arg);
                }
            }
            let mode = args.iter().find_map(|a| {
                if let Value::Mode(m) = self.value(*a) {
                    Some(m)
                } else {
                    None
                }
            });
            let primitive = match (name.to_uppercase().as_str(), mode.as_deref()) {
                (_, Some("GCM" | "CCM")) => "ae",
                ("CHACHA20" | "RC4", _) => "stream-cipher",
                _ => "block-cipher",
            };
            let mode = mode.map(|m| match m.as_str() {
                "CBC" | "GCM" | "CCM" | "CFB" | "OFB" | "CTR" | "ECB" => m.to_lowercase(),
                _ => "other".into(),
            });
            self.algorithm(
                f,
                AlgorithmSpec::new(symbol, &name, primitive)
                    .mode(mode.as_deref())
                    .provider(provider),
            );
            self.operation_receiver("Cipher")
        } else if let Some(aead) = primitive_path.strip_prefix("ciphers.aead.") {
            let class = aead.split('.').next().unwrap();
            let (name, mode) = match class {
                "AESGCM" => ("AES-GCM", Some("gcm")),
                "AESCCM" => ("AES-CCM", Some("ccm")),
                "AESOCB3" => ("AES-OCB3", Some("other")),
                "AESGCMSIV" => ("AES-GCM-SIV", Some("other")),
                "AESSIV" => ("AES-SIV", Some("other")),
                "ChaCha20Poly1305" => ("ChaCha20-Poly1305", None),
                _ => return Value::Unknown,
            };
            if leaf == "generate_key" {
                let bits_arg = self.kw_or_pos(&args, "bit_length", 0);
                let resolved_bits = bits.or_else(|| int_at(0));
                let res = self.key(
                    f,
                    KeySpec {
                        symbol,
                        kind: "secret-key",
                        function: Some("keygen"),
                        size: resolved_bits,
                        algorithm: name,
                        primitive: "ae",
                        curve: None,
                        provider: provider.clone(),
                    },
                );
                if resolved_bits.is_none()
                    && let Some(arg) = bits_arg
                    && let Some(target_path) = self.pending_path(arg)
                {
                    self.py.project.pending.push(PendingPySite {
                        loc: self.pending_loc(f, symbol),
                        provider,
                        kind: PendingPyKind::KeySize { target_path },
                    });
                }
                res
            } else if leaf == class {
                let finding = self.algorithm_finding(
                    f,
                    AlgorithmSpec::new(symbol, name, "ae")
                        .mode(mode)
                        .provider(provider),
                );
                if let Some(bits) = key_bits {
                    finding.apply_key_size(bits);
                }
                self.operation_receiver(class)
            } else {
                Value::Unknown
            }
        } else if primitive_path.starts_with("kdf.") {
            let base = match leaf {
                "PBKDF2HMAC" => "PBKDF2",
                "HKDF" | "HKDFExpand" => "HKDF",
                "Scrypt" => "scrypt",
                "ConcatKDFHash" | "ConcatKDFHMAC" => "ConcatKDF",
                "X963KDF" => "X9.63-KDF",
                "KBKDFHMAC" | "KBKDFCMAC" => "KBKDF",
                _ => return Value::Unknown,
            };
            if matches!(leaf, "KBKDFHMAC" | "KBKDFCMAC") {
                let base_mac = if leaf == "KBKDFCMAC" { "CMAC" } else { "HMAC" };
                let input = arg_algo.clone().or_else(|| {
                    args.iter().find_map(|a| match self.value(*a) {
                        Value::Path(p) => {
                            let stripped = p
                                .strip_prefix("cryptography.hazmat.primitives.ciphers.algorithms.")
                                .map(str::to_string);
                            if stripped.is_some() {
                                self.consume_refs_in(*a);
                            }
                            stripped
                        }
                        _ => None,
                    })
                });
                let mac = input.map_or_else(|| base_mac.into(), |a| format!("{base_mac}-{a}"));
                self.algorithm(
                    f,
                    AlgorithmSpec::new(symbol, &mac, "mac").provider(provider.clone()),
                );
            }
            let name = arg_algo
                .as_ref()
                .map(|hash| {
                    // Retain provider spellings for KDF compositions outside the registry examples.
                    let hash = if matches!(base, "ConcatKDF" | "X9.63-KDF" | "KBKDF") {
                        hash.replace("SHA-", "SHA")
                    } else {
                        hash.clone()
                    };
                    format!("{base}-{hash}")
                })
                .unwrap_or_else(|| base.into());
            let res = self.algorithm(
                f,
                AlgorithmSpec::new(symbol, &name, "kdf").provider(provider.clone()),
            );
            if arg_algo.is_none()
                && let Some(alg_arg) = self.kw_or_pos(&args, "algorithm", 0)
                && let Some(target_path) = self.pending_path(alg_arg)
            {
                self.py.project.pending.push(PendingPySite {
                    loc: self.pending_loc(f, symbol),
                    provider,
                    kind: PendingPyKind::PycaArg {
                        target_path,
                        symbol: symbol.into(),
                        call_kind: PycaPendingKind::Kdf(base),
                    },
                });
            }
            res
        } else if matches!(
            primitive_path,
            "hmac.HMAC" | "cmac.CMAC" | "poly1305.Poly1305"
        ) {
            let name = arg_algo
                .as_ref()
                .map(|a| format!("{leaf}-{a}"))
                .unwrap_or_else(|| leaf.into());
            let res = self.algorithm(
                f,
                AlgorithmSpec::new(symbol, &name, "mac").provider(provider.clone()),
            );
            if arg_algo.is_none()
                && primitive_path == "hmac.HMAC"
                && let Some(alg_arg) = self.kw_or_pos(&args, "algorithm", 1)
                && let Some(target_path) = self.pending_path(alg_arg)
            {
                self.py.project.pending.push(PendingPySite {
                    loc: self.pending_loc(f, symbol),
                    provider,
                    kind: PendingPyKind::PycaArg {
                        target_path,
                        symbol: symbol.into(),
                        call_kind: PycaPendingKind::Mac("HMAC"),
                    },
                });
            }
            res
        } else if matches!(
            primitive_path,
            "keywrap.aes_key_wrap"
                | "keywrap.aes_key_unwrap"
                | "keywrap.aes_key_wrap_with_padding"
                | "keywrap.aes_key_unwrap_with_padding"
        ) {
            let name = match args.first().map(|n| self.value(*n)) {
                Some(Value::Bytes(bytes @ (16 | 24 | 32))) => format!("AES-{}-KeyWrap", bytes * 8),
                _ => "AES-KeyWrap".into(),
            };
            self.algorithm(
                f,
                AlgorithmSpec::new(symbol, &name, "key-wrap").provider(provider),
            )
        } else if matches!(
            primitive_path,
            "fernet.Fernet" | "fernet.MultiFernet" | "fernet.Fernet.generate_key"
        ) {
            self.fernet(f, leaf == "generate_key", provider.as_deref())
        } else if let Some(rest) = primitive_path.strip_prefix("asymmetric.") {
            let (module, operation) = rest.split_once('.').unwrap_or(("", ""));
            // Step 3.11.4 — pyca ML-KEM (`mlkem.MLKEM512/768/1024...`)
            if matches!(module, "mlkem" | "ml_kem") {
                let param = if operation.contains("MLKEM512") {
                    Some("ML-KEM-512")
                } else if operation.contains("MLKEM768") {
                    Some("ML-KEM-768")
                } else if operation.contains("MLKEM1024") {
                    Some("ML-KEM-1024")
                } else {
                    None
                };
                if let Some(alg) = param {
                    let (kind, func) = match leaf {
                        "generate" => (Some("private-key"), Some("keygen")),
                        "from_private_bytes" | "from_seed_bytes" => (Some("private-key"), None),
                        "from_public_bytes" => (Some("public-key"), None),
                        _ => (None, None),
                    };
                    if let Some(kind) = kind {
                        return self.key(
                            f,
                            KeySpec {
                                symbol: &format!("{module}.{operation}"),
                                kind,
                                function: func,
                                size: None,
                                algorithm: alg,
                                primitive: "kem",
                                curve: None,
                                provider,
                            },
                        );
                    }
                }
                return Value::Unknown;
            }
            let (name, prim) = match module {
                "rsa" => ("RSA", "pke"),
                "ec" => ("EC", "pke"),
                "dsa" => ("DSA", "signature"),
                "ed25519" => ("Ed25519", "signature"),
                "ed448" => ("Ed448", "signature"),
                "x25519" => ("X25519", "key-agree"),
                "x448" => ("X448", "key-agree"),
                "dh" => ("DH", "key-agree"),
                _ => return Value::Unknown,
            };
            if operation == "generate_parameters" && module == "dh" {
                Value::Instance(InstanceKind::DhParameters, name.into(), provider)
            } else if leaf == "ECDH" {
                self.algorithm(
                    f,
                    AlgorithmSpec::new(symbol, "ECDH", "key-agree")
                        .curve(curve)
                        .provider(provider),
                )
            } else if leaf == "ECDSA" {
                self.algorithm(
                    f,
                    AlgorithmSpec::new(symbol, "ECDSA", "signature")
                        .curve(curve)
                        .provider(provider.clone()),
                );
                // A `sign` or `verify` that takes this scheme reports it in its place.
                let idx = self.core.findings.len() - 1;
                self.record_ref_finding(f, idx);
                Value::Instance(InstanceKind::Ecdsa, arg_algo.unwrap_or_default(), provider)
            } else if leaf == "from_encoded_point" && module == "ec" {
                self.key(
                    f,
                    KeySpec {
                        symbol: &format!("{module}.{operation}"),
                        kind: "public-key",
                        function: None,
                        size: None,
                        algorithm: "EC",
                        primitive: "pke",
                        curve,
                        provider,
                    },
                )
            } else if matches!(leaf, "from_private_bytes" | "from_public_bytes") {
                let kind = if leaf == "from_public_bytes" {
                    "public-key"
                } else {
                    "private-key"
                };
                self.key(
                    f,
                    KeySpec {
                        symbol: &format!("{module}.{operation}"),
                        kind,
                        function: None,
                        size: None,
                        algorithm: name,
                        primitive: prim,
                        curve,
                        provider,
                    },
                )
            } else if operation == "generate_private_key"
                || operation == "derive_private_key"
                || (operation.ends_with("PrivateKey.generate")
                    || leaf.ends_with("PrivateNumbers")
                    || leaf.ends_with("PublicNumbers"))
            {
                let kind = if leaf.ends_with("PublicNumbers") {
                    "public-key"
                } else {
                    "private-key"
                };
                let size = bits.or_else(|| match (module, operation) {
                    ("rsa", "generate_private_key") => int_at(1),
                    ("dsa", "generate_private_key") => int_at(0),
                    _ => None,
                });
                let key_sym = format!("{module}.{operation}");
                let res = self.key(
                    f,
                    KeySpec {
                        symbol: &key_sym,
                        kind,
                        function: matches!(leaf, "generate" | "generate_private_key")
                            .then_some("keygen"),
                        size,
                        algorithm: name,
                        primitive: prim,
                        curve: curve.clone(),
                        provider: provider.clone(),
                    },
                );
                if size.is_none() && matches!(module, "rsa" | "dsa") {
                    let size_arg = self.kw_arg(&args, "key_size").or_else(|| match module {
                        "rsa" => self.kw_or_pos(&args, "key_size", 1),
                        "dsa" => self.kw_or_pos(&args, "key_size", 0),
                        _ => None,
                    });
                    if let Some(arg) = size_arg
                        && let Some(target_path) = self.pending_path(arg)
                    {
                        self.py.project.pending.push(PendingPySite {
                            loc: self.pending_loc(f, &key_sym),
                            provider: provider.clone(),
                            kind: PendingPyKind::KeySize { target_path },
                        });
                    }
                }
                if curve.is_none()
                    && module == "ec"
                    && let Some(curve_arg) = self.kw_or_pos(&args, "curve", 0)
                    && let Some(target_path) = self.pending_path(curve_arg)
                {
                    self.py.project.pending.push(PendingPySite {
                        loc: self.pending_loc(f, &key_sym),
                        provider,
                        kind: PendingPyKind::PycaArg {
                            target_path,
                            symbol: key_sym,
                            call_kind: PycaPendingKind::EcKeygen,
                        },
                    });
                }
                res
            } else {
                Value::Unknown
            }
        } else {
            Value::Unknown
        };
        // The size, curve, mode or nested algorithm can itself be a local binding.
        let mut min_arg_conf: Option<Confidence> = call_fn_conf;
        for arg in &args {
            let value = arg.child_by_field_name("value").unwrap_or(*arg);
            if let Some(&c) = self.core.node_confidence.get(&value.id()) {
                min_arg_conf = Some(min_arg_conf.map_or(c, |prev| prev.min(c)));
            } else if value.kind() == "identifier"
                && matches!(
                    self.value(value),
                    Value::Algorithm(_) | Value::Curve(_) | Value::Integer(_) | Value::Mode(_)
                )
            {
                min_arg_conf = Some(
                    min_arg_conf
                        .map_or(Confidence::Resolved, |prev| prev.min(Confidence::Resolved)),
                );
            }
        }
        if let Some(conf) = min_arg_conf {
            for finding in &mut self.core.findings[first_finding..] {
                finding.location.confidence = finding.location.confidence.min(conf);
            }
        }
        if !matches!(result, Value::Unknown) {
            self.replace(f);
            if let Some(a) = f.child_by_field_name("attribute") {
                self.replace(a);
            }
        }
        result
    }
}

pub(super) fn is_known_pqc_algorithm(alg: &str) -> bool {
    let upper = alg.to_ascii_uppercase();
    if lookup_algorithm(&upper).is_some() {
        return true;
    }
    [
        "ML-KEM",
        "ML-DSA",
        "SLH-DSA",
        "KYBER",
        "DILITHIUM",
        "FALCON",
        "SPHINCS",
        "CLASSIC-MCELIECE",
        "BIKE",
        "HQC",
        "FRODOKEM",
        "NTRU",
        "SNTRUP",
        "XMSS",
        "LMS",
        "MAYO",
        "CROSS",
        "SNOVA",
        "UOV",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
}

pub(super) fn is_known_algorithm_path(path: &str) -> bool {
    path.starts_with("hashlib.")
        || path.starts_with("cryptography.hazmat.primitives.hashes.")
        || path.starts_with("cryptography.hazmat.primitives.ciphers.")
        || path.starts_with("cryptography.hazmat.primitives.asymmetric.ec.SECP")
        || path.starts_with("Crypto.Hash.")
        || path.starts_with("Cryptodome.Hash.")
        || path.starts_with("Crypto.Cipher.")
        || path.starts_with("Cryptodome.Cipher.")
        || path.starts_with("passlib.hash.")
}

pub(super) fn lookup_pycryptodome_ecc_curve(
    curve: &str,
) -> Option<(&'static str, &'static str, Option<String>)> {
    Some(match curve {
        "P-256" | "p256" | "prime256v1" | "secp256r1" | "NIST P-256" => {
            ("EC", "pke", Some("nist/P-256".into()))
        }
        "P-384" | "p384" | "secp384r1" | "NIST P-384" => ("EC", "pke", Some("nist/P-384".into())),
        "P-521" | "p521" | "secp521r1" | "NIST P-521" => ("EC", "pke", Some("nist/P-521".into())),
        "Ed25519" | "ed25519" => ("Ed25519", "signature", None),
        "Ed448" | "ed448" => ("Ed448", "signature", None),
        "Curve25519" | "X25519" | "x25519" => ("X25519", "key-agree", None),
        _ => return None,
    })
}

pub(super) fn emit_jwa_finding(
    loc: FileLocation,
    symbol: &str,
    raw: &str,
    function: &str,
    bits: Option<u32>,
    provider: Option<String>,
) -> Option<Finding> {
    if raw.eq_ignore_ascii_case("none") {
        return Some(Finding {
            direct_algorithm: None,
            provider_purl: None,
            kind: FindingKind::Property,
            name: "gerion:cbom:jws-none".into(),
            description: "Unsigned JWS (algorithm=none)".into(),
            properties: None,
            purl: None,
            location: loc,
        });
    }
    let id = lookup_jwa(raw)?;
    let mut finding = build_standard_identifier_finding(loc, symbol, id, provider);
    finding.observe(function);
    if let Some(size) = bits {
        finding.apply_key_size(size);
    }
    Some(finding)
}

fn build_standard_identifier_finding(
    loc: FileLocation,
    symbol: &str,
    id: StandardIdentifier,
    provider: Option<String>,
) -> Finding {
    let mut props = if !id.catalog_key.is_empty()
        && let Some((_, entry)) = lookup_algorithm(id.catalog_key)
    {
        entry.into_properties()
    } else {
        CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some(id.primitive.into()),
                ..Default::default()
            }),
        }
    };
    if let Some(algo) = props.algorithm_properties.as_mut() {
        algo.primitive = Some(id.primitive.into());
        if let Some(m) = id.mode {
            algo.mode = Some(m.into());
        }
        if let Some(c) = id.curve {
            algo.elliptic_curve = Some(c.into());
            algo.classical_security_level = match c {
                "nist/P-256" | "secg/secp256k1" => Some(128),
                "nist/P-384" => Some(192),
                "nist/P-521" => Some(256),
                _ => algo.classical_security_level,
            };
        }
    }
    let mut finding = Finding {
        direct_algorithm: None,
        provider_purl: provider,
        kind: FindingKind::Asset,
        name: id.algorithm.into(),
        description: format!("Detected use of {symbol}"),
        properties: Some(props),
        purl: None,
        location: loc,
    };
    if let Some(bits) = id.key_bits {
        finding.apply_key_size(bits);
    }
    finding
}

pub(super) fn resolve_hmac_finding(
    loc: FileLocation,
    symbol: &str,
    raw: &str,
    provider: Option<String>,
) -> Option<Finding> {
    let clean = raw.to_ascii_uppercase().replace('_', "-");
    let compact = format!("HMAC{}", clean.replace('-', ""));
    let hyphenated = format!("HMAC{clean}");
    let parsed = parse_jca_string(&compact)
        .filter(|(_, p)| {
            p.algorithm_properties
                .as_ref()
                .and_then(|a| a.primitive.as_deref())
                == Some("mac")
        })
        .or_else(|| {
            parse_jca_string(&hyphenated).filter(|(_, p)| {
                p.algorithm_properties
                    .as_ref()
                    .and_then(|a| a.primitive.as_deref())
                    == Some("mac")
            })
        });
    if let Some((canonical, props)) = parsed {
        return Some(Finding {
            direct_algorithm: None,
            provider_purl: provider,
            kind: FindingKind::Asset,
            name: canonical,
            description: format!("Detected use of {symbol}"),
            properties: Some(props),
            purl: None,
            location: loc,
        });
    }
    let (hash_name, _) = lookup_algorithm(&clean)?;
    let canonical = format!("HMAC-{hash_name}");
    let props = lookup_algorithm(&canonical.to_ascii_uppercase())
        .map(|(_, e)| e.into_properties())
        .unwrap_or_else(|| CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some("mac".into()),
                ..Default::default()
            }),
        });
    Some(Finding {
        direct_algorithm: None,
        provider_purl: provider,
        kind: FindingKind::Asset,
        name: canonical,
        description: format!("Detected use of {symbol}"),
        properties: Some(props),
        purl: None,
        location: loc,
    })
}

pub(super) fn map_passlib_scheme(
    scheme: &str,
) -> Option<(&'static str, &'static str, &'static str, Confidence)> {
    match scheme {
        "bcrypt" | "bcrypt_sha256" | "django_bcrypt" | "django_bcrypt_sha256" | "ldap_bcrypt" => {
            Some(("BCRYPT", "bcrypt", "kdf", Confidence::Direct))
        }
        "argon2" | "django_argon2" => Some(("ARGON2ID", "Argon2id", "kdf", Confidence::Direct)),
        "scrypt" | "django_scrypt" => Some(("SCRYPT", "scrypt", "kdf", Confidence::Direct)),
        "pbkdf2_sha256" | "django_pbkdf2_sha256" | "ldap_pbkdf2_sha256" => {
            Some(("PBKDF2", "PBKDF2-SHA-256", "kdf", Confidence::Direct))
        }
        "pbkdf2_sha512" | "ldap_pbkdf2_sha512" => {
            Some(("PBKDF2", "PBKDF2-SHA-512", "kdf", Confidence::Direct))
        }
        "pbkdf2_sha1" | "django_pbkdf2_sha1" | "ldap_pbkdf2_sha1" => {
            Some(("PBKDF2", "PBKDF2-SHA-1", "kdf", Confidence::Direct))
        }
        "sha512_crypt" | "ldap_salted_sha512" => Some((
            "SHA-512",
            "SHA-512",
            "hash",
            Confidence::ConfigurationDefault,
        )),
        "sha256_crypt" | "ldap_salted_sha256" => Some((
            "SHA-256",
            "SHA-256",
            "hash",
            Confidence::ConfigurationDefault,
        )),
        "sha1_crypt" | "ldap_sha1" | "ldap_salted_sha1" | "django_salted_sha1" => {
            Some(("SHA-1", "SHA-1", "hash", Confidence::Direct))
        }
        "md5_crypt" | "apr_md5_crypt" | "ldap_md5" | "ldap_salted_md5" | "django_salted_md5"
        | "phpass" => Some(("MD5", "MD5", "hash", Confidence::Direct)),
        "des_crypt" | "bsdi_crypt" | "bigcrypt" | "crypt16" => {
            Some(("DES", "DES", "block-cipher", Confidence::Direct))
        }
        _ => None,
    }
}

pub(super) fn emit_passlib_scheme_finding(
    mut loc: FileLocation,
    symbol: &str,
    scheme: &str,
    function: Option<&str>,
    provider: Option<String>,
) -> Option<Finding> {
    let (catalog_key, name, prim, base_conf) = map_passlib_scheme(scheme)?;
    let mut props = lookup_algorithm(catalog_key)
        .map(|(_, entry)| entry.into_properties())
        .unwrap_or_else(|| CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some(prim.into()),
                ..Default::default()
            }),
        });
    if let Some(a) = props.algorithm_properties.as_mut() {
        a.primitive = Some(prim.into());
    }
    loc.confidence = loc.confidence.min(base_conf);
    let mut finding = Finding {
        direct_algorithm: None,
        provider_purl: provider,
        kind: FindingKind::Asset,
        name: name.into(),
        description: format!("Detected use of {symbol}"),
        properties: Some(props),
        purl: None,
        location: loc,
    };
    if let Some(op) = function {
        finding.observe(op);
    }
    Some(finding)
}

/// Standard `django.contrib.auth.hashers.*PasswordHasher` class paths mapped to
/// `(catalog_key, registry_name, primitive)` entries.
pub(super) fn lookup_django_hasher(
    class_path: &str,
) -> Option<&'static [(&'static str, &'static str, &'static str)]> {
    let cls = class_path.strip_prefix("django.contrib.auth.hashers.")?;
    Some(match cls {
        "PBKDF2PasswordHasher" => &[("PBKDF2", "PBKDF2-SHA-256", "kdf")],
        "PBKDF2SHA1PasswordHasher" => &[("PBKDF2", "PBKDF2-SHA-1", "kdf")],
        "Argon2PasswordHasher" => &[("ARGON2ID", "Argon2id", "kdf")],
        "BCryptSHA256PasswordHasher" => {
            &[("BCRYPT", "bcrypt", "kdf"), ("SHA-256", "SHA-256", "hash")]
        }
        "BCryptPasswordHasher" => &[("BCRYPT", "bcrypt", "kdf")],
        "ScryptPasswordHasher" => &[("SCRYPT", "scrypt", "kdf")],
        "MD5PasswordHasher" | "UnsaltedMD5PasswordHasher" => &[("MD5", "MD5", "hash")],
        "SHA1PasswordHasher" | "UnsaltedSHA1PasswordHasher" => &[("SHA-1", "SHA-1", "hash")],
        "CryptPasswordHasher" => &[("DES", "DES", "block-cipher")],
        _ => return None,
    })
}

pub(super) fn emit_django_hasher_findings(loc: &FileLocation, class_path: &str) -> Vec<Finding> {
    let Some(entries) = lookup_django_hasher(class_path) else {
        return Vec::new();
    };
    entries
        .iter()
        .map(|(catalog_key, name, prim)| {
            let mut props = lookup_algorithm(catalog_key)
                .map(|(_, entry)| entry.into_properties())
                .unwrap_or_else(|| CryptoProperties {
                    asset_type: "algorithm".into(),
                    oid: None,
                    related_crypto_material_properties: None,
                    protocol_properties: None,
                    certificate_properties: None,
                    algorithm_properties: Some(AlgorithmProperties {
                        primitive: Some((*prim).into()),
                        ..Default::default()
                    }),
                });
            if let Some(a) = props.algorithm_properties.as_mut() {
                a.primitive = Some((*prim).into());
            }
            let mut item_loc = loc.clone();
            item_loc.confidence = Confidence::ConfigurationDefault;
            Finding {
                direct_algorithm: None,
                provider_purl: None,
                kind: FindingKind::Asset,
                name: (*name).into(),
                description: format!("Detected Django password hasher: {class_path}"),
                properties: Some(props),
                purl: None,
                location: item_loc,
            }
        })
        .collect()
}

/// The catalog spelling of a Python digest name (`sha512_256`, `SHA3_256`, `shake_128`):
/// the truncated SHA-512 digests keep their slash.
fn python_hash_name(name: &str) -> String {
    let upper = name.to_ascii_uppercase();
    if let Some(bits) = upper
        .strip_prefix("SHA512_")
        .or_else(|| upper.strip_prefix("SHA512-"))
        && matches!(bits, "224" | "256")
    {
        return format!("SHA-512/{bits}");
    }
    if upper.starts_with("SHAKE_") {
        return name.replace('_', "");
    }
    name.replace('_', "-")
}

/// Whether a call unpacks a sequence or a mapping (`f(*args)`, `f(**options)`), so an argument
/// that is not written may still be given.
fn has_unpacked_argument(args: &[Node]) -> bool {
    args.iter()
        .any(|a| matches!(a.kind(), "dictionary_splat" | "list_splat"))
}

/// The registry name of the python-ecdsa curve object `name` (`NIST256p`).
fn ecdsa_curve(name: &str) -> Option<&'static str> {
    match name {
        "NIST192p" => Some("nist/P-192"),
        "NIST224p" => Some("nist/P-224"),
        "NIST256p" => Some("nist/P-256"),
        "NIST384p" => Some("nist/P-384"),
        "NIST521p" => Some("nist/P-521"),
        "SECP256k1" => Some("secg/secp256k1"),
        _ => None,
    }
}
