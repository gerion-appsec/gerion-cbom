// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Local expression analysis shared by the Java, Kotlin and Python front ends.
//!
//! The shared walk (`walk`) visits the syntax tree of one file once, tracks bindings and values
//! (`Value`) in a [`SemanticCore`], and calls the hooks of one language frontend
//! (`JavaAnalysis`, `KotlinAnalysis` or `PythonAnalysis`), whose handlers emit findings. Each
//! plugin builds only its own frontend (`enrich_java`, `enrich_kotlin`, `enrich_python`) and
//! gets back its per-file project facts (`JavaContext` for Java and Kotlin, `PythonContext`).
//! The walk order and the order findings are pushed in are observable in the output, so they
//! are an invariant of this module.

#[cfg(test)]
mod corpus_tests;
mod java_frontend;
mod kotlin_frontend;
mod kotlin_receivers;
mod python;
mod python_context;
mod python_frontend;
mod python_project;
mod python_random;
mod scoped;
pub(super) use python_project::PythonContext;
mod security_use;
mod taint;
#[cfg(test)]
mod tests;
mod value;
mod walk;
#[cfg(test)]
mod walk_tests;

use self::kotlin_frontend::KotlinAnalysis;
use self::python_frontend::PythonAnalysis;
use self::scoped::ScopedMap;
pub(in crate::lang) use self::security_use::{
    MAX_SCAN_DEPTH, collect_identifiers, crypto_spec_use, is_test_source, security_generator,
    security_sink_call, security_use, weak_random_finding,
};
pub(in crate::lang) use self::taint::{ArgPos, Step, TaintSyntax, UseSites, ascend};
pub(in crate::lang) use self::value::{InstanceKind, KeystoreSpec};
pub(in crate::lang) use self::value::{
    TextPart, Value, fold_jvm, fold_python, is_entry_path, text_parts, text_value,
};
pub(in crate::lang) use self::walk::{ForEachParts, Grammar, Role};
use crate::catalog::lookup_algorithm;
use crate::finding::{AlgorithmLink, Confidence, FileLocation, Finding, FindingKind};
use crate::identifiers::StandardIdentifier;
use crate::lang::jvm::{JavaAnalysis, JavaContext};
use crate::model::{AlgorithmProperties, CryptoProperties};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use tree_sitter::Node;

/// One cryptographic asset to push with `SemanticCore::emit`. The finding's description is derived
/// from `symbol`.
pub(in crate::lang) struct Emission<'s> {
    /// The API symbol that was used, for example `Cipher.getInstance`.
    pub(in crate::lang) symbol: &'s str,
    /// The asset name (an algorithm or a key kind).
    pub(in crate::lang) name: String,
    /// The `CycloneDX` crypto properties of the asset.
    pub(in crate::lang) props: CryptoProperties,
    /// The algorithm a key belongs to (`direct_algorithm`), if any.
    pub(in crate::lang) parent: Option<String>,
    /// The PURL of the library that provides the asset, if known.
    pub(in crate::lang) provider: Option<String>,
}

/// An algorithm asset for `SemanticCore::algorithm`: the required symbol, name and primitive
/// plus the optional mode, curve and provider set with the builder methods.
pub(in crate::lang) struct AlgorithmSpec<'s> {
    pub(in crate::lang) symbol: &'s str,
    pub(in crate::lang) name: &'s str,
    pub(in crate::lang) primitive: &'s str,
    pub(in crate::lang) mode: Option<&'s str>,
    pub(in crate::lang) curve: Option<String>,
    pub(in crate::lang) provider: Option<String>,
}

impl<'s> AlgorithmSpec<'s> {
    /// An algorithm `name` of `primitive`, reported at API `symbol`, without mode, curve or
    /// provider.
    pub(in crate::lang) fn new(symbol: &'s str, name: &'s str, primitive: &'s str) -> Self {
        Self {
            symbol,
            name,
            primitive,
            mode: None,
            curve: None,
            provider: None,
        }
    }

    /// Sets the cipher mode (`None` keeps the catalog's).
    #[must_use]
    pub(in crate::lang) fn mode(mut self, mode: Option<&'s str>) -> Self {
        self.mode = mode;
        self
    }

    /// Sets the elliptic curve.
    #[must_use]
    pub(in crate::lang) fn curve(mut self, curve: Option<String>) -> Self {
        self.curve = curve;
        self
    }

    /// Sets the PURL of the providing library.
    #[must_use]
    pub(in crate::lang) fn provider(mut self, provider: Option<String>) -> Self {
        self.provider = provider;
        self
    }
}

/// A key for `SemanticCore::key`: the key material of `kind` plus the algorithm it belongs to.
pub(in crate::lang) struct KeySpec<'s> {
    pub(in crate::lang) symbol: &'s str,
    /// The material kind: `key`, `private-key`, `public-key` or `secret-key`.
    pub(in crate::lang) kind: &'s str,
    /// The cryptographic function the call performs, for example `keygen`.
    pub(in crate::lang) function: Option<&'s str>,
    /// The key size in bits, if known.
    pub(in crate::lang) size: Option<u32>,
    /// The key's algorithm name.
    pub(in crate::lang) algorithm: &'s str,
    /// The primitive of the key's algorithm.
    pub(in crate::lang) primitive: &'s str,
    pub(in crate::lang) curve: Option<String>,
    pub(in crate::lang) provider: Option<String>,
}

/// An `unresolved-<role>` algorithm for `SemanticCore::unresolved`.
pub(in crate::lang) struct UnresolvedSpec<'s> {
    pub(in crate::lang) symbol: &'s str,
    /// The role of the unresolved argument; the asset is named `unresolved-<role>`.
    pub(in crate::lang) role: &'s str,
    pub(in crate::lang) primitive: &'s str,
    pub(in crate::lang) function: Option<&'s str>,
    pub(in crate::lang) provider: Option<String>,
}

/// The language-neutral state of one walk: what the shared walk, the emission helpers and
/// both languages' handlers read and write.
///
/// A field is here when the shared walk or both languages touch it. `bindings` and `values` are the
/// walk's own tables. `node_confidence` is written for the Java ternary and read by a Java handler
/// as well as by Python. `binding_confidence` is saved and restored with `bindings` by the walk
/// when the frontend tracks it (`Frontend::BINDING_CONFIDENCE`, Python only); for Java it stays
/// empty.
#[derive(Debug)]
pub(in crate::lang) struct SemanticCore<'a> {
    /// The source text of the file.
    pub(in crate::lang) code: &'a str,
    /// The path of the file, as reported in findings.
    pub(in crate::lang) path: &'a str,
    /// The names in scope and what they currently stand for.
    pub(in crate::lang) bindings: ScopedMap<Value>,
    /// The confidence each binding was derived with, by name. Saved and restored with
    /// `bindings`.
    pub(in crate::lang) binding_confidence: ScopedMap<Confidence>,
    /// The value of each visited expression node, by node id.
    pub(in crate::lang) values: HashMap<usize, Value>,
    /// The confidence an expression node's value was derived with, by node id.
    pub(in crate::lang) node_confidence: HashMap<usize, Confidence>,
    /// The findings this walk emitted, in emission order.
    pub(in crate::lang) findings: Vec<Finding>,
    /// Findings that mention a node range, to suppress when a later site consumes the range.
    pub(in crate::lang) ref_findings: Vec<(Range<usize>, usize)>,
    /// Indexes into `findings` that are not pushed to the output.
    pub(in crate::lang) suppressed_findings: HashSet<usize>,
    /// Locations (line, offset) of the file's findings that this walk replaces.
    pub(in crate::lang) replaced: HashSet<(usize, usize)>,
    /// The provider PURL for each location, applied to findings without one.
    pub(in crate::lang) attributions: HashMap<(usize, usize), String>,
    /// The key that each declared type is given (`PrivateKey key = pair.getPrivate()`), by the
    /// type's site: the index of its algorithm in `findings`, and its size.
    declared_keys: HashMap<(usize, usize), (usize, Option<u32>)>,
    /// The size of the key that initialises the operation created by each finding; `None` once
    /// keys of different or unknown sizes do.
    operation_key_sizes: HashMap<usize, Option<u32>>,
}

/// PURL of the library of `ecosystem` that provides the class or module `path`, or failing
/// that its first segment (`jwt` for `jwt.encode`); the importing language's ecosystem only
///.
pub(in crate::lang) fn provider_purl_for_path(
    ecosystem: &dyn crate::ecosystem::Ecosystem,
    path: &str,
) -> Option<String> {
    let lookup = |p: &str| crate::ecosystem::lookup_library_in([ecosystem], p);
    lookup(path)
        .or_else(|| path.split('.').next().and_then(lookup))
        .map(|(_, purl)| purl.to_string())
}

/// Walk one Java file, add its findings to `findings` and return its project facts.
pub(super) fn enrich_java(
    root: Node,
    code: &str,
    path: &str,
    findings: &mut Vec<Finding>,
) -> JavaContext {
    walk::analyse(JavaAnalysis::new(code, path), root, findings)
}

/// Walk one Kotlin file, add its findings to `findings` and return its JVM project facts.
pub(super) fn enrich_kotlin(
    root: Node,
    code: &str,
    path: &str,
    findings: &mut Vec<Finding>,
) -> JavaContext {
    let mut analysis = KotlinAnalysis::new(code, path);
    analysis.seed(root);
    walk::analyse(analysis, root, findings)
}

/// Walk one Python file, add its findings to `findings` and return its project facts.
pub(super) fn enrich_python(
    root: Node,
    code: &str,
    path: &str,
    findings: &mut Vec<Finding>,
) -> PythonContext {
    walk::analyse(PythonAnalysis::new(code, path), root, findings)
}

impl<'a> SemanticCore<'a> {
    /// Empty state for a walk over `code`, reported at `path`.
    pub(in crate::lang) fn new(code: &'a str, path: &'a str) -> Self {
        Self {
            code,
            path,
            bindings: ScopedMap::default(),
            binding_confidence: ScopedMap::default(),
            values: HashMap::new(),
            node_confidence: HashMap::new(),
            findings: vec![],
            ref_findings: vec![],
            suppressed_findings: HashSet::new(),
            replaced: HashSet::new(),
            attributions: HashMap::new(),
            declared_keys: HashMap::new(),
            operation_key_sizes: HashMap::new(),
        }
    }

    pub(in crate::lang) fn text(&self, n: Node) -> &'a str {
        &self.code[n.byte_range()]
    }
    pub(in crate::lang) fn value(&self, n: Node) -> Value {
        self.values.get(&n.id()).cloned().unwrap_or_default()
    }
    pub(in crate::lang) fn replace(&mut self, n: Node) {
        let p = n.start_position();
        self.replaced.insert((p.row + 1, p.column));
    }
    /// Settle the declaration of a key, `KeyPair pair = generator.generateKeyPair()`, so that one
    /// key is one asset: the declared type at `ty` adds nothing when `value` already reported a
    /// key of that type, and otherwise takes the algorithm and the size of the key it is given.
    pub(in crate::lang) fn settle_declared_key(&mut self, ty: Node, value: Node) {
        let declared = match self.text(ty).rsplit('.').next() {
            Some("Key" | "KeyPair") => "key",
            Some("SecretKey") => "secret-key",
            Some("PrivateKey") => "private-key",
            Some("PublicKey") => "public-key",
            _ => return,
        };
        let generic = self.text(ty).ends_with("Key") && declared == "key";
        let start = value.start_position();
        // The findings of the initialiser are the last ones emitted.
        let reported = self
            .findings
            .iter()
            .rev()
            .take_while(|f| (f.location.line, f.location.offset) >= (start.row + 1, start.column))
            .filter_map(|f| {
                f.properties
                    .as_ref()?
                    .related_crypto_material_properties
                    .as_ref()
            })
            .any(|m| m.type_ == declared || (generic && m.type_.ends_with("key")));
        if reported {
            self.replace(ty);
        } else if let Value::Key(origin, bits) = self.value(value) {
            let p = ty.start_position();
            self.declared_keys
                .insert((p.row + 1, p.column), (origin, bits));
        }
    }
    /// Record that a key of `bits` bits initialises the operation created at `origin`. When every
    /// key has the same known size, [`Self::finish`] gives it to the creating call too, so one
    /// cipher is one asset (`AES-256-GCM`, not also `AES-GCM`).
    pub(in crate::lang) fn record_operation_key(&mut self, origin: usize, bits: Option<u32>) {
        self.operation_key_sizes
            .entry(origin)
            .and_modify(|known| *known = known.filter(|k| Some(*k) == bits))
            .or_insert(bits);
    }
    pub(in crate::lang) fn attribute(&mut self, n: Node, purl: String) {
        let p = n.start_position();
        self.attributions.insert((p.row + 1, p.column), purl);
    }
    /// The path a name is bound to, read at the root of the access chain `node` (`a` in
    /// `a.b.c`) in grammar `G`; `None` when the root is not a name bound to a path.
    pub(in crate::lang) fn bound_root_path<G: Grammar>(&self, mut node: Node) -> Option<String> {
        loop {
            match G::role(node.kind()) {
                Role::FieldAccess => {
                    node = G::member_object(node)?;
                }
                Role::Identifier => {
                    return match self.bindings.get(self.text(node)) {
                        Some(Value::Path(p)) => Some(p.clone()),
                        _ => None,
                    };
                }
                _ => return None,
            }
        }
    }
    /// Emit the certificate asset of the type `name` (`X.509`) that `symbol` loads or creates.
    pub(in crate::lang) fn emit_certificate(
        &mut self,
        n: Node,
        name: &str,
        symbol: &str,
        provider: Option<String>,
    ) -> &mut Finding {
        let normalized = if name.eq_ignore_ascii_case("X509") || name.eq_ignore_ascii_case("X.509")
        {
            "X.509".to_string()
        } else {
            name.to_string()
        };
        self.emit(
            n,
            Emission {
                symbol,
                name: normalized,
                props: CryptoProperties::from_material("certificate"),
                parent: None,
                provider,
            },
        )
    }
    pub(in crate::lang) fn emit_protocol(
        &mut self,
        n: Node,
        version: &str,
        symbol: &str,
        provider: Option<String>,
    ) {
        let (name, props) = crate::utils::protocol_properties(version);
        self.emit(
            n,
            Emission {
                symbol,
                name,
                props,
                parent: None,
                provider,
            },
        );
    }
    pub(in crate::lang) fn emit_metadata_property(
        &mut self,
        n: Node,
        property_name: &str,
        symbol: &str,
        description: &str,
    ) {
        let pos = n.start_position();
        self.findings.push(Finding {
            direct_algorithm: None,
            provider_purl: None,
            kind: FindingKind::Property,
            name: property_name.into(),
            description: description.into(),
            properties: None,
            purl: None,
            location: FileLocation {
                symbol: Some(symbol.into()),
                confidence: Confidence::Direct,
                path: self.path.into(),
                line: pos.row + 1,
                offset: pos.column,
                snippet: Some(self.text(n).into()),
            },
        });
    }
    pub(in crate::lang) fn record_ref_finding(&mut self, n: Node, finding_idx: usize) {
        self.ref_findings.push((n.byte_range(), finding_idx));
    }
    pub(in crate::lang) fn consume_refs_in(&mut self, n: Node) {
        let range = n.byte_range();
        for (ref_range, idx) in &self.ref_findings {
            if ref_range.start >= range.start && ref_range.end <= range.end {
                self.suppressed_findings.insert(*idx);
            }
        }
    }
    /// Push the cryptographic asset `asset` located at `n` and return it for further adjustment.
    pub(in crate::lang) fn emit(&mut self, n: Node, asset: Emission<'_>) -> &mut Finding {
        let Emission {
            symbol,
            name,
            props,
            parent,
            provider,
        } = asset;
        let pos = n.start_position();
        let index = self.findings.len();
        self.findings.push(Finding {
            direct_algorithm: parent.map(Into::into),
            provider_purl: provider,
            kind: FindingKind::Asset,
            name,
            description: format!("Detected use of {symbol}"),
            properties: Some(props),
            purl: None,
            location: FileLocation {
                symbol: Some(symbol.into()),
                confidence: Confidence::Direct,
                path: self.path.into(),
                line: pos.row + 1,
                offset: pos.column,
                snippet: Some(self.text(n).into()),
            },
        });
        &mut self.findings[index]
    }
    /// Emit an `unresolved-<role>` algorithm for a known crypto call whose
    /// algorithm argument `expr` resolves to nothing, and return it.
    pub(in crate::lang) fn unresolved(
        &mut self,
        site: Node,
        expr: Node,
        spec: UnresolvedSpec<'_>,
    ) -> &mut Finding {
        let UnresolvedSpec {
            symbol,
            role,
            primitive,
            function,
            provider,
        } = spec;
        let props = CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some(primitive.into()),
                ..Default::default()
            }),
        };
        let name = format!("{}{role}", crate::finding::UNRESOLVED_PREFIX);
        let snippet: String = self.text(expr).into();
        let finding = self.emit(
            site,
            Emission {
                symbol,
                name,
                props,
                parent: None,
                provider,
            },
        );
        finding.location.confidence = Confidence::Proximity;
        finding.location.snippet = Some(snippet);
        if let Some(function) = function {
            finding.observe(function);
        }
        finding
    }

    /// Emit the algorithm `spec` at `n` and return its [`Value`].
    pub(in crate::lang) fn algorithm(&mut self, n: Node, spec: AlgorithmSpec<'_>) -> Value {
        self.algorithm_asset(n, spec).0
    }
    /// Emit the algorithm `spec` at `n` and return the new finding, for callers that adjust it
    /// and need no [`Value`].
    pub(in crate::lang) fn algorithm_finding(
        &mut self,
        n: Node,
        spec: AlgorithmSpec<'_>,
    ) -> &mut Finding {
        self.algorithm_asset(n, spec).1
    }
    /// Emit the algorithm `spec` at `n` and return its [`Value`] with the new finding.
    pub(in crate::lang) fn algorithm_asset(
        &mut self,
        n: Node,
        spec: AlgorithmSpec<'_>,
    ) -> (Value, &mut Finding) {
        let AlgorithmSpec {
            symbol,
            name,
            primitive,
            mode,
            curve,
            provider,
        } = spec;
        // Only reuse catalog metadata for the exact algorithm. Substring-based
        // JCA normalization would e.g. turn CMAC-AES into a plain block cipher.
        let upper = name.to_ascii_uppercase();
        let aes = upper.split('-').next() == Some("AES");
        let known = lookup_algorithm(&upper)
            .map(|(canonical, entry)| (canonical, entry.into_properties()))
            .filter(|(_, p)| {
                p.algorithm_properties.as_ref().is_some_and(|a| {
                    a.primitive.as_deref() == Some(primitive)
                        || (aes
                            && primitive == "ae"
                            && a.primitive.as_deref() == Some("block-cipher"))
                })
            });
        let (canonical, mut props) = known.unwrap_or_else(|| {
            (
                name.into(),
                CryptoProperties {
                    asset_type: "algorithm".into(),
                    oid: None,
                    related_crypto_material_properties: None,
                    protocol_properties: None,
                    certificate_properties: None,
                    algorithm_properties: Some(AlgorithmProperties {
                        primitive: Some(primitive.into()),
                        ..Default::default()
                    }),
                },
            )
        });
        let a = props.algorithm_properties.as_mut().unwrap();
        a.primitive = Some(primitive.into());
        if let Some(m) = mode {
            a.mode = Some(m.into());
        }
        a.classical_security_level = match curve.as_deref() {
            Some("nist/P-256" | "secg/secp256k1") => Some(128),
            Some("nist/P-384") => Some(192),
            Some("nist/P-521") => Some(256),
            Some("nist/P-224") => Some(112),
            Some("nist/P-192") => Some(96),
            _ => a.classical_security_level,
        };
        if matches!(canonical.as_str(), "EC" | "ECDSA" | "ECDH") {
            a.nist_quantum_security_level = Some(0);
        }
        a.elliptic_curve = curve;
        let canonical = if aes
            && let Some(mode) = mode.filter(|m| *m != "other")
            && (canonical == "AES"
                || matches!(canonical.as_str(), "AES-128" | "AES-192" | "AES-256"))
        {
            format!("{canonical}-{}", mode.to_ascii_uppercase())
        } else {
            canonical
        };
        let bits = canonical
            .strip_prefix("AES-")
            .and_then(|s| s.split('-').next()?.parse().ok());
        let finding = self.emit(
            n,
            Emission {
                symbol,
                name: canonical.clone(),
                props,
                parent: None,
                provider,
            },
        );
        if let Some(size) = bits {
            finding.apply_key_size(size);
        }
        (Value::Algorithm(canonical), finding)
    }
    /// Emit the key `spec` at `n`: its algorithm and then the key material that refers to it.
    pub(in crate::lang) fn key(&mut self, n: Node, spec: KeySpec<'_>) -> Value {
        let KeySpec {
            symbol,
            kind,
            function,
            size,
            algorithm,
            primitive,
            curve,
            provider,
        } = spec;
        let algorithm = AlgorithmSpec::new(symbol, algorithm, primitive)
            .curve(curve)
            .provider(provider);
        let origin = self.findings.len();
        let finding = self.algorithm_finding(n, algorithm);
        if let Some(op) = function {
            finding.observe(op);
        }
        if let Some(bits) = size {
            finding.apply_key_size(bits);
        }
        let name = finding.name.clone();
        let mut props = CryptoProperties::from_material(kind);
        props
            .related_crypto_material_properties
            .as_mut()
            .unwrap()
            .size = size.filter(|v| *v > 0);
        self.emit(
            n,
            Emission {
                symbol,
                name: kind.into(),
                props,
                parent: Some(name),
                provider: None,
            },
        );
        Value::Key(origin, size)
    }
    pub(in crate::lang) fn operation_receiver(&self, class: &str) -> Value {
        Value::Operation {
            origin: self.findings.len() - 1,
            class: class.into(),
            initialized: None,
        }
    }

    pub(in crate::lang) fn operation(
        &mut self,
        n: Node,
        origin: usize,
        symbol: &str,
        function: &str,
        bits: Option<u32>,
    ) {
        let mut finding = self.findings[origin].clone();
        finding.observe(function);
        if let Some(bits) = bits {
            finding.apply_key_size(bits);
        }
        finding.location.line = n.start_position().row + 1;
        finding.location.offset = n.start_position().column;
        finding.location.snippet = Some(self.text(n).into());
        finding.location.symbol = Some(symbol.into());
        finding.description = format!("Detected use of {symbol}");
        self.findings.push(finding);
    }

    /// Applies this walk to the file's `findings`: drops the non-library findings at replaced
    /// locations, sets the attributed provider on findings without one, then appends the walk's
    /// own findings that are not suppressed, in emission order.
    pub(in crate::lang) fn finish(mut self, findings: &mut Vec<Finding>) {
        for (origin, bits) in std::mem::take(&mut self.operation_key_sizes) {
            if let Some(bits) = bits {
                self.findings[origin].apply_key_size(bits);
            }
        }
        findings.retain(|f| {
            f.kind == FindingKind::Library
                || !self
                    .replaced
                    .contains(&(f.location.line, f.location.offset))
        });
        for finding in findings.iter_mut() {
            if let Some((origin, bits)) = self
                .declared_keys
                .get(&(finding.location.line, finding.location.offset))
                && let Some(material) = finding
                    .properties
                    .as_mut()
                    .and_then(|p| p.related_crypto_material_properties.as_mut())
            {
                material.size = material.size.or(*bits);
                let algorithm = &self.findings[*origin];
                finding.direct_algorithm = Some(AlgorithmLink {
                    name: algorithm.name.clone(),
                    site: Some((algorithm.location.line, algorithm.location.offset)),
                });
            }
            if finding.kind != FindingKind::Library
                && finding.provider_purl.is_none()
                && let Some(purl) = self
                    .attributions
                    .get(&(finding.location.line, finding.location.offset))
            {
                finding.provider_purl = Some(purl.clone());
            }
        }
        for (idx, finding) in self.findings.into_iter().enumerate() {
            if !self.suppressed_findings.contains(&idx) {
                findings.push(finding);
            }
        }
    }

    /// Emits the standard identifier `id` (a JWA, SSH or TLS name written as `raw`) at `n`,
    /// with `confidence` and the quoted `raw` as snippet, and returns its index.
    pub(in crate::lang) fn emit_standard_identifier(
        &mut self,
        n: Node,
        symbol: &str,
        raw: &str,
        id: StandardIdentifier,
        confidence: Confidence,
        provider: Option<String>,
    ) -> usize {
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
        self.emit(
            n,
            Emission {
                symbol,
                name: id.algorithm.into(),
                props,
                parent: None,
                provider,
            },
        );
        let idx = self.findings.len() - 1;
        let finding = &mut self.findings[idx];
        finding.location.confidence = confidence;
        finding.location.snippet = Some(format!("\"{raw}\""));
        if let Some(bits) = id.key_bits {
            finding.apply_key_size(bits);
        }
        idx
    }

    pub(in crate::lang) fn argument_algorithm(&self, args: &[Node]) -> Option<String> {
        args.iter().find_map(|n| match self.value(*n) {
            Value::Algorithm(a) => Some(a),
            _ => None,
        })
    }
}

/// The named arguments of `call`, without comments: the default of [`Grammar::arguments`].
fn call_arguments(call: Node) -> Vec<Node> {
    call.child_by_field_name("arguments")
        .map(|a| {
            let mut cursor = a.walk();
            a.named_children(&mut cursor)
                .filter(|n| !matches!(n.kind(), "comment" | "line_comment" | "block_comment"))
                .collect()
        })
        .unwrap_or_default()
}

/// Access to the [`SemanticCore`] of a frontend, with the shared reads and emitters forwarded
/// to it, so the language handlers write `self.emit(…)` and `self.value(…)`.
///
/// Every provided method forwards to the [`SemanticCore`] method of the same name.
pub(in crate::lang) trait CoreAccess<'a> {
    /// The language-neutral state of the walk.
    fn core(&self) -> &SemanticCore<'a>;
    /// The language-neutral state of the walk, mutably.
    fn core_mut(&mut self) -> &mut SemanticCore<'a>;

    fn text(&self, n: Node) -> &'a str {
        self.core().text(n)
    }
    fn value(&self, n: Node) -> Value {
        self.core().value(n)
    }
    fn replace(&mut self, n: Node) {
        self.core_mut().replace(n);
    }
    fn attribute(&mut self, n: Node, purl: String) {
        self.core_mut().attribute(n, purl);
    }
    fn bound_root_path<G: Grammar>(&self, node: Node) -> Option<String> {
        self.core().bound_root_path::<G>(node)
    }
    fn emit_protocol(&mut self, n: Node, version: &str, symbol: &str, provider: Option<String>) {
        self.core_mut().emit_protocol(n, version, symbol, provider);
    }
    fn emit_certificate<'s>(
        &'s mut self,
        n: Node,
        name: &str,
        symbol: &str,
        provider: Option<String>,
    ) -> &'s mut Finding
    where
        'a: 's,
    {
        self.core_mut().emit_certificate(n, name, symbol, provider)
    }
    fn emit_metadata_property(
        &mut self,
        n: Node,
        property_name: &str,
        symbol: &str,
        description: &str,
    ) {
        self.core_mut()
            .emit_metadata_property(n, property_name, symbol, description);
    }
    fn record_ref_finding(&mut self, n: Node, finding_idx: usize) {
        self.core_mut().record_ref_finding(n, finding_idx);
    }
    fn consume_refs_in(&mut self, n: Node) {
        self.core_mut().consume_refs_in(n);
    }
    fn emit<'s>(&'s mut self, n: Node, asset: Emission<'_>) -> &'s mut Finding
    where
        'a: 's,
    {
        self.core_mut().emit(n, asset)
    }
    fn unresolved<'s>(
        &'s mut self,
        site: Node,
        expr: Node,
        spec: UnresolvedSpec<'_>,
    ) -> &'s mut Finding
    where
        'a: 's,
    {
        self.core_mut().unresolved(site, expr, spec)
    }
    fn algorithm(&mut self, n: Node, spec: AlgorithmSpec<'_>) -> Value {
        self.core_mut().algorithm(n, spec)
    }
    fn algorithm_finding<'s>(&'s mut self, n: Node, spec: AlgorithmSpec<'_>) -> &'s mut Finding
    where
        'a: 's,
    {
        self.core_mut().algorithm_finding(n, spec)
    }
    fn algorithm_asset<'s>(
        &'s mut self,
        n: Node,
        spec: AlgorithmSpec<'_>,
    ) -> (Value, &'s mut Finding)
    where
        'a: 's,
    {
        self.core_mut().algorithm_asset(n, spec)
    }
    fn key(&mut self, n: Node, spec: KeySpec<'_>) -> Value {
        self.core_mut().key(n, spec)
    }
    fn emit_standard_identifier(
        &mut self,
        n: Node,
        symbol: &str,
        raw: &str,
        id: StandardIdentifier,
        confidence: Confidence,
        provider: Option<String>,
    ) -> usize {
        self.core_mut()
            .emit_standard_identifier(n, symbol, raw, id, confidence, provider)
    }
    fn operation_receiver(&self, class: &str) -> Value {
        self.core().operation_receiver(class)
    }
    fn argument_algorithm(&self, args: &[Node]) -> Option<String> {
        self.core().argument_algorithm(args)
    }
}
