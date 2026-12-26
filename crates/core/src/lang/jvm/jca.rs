// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The JCA/JCE core of the JVM handlers: factories (`Cipher.getInstance` and relatives),
//! services, keys, specs, key stores, protocols and secure random.
//!
//! `java_call` reads a call once as a [`CallSite`] through the grammar's [`JvmSyntax`] and
//! dispatches on the receiver value, class and method; the JOSE libraries (`jose`) and the
//! other libraries (`libraries`) are asked in a fixed order before the JCA factories. Each
//! handler interprets the receiver and arguments against the current `JvmAnalysis` bindings
//! and emits findings, in source order.

use super::libraries::{shiro_mode_and_primitive, shiro_padding};
use super::names::{
    curve_classical_level, jca_unresolved_role, normalize_jca_curve, parse_jca_string,
};
use super::project::PendingFactory;
use super::{CallSite, JvmAnalysis, JvmSyntax};
use crate::catalog::lookup_algorithm;
use crate::ecosystem::maven;
use crate::finding::{Confidence, Finding};
use crate::lang::semantic::{
    AlgorithmSpec, CoreAccess, Emission, InstanceKind, KeySpec, Role, TextPart, UnresolvedSpec,
    Value, is_entry_path, provider_purl_for_path,
};
use crate::model::CryptoProperties;
use tree_sitter::Node;

/// A JCA factory call `class.method(literal)` for `JvmAnalysis::emit_jca_factory`.
struct JcaFactory<'s> {
    class: &'s str,
    method: &'s str,
    /// The factory creates a protocol (`SSLContext`) rather than an algorithm.
    protocol: bool,
    provider: Option<String>,
    /// The literal comes from a constant rather than a string literal at the call.
    resolved: bool,
}

/// The packages of the key and parameter specifications [`key_spec_algorithm`] names.
const KEY_SPEC_PACKAGES: [&str; 3] = [
    "java.security.spec",
    "javax.crypto.spec",
    "org.bouncycastle.jce.spec",
];

/// The algorithm and primitive of a specification class that belongs to one algorithm
/// (`RSAPublicKeySpec`, `DHParameterSpec`), named as `KeyFactory` names them.
fn key_spec_algorithm(class: &str) -> Option<(&'static str, &'static str)> {
    match class {
        "RSAPublicKeySpec"
        | "RSAPrivateKeySpec"
        | "RSAPrivateCrtKeySpec"
        | "RSAMultiPrimePrivateCrtKeySpec" => Some(("RSA", "pke")),
        "ECPublicKeySpec" | "ECPrivateKeySpec" => Some(("EC", "pke")),
        "DSAPublicKeySpec" | "DSAPrivateKeySpec" => Some(("DSA", "signature")),
        "DHPublicKeySpec" | "DHPrivateKeySpec" | "DHParameterSpec" => Some(("DH", "key-agree")),
        _ => None,
    }
}

/// The facts of a `Value::Service` receiver that `JvmAnalysis::handle_service_call` needs.
#[derive(Clone, Copy)]
struct ServiceCall<'v> {
    origin: Option<usize>,
    class: &'v str,
    algorithm: &'v str,
    mode: Option<&'v str>,
    padding: Option<&'v str>,
    bits: Option<u32>,
    provider: Option<&'v str>,
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    fn jce_provider(&self, class_path: &str, class: &str) -> Option<String> {
        if let Some(purl) = provider_purl_for_path(&maven::Maven, class_path) {
            return Some(purl);
        }
        if !class_path.contains('.') {
            let is_javax_crypto = matches!(
                class,
                "Cipher"
                    | "Mac"
                    | "KeyGenerator"
                    | "SecretKeyFactory"
                    | "KeyAgreement"
                    | "NullCipher"
                    | "SecretKeySpec"
                    | "OAEPParameterSpec"
            );
            let is_java_security = matches!(
                class,
                "MessageDigest"
                    | "Signature"
                    | "KeyPairGenerator"
                    | "KeyFactory"
                    | "AlgorithmParameterGenerator"
                    | "AlgorithmParameters"
                    | "KeyStore"
                    | "SecureRandom"
                    | "CertificateFactory"
                    | "PSSParameterSpec"
                    | "ECGenParameterSpec"
                    | "RSAKeyGenParameterSpec"
            );
            let is_javax_ssl = matches!(
                class,
                "SSLContext" | "SSLEngine" | "SSLParameters" | "SSLSocket" | "SSLServerSocket"
            );
            if (is_javax_crypto && self.has_wildcard("javax.crypto"))
                || (is_java_security && self.has_wildcard("java.security"))
                || (is_javax_ssl && self.has_wildcard("javax.net.ssl"))
            {
                return Some(maven::JCE.to_string());
            }
        }
        None
    }

    pub(in crate::lang) fn is_in_package_or_imported(
        &self,
        class_path: &str,
        prefix: &str,
    ) -> bool {
        class_path.starts_with(&format!("{prefix}."))
            || (!class_path.contains('.')
                && (self.has_wildcard(prefix)
                    || self
                        .java
                        .project
                        .package_name()
                        .is_some_and(|p| p == prefix || p.starts_with(&format!("{prefix}.")))))
    }

    /// Whether the constructed class `class_path` can be the class of its name in `package`. A
    /// file with neither a package nor imports, such as a snippet, says nothing about where its
    /// classes come from, and is read as using the library's.
    fn may_construct(&self, class_path: &str, package: &str) -> bool {
        let unstated = !class_path.contains('.')
            && self.java.project.package_name().is_none()
            && self.java.imports.is_empty()
            && self.java.wildcards.is_empty();
        unstated || self.is_in_package_or_imported(class_path, package)
    }

    /// Drops the asset the syntactic pass reports for the constructor of `target` by its bare
    /// name, when `class_path` is another class of that name.
    fn drop_foreign_constructor(&mut self, target: Node, class_path: &str) {
        let written = self.text(target);
        let foreign = crate::lang::java::config::java_config()
            .constructors
            .iter()
            .filter(|group| group.classes.iter().any(|c| c == written))
            .any(|group| {
                !group
                    .packages
                    .iter()
                    .any(|p| self.may_construct(class_path, p))
            });
        if foreign {
            self.replace(target);
        }
    }

    fn emit_certificate(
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

    pub(in crate::lang) fn java_field_access(&mut self, n: Node, path: &str, name: &str) -> Value {
        let short_class = path.rsplit('.').next().unwrap_or(path);

        if let Some(value) = self.library_constant(n, path, short_class, name) {
            return value;
        }

        // Standard TLS protocol constants (e.g. SSLSocketFactory.TLS)
        if short_class == "SSLSocketFactory" && matches!(name, "TLS" | "SSL" | "SSLv2") {
            return Value::Literal(name.into());
        }

        // Gap 5: JOSE library constants (JJWT, jose4j, Nimbus JOSE+JWT)
        if let Some(val) = self.handle_jose_field_access(n, path, name) {
            return val;
        }

        // Cross-file algorithm-constant references (e.g. Algorithm.RS256, JavaAlgorithm.SHA256)
        self.record_constant_ref(n, path, name);

        Value::Path(format!("{path}.{name}"))
    }

    pub(in crate::lang) fn java_call(&mut self, n: Node) -> Value {
        match S::call_site(n, self.core.code) {
            Some(call) => self.java_call_site(&call),
            None => Value::Unknown,
        }
    }

    /// The handlers of the call `call`. Kotlin also calls this with a getter call made from a
    /// property read (`kp.public` as `kp.getPublic()`).
    pub(in crate::lang) fn java_call_site(&mut self, call: &CallSite<'_>) -> Value {
        let n = call.node;
        let (constructor, method, target) = (call.constructor, call.method, call.target());
        let args = call.args.as_slice();
        if constructor {
            self.record_object_creation(n, call.type_node, args);
        } else {
            self.record_value_call(n, target, method, args);
        }
        self.record_security_arguments(call);

        // Unqualified method call on `this` (e.g. setMode(OperationMode.GCM), setHashAlgorithmName(...))
        let Some(target) = target else {
            return self.handle_unqualified_java_call(call);
        };

        let receiver = self.value(target);
        if let Value::Instance(kind, store, provider) = &receiver
            && *kind == InstanceKind::Keystore
        {
            if method == "load"
                && let Some(path) = args.first().and_then(|a| self.stream_path(*a))
            {
                let snippet = format!("{}{path}", crate::pipeline::loaded_files::LOADS_PREFIX);
                self.keystore(n, store, "KeyStore.load", provider.clone(), Some(snippet));
            }
            return Value::Unknown;
        }
        if let Some(value) =
            self.handle_weak_random(n, target, constructor, &receiver, method, args)
        {
            return value;
        }
        if matches!(receiver, Value::Key(..)) && matches!(method, "getPrivate" | "getPublic") {
            return receiver;
        }
        if matches!(receiver, Value::Literal(_)) && matches!(method, "name" | "toString") {
            return receiver;
        }
        if matches!(receiver, Value::Text(_)) && method == "toString" && args.is_empty() {
            return receiver;
        }
        // `E.X.name()` and `E.X.toString()`: the entry's identifier, which the project pass
        // checks against the project's enums.
        if let Value::Path(path) = &receiver
            && !constructor
            && args.is_empty()
            && matches!(method, "name" | "toString")
            && is_entry_path(path)
        {
            return Value::Text(vec![TextPart::Entry {
                path: path.clone(),
                to_string: method == "toString",
            }]);
        }
        if !constructor && let Some(val) = self.handle_jose_receiver_call(call, target, &receiver) {
            return val;
        }
        if let Value::Argon2Builder {
            variant,
            memory,
            iterations,
            parallelism,
        } = receiver
        {
            return self.bc_argon2_builder(call, variant, (memory, iterations, parallelism));
        }
        if let Value::KeystoreSpec(spec) = receiver {
            return self.keystore_spec_call(call, target, *spec);
        }
        if let Value::PinnerBuilder { anchor, hashes } = receiver {
            return self.pinner_builder_call(call, target, anchor, hashes);
        }
        if let Value::Service {
            origin,
            class: svc_class,
            algorithm,
            mode,
            padding,
            bits,
            provider,
        } = &receiver
        {
            return self.handle_service_call(
                call,
                target,
                ServiceCall {
                    origin: *origin,
                    class: svc_class,
                    algorithm,
                    mode: mode.as_deref(),
                    padding: padding.as_deref(),
                    bits: *bits,
                    provider: provider.as_deref(),
                },
            );
        }
        if let Value::Operation {
            origin,
            class: factory,
            initialized,
        } = &receiver
        {
            #[expect(
                clippy::match_same_arms,
                reason = "arms are grouped by library; merging them would scatter each library across the match"
            )]
            let function = match (factory.as_str(), method) {
                ("Signature", "sign" | "initSign") => Some("sign"),
                ("Signature", "verify" | "initVerify") => Some("verify"),
                ("Mac", "doFinal" | "init") => Some("tag"),
                ("MessageDigest", "digest") => Some("digest"),
                ("KeyAgreement", "doPhase" | "generateSecret") => Some("keygen"),
                ("KeyEncapsulation", "generate_keypair") => Some("keygen"),
                ("KeyEncapsulation", "encap_secret") => Some("encapsulate"),
                ("KeyEncapsulation", "decap_secret") => Some("decapsulate"),
                ("LibOqsSignature", "generate_keypair") => Some("keygen"),
                ("LibOqsSignature", "sign") => Some("sign"),
                ("LibOqsSignature", "verify") => Some("verify"),
                ("Cipher", "init") => match args.first().map(|n| self.value(*n)) {
                    Some(Value::Path(p))
                        if p == "Cipher.ENCRYPT_MODE"
                            || p == "javax.crypto.Cipher.ENCRYPT_MODE" =>
                    {
                        Some("encrypt")
                    }
                    Some(Value::Path(p))
                        if p == "Cipher.DECRYPT_MODE"
                            || p == "javax.crypto.Cipher.DECRYPT_MODE" =>
                    {
                        Some("decrypt")
                    }
                    Some(Value::Path(p))
                        if p == "Cipher.WRAP_MODE" || p == "javax.crypto.Cipher.WRAP_MODE" =>
                    {
                        Some("encapsulate")
                    }
                    Some(Value::Path(p))
                        if p == "Cipher.UNWRAP_MODE" || p == "javax.crypto.Cipher.UNWRAP_MODE" =>
                    {
                        Some("decapsulate")
                    }
                    Some(Value::Integer(1)) => Some("encrypt"),
                    Some(Value::Integer(2)) => Some("decrypt"),
                    Some(Value::Integer(3)) => Some("encapsulate"),
                    Some(Value::Integer(4)) => Some("decapsulate"),
                    _ => None,
                },
                _ => None,
            };
            if let Some(op) = function {
                let bits = args.iter().find_map(|arg| match self.value(*arg) {
                    Value::Key(_, bits) => bits,
                    _ => None,
                });
                let display_class = if factory == "LibOqsSignature" {
                    "Signature"
                } else {
                    factory.as_str()
                };
                if method.starts_with("init") {
                    self.core.record_operation_key(*origin, bits);
                }
                self.operation(
                    call.name.unwrap_or(target),
                    if method.starts_with("init") {
                        *origin
                    } else {
                        initialized.unwrap_or(*origin)
                    },
                    &format!("{display_class}.{method}"),
                    op,
                    bits,
                );
                if factory == "Signature" && method.starts_with("init") && self.rebinds(target) {
                    let initialized = Value::Operation {
                        origin: *origin,
                        class: factory.clone(),
                        initialized: Some(self.core.findings.len() - 1),
                    };
                    self.rebind(target, initialized);
                }
            }
            return Value::Unknown;
        }
        if let Value::Factory {
            origin,
            class: factory,
            algorithm,
            provider,
            bits,
            confidence,
        } = &receiver
        {
            if matches!(factory.as_str(), "KeyGenerator" | "KeyPairGenerator")
                && matches!(method, "init" | "initialize")
            {
                let first_val = args.first().map(|a| self.value(*a));
                let spec = match &first_val {
                    Some(Value::KeystoreSpec(spec)) => Some(spec.as_ref().clone()),
                    _ => None,
                };
                let size = match &first_val {
                    Some(Value::Integer(i)) => Some(*i),
                    _ => spec.as_ref().and_then(|s| s.size),
                };
                let curve = match &first_val {
                    Some(Value::Curve(c)) => Some(c.clone()),
                    _ => spec.as_ref().and_then(|s| s.curve.clone()),
                };
                let updated_confidence = if (size.is_some() || curve.is_some())
                    && args.first().is_some_and(|a| S::is_name(*a))
                {
                    Confidence::Resolved.min(*confidence)
                } else {
                    *confidence
                };
                if let Some(s) = size {
                    self.core.findings[*origin].apply_key_size(s);
                    self.operation(
                        call.name.unwrap_or(target),
                        *origin,
                        &format!("{factory}.{method}"),
                        "keygen",
                        Some(s),
                    );
                } else if let Some(ref c) = curve {
                    if let Some(algo_props) = self.core.findings[*origin]
                        .properties
                        .as_mut()
                        .and_then(|p| p.algorithm_properties.as_mut())
                    {
                        algo_props.elliptic_curve = Some(c.clone());
                        algo_props.classical_security_level = curve_classical_level(c);
                        algo_props.nist_quantum_security_level = Some(0);
                    }
                    self.operation(
                        call.name.unwrap_or(target),
                        *origin,
                        &format!("{factory}.{method}"),
                        "keygen",
                        None,
                    );
                }
                if self.rebinds(target) {
                    // `bits` carries the size. The catalog knows `DSA`, not `DSA-2048`.
                    let sized = &self.core.findings[*origin].name;
                    let named = match size {
                        Some(s) if *sized == format!("{algorithm}-{s}") => algorithm.clone(),
                        _ => sized.clone(),
                    };
                    let updated = Value::Factory {
                        origin: *origin,
                        class: factory.clone(),
                        algorithm: named,
                        provider: provider.clone(),
                        bits: size.or(*bits),
                        confidence: updated_confidence,
                    };
                    self.rebind(target, updated);
                }
                if let Some(spec) = spec {
                    self.refresh_keystore_spec(&spec, Some(*origin));
                }
                return Value::Unknown;
            }
            let kind = match (factory.as_str(), method) {
                ("KeyGenerator", "generateKey") | ("SecretKeyFactory", "generateSecret") => {
                    "secret-key"
                }
                ("KeyFactory", "generatePrivate") => "private-key",
                ("KeyFactory", "generatePublic") => "public-key",
                ("KeyPairGenerator", "generateKeyPair" | "genKeyPair") => "key",
                _ => "",
            };
            if !kind.is_empty() {
                let first = self.core.findings.len();
                // The factory call settled the primitive and the curve: `PBKDF2-SHA-256` is a
                // name of the output, which the JCA parser does not read.
                let created = self.core.findings[*origin]
                    .properties
                    .as_ref()
                    .and_then(|p| p.algorithm_properties.as_ref());
                let curve = created.and_then(|a| a.elliptic_curve.clone());
                let primitive = created
                    .and_then(|a| a.primitive.clone())
                    .unwrap_or_else(|| "unknown".into());
                let result = self.key(
                    target,
                    KeySpec {
                        symbol: &format!("{factory}.{method}"),
                        kind,
                        function: matches!(factory.as_str(), "KeyGenerator" | "KeyPairGenerator")
                            .then_some("keygen"),
                        size: *bits,
                        algorithm,
                        primitive: &primitive,
                        curve,
                        provider: provider.clone(),
                    },
                );
                for finding in &mut self.core.findings[first..] {
                    finding.location.confidence = *confidence;
                }
                return result;
            }
        }
        let parameter = args.iter().find_map(|arg| {
            if let Value::ParameterSet(p) = self.value(*arg) {
                Some(p)
            } else {
                None
            }
        });
        if let Value::Algorithm(base) = &receiver
            && let Some(value) = self.bc_algorithm_call(call, target, base, parameter.as_deref())
        {
            return value;
        }
        let okio_receiver = super::okhttp::okio_hash(method).map(|_| receiver.clone());
        let class_path = match receiver {
            Value::Path(p) => p,
            _ => self.text(target).into(),
        };
        let class_path = if let Some((outer, nested)) = class_path.split_once('.') {
            match self.core.bindings.get(outer) {
                Some(Value::Path(path))
                    if path.starts_with("org.bouncycastle.")
                        || path.starts_with("org.springframework.security.crypto.")
                        || path.starts_with("org.apache.shiro.crypto.")
                        || path.starts_with("io.jsonwebtoken.")
                        || path.starts_with("org.jose4j.")
                        || path.starts_with("com.nimbusds.jose.")
                        || path.starts_with("com.nimbusds.jwt.")
                        || path.starts_with("com.auth0.jwt.")
                        || path.starts_with("android.security.keystore.")
                        || path.starts_with("androidx.security.crypto.")
                        || path.starts_with("okhttp3.")
                        || path.starts_with("com.google.crypto.tink.")
                        || path.starts_with("app.keemobile.kotpass.") =>
                {
                    format!("{path}.{nested}")
                }
                _ => class_path,
            }
        } else {
            class_path
        };
        let class = class_path.rsplit('.').next().unwrap_or(&class_path);
        if constructor {
            self.record_security_spec_params(class, args);
            self.drop_foreign_constructor(target, &class_path);
        }

        // Literal list builders for enhanced-for loops (Arrays.asList / List.of)
        if !constructor && matches!((class, method), ("Arrays", "asList") | ("List", "of")) {
            let mut lits = Vec::new();
            if !args.is_empty()
                && args.iter().all(|a| {
                    if let Value::Literal(s) = self.value(*a) {
                        lits.push(s);
                        true
                    } else {
                        false
                    }
                })
            {
                return Value::LiteralSet(lits);
            }
        }

        // Android keystore specifications and AndroidX Security
        if let Some(val) = self.handle_android_call(call, target, &class_path, class) {
            return val;
        }

        // OkHttp certificate pins and connection specs; Okio hashes
        if let Some(val) = self.handle_okhttp_call(call, target, &class_path) {
            return val;
        }
        if let Some(receiver) = okio_receiver
            && let Some(val) = self.handle_okio_call(call, &receiver, &class_path, class)
        {
            return val;
        }

        // Gap 5: Java JOSE libraries (JJWT, jose4j, Nimbus JOSE+JWT, Auth0 java-jwt)
        if let Some(val) = self.handle_jose_call(call, target, &class_path) {
            return val;
        }

        // Google Tink key templates and keysets
        if let Some(val) = self.handle_tink_call(call, target, &class_path, class) {
            return val;
        }

        // Gap 4: liboqs-java (KeyEncapsulation, Signature, KEMs, Sigs, Rand)
        if let Some(val) = self.handle_liboqs_call(call, target, &class_path, class) {
            return val;
        }

        // Gap 3a: Apache Shiro crypto services
        if let Some(val) = self.handle_shiro_call(call, target, &class_path, class) {
            return val;
        }

        // Gap 3b: Spring Security Crypto, Password4j & jBCrypt
        if let Some(val) = self.handle_spring_call(call, target, &class_path, class) {
            return val;
        }

        // JCA standard specs & helpers (CertificateFactory, SecureRandom.getInstanceStrong,
        // OAEPParameterSpec, PSSParameterSpec, ECGenParameterSpec, RSAKeyGenParameterSpec,
        // AlgorithmParameters, DigestUtils)
        if let Some(val) = self.handle_jca_spec_and_helpers(call, target, &class_path, class) {
            return val;
        }

        // JCA factory methods (Cipher/Signature/Mac/MessageDigest/KeyPairGenerator/SSLContext/...)
        let cfg = crate::lang::java::config::java_config();
        let is_factory = |group: &crate::lang::java::config::JavaFactoryGroup| {
            group.method == method && group.classes.iter().any(|c| c == class)
        };
        let protocol = cfg.protocol_factories.iter().any(is_factory);
        if protocol || cfg.factory_methods.iter().any(is_factory) {
            if class_path.contains('.')
                && !class_path.starts_with("java.security.")
                && !class_path.starts_with("javax.crypto.")
                && !class_path.starts_with("javax.net.ssl.")
            {
                return Value::Unknown;
            }
            let Some(arg) = args.first() else {
                return Value::Unknown;
            };
            let provider = self.jce_provider(&class_path, class);
            let arg_val = self.value(*arg);
            if class == "SecureRandom" {
                return self.handle_secure_random_factory(*arg, &arg_val, method, provider);
            }
            let set_confidence =
                if self.core.node_confidence.get(&arg.id()) == Some(&Confidence::Proximity) {
                    Confidence::Proximity
                } else {
                    Confidence::Resolved
                };
            match arg_val {
                Value::Literal(literal) => {
                    return self.emit_jca_factory(
                        *arg,
                        &literal,
                        JcaFactory {
                            class,
                            method,
                            protocol,
                            provider,
                            resolved: !S::is_string_literal(*arg),
                        },
                    );
                }
                Value::LiteralSet(literals) => {
                    for literal in literals {
                        let before = self.core.findings.len();
                        self.emit_jca_factory(
                            *arg,
                            &literal,
                            JcaFactory {
                                class,
                                method,
                                protocol,
                                provider: provider.clone(),
                                resolved: true,
                            },
                        );
                        if let Some(finding) = self.core.findings.get_mut(before) {
                            finding.location.confidence = set_confidence;
                        }
                    }
                    return Value::Unknown;
                }
                Value::Path(ref p) if p.contains('.') => {
                    self.record_pending_factory(
                        *arg,
                        p,
                        PendingFactory {
                            class,
                            method,
                            is_protocol: protocol,
                            is_cert: false,
                            provider: provider.clone(),
                        },
                    );
                    return self.unresolved_jca_factory(*arg, class, method, provider);
                }
                // A keystore has no unresolved asset to track: its enum-name type is a sink
                // of its own.
                Value::Text(_) if class == "KeyStore" => {
                    self.record_text_sink(*arg, class, method, provider);
                    return Value::Unknown;
                }
                _ => return self.unresolved_jca_factory(*arg, class, method, provider),
            }
        }
        if matches!(
            method,
            "setProtocols" | "setEnabledProtocols" | "setEnabledCipherSuites"
        ) && matches!(
            class,
            "SSLParameters" | "SSLSocket" | "SSLServerSocket" | "SSLEngine"
        ) && let Some(items) = args
            .first()
            .and_then(|a| S::array_items(*a, self.core.code))
        {
            let literals: Vec<(Node, String)> = items
                .into_iter()
                .filter_map(|elem| match self.value(elem) {
                    Value::Literal(s) => Some((elem, s)),
                    _ => None,
                })
                .collect();
            if method == "setEnabledCipherSuites" {
                // One TLS protocol per call with all its suites, recorded at each suite
                // literal so every line keeps its occurrence.
                let suites: Vec<(Node, String)> = literals
                    .into_iter()
                    .filter(|(_, s)| s.starts_with("TLS_") || s.starts_with("SSL_"))
                    .collect();
                let names: Vec<String> = suites.iter().map(|(_, s)| s.clone()).collect();
                for (elem, _) in &suites {
                    let props = crate::config_files::protocol_properties("TLS", &names);
                    self.emit(
                        *elem,
                        Emission {
                            symbol: method,
                            name: "TLS".into(),
                            props,
                            parent: None,
                            provider: None,
                        },
                    );
                }
            } else {
                for (elem, s) in literals {
                    self.protocol(elem, &s, method, None);
                }
            }
        }
        if constructor
            && class == "SecretKeySpec"
            && (!class_path.contains('.') || class_path == "javax.crypto.spec.SecretKeySpec")
            && let Some(Value::Literal(algorithm)) = args.last().map(|n| self.value(*n))
            && let Some((name, p)) = parse_jca_string(&algorithm)
            && let Some(primitive) = p.algorithm_properties.and_then(|p| p.primitive)
        {
            let provider = self.jce_provider(&class_path, class);
            let bytes = match args {
                [key, _] => match self.value(*key) {
                    Value::Bytes(len) => Some(len),
                    _ => None,
                },
                [_, _, len, _] => match self.value(*len) {
                    Value::Integer(len) => Some(len),
                    _ => None,
                },
                _ => None,
            };
            return self.key(
                target,
                KeySpec {
                    symbol: class,
                    kind: "secret-key",
                    function: None,
                    size: bytes.and_then(|len| len.checked_mul(8)),
                    algorithm: &name,
                    primitive: &primitive,
                    curve: None,
                    provider,
                },
            );
        }
        if constructor && class == "SecureRandom" {
            if self.may_construct(&class_path, "java.security") {
                let provider = self.jce_provider(&class_path, class);
                self.algorithm(
                    target,
                    AlgorithmSpec::new(class, "SecureRandom", "drbg").provider(provider),
                );
            }
            return Value::Unknown;
        }
        if constructor
            && matches!(
                class,
                "SSLParameters" | "SSLSocket" | "SSLServerSocket" | "SSLEngine"
            )
        {
            return Value::Path(class_path);
        }

        // Bouncy Castle static helpers before constructor-only BC block
        if !constructor
            && self.is_in_package_or_imported(&class_path, "org.bouncycastle")
            && let Some(value) = self.bc_static_call(target, class, method)
        {
            return value;
        }

        if !constructor && method != "newInstance" {
            self.record_call(target, &class_path, method, args);
            return Value::Unknown;
        }
        self.handle_bc_constructor(target, &class_path, args, parameter)
    }

    fn handle_unqualified_java_call(&mut self, call: &CallSite<'_>) -> Value {
        let (n, method, args) = (call.node, call.method, call.args.as_slice());
        if let Some((owner, name)) = self.top_level_callee(method) {
            self.record_wrapper_call(n, (owner, name, args.len()), method.into(), args);
        }
        if matches!(method, "setHashAlgorithmName" | "setDefaultAlgorithmName")
            && let Some(arg) = args.first()
        {
            match self.value(*arg) {
                Value::Literal(raw) => {
                    if let Some((canonical, props)) = parse_jca_string(&raw) {
                        let is_unknown = props
                            .algorithm_properties
                            .as_ref()
                            .and_then(|a| a.primitive.as_deref())
                            == Some("unknown");
                        if !is_unknown {
                            let finding = self.emit(
                                *arg,
                                Emission {
                                    symbol: method,
                                    name: canonical.clone(),
                                    props,
                                    parent: None,
                                    provider: None,
                                },
                            );
                            if !S::is_string_literal(*arg) {
                                finding.location.confidence = Confidence::Resolved;
                            }
                            return Value::Algorithm(canonical);
                        }
                    }
                }
                Value::Path(ref p) if p.contains('.') => {
                    self.record_pending_factory(
                        *arg,
                        p,
                        PendingFactory {
                            class: "HashService",
                            method,
                            is_protocol: false,
                            is_cert: false,
                            provider: None,
                        },
                    );
                }
                _ => {}
            }
        }
        let _ = n;
        Value::Unknown
    }

    fn handle_service_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        service: ServiceCall<'_>,
    ) -> Value {
        let (method, args) = (call.method, call.args.as_slice());
        let ServiceCall {
            origin,
            class: svc_class,
            algorithm,
            mode,
            padding,
            bits,
            provider,
        } = service;
        let prov = provider.map(str::to_string);
        match (svc_class, method) {
            (
                "AesCipherService" | "BlowfishCipherService" | "DefaultBlockCipherService",
                "setMode" | "setStreamingMode" | "setModeName",
            ) => {
                let raw_mode = args.first().and_then(|a| match self.value(*a) {
                    Value::Literal(s) => Some(s),
                    Value::Path(p) => p.rsplit('.').next().map(str::to_string),
                    _ => None,
                });
                if let (Some(origin), Some(m)) = (origin, raw_mode) {
                    let (mode_upper, prim, cdx_mode) = shiro_mode_and_primitive(&m);
                    if !mode_upper.is_empty() {
                        let new_name = match (algorithm, bits) {
                            ("AES", Some(b)) => format!("AES-{b}-{mode_upper}"),
                            ("AES", None) => format!("AES-{mode_upper}"),
                            _ => algorithm.to_string(),
                        };
                        self.core.findings[origin].name.clone_from(&new_name);
                        if let Some(a) = self.core.findings[origin]
                            .properties
                            .as_mut()
                            .and_then(|p| p.algorithm_properties.as_mut())
                        {
                            a.mode = Some(cdx_mode.into());
                            a.primitive = Some(prim.into());
                        }
                        if let Some(b) = bits {
                            self.core.findings[origin].apply_key_size(b);
                        }
                        if self.rebinds(target) {
                            self.rebind(
                                target,
                                Value::Service {
                                    origin: Some(origin),
                                    class: svc_class.into(),
                                    algorithm: algorithm.into(),
                                    mode: Some(mode_upper.into()),
                                    padding: padding.map(str::to_string),
                                    bits,
                                    provider: prov,
                                },
                            );
                        }
                        self.operation(
                            call.name.unwrap_or(target),
                            origin,
                            &format!("{svc_class}.{method}"),
                            "encrypt",
                            bits,
                        );
                    }
                }
                Value::Unknown
            }
            (
                "AesCipherService" | "BlowfishCipherService" | "DefaultBlockCipherService",
                "setPaddingScheme" | "setPaddingSchemeName",
            ) => {
                let raw_pad = args.first().and_then(|a| match self.value(*a) {
                    Value::Literal(s) => Some(s),
                    Value::Path(p) => p.rsplit('.').next().map(str::to_string),
                    _ => None,
                });
                if let (Some(origin), Some(p)) = (origin, raw_pad) {
                    let pad = shiro_padding(&p);
                    if let Some(a) = self.core.findings[origin]
                        .properties
                        .as_mut()
                        .and_then(|pr| pr.algorithm_properties.as_mut())
                    {
                        a.padding = Some(pad.into());
                    }
                    if self.rebinds(target) {
                        self.rebind(
                            target,
                            Value::Service {
                                origin: Some(origin),
                                class: svc_class.into(),
                                algorithm: algorithm.into(),
                                mode: mode.map(str::to_string),
                                padding: Some(pad.into()),
                                bits,
                                provider: prov,
                            },
                        );
                    }
                }
                Value::Unknown
            }
            (
                "AesCipherService" | "BlowfishCipherService" | "DefaultBlockCipherService",
                "setKeySize",
            ) => {
                if let (Some(origin), Some(Value::Integer(size))) =
                    (origin, args.first().map(|a| self.value(*a)))
                {
                    if algorithm == "AES" {
                        self.core.findings[origin].name = match mode {
                            Some(m) if !m.is_empty() => format!("AES-{m}"),
                            _ => "AES".into(),
                        };
                    }
                    self.core.findings[origin].apply_key_size(size);
                    if self.rebinds(target) {
                        self.rebind(
                            target,
                            Value::Service {
                                origin: Some(origin),
                                class: svc_class.into(),
                                algorithm: algorithm.into(),
                                mode: mode.map(str::to_string),
                                padding: padding.map(str::to_string),
                                bits: Some(size),
                                provider: prov,
                            },
                        );
                    }
                }
                Value::Unknown
            }
            (
                "AesCipherService" | "BlowfishCipherService" | "DefaultBlockCipherService",
                "generateNewKey",
            ) => {
                let size = args
                    .first()
                    .and_then(|a| match self.value(*a) {
                        Value::Integer(s) => Some(s),
                        _ => None,
                    })
                    .or(bits);
                self.key(
                    call.name.unwrap_or(target),
                    KeySpec {
                        symbol: &format!("{svc_class}.generateNewKey"),
                        kind: "secret-key",
                        function: Some("keygen"),
                        size,
                        algorithm,
                        primitive: "block-cipher",
                        curve: None,
                        provider: prov,
                    },
                )
            }
            (
                "AesCipherService" | "BlowfishCipherService" | "DefaultBlockCipherService",
                "encrypt" | "decrypt",
            ) => {
                if let Some(origin) = origin {
                    self.operation(
                        call.name.unwrap_or(target),
                        origin,
                        &format!("{svc_class}.{method}"),
                        method,
                        bits,
                    );
                }
                Value::Unknown
            }
            ("DefaultHashService", "setDefaultAlgorithmName" | "setHashAlgorithmName") => {
                if let Some(arg) = args.first()
                    && let Value::Literal(raw) = self.value(*arg)
                    && let Some((canonical, props)) = parse_jca_string(&raw)
                {
                    let is_unknown = props
                        .algorithm_properties
                        .as_ref()
                        .and_then(|a| a.primitive.as_deref())
                        == Some("unknown");
                    if !is_unknown {
                        self.emit(
                            *arg,
                            Emission {
                                symbol: &format!("DefaultHashService.{method}"),
                                name: canonical.clone(),
                                props,
                                parent: None,
                                provider: prov.clone(),
                            },
                        );
                        let new_origin = self.core.findings.len() - 1;
                        if !S::is_string_literal(*arg) {
                            self.core.findings[new_origin].location.confidence =
                                Confidence::Resolved;
                        }
                        if self.rebinds(target) {
                            self.rebind(
                                target,
                                Value::Service {
                                    origin: Some(new_origin),
                                    class: svc_class.into(),
                                    algorithm: canonical,
                                    mode: None,
                                    padding: None,
                                    bits: None,
                                    provider: prov,
                                },
                            );
                        }
                    }
                }
                Value::Unknown
            }
            ("DefaultHashService", "computeHash") => {
                if let Some(req_alg) = args.first().and_then(|a| match self.value(*a) {
                    Value::Algorithm(alg) => Some(alg),
                    _ => None,
                }) && let Some((canonical, props)) = parse_jca_string(&req_alg)
                {
                    let op = if props
                        .algorithm_properties
                        .as_ref()
                        .and_then(|a| a.primitive.as_deref())
                        == Some("kdf")
                    {
                        "keyderive"
                    } else {
                        "digest"
                    };
                    self.emit(
                        call.name.unwrap_or(target),
                        Emission {
                            symbol: "DefaultHashService.computeHash",
                            name: canonical,
                            props,
                            parent: None,
                            provider: prov,
                        },
                    )
                    .observe(op);
                    return Value::Unknown;
                }
                if let Some(origin) = origin {
                    let op = if matches!(
                        self.core.findings[origin]
                            .properties
                            .as_ref()
                            .and_then(|p| p.algorithm_properties.as_ref())
                            .and_then(|a| a.primitive.as_deref()),
                        Some("kdf")
                    ) {
                        "keyderive"
                    } else {
                        "digest"
                    };
                    self.operation(
                        call.name.unwrap_or(target),
                        origin,
                        "DefaultHashService.computeHash",
                        op,
                        None,
                    );
                } else if let Some((canonical, props)) = parse_jca_string(algorithm) {
                    let op = if props
                        .algorithm_properties
                        .as_ref()
                        .and_then(|a| a.primitive.as_deref())
                        == Some("kdf")
                    {
                        "keyderive"
                    } else {
                        "digest"
                    };
                    let f = self.emit(
                        call.name.unwrap_or(target),
                        Emission {
                            symbol: "DefaultHashService.computeHash",
                            name: canonical,
                            props,
                            parent: None,
                            provider: prov,
                        },
                    );
                    f.observe(op);
                    f.location.confidence = Confidence::ConfigurationDefault;
                }
                Value::Unknown
            }
            ("HashRequestBuilder", "setAlgorithmName") => {
                if let Some(arg) = args.first()
                    && let Value::Literal(alg) = self.value(*arg)
                {
                    return Value::Service {
                        origin: None,
                        class: "HashRequestBuilder".into(),
                        algorithm: alg,
                        mode: None,
                        padding: None,
                        bits: None,
                        provider: prov,
                    };
                }
                Value::Service {
                    origin: None,
                    class: "HashRequestBuilder".into(),
                    algorithm: algorithm.into(),
                    mode: None,
                    padding: None,
                    bits: None,
                    provider: prov,
                }
            }
            ("HashRequestBuilder", "build") => {
                if algorithm.is_empty() {
                    Value::Unknown
                } else {
                    Value::Algorithm(algorithm.into())
                }
            }
            ("HashRequestBuilder", _) => Value::Service {
                origin: None,
                class: "HashRequestBuilder".into(),
                algorithm: algorithm.into(),
                mode: None,
                padding: None,
                bits: None,
                provider: prov,
            },
            _ => Value::Unknown,
        }
    }

    fn handle_jca_spec_and_helpers(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
        class: &str,
    ) -> Option<Value> {
        let (constructor, method, args) = (call.constructor, call.method, call.args.as_slice());
        if !constructor {
            if class == "SecureRandom" && method == "getInstanceStrong" {
                let provider = self.jce_provider(class_path, class);
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new("SecureRandom.getInstanceStrong", "SecureRandom", "drbg")
                        .provider(provider),
                );
                finding.observe("generate");
                return Some(val);
            }
            if class == "CertificateFactory" && method == "getInstance" {
                let arg = args.first()?;
                let provider = self.jce_provider(class_path, class);
                match self.value(*arg) {
                    Value::Literal(raw) => {
                        let finding = self.emit_certificate(
                            *arg,
                            &raw,
                            "CertificateFactory.getInstance",
                            provider,
                        );
                        if !S::is_string_literal(*arg) {
                            finding.location.confidence = Confidence::Resolved;
                        }
                    }
                    Value::Path(ref p) if p.contains('.') => {
                        self.record_pending_factory(
                            *arg,
                            p,
                            PendingFactory {
                                class: "CertificateFactory",
                                method: "getInstance",
                                is_protocol: false,
                                is_cert: true,
                                provider,
                            },
                        );
                    }
                    _ => {}
                }
                return Some(Value::Unknown);
            }
            if class == "AlgorithmParameters" && method == "getInstance" {
                let arg = args.first()?;
                let arg_val = self.value(*arg);
                if !matches!(arg_val, Value::Literal(_) | Value::LiteralSet(_))
                    && (class_path == class || class_path.starts_with("java.security."))
                {
                    let provider = self.jce_provider(class_path, class);
                    return Some(self.unresolved_jca_factory(*arg, class, method, provider));
                }
                if let Value::Literal(raw) = arg_val
                    && raw.eq_ignore_ascii_case("OAEP")
                {
                    let provider = self.jce_provider(class_path, class);
                    return Some(
                        self.algorithm(
                            *arg,
                            AlgorithmSpec::new(
                                "AlgorithmParameters.getInstance",
                                "RSA-OAEP",
                                "pke",
                            )
                            .provider(provider),
                        ),
                    );
                }
                return Some(Value::Unknown);
            }
            if class == "DigestUtils" {
                let algo = match method {
                    "md2" | "md2Hex" | "getMd2Digest" => Some("MD2"),
                    "md5" | "md5Hex" | "getMd5Digest" => Some("MD5"),
                    "sha1" | "sha1Hex" | "sha" | "shaHex" | "getSha1Digest" => Some("SHA-1"),
                    "sha256" | "sha256Hex" | "getSha256Digest" => Some("SHA-256"),
                    "sha384" | "sha384Hex" | "getSha384Digest" => Some("SHA-384"),
                    "sha512" | "sha512Hex" | "getSha512Digest" => Some("SHA-512"),
                    "sha3_224" | "sha3_224Hex" => Some("SHA3-224"),
                    "sha3_256" | "sha3_256Hex" => Some("SHA3-256"),
                    "sha3_384" | "sha3_384Hex" => Some("SHA3-384"),
                    "sha3_512" | "sha3_512Hex" => Some("SHA3-512"),
                    _ => None,
                };
                if let Some(a) = algo {
                    let (val, finding) = self.algorithm_asset(
                        target,
                        AlgorithmSpec::new(&format!("DigestUtils.{method}"), a, "hash"),
                    );
                    finding.observe("digest");
                    return Some(val);
                }
            }
            return None;
        }

        // Constructor specs
        match class {
            "RSAKeyGenParameterSpec" => {
                if let Some(Value::Integer(bits)) = args.first().map(|a| self.value(*a)) {
                    return Some(Value::Integer(bits));
                }
                Some(Value::Unknown)
            }
            "ECGenParameterSpec" => {
                let arg = args.first()?;
                match self.value(*arg) {
                    Value::Literal(raw) => {
                        let curve = normalize_jca_curve(&raw)?;
                        Some(Value::Curve(curve.into()))
                    }
                    Value::LiteralSet(items) => {
                        let provider = self.jce_provider(class_path, class);
                        for raw in items {
                            if let Some(curve) = normalize_jca_curve(&raw) {
                                self.algorithm_finding(
                                    target,
                                    AlgorithmSpec::new("ECGenParameterSpec", "EC", "pke")
                                        .curve(Some(curve.into()))
                                        .provider(provider.clone()),
                                )
                                .location
                                .confidence = Confidence::Resolved;
                            }
                        }
                        Some(Value::Unknown)
                    }
                    _ => Some(Value::Unknown),
                }
            }
            "OAEPParameterSpec" => {
                let provider = self.jce_provider(class_path, class);
                let name = args
                    .first()
                    .and_then(|a| match self.value(*a) {
                        Value::Literal(s) => lookup_algorithm(&s.to_ascii_uppercase())
                            .map(|(d, _)| format!("RSA-OAEP-{d}")),
                        _ => None,
                    })
                    .unwrap_or_else(|| "RSA-OAEP".into());
                let mut props = lookup_algorithm("RSA-OAEP")?.1.into_properties();
                if let Some(a) = props.algorithm_properties.as_mut() {
                    a.padding = Some("oaep".into());
                }
                self.emit(
                    target,
                    Emission {
                        symbol: "OAEPParameterSpec",
                        name: name.clone(),
                        props,
                        parent: None,
                        provider,
                    },
                );
                Some(Value::Algorithm(name))
            }
            "PSSParameterSpec" => {
                let provider = self.jce_provider(class_path, class);
                let name = args
                    .first()
                    .and_then(|a| match self.value(*a) {
                        Value::Literal(s) => lookup_algorithm(&s.to_ascii_uppercase())
                            .map(|(d, _)| format!("RSA-PSS-{d}")),
                        _ => None,
                    })
                    .unwrap_or_else(|| "RSA-PSS".into());
                let props = lookup_algorithm("RSA-PSS")?.1.into_properties();
                self.emit(
                    target,
                    Emission {
                        symbol: "PSSParameterSpec",
                        name: name.clone(),
                        props,
                        parent: None,
                        provider,
                    },
                );
                Some(Value::Algorithm(name))
            }
            _ => {
                let (algorithm, primitive) = key_spec_algorithm(class)?;
                let package = KEY_SPEC_PACKAGES
                    .iter()
                    .find(|package| self.may_construct(class_path, package))?;
                let provider = provider_purl_for_path(&maven::Maven, package);
                self.algorithm(
                    target,
                    AlgorithmSpec::new(class, algorithm, primitive).provider(provider),
                );
                Some(Value::Unknown)
            }
        }
    }

    /// `unresolved-<role>` for a JCA factory whose algorithm argument is not resolvable.
    fn unresolved_jca_factory(
        &mut self,
        arg: Node,
        class: &str,
        method: &str,
        provider: Option<String>,
    ) -> Value {
        let Some((role, primitive, function)) = jca_unresolved_role(class) else {
            return Value::Unknown;
        };
        self.unresolved(
            arg,
            arg,
            UnresolvedSpec {
                symbol: &format!("{class}.{method}"),
                role,
                primitive,
                function,
                provider: provider.clone(),
            },
        );
        self.record_value_sink(arg, class, method, provider);
        if matches!(
            class,
            "Cipher" | "Signature" | "Mac" | "KeyAgreement" | "MessageDigest"
        ) {
            return self.operation_receiver(class);
        }
        Value::Unknown
    }

    fn handle_secure_random_factory(
        &mut self,
        arg: Node,
        arg_val: &Value,
        method: &str,
        provider: Option<String>,
    ) -> Value {
        match arg_val {
            Value::Literal(raw) => {
                self.emit_secure_random(arg, raw, method, provider);
            }
            Value::LiteralSet(items) => {
                for raw in items {
                    self.emit_secure_random(arg, raw, method, provider.clone())
                        .location
                        .confidence = Confidence::Proximity;
                }
            }
            _ if method == "getInstance" => {
                return self.unresolved_jca_factory(arg, "SecureRandom", method, provider);
            }
            _ => {}
        }
        Value::Unknown
    }

    /// Emit the `SecureRandom` drbg for the literal factory argument `raw`.
    fn emit_secure_random(
        &mut self,
        arg: Node,
        raw: &str,
        method: &str,
        provider: Option<String>,
    ) -> &mut Finding {
        let name = if raw.eq_ignore_ascii_case("SHA1PRNG") {
            "SHA1PRNG"
        } else {
            "SecureRandom"
        };
        self.replace(arg);
        let finding = self.algorithm_finding(
            arg,
            AlgorithmSpec::new(&format!("SecureRandom.{method}"), name, "drbg").provider(provider),
        );
        finding.observe("generate");
        if !S::is_string_literal(arg) {
            finding.location.confidence = Confidence::Resolved;
        }
        finding
    }

    fn emit_jca_factory(&mut self, arg: Node, literal: &str, factory: JcaFactory<'_>) -> Value {
        let JcaFactory {
            class,
            method,
            protocol,
            provider,
            resolved,
        } = factory;
        if class == "KeyStore" {
            self.replace(arg);
            let name = self.keystore(
                arg,
                literal,
                &format!("{class}.{method}"),
                provider.clone(),
                None,
            );
            if resolved && let Some(finding) = self.core.findings.last_mut() {
                finding.location.confidence = Confidence::Resolved;
            }
            return Value::Instance(InstanceKind::Keystore, name, provider);
        }
        if protocol {
            self.replace(arg);
            self.protocol(arg, literal, &format!("{class}.{method}"), provider);
            if resolved && let Some(finding) = self.core.findings.last_mut() {
                finding.location.confidence = Confidence::Resolved;
            }
            return Value::Unknown;
        }
        let Some((name, props)) = parse_jca_string(literal) else {
            return Value::Unknown;
        };
        self.replace(arg);
        self.emit(
            arg,
            Emission {
                symbol: &format!("{class}.{method}"),
                name: name.clone(),
                props,
                parent: None,
                provider: provider.clone(),
            },
        );
        let origin = self.core.findings.len() - 1;
        let finding = &mut self.core.findings[origin];
        if resolved || literal.to_ascii_uppercase().starts_with("PBEWITH") {
            finding.location.confidence = Confidence::Resolved;
        }
        if matches!(class, "KeyGenerator" | "KeyPairGenerator") {
            finding.observe("keygen");
        }
        if matches!(
            class,
            "Cipher" | "Signature" | "Mac" | "KeyAgreement" | "MessageDigest"
        ) {
            return self.operation_receiver(class);
        }
        Value::Factory {
            origin,
            class: class.into(),
            algorithm: name,
            provider,
            bits: None,
            confidence: finding.location.confidence,
        }
    }

    /// A keystore of a literal store type, as related material. `snippet` replaces
    /// the call text as the occurrence context. Returns the component name.
    fn keystore(
        &mut self,
        n: Node,
        store: &str,
        symbol: &str,
        provider: Option<String>,
        snippet: Option<String>,
    ) -> String {
        let props = crate::material::keystore_properties(Some(store));
        let format = props
            .related_crypto_material_properties
            .as_ref()
            .and_then(|m| m.format.clone());
        let name = crate::material::keystore_name(format.as_deref());
        self.emit(
            n,
            Emission {
                symbol,
                name: name.clone(),
                props,
                parent: None,
                provider,
            },
        );
        if let Some(snippet) = snippet
            && let Some(finding) = self.core.findings.last_mut()
        {
            finding.location.snippet = Some(snippet);
        }
        name
    }

    /// The file a keystore stream reads, when the stream argument names it with a
    /// path-like string literal: `"ks.p12"`, `new FileInputStream("ks.p12")`,
    /// `new FileInputStream(new File("ks.p12"))`, `Files.newInputStream(Paths.get("ks.p12"))`
    /// or `getResourceAsStream("/ks.p12")`. Other arguments, such as an inline
    /// `ByteArrayInputStream` or a password, give nothing.
    fn stream_path(&self, n: Node) -> Option<String> {
        if S::is_string_literal(n) {
            match self.value(n) {
                Value::Literal(s) if crate::material::is_path_literal(&s) => Some(s),
                _ => None,
            }
        } else if S::role(n.kind()) == Role::Parenthesized {
            self.stream_path(n.named_child(0)?)
        } else {
            self.stream_call_path(n)
        }
    }

    /// The path literal of `new FileInputStream("p")` and its relatives, or of a
    /// `Files.newInputStream(Paths.get("p"))`-style call chain, through [`JvmSyntax::call_site`].
    fn stream_call_path(&self, n: Node) -> Option<String> {
        let call = S::call_site(n, self.core.code)?;
        // The first argument, unless a comment precedes it: a comment was read as the first
        // argument before `CallSite`, and gave no path.
        let first_arg = || {
            call.args
                .first()
                .copied()
                .filter(|a| a.prev_named_sibling().is_none())
        };
        if call.constructor {
            let class = self.text(call.type_node?);
            let class = class.rsplit('.').next().unwrap_or(class);
            matches!(
                class,
                "FileInputStream" | "File" | "BufferedInputStream" | "FileReader"
            )
            .then(first_arg)
            .flatten()
            .and_then(|a| self.stream_path(a))
        } else {
            let name = self.text(call.name?);
            matches!(
                name,
                "newInputStream"
                    | "get"
                    | "of"
                    | "getResourceAsStream"
                    | "getResource"
                    | "openStream"
            )
            .then(first_arg)
            .flatten()
            .and_then(|a| self.stream_path(a))
            .or_else(|| {
                // `getClass().getResource("x").openStream()`: the path is on the receiver.
                (name == "openStream")
                    .then_some(call.receiver)
                    .flatten()
                    .and_then(|o| self.stream_path(o))
            })
        }
    }

    /// A protocol named by a literal; the spelling is normalized and the literal stays
    /// in the occurrence snippet.
    fn protocol(&mut self, n: Node, raw: &str, symbol: &str, provider: Option<String>) {
        let (name, props) = crate::utils::protocol_properties(raw);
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
}
