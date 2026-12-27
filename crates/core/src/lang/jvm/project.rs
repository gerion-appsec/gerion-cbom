// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Project-level Java analysis: self-import filtering, cross-file static final constant
//! resolution, and straight-line static JCA wrapper summaries.
//!
//! `JavaContext::resolve` runs after every file was scanned and edits the findings in place.

use super::jose::finding_from_jwa;
use super::names::parse_jca_string;
use super::random::{RandomFacts, resolve_random};
use super::values::{EnumEntries, KeepSites, ValueFacts, resolve_values};
use super::{JvmAnalysis, JvmSyntax, VariableScope};
use crate::ecosystem::maven;
use crate::finding::{Confidence, FileLocation, Finding, FindingKind};
use crate::identifiers::lookup_jwa;
use crate::lang::semantic::{CoreAccess, Role, Value};
use crate::model::CryptoProperties;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

type Method = (String, String, usize);

#[derive(Debug, Default)]
pub(crate) struct JavaContext {
    package: String,
    /// Kotlin only: single-segment names that are packages, not classes (`app` of
    /// `package app` or `import app.TOP`), which [`Self::qualify`] leaves as they are.
    packages: Vec<String>,
    constants: Vec<(String, String, String)>,
    /// Every enum entry: qualified enum, entry name, and whether the enum or the entry
    /// overrides `toString`. The names emit nothing; they resolve [`Value::Text`].
    enum_entries: Vec<(String, String, bool)>,
    pending_factories: Vec<PendingFactoryCall>,
    pending_jose: Vec<PendingJoseCall>,
    constant_refs: Vec<ConstantRef>,
    methods: Vec<(Method, Option<Wrapper>)>,
    calls: Vec<WrapperCall>,
    pub(in crate::lang) values: ValueFacts,
    pub(in crate::lang) random: RandomFacts,
}

#[derive(Debug)]
struct PendingJoseCall {
    owner: String,
    field: String,
    wildcards: Vec<String>,
    class: String,
    method: String,
    function: Option<String>,
    provider: Option<String>,
    loc: FileLocation,
}

#[derive(Debug)]
struct PendingFactoryCall {
    owner: String,
    field: String,
    wildcards: Vec<String>,
    class: String,
    method: String,
    is_protocol: bool,
    is_cert: bool,
    provider: Option<String>,
    loc: FileLocation,
}

#[derive(Debug)]
struct ConstantRef {
    owner: String,
    field: String,
    short_class: String,
    wildcards: Vec<String>,
    loc: FileLocation,
}

#[derive(Debug, Clone, Copy)]
enum WrapperKind {
    KeyGenerator,
    KeyPairGenerator,
    MessageDigest,
    Cipher,
    SecretKeyFactory,
    Signature,
    Mac,
}

#[derive(Clone, Debug)]
struct Wrapper {
    /// The parameter names, which named arguments refer to (Kotlin).
    params: Vec<String>,
    kind: WrapperKind,
    algorithm: Option<usize>,
    fixed_algorithm: Option<String>,
    bits: Option<usize>,
    provider: Option<String>,
}

/// A call that may reach a [`Wrapper`], with the value of each argument in call order.
#[derive(Debug)]
struct WrapperCall {
    key: Method,
    args: Vec<Value>,
    /// The name each argument is passed under; empty when every one is positional.
    names: Vec<Option<String>>,
    loc: FileLocation,
}

impl WrapperCall {
    /// The value passed for the parameter `index` of `wrapper`. The call has one argument per
    /// parameter, so an unnamed one is in its parameter's position.
    fn argument(&self, wrapper: &Wrapper, index: usize) -> Option<&Value> {
        let param = wrapper.params.get(index)?;
        let named = self
            .names
            .iter()
            .position(|n| n.as_deref() == Some(param.as_str()));
        match named {
            Some(i) => self.args.get(i),
            None if matches!(self.names.get(index), Some(Some(_))) => None,
            None => self.args.get(index),
        }
    }
}

/// A factory call on a project constant (`class.method` stored into a field) for
/// `JvmAnalysis::record_pending_factory`.
pub(in crate::lang) struct PendingFactory<'s> {
    pub(in crate::lang) class: &'s str,
    pub(in crate::lang) method: &'s str,
    pub(in crate::lang) is_protocol: bool,
    pub(in crate::lang) is_cert: bool,
    pub(in crate::lang) provider: Option<String>,
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// Records the constant `field` of the enclosing type, qualified by the file's package.
    pub(in crate::lang) fn record_constant(&mut self, field: &str, literal: &str) {
        if self.java.type_stack.is_empty() {
            return;
        }
        let owner = self.java.project.qualify(&self.java.type_stack.join("."));
        self.record_constant_of(owner, field, literal);
    }

    /// Records the constant `field` of the qualified class or package `owner` (Kotlin: the file
    /// facade, the package of a top-level constant, `Outer.Companion`). An empty literal or one
    /// longer than 100 bytes is not recorded.
    pub(in crate::lang) fn record_constant_of(
        &mut self,
        owner: String,
        field: &str,
        literal: &str,
    ) {
        if literal.is_empty() || literal.len() > 100 {
            return;
        }
        self.java
            .project
            .constants
            .push((owner, field.into(), literal.into()));
    }

    /// Records the enum entry `n` as a constant: the first string literal among its arguments
    /// (`SHA_256("HmacSHA256")`), or else, in an enum whose name ends in `Algorithm` (and the
    /// other holder names), the entry's own name when the entry has arguments (`RS256(type,
    /// provider)`). An entry without arguments (`enum class OtpAlgorithm { SHA1, SHA256 }`)
    /// is only the application's name for a choice: a reference to it is no use.
    ///
    /// Every entry is also recorded as an enum entry, which emits nothing: its name is a
    /// string where the language makes it one (`E.X.name`, `"Hmac" + E.X`), F1.
    pub(in crate::lang) fn record_enum_constant(&mut self, n: Node) {
        if self.java.type_stack.is_empty() {
            return;
        }
        let Some(name_node) = S::enum_constant_name(n) else {
            return;
        };
        let field = self.text(name_node);
        self.record_enum_entry(n, field);
        let args = S::arguments(n);
        let literal = args.iter().find_map(|arg| match self.value(*arg) {
            Value::Literal(s) => Some(s),
            _ => None,
        });
        let enum_name = self
            .java
            .type_stack
            .last()
            .map(String::as_str)
            .unwrap_or("");
        let resolved = literal.or_else(|| {
            (!args.is_empty() && is_algorithm_holder_name(enum_name)).then(|| field.to_string())
        });
        if let Some(lit) = resolved {
            self.record_constant(field, &lit);
        }
    }

    /// Records `field`, the name of the entry `n`, under its enum qualified by the file's
    /// package, with whether the enum or the entry overrides `toString`.
    fn record_enum_entry(&mut self, n: Node, field: &str) {
        let Some(enum_decl) =
            std::iter::successors(n.parent(), Node::parent).find(|a| S::class_decl(*a).is_some())
        else {
            return;
        };
        let enum_overrides = match self.java.enum_to_string {
            Some((id, overrides)) if id == enum_decl.id() => overrides,
            _ => {
                let overrides = S::class_decl(enum_decl)
                    .and_then(|d| d.body)
                    .is_some_and(|body| self.declares_to_string(body));
                self.java.enum_to_string = Some((enum_decl.id(), overrides));
                overrides
            }
        };
        // The entry's own class body (`SHA1 { override fun toString() = … }`), not its
        // arguments.
        let mut c = n.walk();
        let entry_overrides = n
            .named_children(&mut c)
            .filter(|b| S::is_class_body(*b))
            .any(|body| self.declares_to_string(body));
        let stack = self.java.type_stack.join(".");
        let owner = match self.java.project.package_name() {
            Some(package) => format!("{package}.{stack}"),
            None => stack,
        };
        self.java.project.enum_entries.push((
            owner,
            field.into(),
            enum_overrides || entry_overrides,
        ));
    }

    /// Whether the class body `body` declares `toString()` without parameters as one of its
    /// own members (directly, or in a member list such as Java's `enum_body_declarations`).
    /// Entries, nested types and local objects are not members of `body`.
    fn declares_to_string(&self, body: Node) -> bool {
        let is_to_string = |m: Node| {
            S::function_decl(m).is_some_and(|f| {
                f.name.is_some_and(|name| self.text(name) == "toString")
                    && S::parameter_names(m).is_some_and(|p| p.is_empty())
            })
        };
        let mut c = body.walk();
        body.named_children(&mut c).any(|member| {
            if member.kind().ends_with("declarations") {
                let mut mc = member.walk();
                member.named_children(&mut mc).any(is_to_string)
            } else {
                is_to_string(member)
            }
        })
    }

    pub(in crate::lang) fn record_pending_factory(
        &mut self,
        node: Node,
        target_path: &str,
        factory: PendingFactory<'_>,
    ) {
        let PendingFactory {
            class,
            method,
            is_protocol,
            is_cert,
            provider,
        } = factory;
        let Some((raw_owner, field)) = target_path.rsplit_once('.') else {
            return;
        };
        if raw_owner.is_empty() || field.is_empty() {
            return;
        }
        let owner = self.java.project.qualify(raw_owner);
        let pos = node.start_position();
        self.java
            .project
            .pending_factories
            .push(PendingFactoryCall {
                owner,
                field: field.into(),
                wildcards: self.java.wildcards.iter().cloned().collect(),
                class: class.into(),
                method: method.into(),
                is_protocol,
                is_cert,
                provider,
                loc: FileLocation {
                    symbol: Some(format!("{class}.{method}")),
                    confidence: Confidence::Resolved,
                    path: self.core.path.into(),
                    line: pos.row + 1,
                    offset: pos.column,
                    snippet: Some(self.text(node).into()),
                },
            });
    }

    pub(in crate::lang) fn record_pending_jose(
        &mut self,
        node: Node,
        target_path: &str,
        class: &str,
        method: &str,
        function: Option<&str>,
        provider: Option<String>,
    ) {
        let Some((raw_owner, field)) = target_path.rsplit_once('.') else {
            return;
        };
        if raw_owner.is_empty() || field.is_empty() {
            return;
        }
        let owner = self.java.project.qualify(raw_owner);
        let pos = node.start_position();
        self.java.project.pending_jose.push(PendingJoseCall {
            owner,
            field: field.into(),
            wildcards: self.java.wildcards.iter().cloned().collect(),
            class: class.into(),
            method: method.into(),
            function: function.map(str::to_string),
            provider,
            loc: FileLocation {
                symbol: Some(format!("{class}.{method}")),
                confidence: Confidence::Resolved,
                path: self.core.path.into(),
                line: pos.row + 1,
                offset: pos.column,
                snippet: Some(self.text(node).into()),
            },
        });
    }

    pub(in crate::lang) fn record_constant_ref(
        &mut self,
        node: Node,
        raw_owner: &str,
        field: &str,
    ) {
        let short_class = raw_owner.rsplit('.').next().unwrap_or(raw_owner);
        if !is_algorithm_holder_name(short_class)
            || (is_config_enum_class(short_class) && self.is_jose_enum_owner(raw_owner))
        {
            return;
        }
        // Skip import statements, method-invocation names, field default declarations,
        // and test assertions (assertEquals, assertThat, etc.).
        if self.is_non_usage_constant_site(node) {
            return;
        }
        let owner = self.java.project.qualify(raw_owner);
        let pos = node.start_position();
        self.java.project.constant_refs.push(ConstantRef {
            owner,
            field: field.into(),
            short_class: short_class.into(),
            wildcards: self.java.wildcards.iter().cloned().collect(),
            loc: FileLocation {
                symbol: Some(format!("{short_class}.{field}")),
                confidence: Confidence::Resolved,
                path: self.core.path.into(),
                line: pos.row + 1,
                offset: pos.column,
                snippet: Some(self.text(node).into()),
            },
        });
    }

    /// Whether the constant reference `node` is not a use: in an import, the name of a called
    /// method, the initialiser of an instance field, or inside a test assertion.
    pub(in crate::lang) fn is_non_usage_constant_site(&self, node: Node) -> bool {
        if let Some(p) = node.parent() {
            if S::role(p.kind()) == Role::Import
                || S::method_call(p, self.core.code).is_some_and(|call| call.name == Some(node))
            {
                return true;
            }
            if S::variable_decl(p).is_some()
                && let Some(gp) = p.parent()
                && let VariableScope::Field(decl) = S::variable_scope(p, gp)
                && !S::modifiers(decl, self.core.code).static_
            {
                return true;
            }
        }
        self.is_inside_java_assertion(node)
    }

    /// Records the method `n` of a class, with its wrapper summary when it is one.
    pub(in crate::lang) fn record_method(&mut self, n: Node) -> Option<()> {
        let owner = S::declaring_class(n)?;
        let class = self.text(S::class_decl(owner)?.name?);
        let class = self.java.project.qualify(class);
        self.record_method_of(n, class)
    }

    /// Records the method `n` as a member of the qualified class `class`, with its wrapper
    /// summary when it is one.
    pub(in crate::lang) fn record_method_of(&mut self, n: Node, class: String) -> Option<()> {
        self.record_method_under(n, [class])
    }

    /// Records the method `n` under each of the qualified `owners` (Kotlin: a top-level
    /// function under the file facade, for Java, and under its package, for Kotlin), with its
    /// wrapper summary when it is one.
    pub(in crate::lang) fn record_method_under(
        &mut self,
        n: Node,
        owners: impl IntoIterator<Item = String>,
    ) -> Option<()> {
        let name = self.text(S::function_decl(n)?.name?);
        let params: Vec<_> = S::parameter_names(n)?
            .into_iter()
            .map(|v| self.text(v))
            .collect();
        let mut summary = self.wrapper_summary(n, &params);
        if let Some(wrapper) = &mut summary {
            wrapper.params = params.iter().map(ToString::to_string).collect();
        }
        for owner in owners {
            let key = (owner, name.into(), params.len());
            self.java.project.methods.push((key, summary.clone()));
        }
        Some(())
    }

    /// The JCA factory that the static method `n` wraps, when its body (or the block of a
    /// single `try` around it) is a straight line of at most four statements ending in a
    /// `return`: a returned factory call, or a factory stored in a local, optionally
    /// initialised, then returned or used.
    fn wrapper_summary(&self, n: Node, params: &[&str]) -> Option<Wrapper> {
        if !S::modifiers(n, self.core.code).static_ {
            return None;
        }
        let body = S::function_decl(n)?.body?;
        let mut stmts = S::statements(body);
        // Unwrap a single top-level try { ... } catch (...) { ... } around checked JCA calls.
        if stmts.len() == 1
            && let Some(try_body) = S::try_body(stmts[0])
        {
            stmts = S::statements(try_body);
        }
        if stmts.is_empty() || stmts.len() > 4 {
            return None;
        }
        let first = *stmts.first()?;
        let last = *stmts.last()?;
        if !S::is_return(last) {
            return None;
        }

        // Single-statement return: `return Cipher.getInstance(alg);` or `return MessageDigest.getInstance(alg).digest(...);`
        if stmts.len() == 1 {
            let ret = S::return_value(last)?;
            if let Some((kind, provider, factory_args)) = self.match_jca_factory_call(ret) {
                let (algorithm, fixed_algorithm) =
                    self.extract_wrapper_algo(&factory_args, params)?;
                return Some(Wrapper {
                    params: Vec::new(),
                    kind,
                    algorithm,
                    fixed_algorithm,
                    bits: None,
                    provider,
                });
            }
            return None;
        }

        let var = S::local_declaration(first)?;
        let instance = self.text(var.name?);
        let factory = var.value?;
        let (kind, provider, factory_args) = self.match_jca_factory_call(factory)?;
        let (algorithm, fixed_algorithm) = self.extract_wrapper_algo(&factory_args, params)?;
        let ret = S::return_value(last)?;
        // Only a method call has both a receiver and a method name.
        let ret_call = S::method_call(ret, self.core.code);
        let ret_obj = ret_call.and_then(|c| c.receiver).map(|o| self.text(o));
        let ret_method = ret_call.and_then(|c| c.name).map(|m| self.text(m));

        match kind {
            WrapperKind::KeyGenerator => {
                if ret_obj != Some(instance) || ret_method != Some("generateKey") {
                    return None;
                }
                let bits = if stmts.len() == 3 {
                    let init = S::statement_expression(stmts[1])?;
                    let call = S::method_call(init, self.core.code)?;
                    if self.text(call.receiver?) != instance || self.text(call.name?) != "init" {
                        return None;
                    }
                    let arg = *S::arguments(init).first()?;
                    Some(params.iter().position(|p| *p == self.text(arg))?)
                } else if stmts.len() == 2 {
                    None
                } else {
                    return None;
                };
                Some(Wrapper {
                    params: Vec::new(),
                    kind,
                    algorithm,
                    fixed_algorithm,
                    bits,
                    provider,
                })
            }
            WrapperKind::KeyPairGenerator => {
                if ret_obj != Some(instance)
                    || !matches!(ret_method, Some("generateKeyPair" | "genKeyPair"))
                {
                    return None;
                }
                let bits = if stmts.len() == 3 {
                    let init = S::statement_expression(stmts[1])?;
                    let call = S::method_call(init, self.core.code)?;
                    if self.text(call.receiver?) != instance
                        || self.text(call.name?) != "initialize"
                    {
                        return None;
                    }
                    let arg = *S::arguments(init).first()?;
                    params.iter().position(|p| *p == self.text(arg))
                } else if stmts.len() == 2 {
                    None
                } else {
                    return None;
                };
                Some(Wrapper {
                    params: Vec::new(),
                    kind,
                    algorithm,
                    fixed_algorithm,
                    bits,
                    provider,
                })
            }
            WrapperKind::MessageDigest => {
                if ret_obj == Some(instance) && ret_method == Some("digest")
                    || self.text(ret) == instance
                {
                    Some(Wrapper {
                        params: Vec::new(),
                        kind,
                        algorithm,
                        fixed_algorithm,
                        bits: None,
                        provider,
                    })
                } else {
                    None
                }
            }
            WrapperKind::SecretKeyFactory => {
                if ret_obj == Some(instance) && ret_method == Some("generateSecret")
                    || self.text(ret) == instance
                {
                    Some(Wrapper {
                        params: Vec::new(),
                        kind,
                        algorithm,
                        fixed_algorithm,
                        bits: None,
                        provider,
                    })
                } else {
                    None
                }
            }
            WrapperKind::Cipher | WrapperKind::Signature | WrapperKind::Mac => {
                if self.text(ret) == instance {
                    Some(Wrapper {
                        params: Vec::new(),
                        kind,
                        algorithm,
                        fixed_algorithm,
                        bits: None,
                        provider,
                    })
                } else {
                    None
                }
            }
        }
    }

    fn match_jca_factory_call<'t>(
        &self,
        call: Node<'t>,
    ) -> Option<(WrapperKind, Option<String>, Vec<Node<'t>>)> {
        let site = S::method_call(call, self.core.code)?;
        if self.text(site.name?) != "getInstance" {
            return None;
        }
        let obj = site.receiver?;
        let Value::Path(p) = self.value(obj) else {
            return None;
        };
        let (kind, expected_pkg, short) = match p.rsplit('.').next().unwrap_or(&p) {
            "KeyGenerator" => (WrapperKind::KeyGenerator, "javax.crypto", "KeyGenerator"),
            "KeyPairGenerator" => (
                WrapperKind::KeyPairGenerator,
                "java.security",
                "KeyPairGenerator",
            ),
            "MessageDigest" => (WrapperKind::MessageDigest, "java.security", "MessageDigest"),
            "Cipher" => (WrapperKind::Cipher, "javax.crypto", "Cipher"),
            "SecretKeyFactory" => (
                WrapperKind::SecretKeyFactory,
                "javax.crypto",
                "SecretKeyFactory",
            ),
            "Signature" => (WrapperKind::Signature, "java.security", "Signature"),
            "Mac" => (WrapperKind::Mac, "javax.crypto", "Mac"),
            _ => return None,
        };
        let fqcn = format!("{expected_pkg}.{short}");
        let is_jca = p == fqcn
            || (p == short
                && (self.java.wildcards.contains(expected_pkg)
                    || !self.core.bindings.contains_key(short)));
        if !is_jca {
            return None;
        }
        let provider = (p == fqcn || (p == short && self.java.wildcards.contains(expected_pkg)))
            .then(|| maven::JCE.to_string());
        Some((kind, provider, S::arguments(call)))
    }

    fn extract_wrapper_algo(
        &self,
        factory_args: &[Node],
        params: &[&str],
    ) -> Option<(Option<usize>, Option<String>)> {
        let first_arg = *factory_args.first()?;
        if let Value::Literal(lit) = self.value(first_arg) {
            return Some((None, Some(lit)));
        }
        let arg_name = self.text(first_arg);
        let pos = params.iter().position(|p| *p == arg_name)?;
        Some((Some(pos), None))
    }

    pub(in crate::lang) fn record_call(
        &mut self,
        n: Node,
        class: &str,
        method: &str,
        args: &[Node],
    ) {
        if !class
            .rsplit('.')
            .next()
            .is_some_and(|v| v.starts_with(char::is_uppercase))
            || class.starts_with("java.")
            || class.starts_with("javax.")
            || class.starts_with("org.bouncycastle.")
        {
            return;
        }
        let key = (self.java.project.qualify(class), method.into(), args.len());
        self.record_wrapper_call(n, key, format!("{class}.{method}"), args);
    }

    /// Records the call `n` of the method `key` with the arguments `args`, which the project
    /// pass resolves when `key` is a wrapper (Kotlin also calls this for a top-level function).
    pub(in crate::lang) fn record_wrapper_call(
        &mut self,
        n: Node,
        key: Method,
        symbol: String,
        args: &[Node],
    ) {
        let has_interesting_arg = args
            .iter()
            .any(|a| matches!(self.value(*a), Value::Literal(_) | Value::Integer(_)))
            || args.is_empty();
        if !has_interesting_arg {
            return;
        }
        let (names, _) = self.argument_labels(n);
        let pos = n.start_position();
        let arguments = args
            .iter()
            .map(|n| match self.value(*n) {
                // Wrappers accept an algorithm identifier or transformation, and a size.
                Value::Literal(s)
                    if s.len() <= 100
                        && (crate::catalog::lookup_algorithm(
                            &s.split('/').next().unwrap_or(&s).to_uppercase(),
                        )
                        .is_some()
                            || s.to_ascii_uppercase().starts_with("PBKDF2WITHHMAC")) =>
                {
                    Value::Literal(s)
                }
                Value::Integer(i) => Value::Integer(i),
                _ => Value::Unknown,
            })
            .collect();
        self.java.project.calls.push(WrapperCall {
            key,
            args: arguments,
            names,
            loc: FileLocation {
                symbol: Some(symbol),
                confidence: Confidence::Resolved,
                path: self.core.path.into(),
                line: pos.row + 1,
                offset: pos.column,
                snippet: Some(self.text(n).into()),
            },
        });
    }
}

fn is_algorithm_holder_name(name: &str) -> bool {
    name.ends_with("Algorithm")
        || name.ends_with("Algorithms")
        || name.ends_with("JWEConstants")
        || name.ends_with("JWSConstants")
        || name.ends_with("JoseConstants")
}

pub(in crate::lang) fn is_config_enum_class(name: &str) -> bool {
    matches!(
        name,
        "SignatureAlgorithm"
            | "MacAlgorithm"
            | "KeyAlgorithm"
            | "RsaSignatureAlgorithm"
            | "EcSignatureAlgorithm"
            | "DefaultMacAlgorithm"
    )
}

fn lookup_exact_catalog_algorithm(raw: &str) -> Option<(String, CryptoProperties)> {
    let clean = raw.trim().trim_matches(['"', '\'']).to_uppercase();
    if clean.starts_with("PBKDF2WITHHMAC")
        || clean.contains("WITH")
        || clean.contains('/')
        || crate::catalog::lookup_algorithm(&clean).is_some()
    {
        let (name, props) = parse_jca_string(raw)?;
        let is_unknown = props
            .algorithm_properties
            .as_ref()
            .and_then(|a| a.primitive.as_deref())
            == Some("unknown");
        if !is_unknown {
            return Some((name, props));
        }
    }
    None
}

fn factory_description(class: &str, method: &str) -> String {
    format!("Detected use of {class}.{method}")
}

/// A TLS or other protocol asset for an `SSLContext`-style factory argument.
fn protocol_finding(
    raw: &str,
    class: &str,
    method: &str,
    provider: Option<String>,
    loc: FileLocation,
) -> Finding {
    let (name, props) = crate::utils::protocol_properties(raw);
    Finding {
        direct_algorithm: None,
        provider_purl: provider,
        kind: FindingKind::Asset,
        name,
        description: factory_description(class, method),
        properties: Some(props),
        purl: None,
        location: loc,
    }
}

/// The asset a JCA factory call `class.method(raw)` creates, as the local scan
/// emits it for a literal argument.
pub(in crate::lang) fn factory_finding(
    raw: &str,
    class: &str,
    method: &str,
    provider: Option<String>,
    loc: FileLocation,
) -> Option<Finding> {
    if matches!(class, "SSLContext" | "SSLEngine") {
        return Some(protocol_finding(raw, class, method, provider, loc));
    }
    if class == "SecureRandom" {
        return Some(secure_random_finding(raw, method, provider, loc));
    }
    if class == "KeyStore" {
        let props = crate::material::keystore_properties(Some(raw));
        let format = props
            .related_crypto_material_properties
            .as_ref()
            .and_then(|m| m.format.clone());
        return Some(Finding {
            direct_algorithm: None,
            provider_purl: provider,
            kind: FindingKind::Asset,
            name: crate::material::keystore_name(format.as_deref()),
            description: factory_description(class, method),
            properties: Some(props),
            purl: None,
            location: loc,
        });
    }
    let (name, props) = parse_jca_string(raw)?;
    let mut finding = Finding {
        direct_algorithm: None,
        provider_purl: provider,
        kind: FindingKind::Asset,
        name,
        description: factory_description(class, method),
        properties: Some(props),
        purl: None,
        location: loc,
    };
    match class {
        "KeyGenerator" | "KeyPairGenerator" => finding.observe("keygen"),
        "MessageDigest" => finding.observe("digest"),
        "Mac" => finding.observe("tag"),
        _ => {}
    }
    Some(finding)
}

/// `SecureRandom.getInstance(raw)`: `SHA1PRNG` keeps its name, any other DRBG is `SecureRandom`.
fn secure_random_finding(
    raw: &str,
    method: &str,
    provider: Option<String>,
    loc: FileLocation,
) -> Finding {
    let name = if raw.eq_ignore_ascii_case("SHA1PRNG") {
        "SHA1PRNG"
    } else {
        "SecureRandom"
    };
    let props = crate::catalog::lookup_algorithm(&name.to_ascii_uppercase())
        .map(|(_, entry)| entry.into_properties())
        .filter(|p| {
            p.algorithm_properties
                .as_ref()
                .is_some_and(|a| a.primitive.as_deref() == Some("drbg"))
        })
        .unwrap_or_else(|| CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(crate::model::AlgorithmProperties {
                primitive: Some("drbg".into()),
                ..Default::default()
            }),
        });
    let mut finding = Finding {
        direct_algorithm: None,
        provider_purl: provider,
        kind: FindingKind::Asset,
        name: name.into(),
        description: format!("Detected use of SecureRandom.{method}"),
        properties: Some(props),
        purl: None,
        location: loc,
    };
    finding.observe("generate");
    finding
}

pub(in crate::lang) fn resolve_constant_value<'a>(
    constants: &'a HashMap<(String, String), Option<String>>,
    owner: &str,
    field: &str,
    wildcards: &[String],
) -> Option<&'a str> {
    if let Some(Some(val)) = constants.get(&(owner.to_string(), field.to_string())) {
        return Some(val.as_str());
    }
    let short = owner.rsplit('.').next().unwrap_or(owner);
    let mut found: Option<&str> = None;
    for wc in wildcards {
        if let Some(Some(val)) = constants.get(&(format!("{wc}.{short}"), field.to_string())) {
            if let Some(prev) = found
                && prev != val.as_str()
            {
                return None;
            }
            found = Some(val.as_str());
        }
    }
    found
}

impl JavaContext {
    /// The class `class` qualified by the file's package, unless it is already qualified or
    /// is a package itself (Kotlin's `import app.TOP` names the package `app`).
    pub(in crate::lang) fn qualify(&self, class: &str) -> String {
        if class.contains('.')
            || self.package.is_empty()
            || self.packages.iter().any(|p| p == class)
        {
            class.into()
        } else {
            format!("{}.{class}", self.package)
        }
    }

    pub(crate) fn package_name(&self) -> Option<&str> {
        (!self.package.is_empty()).then_some(self.package.as_str())
    }

    pub(in crate::lang) fn set_package(&mut self, name: &str) {
        self.package = name.into();
    }

    /// Notes that the single-segment name `name` is a package (Kotlin's `package app` and
    /// `import app.TOP`), so that [`Self::qualify`] does not read it as a class.
    pub(in crate::lang) fn add_package_root(&mut self, name: &str) {
        if !name.contains('.') && !self.packages.iter().any(|p| p == name) {
            self.packages.push(name.into());
        }
    }

    /// Resolve project-wide Java facts into findings. Returns the call sites whose
    /// unresolved asset must stay because some caller passes an unresolvable value.
    pub(crate) fn resolve(contexts: Vec<Self>, findings: &mut Vec<Finding>) -> KeepSites {
        let mut constants: HashMap<(String, String), Option<String>> = HashMap::new();
        let mut pending_factories = Vec::new();
        let mut pending_jose = Vec::new();
        let mut constant_refs = Vec::new();
        let mut index = HashMap::new();
        let mut calls = Vec::new();
        let mut value_facts = Vec::new();
        let mut random_facts = Vec::new();
        let mut entries = EnumEntries::new();

        for context in contexts {
            for (owner, field, overrides) in context.enum_entries {
                // A class declared twice counts as overriding when either copy does.
                *entries.entry((owner, field)).or_default() |= overrides;
            }
            for (owner, field, val) in context.constants {
                constants
                    .entry((owner, field))
                    .and_modify(|existing| {
                        if existing.as_deref() != Some(val.as_str()) {
                            *existing = None;
                        }
                    })
                    .or_insert(Some(val));
            }
            pending_factories.extend(context.pending_factories);
            pending_jose.extend(context.pending_jose);
            constant_refs.extend(context.constant_refs);
            for (key, method) in context.methods {
                // Refuse ambiguous overloads and duplicate class definitions.
                index.entry(key).and_modify(|v| *v = None).or_insert(method);
            }
            calls.extend(context.calls);
            value_facts.push(context.values);
            random_facts.push(context.random);
        }

        let mut existing_sites: HashSet<(String, usize, usize)> = findings
            .iter()
            .filter(|f| f.kind != FindingKind::Library && !f.is_unresolved())
            .map(|f| (f.location.path.clone(), f.location.line, f.location.offset))
            .collect();

        // 1. Resolve cross-file constants passed to JCA / framework factory calls.
        for call in pending_factories {
            let Some(raw) =
                resolve_constant_value(&constants, &call.owner, &call.field, &call.wildcards)
            else {
                continue;
            };
            let site = (call.loc.path.clone(), call.loc.line, call.loc.offset);
            if !existing_sites.insert(site) {
                continue;
            }
            if call.is_cert {
                let normalized =
                    if raw.eq_ignore_ascii_case("X509") || raw.eq_ignore_ascii_case("X.509") {
                        "X.509".to_string()
                    } else {
                        raw.to_string()
                    };
                findings.push(Finding {
                    direct_algorithm: None,
                    provider_purl: call.provider,
                    kind: FindingKind::Asset,
                    name: normalized,
                    description: format!("Detected use of {}.{}", call.class, call.method),
                    properties: Some(CryptoProperties::from_material("certificate")),
                    purl: None,
                    location: call.loc,
                });
                continue;
            }
            let finding = if call.is_protocol {
                Some(protocol_finding(
                    raw,
                    &call.class,
                    &call.method,
                    call.provider,
                    call.loc,
                ))
            } else {
                factory_finding(raw, &call.class, &call.method, call.provider, call.loc)
            };
            findings.extend(finding);
        }

        // 2b. Resolve cross-file static final JWA constants passed to JOSE APIs.
        for call in pending_jose {
            let Some(raw) =
                resolve_constant_value(&constants, &call.owner, &call.field, &call.wildcards)
            else {
                continue;
            };
            let site = (call.loc.path.clone(), call.loc.line, call.loc.offset);
            if !existing_sites.insert(site) {
                continue;
            }
            if raw.eq_ignore_ascii_case("none") {
                findings.push(Finding {
                    direct_algorithm: None,
                    provider_purl: None,
                    kind: FindingKind::Property,
                    name: "gerion:cbom:jws-none".into(),
                    description: "Unsigned JWS (algorithm=none)".into(),
                    properties: None,
                    purl: None,
                    location: call.loc,
                });
                continue;
            }
            let Some(id) = lookup_jwa(raw) else {
                continue;
            };
            let description = format!("Detected use of {}.{}", call.class, call.method);
            findings.push(finding_from_jwa(
                id,
                raw,
                description.clone(),
                call.provider.clone(),
                call.function.as_deref(),
                call.loc.clone(),
            ));
            if let Some((_, kw)) = raw.split_once('+')
                && let Some(kw_id) = lookup_jwa(kw)
            {
                findings.push(finding_from_jwa(
                    kw_id,
                    kw,
                    description,
                    call.provider,
                    call.function.as_deref(),
                    call.loc,
                ));
            }
        }

        // 2. Resolve cross-file algorithm-constant references (e.g. Algorithm.RS256, JWEConstants.ECDH_ES).
        for cref in constant_refs {
            let Some(raw) =
                resolve_constant_value(&constants, &cref.owner, &cref.field, &cref.wildcards)
            else {
                continue;
            };
            let site = (cref.loc.path.clone(), cref.loc.line, cref.loc.offset);
            if raw.eq_ignore_ascii_case("none") {
                if existing_sites.insert(site) {
                    findings.push(Finding {
                        direct_algorithm: None,
                        provider_purl: None,
                        kind: FindingKind::Property,
                        name: "gerion:cbom:jws-none".into(),
                        description: "Unsigned JWS (algorithm=none)".into(),
                        properties: None,
                        purl: None,
                        location: cref.loc,
                    });
                }
                continue;
            }
            if let Some((name, props)) = lookup_exact_catalog_algorithm(raw) {
                if !existing_sites.insert(site) {
                    continue;
                }
                findings.push(Finding {
                    direct_algorithm: None,
                    provider_purl: None,
                    kind: FindingKind::Asset,
                    name,
                    description: format!(
                        "Detected algorithm constant {}.{}",
                        cref.short_class, cref.field
                    ),
                    properties: Some(props),
                    purl: None,
                    location: cref.loc,
                });
                continue;
            }
            if let Some(id) = lookup_jwa(raw) {
                if !existing_sites.insert(site) {
                    continue;
                }
                let description = format!(
                    "Detected algorithm constant {}.{}",
                    cref.short_class, cref.field
                );
                findings.push(finding_from_jwa(
                    id,
                    raw,
                    description.clone(),
                    None,
                    None,
                    cref.loc.clone(),
                ));
                if let Some((_, kw)) = raw.split_once('+')
                    && let Some(kw_id) = lookup_jwa(kw)
                {
                    findings.push(finding_from_jwa(
                        kw_id,
                        kw,
                        description,
                        None,
                        None,
                        cref.loc,
                    ));
                }
            }
        }

        // 3. Resolve unambiguous static JCA wrapper calls.
        for call in &calls {
            let WrapperCall { key, loc, .. } = call;
            let Some(Some(method)) = index.get(key) else {
                continue;
            };
            let raw = match (method.algorithm, method.fixed_algorithm.as_deref()) {
                (Some(idx), _) => match call.argument(method, idx) {
                    Some(Value::Literal(s)) => s.as_str(),
                    _ => continue,
                },
                (None, Some(fixed)) => fixed,
                (None, None) => continue,
            };
            let Some((name, props)) = parse_jca_string(raw) else {
                continue;
            };
            if props.asset_type != "algorithm" {
                continue;
            }
            let site = (loc.path.clone(), loc.line, loc.offset);
            if !existing_sites.insert(site) {
                continue;
            }
            let description = format!("Detected wrapper call {}.{}", key.0, key.1);
            let index = findings.len();
            findings.push(Finding {
                direct_algorithm: None,
                provider_purl: method.provider.clone(),
                name: name.clone(),
                kind: FindingKind::Asset,
                properties: Some(props),
                location: loc.clone(),
                purl: None,
                description: description.clone(),
            });
            let algo = &mut findings[index];
            let key_size = method.bits.and_then(|i| match call.argument(method, i) {
                Some(Value::Integer(s)) if *s > 0 => Some(*s),
                _ => None,
            });
            match method.kind {
                WrapperKind::KeyGenerator | WrapperKind::KeyPairGenerator => {
                    algo.observe("keygen");
                    if let Some(size) = key_size {
                        algo.apply_key_size(size);
                    }
                    let mat_type = match method.kind {
                        WrapperKind::KeyGenerator => "secret-key",
                        _ => "key",
                    };
                    let mut mat_props = CryptoProperties::from_material(mat_type);
                    mat_props
                        .related_crypto_material_properties
                        .as_mut()
                        .unwrap()
                        .size = key_size;
                    let algo_name = algo.name.clone();
                    findings.push(Finding {
                        direct_algorithm: Some(algo_name.into()),
                        provider_purl: None,
                        name: mat_type.into(),
                        kind: FindingKind::Asset,
                        properties: Some(mat_props),
                        location: loc.clone(),
                        purl: None,
                        description,
                    });
                }
                WrapperKind::MessageDigest => algo.observe("digest"),
                WrapperKind::SecretKeyFactory => algo.observe("keyderive"),
                WrapperKind::Mac => algo.observe("tag"),
                WrapperKind::Cipher | WrapperKind::Signature => {}
            }
        }

        // 4. Values passed through parameters, single-assignment fields and constant returns.
        let keep = resolve_values(value_facts, &constants, &entries, findings);

        // 5. Non-cryptographic random whose output reaches a security use through one call.
        resolve_random(random_facts, findings);
        drop_in_background((index, calls, constants, entries, existing_sites));
        keep
    }
}

/// Frees `value` on a new thread: nothing reads it again, so the output does not change. When
/// no thread can be started, the failed spawn frees it here.
pub(super) fn drop_in_background<T: Send + 'static>(value: T) {
    let spawned = std::thread::Builder::new()
        .name("gerion-cbom-drop".into())
        .spawn(move || drop(value));
    drop(spawned);
}
