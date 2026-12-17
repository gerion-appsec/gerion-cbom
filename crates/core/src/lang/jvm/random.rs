// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Predictable Java generators: `java.util.Random`, `ThreadLocalRandom`,
//! `SplittableRandom`, `Math.random` and `RandomStringUtils` are reported only when their
//! output reaches a key, IV, salt, nonce, token or password use, in the same method or
//! through one call. Kotlin adds `kotlin.random.Random`: the `Random` object (its `Default`),
//! the generators of `Random(seed)` and the `random()` extension of collections, arrays,
//! strings and ranges, which draws from `Random.Default`.
//!
//! Per-file facts are collected during the walk and resolved by the project pass.

use super::values::{MethodKey, enclosing_function, is_jdk_class};
use super::{Annotation, Assignment, CallSite, FunctionKind, JvmAnalysis, JvmSyntax};
use crate::ecosystem::maven::LANG3_QUALIFIER;
use crate::finding::{Confidence, FileLocation, Finding};
use crate::lang::semantic::{
    ArgPos, CoreAccess, InstanceKind, MAX_SCAN_DEPTH, UseSites, Value, ascend, collect_identifiers,
    crypto_spec_use, is_test_source, security_generator, security_sink_call, security_use,
    weak_random_finding,
};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// A `RandomStringUtils` instance from `insecure()`, drawn with its `next*` methods.
const STRING_UTILS: &str = "RandomStringUtils";

/// `Random` methods whose result (or filled buffer) is the generator's output.
const DRAWS: &[&str] = &[
    "nextInt",
    "nextLong",
    "nextDouble",
    "nextFloat",
    "nextBoolean",
    "nextGaussian",
    "nextExponential",
    "nextBytes",
    "ints",
    "longs",
    "doubles",
];

/// The generator name of `kotlin.random.Random`, its `Default` object and `Random(seed)`.
const KOTLIN_RANDOM: &str = "kotlin.random.Random";

/// `kotlin.random.Random` methods whose result (or filled buffer) is the generator's output.
const KOTLIN_DRAWS: &[&str] = &[
    "nextInt",
    "nextLong",
    "nextDouble",
    "nextFloat",
    "nextBoolean",
    "nextBits",
    "nextBytes",
    "nextUInt",
    "nextULong",
    "nextUBytes",
];

/// Calls that append their argument to the receiver (`sb.append(c)`).
const ACCUMULATORS: &[&str] = &["append", "add", "put", "insert", "write", "push", "offer"];

/// A security use that a project method may supply for a draw's output.
#[derive(Debug)]
enum Candidate {
    /// The draw is returned by this method; a caller may store it as a token.
    Returned(MethodKey),
    /// The draw is passed as argument `.1` to this project method.
    PassedTo(MethodKey, usize),
}

#[derive(Debug)]
struct DrawFact {
    generator: &'static str,
    qualifier: &'static str,
    loc: FileLocation,
    candidates: Vec<Candidate>,
}

/// Per-file facts for generators whose security use is decided at project level.
#[derive(Debug, Default)]
pub(in crate::lang) struct RandomFacts {
    draws: Vec<DrawFact>,
    /// Calls of project methods whose result is stored or used as a security value.
    security_calls: Vec<(MethodKey, &'static str, String, usize)>,
    /// Method parameters that are themselves a security value.
    security_params: Vec<(MethodKey, usize, &'static str)>,
}

fn short(class: &str) -> &str {
    class.rsplit('.').next().unwrap_or(class)
}

/// Whether `annotation` is `@SuppressFBWarnings("PREDICTABLE_RANDOM")`,
/// `@SuppressWarnings("java:S2245")` or Kotlin's equivalent of the latter,
/// `@Suppress("kotlin:S2245")`, by the simple name and the quoted text of its arguments.
fn suppresses_predictable_random(code: &str, annotation: &Annotation) -> bool {
    let name = annotation
        .name
        .map(|n| short(&code[n.byte_range()]))
        .unwrap_or("");
    let text = &code[annotation.node.byte_range()];
    match name {
        "SuppressFBWarnings" => text.contains("\"PREDICTABLE_RANDOM\""),
        "SuppressWarnings" => text.contains("\"java:S2245\""),
        "Suppress" => text.contains("\"kotlin:S2245\""),
        _ => false,
    }
}

/// Whether a draw at `n` sits in a declaration that suppresses the predictable-random
/// warning (a local, field, method, constructor or class).
fn random_warning_suppressed<S: JvmSyntax>(code: &str, n: Node) -> bool {
    let mut cur = n.parent();
    while let Some(node) = cur {
        let suppressed = S::annotations(node)
            .iter()
            .any(|a| suppresses_predictable_random(code, a));
        if suppressed {
            return true;
        }
        cur = node.parent();
    }
    false
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// Whether `path` names `kotlin.random.Random` or its `Default` object: by the qualified
    /// name, or by the simple name under `import kotlin.random.*` when nothing binds `Random`.
    fn is_kotlin_random(&self, path: &str) -> bool {
        let simple = match path.strip_prefix("kotlin.random.") {
            Some(rest) => return matches!(rest, "Random" | "Random.Default"),
            None => path,
        };
        matches!(simple, "Random" | "Random.Default")
            && self.java.wildcards.contains("kotlin.random")
            && !self.core.bindings.contains_key("Random")
    }

    /// The generator name when `class_path` is `java.util.Random`, `SplittableRandom` or
    /// `kotlin.random.Random`.
    fn weak_random_class(&self, class_path: &str) -> Option<&'static str> {
        if self.is_kotlin_random(class_path) {
            return Some(KOTLIN_RANDOM);
        }
        let name = match short(class_path) {
            "Random" => "java.util.Random",
            "SplittableRandom" => "SplittableRandom",
            _ => return None,
        };
        let qualified = class_path.contains('.');
        let jdk = class_path.starts_with("java.util.");
        (jdk || (!qualified && !self.core.bindings.contains_key(short(class_path)))).then_some(name)
    }

    /// The commons-lang package of a `RandomStringUtils` receiver path: `lang3`, `lang`,
    /// or None for another class of that name.
    fn commons_lang(&self, path: &str) -> Option<&'static str> {
        if short(path) != STRING_UTILS {
            return None;
        }
        let package = match path.rsplit_once('.') {
            Some((package, _)) => package,
            None => ["org.apache.commons.lang3", "org.apache.commons.lang"]
                .into_iter()
                .find(|w| self.java.wildcards.contains(*w))?,
        };
        match package {
            "org.apache.commons.lang3" => Some("lang3"),
            "org.apache.commons.lang" => Some("lang"),
            _ => None,
        }
    }

    /// The commons-lang `RandomStringUtils` named by expression `n`, if any.
    fn string_utils_class(&self, n: Node) -> Option<&'static str> {
        match self.value(n) {
            Value::Path(p) => self.commons_lang(&p),
            _ => {
                let text = self.text(n);
                match self.core.bindings.get(text) {
                    Some(Value::Path(p)) => self.commons_lang(p),
                    _ => self.commons_lang(text),
                }
            }
        }
    }

    /// `new Random(...)`, `new SplittableRandom(...)` or `ThreadLocalRandom.current()` as the
    /// expression `n` (a field initialiser).
    pub(super) fn weak_random_initializer(&self, n: Node) -> Option<&'static str> {
        let call = S::call_site(n, self.core.code)?;
        self.weak_random_source(call.constructor, call.target()?, call.method)
    }

    /// The generator that a call creates: `new T(…)` with `target` its type, or
    /// `target.method()` for `ThreadLocalRandom.current()` and `RandomStringUtils.insecure()`.
    fn weak_random_source(
        &self,
        constructor: bool,
        target: Node,
        method: &str,
    ) -> Option<&'static str> {
        if constructor {
            let path = match self.core.bindings.get(self.text(target)) {
                Some(Value::Path(p)) => p.as_str(),
                _ => self.text(target),
            };
            self.weak_random_class(path)
        } else {
            match method {
                "current" => matches!(
                    self.text(target),
                    "ThreadLocalRandom" | "java.util.concurrent.ThreadLocalRandom"
                )
                .then_some("ThreadLocalRandom"),
                "insecure" => self.string_utils_class(target).map(|_| STRING_UTILS),
                _ => None,
            }
        }
    }

    /// The generator behind a draw's receiver: a generator value, or a field
    /// initialised with one (non-final fields keep no binding).
    fn weak_random_receiver(&self, target: Node, receiver: &Value) -> Option<&'static str> {
        if let Value::Instance(kind, name, _) = receiver
            && *kind == InstanceKind::WeakRandom
        {
            return match name.as_str() {
                "ThreadLocalRandom" => Some("ThreadLocalRandom"),
                "SplittableRandom" => Some("SplittableRandom"),
                STRING_UTILS => Some(STRING_UTILS),
                KOTLIN_RANDOM => Some(KOTLIN_RANDOM),
                _ => Some("java.util.Random"),
            };
        }
        if let Value::Path(p) = receiver
            && self.is_kotlin_random(p)
        {
            return Some(KOTLIN_RANDOM);
        }
        let field = if S::is_name(target) {
            let name = self.text(target);
            let local = self
                .java
                .scopes
                .methods
                .last()
                .is_some_and(|m| m.declares(name) || m.param_index(name).is_some());
            (!local).then_some(name)?
        } else if let Some(access) = S::field_access(target)
            && access.object.is_some_and(S::is_this)
        {
            self.text(access.field?)
        } else {
            return None;
        };
        self.java
            .scopes
            .classes
            .last()?
            .weak_random_fields
            .get(field)
            .copied()
    }

    /// Generators and their draws. Returns the call's value when this handled it.
    pub(super) fn handle_weak_random(
        &mut self,
        n: Node,
        target: Node,
        constructor: bool,
        receiver: &Value,
        method: &str,
        args: &[Node],
    ) -> Option<Value> {
        if constructor || matches!(method, "current" | "insecure") {
            let name = self.weak_random_source(constructor, target, method)?;
            return Some(Value::Instance(InstanceKind::WeakRandom, name.into(), None));
        }
        let (generator, symbol, qualifier) = match receiver {
            Value::Path(p) if short(p) == "Math" && method == "random" => {
                ("Math.random", "Math.random".to_string(), "")
            }
            _ if method.starts_with("random") && self.string_utils_class(target).is_some() => {
                let qualifier = self.string_utils_static(target, method, args)?;
                (
                    "java.util.Random",
                    format!("{STRING_UTILS}.{method}"),
                    qualifier,
                )
            }
            _ => {
                let generator = self.weak_random_receiver(target, receiver)?;
                match generator {
                    STRING_UTILS if method.starts_with("next") => {
                        ("java.util.Random", format!("{STRING_UTILS}.{method}"), "")
                    }
                    KOTLIN_RANDOM if KOTLIN_DRAWS.contains(&method) => {
                        (KOTLIN_RANDOM, format!("Random.{method}"), "")
                    }
                    STRING_UTILS | KOTLIN_RANDOM => return None,
                    g if DRAWS.contains(&method) => (g, format!("{}.{method}", short(g)), ""),
                    _ => return None,
                }
            }
        };
        if !is_test_source(self.core.path) && !random_warning_suppressed::<S>(self.core.code, n) {
            self.weak_random_draw(n, generator, qualifier, &symbol, method, args);
        }
        Some(Value::Unknown)
    }

    /// Kotlin's `random()` extension without a generator argument (`chars.random()`,
    /// `(0..9).random()`), which draws from `Random.Default`: a draw of `kotlin.random.Random`
    /// at the call `n`. The caller checks the call's shape.
    pub(in crate::lang) fn default_random_draw(&mut self, n: Node) {
        if !is_test_source(self.core.path) && !random_warning_suppressed::<S>(self.core.code, n) {
            self.weak_random_draw(n, KOTLIN_RANDOM, "", "random", "random", &[]);
        }
    }

    /// A static `RandomStringUtils.random*` call: its qualifier when it is predictable,
    /// None when it draws from a `Random` argument that is not a weak generator.
    fn string_utils_static(
        &self,
        target: Node,
        method: &str,
        args: &[Node],
    ) -> Option<&'static str> {
        // `random(count, start, end, letters, numbers, chars, Random)` follows its generator.
        if method == "random" && args.len() == 7 {
            let generator = args[6];
            return self
                .weak_random_receiver(generator, &self.value(generator))
                .map(|_| "");
        }
        match self.string_utils_class(target)? {
            "lang3" => Some(LANG3_QUALIFIER),
            _ => Some(""),
        }
    }

    fn weak_random_draw(
        &mut self,
        n: Node,
        generator: &'static str,
        qualifier: &'static str,
        symbol: &str,
        method: &str,
        args: &[Node],
    ) {
        let mut tainted = HashSet::new();
        let mut candidates = Vec::new();
        // Kotlin's `nextBytes(size)` returns a new array: its value is the output, as a draw.
        let fills = method == "nextBytes"
            && (generator != KOTLIN_RANDOM || args.first().is_some_and(|a| S::is_name(*a)));
        let found = if fills {
            if let Some(buffer) = args.first().filter(|a| S::is_name(**a)) {
                let name = self.text(*buffer);
                security_use(name).or_else(|| {
                    tainted.insert(name.to_string());
                    None
                })
            } else {
                None
            }
        } else {
            self.random_ascent(n, &mut tainted, Some(&mut candidates))
        };
        let found = found.or_else(|| {
            // An empty taint set has nothing to follow: skip the ascent (pure, so no output
            // change).
            if tainted.is_empty() {
                return None;
            }
            let function = enclosing_function::<S>(n)?;
            let body = S::function_decl(function)?.body?;
            self.taint_scan(body, n.end_byte(), &mut tainted, &mut candidates, 0)
        });
        let pos = n.start_position();
        let loc = FileLocation {
            symbol: Some(symbol.into()),
            confidence: Confidence::Direct,
            path: self.core.path.into(),
            line: pos.row + 1,
            offset: pos.column,
            snippet: None,
        };
        match found {
            Some(use_) => {
                self.core.findings.push(weak_random_finding(
                    generator,
                    &format!("{use_}{qualifier}"),
                    loc,
                    Confidence::Direct,
                ));
            }
            None if !candidates.is_empty() => {
                self.java.project.random.draws.push(DrawFact {
                    generator,
                    qualifier,
                    loc,
                    candidates,
                });
            }
            None => {}
        }
    }

    /// Follow an expression up to the statement that consumes it ([`ascend`] over
    /// the grammar's [`TaintSyntax`](crate::lang::semantic::TaintSyntax)).
    fn random_ascent(
        &self,
        start: Node,
        tainted: &mut HashSet<String>,
        candidates: Option<&mut Vec<Candidate>>,
    ) -> Option<&'static str> {
        let mut uses = JavaUses {
            analysis: self,
            candidates,
        };
        ascend(&mut uses, start, self.core.code, tainted)
    }

    /// A random value as argument `index` of `call`.
    fn call_use(
        &self,
        call: Node,
        index: usize,
        tainted: &mut HashSet<String>,
        candidates: Option<&mut Vec<Candidate>>,
    ) -> Option<&'static str> {
        let site = S::call_site(call, self.core.code)?;
        if site.constructor {
            return crypto_spec_use(self.text(site.type_node?), index);
        }
        let name = self.text(site.name?);
        if let Some(use_) = security_sink_call(name) {
            return Some(use_);
        }
        let object = site.receiver;
        if ACCUMULATORS.contains(&name)
            && let Some(receiver) = object.filter(|o| S::is_name(*o))
        {
            tainted.insert(self.text(receiver).into());
        }
        if let Some(candidates) = candidates
            && let Some(key) = self.project_callee(object, name, site.args.len())
        {
            candidates.push(Candidate::PassedTo(key, index));
        }
        None
    }

    /// The project method `object.name(…)` with `arity` arguments: on the current class for
    /// an unqualified call (Kotlin: or a top-level function) or `this`, on a project (non-JDK)
    /// class otherwise.
    fn project_callee(&self, object: Option<Node>, name: &str, arity: usize) -> Option<MethodKey> {
        let class = match object {
            None => {
                if let Some((owner, name)) = self.top_level_callee(name) {
                    return Some((owner, name, arity));
                }
                self.java.scopes.classes.last()?.key.clone()
            }
            Some(o) if S::is_this(o) => self.java.scopes.classes.last()?.key.clone(),
            Some(o) => match self.value(o) {
                Value::Path(p) if !is_jdk_class(&p) => self.java.project.qualify(&p),
                _ => return None,
            },
        };
        Some((class, name.into(), arity))
    }

    /// A `return` of a random value: a security generator method, or a candidate
    /// whose callers decide the use.
    fn return_use(
        &self,
        ret: Node,
        candidates: Option<&mut Vec<Candidate>>,
    ) -> Option<&'static str> {
        let function = S::function_decl(enclosing_function::<S>(ret)?)?;
        if function.kind != FunctionKind::Method {
            return None;
        }
        let name = self.text(function.name?);
        if let Some(use_) = security_generator(name) {
            return Some(use_);
        }
        if let Some(candidates) = candidates
            && let Some(key) = self
                .java
                .scopes
                .methods
                .last()
                .and_then(|m| m.key.clone())
                .filter(|k| k.1 == name)
        {
            candidates.push(Candidate::Returned(key));
        }
        None
    }

    /// Identifiers in `node` that name a tainted variable, in source order.
    fn collect_uses<'t>(&self, node: Node<'t>, names: &HashSet<String>) -> Vec<Node<'t>> {
        collect_identifiers(node, |n| names.contains(self.text(n)))
    }

    /// Uses after the draw of a tainted variable, each followed as the draw is. An
    /// assignment that does not derive its target from a tainted name clears it.
    fn taint_scan(
        &self,
        node: Node,
        after: usize,
        tainted: &mut HashSet<String>,
        candidates: &mut Vec<Candidate>,
        depth: usize,
    ) -> Option<&'static str> {
        if depth > MAX_SCAN_DEPTH || node.end_byte() <= after || S::is_class_body(node) {
            return None;
        }
        let later = node.start_byte() >= after;
        if later && let Some(assignment) = S::assignment(node) {
            return self.taint_assignment(assignment, tainted, candidates);
        }
        if later && S::is_name(node) && tainted.contains(self.text(node)) {
            return self.random_ascent(node, tainted, Some(candidates));
        }
        let mut c = node.walk();
        let children: Vec<Node> = node.named_children(&mut c).collect();
        children
            .into_iter()
            .find_map(|child| self.taint_scan(child, after, tainted, candidates, depth + 1))
    }

    /// An assignment after the draw: follow the tainted names on its right side, after
    /// clearing a local target that they do not flow into.
    fn taint_assignment(
        &self,
        assignment: Assignment,
        tainted: &mut HashSet<String>,
        candidates: &mut Vec<Candidate>,
    ) -> Option<&'static str> {
        let left = assignment.left?;
        let right = assignment.right?;
        let uses = self.collect_uses(right, tainted);
        if S::is_name(left) {
            tainted.remove(self.text(left));
        }
        uses.into_iter()
            .find_map(|u| self.random_ascent(u, tainted, Some(&mut *candidates)))
    }

    /// Calls of project methods inside `value`, which is stored or used as `use_`
    /// (for draws that a helper returns: resolved through one call).
    fn record_security_value(&mut self, value: Node, use_: &'static str) {
        let mut stack = vec![value];
        let mut budget = 32;
        while let Some(n) = stack.pop() {
            budget -= 1;
            if budget == 0 {
                return;
            }
            if let Some(call) = S::method_call(n, self.core.code) {
                let args = S::arguments(n);
                if let Some(name) = call.name
                    && let Some(key) =
                        self.project_callee(call.receiver, self.text(name), args.len())
                {
                    let line = n.start_position().row + 1;
                    self.java.project.random.security_calls.push((
                        key,
                        use_,
                        self.core.path.into(),
                        line,
                    ));
                }
                stack.extend(call.receiver);
                stack.extend(args);
            } else if S::passes_through(n.kind()) {
                let mut c = n.walk();
                stack.extend(n.named_children(&mut c));
            }
        }
    }

    /// `T token = v;`, `this.password = v;`: the value is stored as a security value.
    pub(in crate::lang) fn record_security_binding(&mut self, name: Node, value: Option<Node>) {
        if is_test_source(self.core.path) {
            return;
        }
        let Some(value) = value else {
            return;
        };
        let name = match S::field_access(name) {
            Some(access) => access.field.unwrap_or(name),
            None if S::is_array_access(name) => return,
            None => name,
        };
        if let Some(use_) = security_use(self.text(name)) {
            self.record_security_value(value, use_);
        }
    }

    /// `return v;` in a method named for security material (`generateToken`).
    pub(in crate::lang) fn record_security_return(&mut self, ret: Node) {
        if is_test_source(self.core.path) {
            return;
        }
        // A comment as the returned value (`return /* c */ v;`) held no call to record.
        let Some(value) = S::return_value(ret) else {
            return;
        };
        let use_ = enclosing_function::<S>(ret)
            .and_then(S::function_decl)
            .filter(|f| f.kind == FunctionKind::Method)
            .and_then(|f| f.name)
            .and_then(|name| security_generator(self.text(name)));
        if let Some(use_) = use_ {
            self.record_security_value(value, use_);
        }
    }

    /// `setPassword(v)`, `new IvParameterSpec(v)`: the arguments are security values.
    pub(super) fn record_security_arguments(&mut self, call: &CallSite) {
        if is_test_source(self.core.path) {
            return;
        }
        let use_at = |a: &Self, index: usize| {
            if call.constructor {
                call.type_node
                    .and_then(|t| crypto_spec_use(a.text(t), index))
            } else {
                call.name.and_then(|n| security_sink_call(a.text(n)))
            }
        };
        for (index, arg) in call.args.iter().enumerate() {
            if let Some(use_) = use_at(self, index) {
                self.record_security_value(*arg, use_);
            }
        }
    }

    pub(in crate::lang) fn record_security_params(&mut self) {
        if is_test_source(self.core.path) {
            return;
        }
        let Some(scope) = self.java.scopes.methods.last() else {
            return;
        };
        let Some(key) = scope.key.clone() else {
            return;
        };
        let params: Vec<_> = scope
            .params
            .iter()
            .enumerate()
            .filter_map(|(i, p)| security_use(p).map(|u| (key.clone(), i, u)))
            .collect();
        self.java.project.random.security_params.extend(params);
    }

    /// `new IvParameterSpec(param)` and similar: the parameter is a security value.
    pub(super) fn record_security_spec_params(&mut self, class: &str, args: &[Node]) {
        if is_test_source(self.core.path) {
            return;
        }
        let Some(scope) = self.java.scopes.methods.last() else {
            return;
        };
        let Some(key) = scope.key.clone() else {
            return;
        };
        let params: Vec<_> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| S::is_name(**a))
            .filter_map(|(i, a)| {
                let param = scope.param_index(self.text(*a))?;
                Some((key.clone(), param, crypto_spec_use(class, i)?))
            })
            .collect();
        self.java.project.random.security_params.extend(params);
    }
}

/// The JVM use sites of an ascent: a call argument is a JCA specification, a store call or a
/// project method (a candidate); a `return` is a generator method or a candidate.
struct JavaUses<'s, 'a, 'c, S> {
    analysis: &'s JvmAnalysis<'a, S>,
    candidates: Option<&'c mut Vec<Candidate>>,
}

impl<S: JvmSyntax> UseSites for JavaUses<'_, '_, '_, S> {
    type Syntax = S;

    fn argument_use(
        &mut self,
        call: Node<'_>,
        at: Option<ArgPos<'_>>,
        tainted: &mut HashSet<String>,
    ) -> Option<&'static str> {
        let Some(ArgPos::Positional(index)) = at else {
            return None;
        };
        self.analysis
            .call_use(call, index, tainted, self.candidates.as_deref_mut())
    }

    fn return_use(&mut self, ret: Node<'_>) -> Option<&'static str> {
        self.analysis
            .return_use(ret, self.candidates.as_deref_mut())
    }
}

/// Draws whose use is decided by a project method: the caller of a returning helper
/// stores the value as a security value, or the callee's parameter is one.
pub(super) fn resolve_random(facts: Vec<RandomFacts>, findings: &mut Vec<Finding>) {
    let mut calls: Vec<(MethodKey, &'static str, String, usize)> = Vec::new();
    let mut params: HashMap<(MethodKey, usize), &'static str> = HashMap::new();
    let mut draws = Vec::new();
    for file in facts {
        calls.extend(file.security_calls);
        for (key, index, use_) in file.security_params {
            params.entry((key, index)).or_insert(use_);
        }
        draws.extend(file.draws);
    }
    calls.sort_by(|a, b| (&a.2, a.3).cmp(&(&b.2, b.3)));
    let mut returned: HashMap<MethodKey, &'static str> = HashMap::new();
    for (key, use_, _, _) in calls {
        returned.entry(key).or_insert(use_);
    }
    for draw in draws {
        let use_ = draw.candidates.iter().find_map(|c| match c {
            Candidate::Returned(key) => returned.get(key).copied(),
            Candidate::PassedTo(key, index) => params.get(&(key.clone(), *index)).copied(),
        });
        if let Some(use_) = use_ {
            findings.push(weak_random_finding(
                draw.generator,
                &format!("{use_}{}", draw.qualifier),
                draw.loc,
                Confidence::Proximity,
            ));
        }
    }
}
