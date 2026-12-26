// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Project-level Python analysis: cross-module constants, settings defaults (`BaseSettings` /
//! `BaseModel`), class attributes, and pending handler resolution.
//!
//! `PythonContext::resolve` runs after every file was scanned and edits the findings in place.

use super::python::{
    emit_django_hasher_findings, emit_jwa_finding, emit_passlib_scheme_finding,
    is_known_pqc_algorithm, lookup_django_hasher, lookup_pycryptodome_ecc_curve,
    resolve_hmac_finding,
};
use crate::catalog::{CryptoType, lookup_algorithm};
use crate::ecosystem::pypi;
use crate::finding::{Confidence, FileLocation, Finding, FindingKind};
use crate::model::{AlgorithmProperties, CryptoProperties};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PyConstValue {
    Literal(String),
    Integer(u32),
    LiteralList(Vec<String>),
    AlgorithmPath(String),
    Ref(String),
}

#[derive(Clone, Debug)]
pub(super) struct SymbolDef {
    pub(super) value: PyConstValue,
    pub(super) line: usize,
    pub(super) snippet: String,
    pub(super) confidence: Confidence,
}

#[derive(Clone, Debug, Default)]
pub(super) struct ClassDef {
    pub(super) is_settings: bool,
    pub(super) bases: Vec<String>,
    /// `None` means assigned more than once or annotated without a default value.
    pub(super) attrs: HashMap<String, Option<SymbolDef>>,
}

#[derive(Clone, Debug)]
pub(super) struct InstanceDef {
    pub(super) class_path: String,
    pub(super) overrides: HashMap<String, SymbolDef>,
}

#[derive(Clone, Debug)]
pub(super) struct PendingPySite {
    pub(super) loc: FileLocation,
    pub(super) provider: Option<String>,
    pub(super) kind: PendingPyKind,
}

#[derive(Clone, Debug)]
pub(super) enum PycaPendingKind {
    EcKeygen,
    Kdf(&'static str),
    Mac(&'static str),
}

#[derive(Clone, Debug)]
pub(super) enum PendingPyKind {
    Jwt {
        target_path: String,
        expr_text: String,
        symbol: String,
        function: String,
        bits: Option<u32>,
    },
    HmacDigest {
        target_path: String,
        symbol: String,
        replace_fallback_name: String,
    },
    HashlibNew {
        target_path: String,
        symbol: String,
    },
    Pbkdf2Hmac {
        hash_target: Option<String>,
        resolved_hash: Option<String>,
        iter_target: Option<String>,
        resolved_iter: Option<u32>,
        symbol: String,
    },
    Scrypt {
        n_target: Option<String>,
        resolved_n: Option<u32>,
        r_target: Option<String>,
        resolved_r: Option<u32>,
        p_target: Option<String>,
        resolved_p: Option<u32>,
    },
    KeySize {
        target_path: String,
    },
    EccCurve {
        target_path: String,
        symbol: String,
    },
    Argon2Params {
        base_name: String,
        mem_target: Option<String>,
        resolved_mem: Option<u32>,
        time_target: Option<String>,
        resolved_time: Option<u32>,
        par_target: Option<String>,
        resolved_par: Option<u32>,
    },
    BcryptCost {
        target_path: String,
    },
    PyCryptodomePbkdf2 {
        target_path: String,
    },
    LibOqs {
        target_path: String,
        symbol: String,
        primitive: String,
    },
    PasslibScheme {
        target_path: String,
        symbol: String,
        function: Option<String>,
    },
    PasslibHasherCall {
        target_path: String,
        method: String,
        symbol: String,
    },
    AlgorithmCall {
        target_path: String,
        symbol: String,
    },
    DjangoPasswordHasher {
        target_path: String,
    },
    PycaArg {
        target_path: String,
        symbol: String,
        call_kind: PycaPendingKind,
    },
}

#[derive(Debug, Default)]
pub(crate) struct PythonContext {
    pub(super) file_path: String,
    /// Single-assignment top-level constants; `None` means ambiguous (reassigned / conditional).
    pub(super) module_symbols: HashMap<String, Option<SymbolDef>>,
    /// Imported names at module level, used to follow package re-exports (e.g. `__init__.py`).
    pub(super) module_reexports: HashMap<String, String>,
    /// Class definitions with class attributes (settings classes and classes with defaults).
    pub(super) classes: HashMap<String, ClassDef>,
    /// Single-assignment module-level class instances (`settings = Settings()`).
    pub(super) instances: HashMap<String, Option<InstanceDef>>,
    /// Pending unresolved/improvable call sites in this file.
    pub(super) pending: Vec<PendingPySite>,
}

#[derive(Clone, Debug)]
struct ResolvedSymbol {
    value: PyConstValue,
    confidence: Confidence,
    context: String,
}

#[derive(Debug)]
struct ModuleIndex<'a> {
    contexts: &'a [PythonContext],
    /// `(root_prefix, module_name) -> list of context indices`
    by_root: HashMap<(String, String), Vec<usize>>,
    /// Global `module_name -> list of context indices` (deduplicated)
    global: HashMap<String, Vec<usize>>,
    /// Sorted roots (longest prefix first)
    roots: Vec<String>,
}

fn file_path_to_module(rel_path: &str) -> Option<String> {
    let without_ext = rel_path.strip_suffix(".py")?;
    let trimmed = if let Some(pkg) = without_ext.strip_suffix("/__init__") {
        pkg
    } else if without_ext == "__init__" {
        return None;
    } else {
        without_ext
    };
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.replace('/', "."))
}

impl<'a> ModuleIndex<'a> {
    fn build(contexts: &'a [PythonContext], py_roots: &[String]) -> Self {
        let mut root_set: Vec<String> = py_roots.to_vec();
        if !root_set.iter().any(std::string::String::is_empty) {
            root_set.push(String::new());
        }
        root_set.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        root_set.dedup();

        let mut by_root: HashMap<(String, String), Vec<usize>> = HashMap::new();
        let mut global: HashMap<String, Vec<usize>> = HashMap::new();

        for (idx, ctx) in contexts.iter().enumerate() {
            for root in &root_set {
                let rel = if root.is_empty() {
                    Some(ctx.file_path.as_str())
                } else {
                    ctx.file_path
                        .strip_prefix(root.as_str())
                        .and_then(|rest| rest.strip_prefix('/'))
                };
                let Some(rel_path) = rel else { continue };
                let Some(module) = file_path_to_module(rel_path) else {
                    continue;
                };
                let entry = by_root.entry((root.clone(), module.clone())).or_default();
                if !entry.contains(&idx) {
                    entry.push(idx);
                }
                let g_entry = global.entry(module).or_default();
                if !g_entry.contains(&idx) {
                    g_entry.push(idx);
                }
            }
        }

        Self {
            contexts,
            by_root,
            global,
            roots: root_set,
        }
    }

    fn enclosing_roots(&self, file_path: &str) -> Vec<&str> {
        self.roots
            .iter()
            .filter(|r| {
                r.is_empty()
                    || file_path
                        .strip_prefix(r.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .map(String::as_str)
            .collect()
    }

    /// Resolve a `target_path` referenced from `from_ctx`.
    fn resolve_path(
        &self,
        from_ctx: usize,
        target_path: &str,
        depth: usize,
        visited: &mut HashSet<(usize, String)>,
    ) -> Option<ResolvedSymbol> {
        if depth > 8 || target_path.is_empty() {
            return None;
        }
        let visit_key = (from_ctx, target_path.to_string());
        if !visited.insert(visit_key.clone()) {
            return None;
        }
        let result = self.resolve_path_inner(from_ctx, target_path, depth, visited);
        visited.remove(&visit_key);
        result
    }

    fn resolve_path_inner(
        &self,
        from_ctx: usize,
        target_path: &str,
        depth: usize,
        visited: &mut HashSet<(usize, String)>,
    ) -> Option<ResolvedSymbol> {
        if target_path.starts_with('.') {
            return self.resolve_relative_path(from_ctx, target_path, depth, visited);
        }

        let segments: Vec<&str> = target_path.split('.').collect();
        if segments.is_empty() {
            return None;
        }

        // 1. Try local module symbol / instance / class first when unqualified or self-module.
        if let Some(res) = self.resolve_in_module(from_ctx, &segments, depth, visited) {
            return Some(res);
        }

        if segments.len() < 2 {
            return None;
        }

        // 2. Try absolute module paths under enclosing roots (nearest pyproject.toml/src first).
        let from_file = &self.contexts[from_ctx].file_path;
        let enclosing = self.enclosing_roots(from_file);
        for split in (1..segments.len()).rev() {
            let mod_name = segments[..split].join(".");
            let tail = &segments[split..];

            for root in &enclosing {
                if let Some(ctxs) = self.by_root.get(&(root.to_string(), mod_name.clone())) {
                    if ctxs.len() != 1 {
                        // Ambiguous module path under this root.
                        return None;
                    }
                    return self.resolve_in_module(ctxs[0], tail, depth + 1, visited);
                }
            }

            // Fallback to global module map (e.g. a single subproject with pyproject.toml).
            if let Some(ctxs) = self.global.get(&mod_name) {
                if ctxs.len() != 1 {
                    return None;
                }
                return self.resolve_in_module(ctxs[0], tail, depth + 1, visited);
            }
        }

        None
    }

    fn resolve_relative_path(
        &self,
        from_ctx: usize,
        target_path: &str,
        depth: usize,
        visited: &mut HashSet<(usize, String)>,
    ) -> Option<ResolvedSymbol> {
        let dots = target_path.chars().take_while(|&c| c == '.').count();
        let rest = &target_path[dots..];
        let from_file = &self.contexts[from_ctx].file_path;

        // Parent directory segments of `from_file`.
        let dir_parts: Vec<&str> = match from_file.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => dir.split('/').collect(),
            _ => Vec::new(),
        };
        let up = dots.saturating_sub(1);
        if up > dir_parts.len() {
            return None;
        }
        let mut full_segments: Vec<&str> = dir_parts[..dir_parts.len() - up].to_vec();
        full_segments.extend(rest.split('.').filter(|s| !s.is_empty()));
        if full_segments.len() < 2 {
            return None;
        }

        // Relative imports resolve strictly against the scan-root ("") file layout.
        for split in (1..full_segments.len()).rev() {
            let mod_name = full_segments[..split].join(".");
            let tail = &full_segments[split..];
            if let Some(ctxs) = self.by_root.get(&(String::new(), mod_name)) {
                if ctxs.len() != 1 {
                    return None;
                }
                return self.resolve_in_module(ctxs[0], tail, depth + 1, visited);
            }
        }

        None
    }

    fn resolve_in_module(
        &self,
        ctx_idx: usize,
        tail: &[&str],
        depth: usize,
        visited: &mut HashSet<(usize, String)>,
    ) -> Option<ResolvedSymbol> {
        let ctx = &self.contexts[ctx_idx];
        let first = *tail.first()?;

        if tail.len() == 1 {
            if let Some(slot) = ctx.module_symbols.get(first) {
                let sym = slot.as_ref()?;
                return self.finalize_symbol(ctx_idx, sym, depth, visited);
            }
            if let Some(reexport) = ctx.module_reexports.get(first) {
                return self.resolve_path(ctx_idx, reexport, depth + 1, visited);
            }
            return None;
        }

        // Multi-segment tail: `obj.attr` (instance attribute, class attribute, or re-exported object).
        let attr = tail[1];

        // 1. Module-level instance: `settings = Settings()`, read as `settings.JWT_ALGORITHM`.
        if let Some(slot) = ctx.instances.get(first) {
            let inst = slot.as_ref()?;
            if let Some(override_sym) = inst.overrides.get(attr) {
                return self.finalize_symbol(ctx_idx, override_sym, depth, visited);
            }
            let (cls_ctx, cls_name) = self.resolve_class(ctx_idx, &inst.class_path, depth + 1)?;
            return self.resolve_class_attr(cls_ctx, &cls_name, attr, depth + 1, visited);
        }

        // 2. Direct class attribute access: `Settings.JWT_ALGORITHM` or `MyClass.ALG`.
        if ctx.classes.contains_key(first) {
            return self.resolve_class_attr(ctx_idx, first, attr, depth + 1, visited);
        }

        // 3. Re-exported instance or class: `from .config import settings` in `__init__.py`.
        if let Some(reexport) = ctx.module_reexports.get(first) {
            let combined = format!("{reexport}.{}", tail[1..].join("."));
            return self.resolve_path(ctx_idx, &combined, depth + 1, visited);
        }

        // 4. Module-level alias to an instance/class: `cfg = settings`.
        if let Some(Some(sym)) = ctx.module_symbols.get(first)
            && let PyConstValue::Ref(ref_path) = &sym.value
        {
            let combined = format!("{ref_path}.{}", tail[1..].join("."));
            return self.resolve_path(ctx_idx, &combined, depth + 1, visited);
        }

        None
    }

    fn resolve_class(
        &self,
        from_ctx: usize,
        class_path: &str,
        depth: usize,
    ) -> Option<(usize, String)> {
        if depth > 8 || class_path.is_empty() {
            return None;
        }
        let ctx = &self.contexts[from_ctx];
        if !class_path.contains('.') {
            if ctx.classes.contains_key(class_path) {
                return Some((from_ctx, class_path.to_string()));
            }
            if let Some(reexport) = ctx.module_reexports.get(class_path) {
                return self.resolve_class(from_ctx, reexport, depth + 1);
            }
            return None;
        }

        if class_path.starts_with('.') {
            let dots = class_path.chars().take_while(|&c| c == '.').count();
            let rest = &class_path[dots..];
            let dir_parts: Vec<&str> = match ctx.file_path.rsplit_once('/') {
                Some((dir, _)) if !dir.is_empty() => dir.split('/').collect(),
                _ => Vec::new(),
            };
            let up = dots.saturating_sub(1);
            if up > dir_parts.len() {
                return None;
            }
            let mut segs: Vec<&str> = dir_parts[..dir_parts.len() - up].to_vec();
            segs.extend(rest.split('.').filter(|s| !s.is_empty()));
            if segs.len() < 2 {
                return None;
            }
            let mod_name = segs[..segs.len() - 1].join(".");
            let cls_name = *segs.last()?;
            let ctxs = self.by_root.get(&(String::new(), mod_name))?;
            if ctxs.len() != 1 {
                return None;
            }
            return self.resolve_class(ctxs[0], cls_name, depth + 1);
        }

        let (mod_part, cls_name) = class_path.rsplit_once('.')?;
        let enclosing = self.enclosing_roots(&ctx.file_path);
        for root in enclosing {
            if let Some(ctxs) = self.by_root.get(&(root.to_string(), mod_part.to_string())) {
                if ctxs.len() != 1 {
                    return None;
                }
                return self.resolve_class(ctxs[0], cls_name, depth + 1);
            }
        }
        if let Some(ctxs) = self.global.get(mod_part) {
            if ctxs.len() != 1 {
                return None;
            }
            return self.resolve_class(ctxs[0], cls_name, depth + 1);
        }
        None
    }

    fn resolve_class_attr(
        &self,
        ctx_idx: usize,
        class_name: &str,
        attr: &str,
        depth: usize,
        visited: &mut HashSet<(usize, String)>,
    ) -> Option<ResolvedSymbol> {
        if depth > 8 {
            return None;
        }
        let ctx = &self.contexts[ctx_idx];
        let cls = ctx.classes.get(class_name)?;
        if let Some(slot) = cls.attrs.get(attr) {
            let sym = slot.as_ref()?;
            let mut res = self.finalize_symbol(ctx_idx, sym, depth, visited)?;
            if cls.is_settings {
                res.confidence = res.confidence.min(Confidence::ConfigurationDefault);
            }
            return Some(res);
        }
        // Walk base classes for inherited settings/class defaults.
        for base in &cls.bases {
            if let Some((base_ctx, base_cls)) = self.resolve_class(ctx_idx, base, depth + 1)
                && let Some(mut res) =
                    self.resolve_class_attr(base_ctx, &base_cls, attr, depth + 1, visited)
            {
                if cls.is_settings {
                    res.confidence = res.confidence.min(Confidence::ConfigurationDefault);
                }
                return Some(res);
            }
        }
        None
    }

    fn finalize_symbol(
        &self,
        ctx_idx: usize,
        sym: &SymbolDef,
        depth: usize,
        visited: &mut HashSet<(usize, String)>,
    ) -> Option<ResolvedSymbol> {
        let def_file = &self.contexts[ctx_idx].file_path;
        if let PyConstValue::Ref(next_path) = &sym.value {
            let mut target = self.resolve_path(ctx_idx, next_path, depth + 1, visited)?;
            target.confidence = target.confidence.min(sym.confidence);
            return Some(target);
        }
        Some(ResolvedSymbol {
            value: sym.value.clone(),
            confidence: sym.confidence,
            context: format!("{def_file}:{} {}", sym.line, sym.snippet),
        })
    }
}

impl PythonContext {
    pub(crate) fn resolve(contexts: &[Self], py_roots: &[String], findings: &mut Vec<Finding>) {
        if contexts.is_empty() {
            return;
        }
        let index = ModuleIndex::build(contexts, py_roots);
        let mut visited = HashSet::new();

        for (ctx_idx, ctx) in contexts.iter().enumerate() {
            for site in &ctx.pending {
                apply_pending_site(&index, ctx_idx, site, &mut visited, findings);
            }
        }
    }
}

fn apply_pending_site(
    index: &ModuleIndex<'_>,
    ctx_idx: usize,
    site: &PendingPySite,
    visited: &mut HashSet<(usize, String)>,
    findings: &mut Vec<Finding>,
) {
    match &site.kind {
        PendingPyKind::Jwt {
            target_path,
            expr_text,
            symbol,
            function,
            bits,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let values: Vec<&str> = match &resolved.value {
                PyConstValue::Literal(s) => vec![s.as_str()],
                PyConstValue::LiteralList(list) if !list.is_empty() => {
                    list.iter().map(String::as_str).collect()
                }
                _ => return,
            };
            // Remove the provisional `unresolved-signature` finding at this call site.
            let mut new_findings = Vec::new();
            for raw in values {
                let mut loc = site.loc.clone();
                loc.confidence = resolved.confidence;
                loc.snippet = Some(resolved.context.clone());
                if let Some(f) =
                    emit_jwa_finding(loc, symbol, raw, function, *bits, site.provider.clone())
                {
                    new_findings.push(f);
                }
            }
            if !new_findings.is_empty() {
                if let Some(pos) = findings.iter().position(|f| {
                    f.name == format!("{}signature", crate::finding::UNRESOLVED_PREFIX)
                        && f.location.path == site.loc.path
                        && f.location.line == site.loc.line
                        && f.location.offset == site.loc.offset
                        && f.location.snippet.as_deref() == Some(expr_text.as_str())
                }) {
                    findings.remove(pos);
                }
                findings.extend(new_findings);
            }
        }
        PendingPyKind::HmacDigest {
            target_path,
            symbol,
            replace_fallback_name,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let raw_digest = match &resolved.value {
                PyConstValue::Literal(s) => Some(s.as_str()),
                PyConstValue::AlgorithmPath(p) => p
                    .strip_prefix("hashlib.")
                    .or_else(|| p.strip_prefix("cryptography.hazmat.primitives.hashes."))
                    .or_else(|| p.strip_prefix("Crypto.Hash."))
                    .or_else(|| p.strip_prefix("Cryptodome.Hash.")),
                _ => None,
            };
            let Some(raw) = raw_digest else { return };
            let mut loc = site.loc.clone();
            loc.confidence = resolved.confidence;
            loc.snippet = Some(resolved.context);
            let Some(new_finding) = resolve_hmac_finding(loc, symbol, raw, site.provider.clone())
            else {
                return;
            };
            if let Some(pos) = findings.iter().position(|f| {
                f.name == *replace_fallback_name
                    && f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
            }) {
                findings[pos] = new_finding;
            } else {
                findings.push(new_finding);
            }
        }
        PendingPyKind::HashlibNew {
            target_path,
            symbol,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let PyConstValue::Literal(raw) = resolved.value else {
                return;
            };
            let clean = raw.replace('_', "-");
            let Some((canonical, entry)) = lookup_algorithm(&clean.to_uppercase()) else {
                return;
            };
            if !matches!(
                entry,
                CryptoType::Algorithm {
                    primitive: "hash" | "xof",
                    ..
                }
            ) {
                return;
            }
            let mut loc = site.loc.clone();
            loc.confidence = resolved.confidence;
            loc.snippet = Some(resolved.context);
            findings.push(Finding {
                direct_algorithm: None,
                provider_purl: site.provider.clone(),
                kind: FindingKind::Asset,
                name: canonical,
                description: format!("Detected use of {symbol}"),
                properties: Some(entry.into_properties()),
                purl: None,
                location: loc,
            });
        }
        PendingPyKind::Pbkdf2Hmac {
            hash_target,
            resolved_hash,
            iter_target,
            resolved_iter,
            symbol,
        } => {
            let mut hash_name = resolved_hash.clone();
            let mut iterations = *resolved_iter;
            let mut conf = Confidence::Direct;
            let mut contexts = Vec::new();
            let mut resolved_any = false;

            if hash_name.is_none()
                && let Some(target) = hash_target.as_deref()
                && let Some(res) = index.resolve_path(ctx_idx, target, 0, visited)
                && let PyConstValue::Literal(s) = res.value
            {
                let clean = s.to_ascii_uppercase().replace('_', "-");
                if let Some((canonical, _)) = lookup_algorithm(&clean) {
                    hash_name = Some(canonical);
                    conf = conf.min(res.confidence);
                    contexts.push(res.context);
                    resolved_any = true;
                }
            }
            if iterations.is_none()
                && let Some(target) = iter_target.as_deref()
                && let Some(res) = index.resolve_path(ctx_idx, target, 0, visited)
                && let PyConstValue::Integer(n) = res.value
            {
                iterations = Some(n);
                conf = conf.min(res.confidence);
                contexts.push(res.context);
                resolved_any = true;
            }
            if !resolved_any {
                return;
            }
            let full = match (hash_name, iterations) {
                (Some(h), Some(i)) => format!("PBKDF2-{h}-{i}"),
                (Some(h), None) => format!("PBKDF2-{h}"),
                (None, Some(i)) => format!("PBKDF2-{i}"),
                (None, None) => return,
            };
            if let Some(existing) = findings.iter_mut().find(|f| {
                f.name.starts_with("PBKDF2")
                    && f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
            }) {
                existing.name = full;
                existing.location.confidence = existing.location.confidence.min(conf);
                existing.location.snippet = Some(contexts.join("; "));
            } else {
                let props = lookup_algorithm("PBKDF2")
                    .map(|(_, e)| e.into_properties())
                    .unwrap();
                let mut loc = site.loc.clone();
                loc.confidence = conf;
                loc.snippet = Some(contexts.join("; "));
                findings.push(Finding {
                    direct_algorithm: None,
                    provider_purl: site.provider.clone(),
                    kind: FindingKind::Asset,
                    name: full,
                    description: format!("Detected use of {symbol}"),
                    properties: Some(props),
                    purl: None,
                    location: loc,
                });
            }
        }
        PendingPyKind::Scrypt {
            n_target,
            resolved_n,
            r_target,
            resolved_r,
            p_target,
            resolved_p,
        } => {
            let mut n = *resolved_n;
            let mut r = *resolved_r;
            let mut p = *resolved_p;
            let mut conf = Confidence::Direct;
            let mut contexts = Vec::new();
            for (slot, target) in [(&mut n, n_target), (&mut r, r_target), (&mut p, p_target)] {
                if slot.is_none()
                    && let Some(t) = target.as_deref()
                    && let Some(res) = index.resolve_path(ctx_idx, t, 0, visited)
                    && let PyConstValue::Integer(val) = res.value
                {
                    *slot = Some(val);
                    conf = conf.min(res.confidence);
                    contexts.push(res.context);
                }
            }
            let (Some(n), Some(r), Some(p)) = (n, r, p) else {
                return;
            };
            if contexts.is_empty() {
                return;
            }
            if let Some(existing) = findings.iter_mut().find(|f| {
                f.name == "scrypt"
                    && f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
            }) {
                existing.name = format!("scrypt-{n}-{r}-{p}");
                existing.location.confidence = existing.location.confidence.min(conf);
                existing.location.snippet = Some(contexts.join("; "));
            }
        }
        PendingPyKind::KeySize { target_path } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let PyConstValue::Integer(bits) = resolved.value else {
                return;
            };
            if bits == 0 {
                return;
            }
            let mut updated_algo_name: Option<String> = None;
            for f in findings.iter_mut() {
                if f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
                    && f.properties
                        .as_ref()
                        .is_some_and(|p| p.asset_type == "algorithm")
                {
                    f.apply_key_size(bits);
                    f.location.confidence = f.location.confidence.min(resolved.confidence);
                    f.location.snippet = Some(resolved.context.clone());
                    updated_algo_name = Some(f.name.clone());
                }
            }
            for f in findings.iter_mut() {
                if f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
                    && let Some(mat) = f
                        .properties
                        .as_mut()
                        .filter(|p| p.asset_type == "related-crypto-material")
                        .and_then(|p| p.related_crypto_material_properties.as_mut())
                {
                    mat.size = Some(bits);
                    if let Some(ref name) = updated_algo_name {
                        f.direct_algorithm = Some(name.clone().into());
                    }
                    f.location.confidence = f.location.confidence.min(resolved.confidence);
                    f.location.snippet = Some(resolved.context.clone());
                }
            }
        }
        PendingPyKind::EccCurve {
            target_path,
            symbol,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let PyConstValue::Literal(curve_str) = resolved.value else {
                return;
            };
            let Some((alg, prim, curve)) = lookup_pycryptodome_ecc_curve(&curve_str) else {
                return;
            };
            let mut props = lookup_algorithm(&alg.to_ascii_uppercase())
                .map(|(_, e)| e.into_properties())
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
                a.elliptic_curve.clone_from(&curve);
                if let Some(c) = curve.as_deref() {
                    a.classical_security_level = match c {
                        "nist/P-256" => Some(128),
                        "nist/P-384" => Some(192),
                        "nist/P-521" => Some(256),
                        _ => a.classical_security_level,
                    };
                }
                if alg == "EC" {
                    a.nist_quantum_security_level = Some(0);
                }
            }
            for f in findings.iter_mut() {
                if f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
                {
                    let asset_type = f
                        .properties
                        .as_ref()
                        .map(|p| p.asset_type.as_str())
                        .unwrap_or("");
                    if asset_type == "algorithm" {
                        f.name = alg.into();
                        f.properties = Some(props.clone());
                        f.observe("keygen");
                        f.description = format!("Detected use of {symbol}");
                        f.location.confidence = resolved.confidence;
                        f.location.snippet = Some(resolved.context.clone());
                    } else if asset_type == "related-crypto-material" {
                        f.direct_algorithm = Some(alg.to_string().into());
                        f.location.confidence = resolved.confidence;
                        f.location.snippet = Some(resolved.context.clone());
                    }
                }
            }
        }
        PendingPyKind::Argon2Params {
            base_name,
            mem_target,
            resolved_mem,
            time_target,
            resolved_time,
            par_target,
            resolved_par,
        } => {
            let mut mem = *resolved_mem;
            let mut time = *resolved_time;
            let mut par = *resolved_par;
            let mut conf = Confidence::Direct;
            let mut contexts = Vec::new();
            for (slot, target) in [
                (&mut mem, mem_target),
                (&mut time, time_target),
                (&mut par, par_target),
            ] {
                if slot.is_none()
                    && let Some(t) = target.as_deref()
                    && let Some(res) = index.resolve_path(ctx_idx, t, 0, visited)
                    && let PyConstValue::Integer(val) = res.value
                {
                    *slot = Some(val);
                    conf = conf.min(res.confidence);
                    contexts.push(res.context);
                }
            }
            let (Some(m), Some(t), Some(p)) = (mem, time, par) else {
                return;
            };
            if contexts.is_empty() {
                return;
            }
            if let Some(existing) = findings.iter_mut().find(|f| {
                f.name == *base_name
                    && f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
            }) {
                existing.name = format!("{base_name}-{m}-{t}-{p}");
                existing.location.confidence = existing.location.confidence.min(conf);
                existing.location.snippet = Some(contexts.join("; "));
            }
        }
        PendingPyKind::BcryptCost { target_path } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let PyConstValue::Integer(cost) = resolved.value else {
                return;
            };
            if let Some(existing) = findings.iter_mut().find(|f| {
                f.name == "bcrypt"
                    && f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
            }) {
                existing.name = format!("bcrypt-{cost}");
                existing.location.confidence =
                    existing.location.confidence.min(resolved.confidence);
                existing.location.snippet = Some(resolved.context);
            }
        }
        PendingPyKind::PyCryptodomePbkdf2 { target_path } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let PyConstValue::Integer(count) = resolved.value else {
                return;
            };
            if let Some(existing) = findings.iter_mut().find(|f| {
                f.name == "PBKDF2"
                    && f.location.path == site.loc.path
                    && f.location.line == site.loc.line
                    && f.location.offset == site.loc.offset
            }) {
                existing.name = format!("PBKDF2-{count}");
                existing.location.confidence =
                    existing.location.confidence.min(resolved.confidence);
                existing.location.snippet = Some(resolved.context);
            }
        }
        PendingPyKind::LibOqs {
            target_path,
            symbol,
            primitive,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let PyConstValue::Literal(alg) = resolved.value else {
                return;
            };
            if !is_known_pqc_algorithm(&alg) {
                return;
            }
            let (canonical, mut props) = lookup_algorithm(&alg.to_ascii_uppercase())
                .map(|(c, e)| (c, e.into_properties()))
                .unwrap_or_else(|| {
                    (
                        alg,
                        CryptoProperties {
                            asset_type: "algorithm".into(),
                            oid: None,
                            related_crypto_material_properties: None,
                            protocol_properties: None,
                            certificate_properties: None,
                            algorithm_properties: Some(AlgorithmProperties {
                                primitive: Some(primitive.clone()),
                                ..Default::default()
                            }),
                        },
                    )
                });
            if let Some(a) = props.algorithm_properties.as_mut() {
                a.primitive = Some(primitive.clone());
            }
            let mut loc = site.loc.clone();
            loc.confidence = resolved.confidence;
            loc.snippet = Some(resolved.context);
            findings.push(Finding {
                direct_algorithm: None,
                provider_purl: site.provider.clone(),
                kind: FindingKind::Asset,
                name: canonical,
                description: format!("Detected use of {symbol}"),
                properties: Some(props),
                purl: None,
                location: loc,
            });
        }
        PendingPyKind::PasslibScheme {
            target_path,
            symbol,
            function,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let schemes: Vec<&str> = match &resolved.value {
                PyConstValue::Literal(s) => vec![s.as_str()],
                PyConstValue::LiteralList(list) => list.iter().map(String::as_str).collect(),
                _ => return,
            };
            for scheme in schemes {
                let mut loc = site.loc.clone();
                loc.confidence = resolved.confidence;
                loc.snippet = Some(resolved.context.clone());
                if let Some(f) = emit_passlib_scheme_finding(
                    loc,
                    symbol,
                    scheme,
                    function.as_deref(),
                    site.provider.clone(),
                ) {
                    findings.push(f);
                }
            }
        }
        PendingPyKind::PasslibHasherCall {
            target_path,
            method,
            symbol,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let PyConstValue::AlgorithmPath(p) = resolved.value else {
                return;
            };
            let Some(scheme) = p.strip_prefix("passlib.hash.") else {
                return;
            };
            let function = match method.as_str() {
                "hash" | "encrypt" => Some("digest"),
                "verify" => Some("verify"),
                "using" | "identify" => None,
                _ => return,
            };
            let mut loc = site.loc.clone();
            loc.confidence = resolved.confidence;
            loc.snippet = Some(resolved.context);
            if let Some(f) = emit_passlib_scheme_finding(
                loc,
                symbol,
                scheme,
                function,
                Some(pypi::PASSLIB.into()),
            ) {
                findings.push(f);
            }
        }
        PendingPyKind::AlgorithmCall {
            target_path,
            symbol,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let PyConstValue::AlgorithmPath(p) = resolved.value else {
                return;
            };
            let (raw_name, provider) = if let Some(h) = p.strip_prefix("hashlib.") {
                let norm = if h.starts_with("shake_") {
                    h.replace('_', "")
                } else {
                    h.replace('_', "-")
                };
                (norm, Some(pypi::PYTHON_STDLIB.into()))
            } else if let Some(h) = p.strip_prefix("cryptography.hazmat.primitives.hashes.") {
                (h.replace('_', "-"), Some(pypi::PYCA.into()))
            } else if let Some(h) = p
                .strip_prefix("Crypto.Hash.")
                .or_else(|| p.strip_prefix("Cryptodome.Hash."))
            {
                (h.replace('_', "-"), Some(pypi::PYCRYPTODOME.into()))
            } else {
                return;
            };
            let Some((canonical, entry)) = lookup_algorithm(&raw_name.to_uppercase()) else {
                return;
            };
            if !matches!(
                entry,
                CryptoType::Algorithm {
                    primitive: "hash" | "xof",
                    ..
                }
            ) {
                return;
            }
            let mut loc = site.loc.clone();
            loc.confidence = resolved.confidence;
            loc.snippet = Some(resolved.context);
            findings.push(Finding {
                direct_algorithm: None,
                provider_purl: provider,
                kind: FindingKind::Asset,
                name: canonical,
                description: format!("Detected use of {symbol}"),
                properties: Some(entry.into_properties()),
                purl: None,
                location: loc,
            });
        }
        PendingPyKind::DjangoPasswordHasher { target_path } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            let paths: Vec<&str> = match &resolved.value {
                PyConstValue::Literal(s) => vec![s.as_str()],
                PyConstValue::LiteralList(list) => list.iter().map(String::as_str).collect(),
                _ => return,
            };
            for class_path in paths {
                if lookup_django_hasher(class_path).is_some() {
                    let mut loc = site.loc.clone();
                    loc.confidence = Confidence::ConfigurationDefault;
                    loc.snippet = Some(resolved.context.clone());
                    findings.extend(emit_django_hasher_findings(&loc, class_path));
                }
            }
        }
        PendingPyKind::PycaArg {
            target_path,
            symbol,
            call_kind,
        } => {
            let Some(resolved) = index.resolve_path(ctx_idx, target_path, 0, visited) else {
                return;
            };
            match call_kind {
                PycaPendingKind::EcKeygen => {
                    let curve = match &resolved.value {
                        PyConstValue::AlgorithmPath(p) => p
                            .strip_prefix("cryptography.hazmat.primitives.asymmetric.ec.")
                            .and_then(|c| match c {
                                "SECP192R1" => Some("nist/P-192"),
                                "SECP224R1" => Some("nist/P-224"),
                                "SECP256R1" => Some("nist/P-256"),
                                "SECP384R1" => Some("nist/P-384"),
                                "SECP521R1" => Some("nist/P-521"),
                                "SECP256K1" => Some("secg/secp256k1"),
                                _ => None,
                            }),
                        _ => None,
                    };
                    let Some(curve) = curve else { return };
                    for f in findings.iter_mut() {
                        if f.location.path == site.loc.path
                            && f.location.line == site.loc.line
                            && f.location.offset == site.loc.offset
                            && let Some(algo) = f
                                .properties
                                .as_mut()
                                .and_then(|p| p.algorithm_properties.as_mut())
                        {
                            algo.elliptic_curve = Some(curve.into());
                            algo.classical_security_level = match curve {
                                "nist/P-256" | "secg/secp256k1" => Some(128),
                                "nist/P-384" => Some(192),
                                "nist/P-521" => Some(256),
                                "nist/P-224" => Some(112),
                                "nist/P-192" => Some(96),
                                _ => algo.classical_security_level,
                            };
                            f.location.confidence = f.location.confidence.min(resolved.confidence);
                            f.location.snippet = Some(resolved.context.clone());
                        }
                    }
                }
                PycaPendingKind::Kdf(base) => {
                    let hash = match &resolved.value {
                        PyConstValue::AlgorithmPath(p) => p
                            .strip_prefix("cryptography.hazmat.primitives.hashes.")
                            .or_else(|| p.strip_prefix("hashlib."))
                            .and_then(|h| {
                                lookup_algorithm(&h.replace('_', "-").to_uppercase())
                                    .map(|(canonical, _)| canonical)
                            }),
                        _ => None,
                    };
                    let Some(hash) = hash else { return };
                    let suffix = if matches!(*base, "ConcatKDF" | "X9.63-KDF" | "KBKDF") {
                        hash.replace("SHA-", "SHA")
                    } else {
                        hash
                    };
                    let full = format!("{base}-{suffix}");
                    if let Some(existing) = findings.iter_mut().find(|f| {
                        f.name == *base
                            && f.location.path == site.loc.path
                            && f.location.line == site.loc.line
                            && f.location.offset == site.loc.offset
                    }) {
                        existing.name = full;
                        existing.location.confidence =
                            existing.location.confidence.min(resolved.confidence);
                        existing.location.snippet = Some(resolved.context);
                    }
                }
                PycaPendingKind::Mac(base) => {
                    let hash = match &resolved.value {
                        PyConstValue::AlgorithmPath(p) => p
                            .strip_prefix("cryptography.hazmat.primitives.hashes.")
                            .or_else(|| p.strip_prefix("hashlib."))
                            .map(|h| h.replace('_', "-")),
                        _ => None,
                    };
                    let Some(hash) = hash else { return };
                    let mut loc = site.loc.clone();
                    loc.confidence = resolved.confidence;
                    loc.snippet = Some(resolved.context);
                    if *base == "HMAC"
                        && let Some(new_finding) =
                            resolve_hmac_finding(loc, symbol, &hash, site.provider.clone())
                    {
                        if let Some(pos) = findings.iter().position(|f| {
                            f.name == "HMAC"
                                && f.location.path == site.loc.path
                                && f.location.line == site.loc.line
                                && f.location.offset == site.loc.offset
                        }) {
                            findings[pos] = new_finding;
                        } else {
                            findings.push(new_finding);
                        }
                    }
                }
            }
        }
    }
}
