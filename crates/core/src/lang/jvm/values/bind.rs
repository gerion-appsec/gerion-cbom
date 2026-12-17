// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Binds the calls of a project to the declarations they reach, before values are followed.
//!
//! A file records a call as it is written: the class as named there (`Outer.Inner`), the
//! arguments in call order. Only the project knows the declaration, so this pass rewrites a
//! call to the declared key with one origin per parameter: named arguments go to their
//! parameter and omitted ones take their default value (Kotlin). What reaches a constructor
//! without a readable call of it (a constructor reference, a call no signature fits) becomes a
//! call with unknown arguments, so the unresolved asset stays.

use super::{CONSTRUCTOR, CallFact, Callee, MethodFact, Origin, ValueFacts};
use std::collections::HashMap;

/// The parameters of a Kotlin function or constructor, as its callers may name or omit them.
#[derive(Debug)]
pub(super) struct Signature {
    pub(super) names: Vec<String>,
    /// The origin of each parameter's default value; `None` for a required parameter.
    pub(super) defaults: Vec<Option<Origin>>,
    pub(super) vararg: Option<usize>,
}

/// What a parameter the call omits takes.
#[derive(Clone, Copy, PartialEq)]
enum Omitted {
    Default,
    /// `copy(…)` of a data class keeps the value the constructor already received.
    Kept,
}

impl Signature {
    /// Whether a call with `arity` arguments may fit.
    pub(super) fn accepts(&self, arity: usize) -> bool {
        let optional = |i: usize| self.defaults[i].is_some() || self.vararg == Some(i);
        let required = (0..self.names.len()).filter(|i| !optional(*i)).count();
        arity >= required && (self.vararg.is_some() || arity <= self.names.len())
    }

    /// One origin per parameter for the arguments of `call`; `None` when they do not fit.
    fn place(&self, call: &CallFact, arity: usize, omitted: Omitted) -> Option<Vec<Origin>> {
        let mut slots: Vec<Option<Origin>> = vec![None; self.names.len()];
        let mut next = 0;
        for i in 0..arity {
            let index = if call.trailing_lambda && i + 1 == arity {
                self.names.len().checked_sub(1)?
            } else if let Some(Some(name)) = call.names.get(i) {
                self.names.iter().position(|p| p == name)?
            } else {
                next
            };
            let slot = slots.get_mut(index)?;
            if self.vararg == Some(index) {
                *slot = Some(Origin::Unknown);
                next = index;
                continue;
            }
            if slot.is_some() {
                return None;
            }
            *slot = Some(call.args.get(i).cloned().unwrap_or(Origin::Unknown));
            next = index + 1;
        }
        slots
            .into_iter()
            .enumerate()
            .map(|(i, slot)| match (slot, omitted) {
                (Some(origin), _) => Some(origin),
                (None, Omitted::Kept) => Some(Origin::Either(Vec::new())),
                (None, Omitted::Default) if self.vararg == Some(i) => Some(Origin::Unknown),
                (None, Omitted::Default) => self.defaults[i].clone(),
            })
            .collect()
    }
}

/// The declarations that calls bind to.
#[derive(Debug, Default)]
struct Declarations<'f> {
    /// Constructors by class.
    constructors: HashMap<&'f str, Vec<&'f MethodFact>>,
    /// Functions with a [`Signature`], by owner, then name.
    functions: HashMap<&'f str, HashMap<&'f str, Vec<&'f MethodFact>>>,
    /// Constructors of data classes, with their file.
    data: Vec<(usize, &'f MethodFact)>,
    /// Keys of nested classes by package and enclosing types (`p.Outer.Inner`).
    nested: HashMap<String, &'f str>,
}

impl<'f> Declarations<'f> {
    fn new(files: &'f [ValueFacts]) -> Self {
        let mut out = Self::default();
        for (f, file) in files.iter().enumerate() {
            for m in &file.methods {
                if m.key.1 == CONSTRUCTOR {
                    out.constructors.entry(&m.key.0).or_default().push(m);
                    if m.data {
                        out.data.push((f, m));
                    }
                } else if m.signature.is_some() {
                    out.functions
                        .entry(&m.key.0)
                        .or_default()
                        .entry(&m.key.1)
                        .or_default()
                        .push(m);
                }
            }
            for (path, key) in &file.nested {
                // `Outer.Mid.Inner` is also `Mid.Inner` inside `Outer`.
                let mut rest = path.as_str();
                while rest.contains('.') {
                    out.nested.insert(qualified(&file.package, rest), key);
                    rest = rest.split_once('.').map_or("", |(_, r)| r);
                }
            }
        }
        out
    }

    /// The declared class that `class`, as written in `package`, names.
    fn class(&self, class: &str, package: &str) -> Option<(&'f str, &[&'f MethodFact])> {
        let get = |name: &str| {
            self.constructors
                .get_key_value(name)
                .map(|(k, v)| (*k, v.as_slice()))
        };
        get(class).or_else(|| {
            if !class.contains('.') {
                return None;
            }
            let nested = self
                .nested
                .get(&qualified(package, class))
                .or_else(|| self.nested.get(class))?;
            get(nested)
        })
    }

    /// Rewrites `call`, made in the file `f` of `package`, to what it reaches; the calls it
    /// stands for beyond the first go to `more`.
    fn bind(&self, call: &mut CallFact, f: usize, package: &str, more: &mut Vec<CallFact>) {
        match &call.callee {
            Callee::Constructors(class) => {
                if let Some((_, declared)) = self.class(class, package) {
                    more.extend(declared.iter().map(|m| call.reaching(m, Vec::new())));
                }
            }
            Callee::Keyed((class, name, arity)) if name == CONSTRUCTOR => {
                if let Some((class, declared)) = self.class(class, package) {
                    let arity = *arity;
                    if let Callee::Keyed(key) = &mut call.callee
                        && key.0 != class
                    {
                        key.0 = class.into();
                    }
                    if !rebind(call, arity, declared) {
                        // A call of this class that no signature reads may reach any of them.
                        more.extend(declared.iter().map(|m| call.reaching(m, Vec::new())));
                    }
                }
            }
            Callee::Keyed((owner, name, arity)) => {
                let arity = *arity;
                if let Some(declared) = self
                    .functions
                    .get(owner.as_str())
                    .and_then(|f| f.get(name.as_str()))
                {
                    rebind(call, arity, declared);
                } else if name == COPY {
                    for (_, m) in self.data.iter().filter(|(_, m)| m.key.0 == *owner) {
                        more.push(
                            call.copying(m, arity)
                                .unwrap_or(call.reaching(m, Vec::new())),
                        );
                    }
                }
            }
            Callee::Unkeyed {
                name,
                arity: Some(arity),
            } if name == COPY => {
                // The receiver's class is unknown: any data class the arguments fit, in this
                // file, or anywhere when they name its properties.
                let named = call.names.iter().filter(|n| n.is_some()).count() == *arity;
                let near = self.data.iter().filter(|(g, _)| named || *g == f);
                more.extend(near.filter_map(|(_, m)| call.copying(m, *arity)));
            }
            Callee::Unkeyed { .. } => {}
        }
    }
}

/// The function that a data class declares to copy an instance with some properties changed.
const COPY: &str = "copy";

impl CallFact {
    /// This call as one of `method` with `args`, one per parameter.
    fn reaching(&self, method: &MethodFact, args: Vec<Origin>) -> Self {
        Self {
            callee: Callee::Keyed(method.key.clone()),
            args,
            names: Vec::new(),
            trailing_lambda: false,
            line: self.line,
            offset: self.offset,
        }
    }

    /// This `copy(…)` call as one of the data class constructor `method`.
    fn copying(&self, method: &MethodFact, arity: usize) -> Option<Self> {
        let signature = method.signature.as_ref().filter(|_| arity > 0)?;
        let args = signature.place(self, arity, Omitted::Kept)?;
        Some(self.reaching(method, args))
    }
}

/// Rewrites `call` to the one of `declared` its arguments fit. False when none or several do.
fn rebind(call: &mut CallFact, arity: usize, declared: &[&MethodFact]) -> bool {
    if call.names.is_empty() && declared.iter().any(|m| m.key.2 == arity) {
        return true;
    }
    let fitting: Vec<(&MethodFact, Vec<Origin>)> = declared
        .iter()
        .filter_map(|m| {
            let args = m.signature.as_ref()?.place(call, arity, Omitted::Default)?;
            Some((*m, args))
        })
        .collect();
    // Kotlin prefers the overload that needs no default value.
    let chosen = match fitting.as_slice() {
        [one] => one,
        several => match several.iter().find(|(m, _)| m.key.2 == arity) {
            Some(exact) => exact,
            None => return false,
        },
    };
    *call = call.reaching(chosen.0, chosen.1.clone());
    true
}

fn qualified(package: &str, name: &str) -> String {
    if package.is_empty() {
        name.into()
    } else {
        format!("{package}.{name}")
    }
}

/// Binds every call of `files` to the declarations of the project.
pub(super) fn bind_calls(files: &mut [ValueFacts]) {
    let mut calls: Vec<Vec<CallFact>> = files
        .iter_mut()
        .map(|f| std::mem::take(&mut f.calls))
        .collect();
    let declarations = Declarations::new(files);
    for (f, list) in calls.iter_mut().enumerate() {
        let mut more = Vec::new();
        for call in list.iter_mut() {
            declarations.bind(call, f, &files[f].package, &mut more);
        }
        list.append(&mut more);
    }
    for (file, list) in files.iter_mut().zip(calls) {
        file.calls = list;
    }
}
