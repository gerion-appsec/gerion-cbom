// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `ScopedMap`: the name table of the shared walk, with an undo journal so that a scope or a
//! branch returns to its earlier state without copying the table.
//!
//! While a [`Mark`] is open, each write records the value it replaced. Restoring the mark undoes
//! those writes in reverse order, so its cost is the number of writes since the mark rather than
//! the size of the table. The walk ([`super::walk`]) uses it for `SemanticCore::bindings` and
//! `SemanticCore::binding_confidence`; the tests below check it against the clone-based
//! semantics it replaced.

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::mem;

/// A `String`-keyed map that can return to a [`Mark`] without a copy.
///
/// Equality compares the entries only: the journal is empty whenever no mark is open.
#[derive(Debug, Clone)]
pub(in crate::lang) struct ScopedMap<V> {
    /// The current entries.
    map: HashMap<String, V>,
    /// For each write while a mark is open: the key and the value it replaced (`None` when the
    /// key was absent).
    journal: Vec<(String, Option<V>)>,
    /// How many marks are open; writes are journaled only when this is positive.
    open: usize,
}

/// A point in a [`ScopedMap`]'s history, returned by [`ScopedMap::mark`]. It must be closed with
/// [`ScopedMap::restore`] or [`ScopedMap::restore_keeping_existing`], innermost first.
#[derive(Debug)]
#[must_use]
pub(in crate::lang) struct Mark(usize);

impl<V> Default for ScopedMap<V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            journal: Vec::new(),
            open: 0,
        }
    }
}

impl<V: PartialEq> PartialEq for ScopedMap<V> {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl<V: Clone + PartialEq> ScopedMap<V> {
    /// The value of `key`.
    pub(in crate::lang) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        String: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.get(key)
    }

    /// Whether `key` has a value.
    pub(in crate::lang) fn contains_key<Q>(&self, key: &Q) -> bool
    where
        String: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.contains_key(key)
    }

    /// Whether the map has no entries.
    #[cfg(test)]
    pub(in crate::lang) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Sets `key` to `value`, journaling the replaced value while a mark is open.
    pub(in crate::lang) fn insert(&mut self, key: String, value: V) {
        if let Some(slot) = self.map.get_mut(&key) {
            let old = mem::replace(slot, value);
            if self.open > 0 {
                self.journal.push((key, Some(old)));
            }
        } else {
            if self.open > 0 {
                self.journal.push((key.clone(), None));
            }
            self.map.insert(key, value);
        }
    }

    /// Removes `key`, journaling the removed value while a mark is open.
    pub(in crate::lang) fn remove<Q>(&mut self, key: &Q)
    where
        String: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if let Some((key, old)) = self.map.remove_entry(key)
            && self.open > 0
        {
            self.journal.push((key, Some(old)));
        }
    }

    /// Opens a mark at the current state.
    pub(in crate::lang) fn mark(&mut self) -> Mark {
        self.open += 1;
        Mark(self.journal.len())
    }

    /// Returns to the state at `mark`, which stays open.
    pub(in crate::lang) fn rewind(&mut self, mark: &Mark) {
        self.undo_to(mark.0);
    }

    /// Undoes the journaled writes after position `start`, newest first.
    fn undo_to(&mut self, start: usize) {
        for (key, old) in self.journal.drain(start..).rev() {
            match old {
                Some(value) => {
                    self.map.insert(key, value);
                }
                None => {
                    self.map.remove(&key);
                }
            }
        }
    }

    /// Returns to the state at `mark` and closes it.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "taking the mark closes it, so it cannot be restored twice"
    )]
    pub(in crate::lang) fn restore(&mut self, mark: Mark) {
        self.undo_to(mark.0);
        self.open -= 1;
    }

    /// Returns to the state at `mark` and closes it, but keeps the current value of each key that
    /// had a value at the mark (the updates of a statement block to outer names).
    pub(in crate::lang) fn restore_keeping_existing(&mut self, mark: Mark) {
        let mut seen = HashSet::new();
        let mut kept = Vec::new();
        for (key, old) in &self.journal[mark.0..] {
            if seen.insert(key.as_str())
                && old.is_some()
                && let Some(current) = self.map.get(key)
            {
                kept.push((key.clone(), current.clone()));
            }
        }
        self.restore(mark);
        for (key, value) in kept {
            self.insert(key, value);
        }
    }

    /// The value `key` had at `mark`.
    pub(in crate::lang) fn value_at<'s>(&'s self, mark: &Mark, key: &str) -> Option<&'s V> {
        self.journal[mark.0..]
            .iter()
            .find(|(k, _)| k == key)
            .map_or_else(|| self.map.get(key), |(_, old)| old.as_ref())
    }

    /// The keys that have a value now that differs from their value at `mark` (including keys
    /// added since), in arbitrary order.
    pub(in crate::lang) fn changed_since(&self, mark: &Mark) -> Vec<&str> {
        let mut first: HashMap<&str, Option<&V>> = HashMap::new();
        for (key, old) in &self.journal[mark.0..] {
            first.entry(key.as_str()).or_insert(old.as_ref());
        }
        first
            .into_iter()
            .filter(|(key, old)| self.map.get(*key).is_some_and(|now| *old != Some(now)))
            .map(|(key, _)| key)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic linear congruential generator (Knuth's MMIX constants), so the test needs
    /// no dependency and every failure reproduces.
    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % n
        }
    }

    /// What the walk does at a scope or branch.
    #[derive(Clone, Copy, Debug)]
    enum Kind {
        /// Function, type, lambda or for-each: every change is undone.
        Scope,
        /// Statement block: updates to keys that existed before survive.
        Block,
        /// Branch: each child starts from the state before; changed keys become unknown, and a
        /// guard may set one key.
        Branch,
    }

    /// One open scope in the clone-based model.
    struct CloneFrame {
        kind: Kind,
        saved: HashMap<String, u8>,
        changes: HashSet<String>,
    }

    /// One open scope in the journal-based implementation.
    struct JournalFrame {
        kind: Kind,
        mark: Mark,
        changes: HashSet<String>,
    }

    const UNKNOWN: u8 = 0;
    const KEYS: u64 = 6;
    const VALUES: u64 = 4;

    /// The same semantics by copying the table, step by step: the reference to compare with.
    #[derive(Default)]
    struct CloneModel {
        map: HashMap<String, u8>,
        frames: Vec<CloneFrame>,
    }

    impl CloneModel {
        fn open(&mut self, kind: Kind) {
            self.frames.push(CloneFrame {
                kind,
                saved: self.map.clone(),
                changes: HashSet::new(),
            });
        }

        /// A branch child begins: back to the state before the branch.
        fn begin_child(&mut self) {
            if let Some(frame) = self
                .frames
                .last()
                .filter(|f| matches!(f.kind, Kind::Branch))
            {
                self.map.clone_from(&frame.saved);
            }
        }

        /// A branch child ends: record the changed keys.
        fn end_child(&mut self) {
            let map = &self.map;
            if let Some(frame) = self
                .frames
                .last_mut()
                .filter(|f| matches!(f.kind, Kind::Branch))
            {
                frame.changes.extend(
                    map.iter()
                        .filter(|(k, v)| frame.saved.get(*k) != Some(*v))
                        .map(|(k, _)| k.clone()),
                );
            }
        }

        fn close(&mut self, guard: Option<(String, u8)>) {
            let frame = self.frames.pop().expect("an open frame");
            let mut old = frame.saved;
            match frame.kind {
                Kind::Scope => {}
                Kind::Block => {
                    for (key, value) in &mut old {
                        if let Some(updated) = self.map.get(key) {
                            *value = *updated;
                        }
                    }
                }
                Kind::Branch => {
                    for key in frame.changes {
                        old.insert(key, UNKNOWN);
                    }
                    if let Some((key, value)) = guard {
                        old.insert(key, value);
                    }
                }
            }
            self.map = old;
        }
    }

    /// The same steps on `ScopedMap`, as the walk now performs them.
    #[derive(Default)]
    struct JournalModel {
        map: ScopedMap<u8>,
        frames: Vec<JournalFrame>,
    }

    impl JournalModel {
        fn open(&mut self, kind: Kind) {
            let mark = self.map.mark();
            self.frames.push(JournalFrame {
                kind,
                mark,
                changes: HashSet::new(),
            });
        }

        fn begin_child(&mut self) {
            if let Some(frame) = self
                .frames
                .last()
                .filter(|f| matches!(f.kind, Kind::Branch))
            {
                self.map.rewind(&frame.mark);
            }
        }

        fn end_child(&mut self) {
            if let Some(frame) = self
                .frames
                .last_mut()
                .filter(|f| matches!(f.kind, Kind::Branch))
            {
                frame.changes.extend(
                    self.map
                        .changed_since(&frame.mark)
                        .into_iter()
                        .map(String::from),
                );
            }
        }

        fn close(&mut self, guard: Option<(String, u8)>) {
            let frame = self.frames.pop().expect("an open frame");
            match frame.kind {
                Kind::Scope => self.map.restore(frame.mark),
                Kind::Block => self.map.restore_keeping_existing(frame.mark),
                Kind::Branch => {
                    self.map.restore(frame.mark);
                    for key in frame.changes {
                        self.map.insert(key, UNKNOWN);
                    }
                    if let Some((key, value)) = guard {
                        self.map.insert(key, value);
                    }
                }
            }
        }
    }

    fn key(rng: &mut Lcg) -> String {
        format!("k{}", rng.below(KEYS))
    }

    /// Random walks of writes, removals, nested scopes, blocks and branches leave both models with
    /// the same entries after every step, and `value_at` agrees with the saved copy.
    #[test]
    fn journal_matches_clone_semantics_on_random_sequences() {
        for seed in 0..2_000_u64 {
            let mut rng = Lcg(seed);
            let mut clone = CloneModel::default();
            let mut journal = JournalModel::default();
            // Per open frame: whether a child is being walked (false once the children are
            // done and the node's own hooks run, which may still write).
            let mut in_child: Vec<bool> = Vec::new();
            for step in 0..200 {
                match rng.below(10) {
                    0..=3 => {
                        let (k, v) = (key(&mut rng), u8::try_from(rng.below(VALUES)).unwrap());
                        clone.map.insert(k.clone(), v);
                        journal.map.insert(k, v);
                    }
                    4 => {
                        let k = key(&mut rng);
                        clone.map.remove(&k);
                        journal.map.remove(&k);
                    }
                    5 | 6 if clone.frames.len() < 8 => {
                        let kind = match rng.below(3) {
                            0 => Kind::Scope,
                            1 => Kind::Block,
                            _ => Kind::Branch,
                        };
                        clone.open(kind);
                        journal.open(kind);
                        clone.begin_child();
                        journal.begin_child();
                        in_child.push(true);
                    }
                    7 if in_child.last() == Some(&true) => {
                        clone.end_child();
                        journal.end_child();
                        if rng.below(2) == 0 {
                            clone.begin_child();
                            journal.begin_child();
                        } else {
                            *in_child.last_mut().unwrap() = false;
                        }
                    }
                    _ if !clone.frames.is_empty() => {
                        if in_child.pop() == Some(true) {
                            clone.end_child();
                            journal.end_child();
                        }
                        let guard = (rng.below(3) == 0)
                            .then(|| (key(&mut rng), u8::try_from(rng.below(VALUES)).unwrap()));
                        clone.close(guard.clone());
                        journal.close(guard);
                    }
                    _ => {}
                }
                assert_eq!(clone.map, journal.map.map, "seed {seed}, step {step}");
                if let (Some(c), Some(j)) = (clone.frames.last(), journal.frames.last()) {
                    for k in 0..KEYS {
                        let k = format!("k{k}");
                        assert_eq!(
                            c.saved.get(&k),
                            journal.map.value_at(&j.mark, &k),
                            "seed {seed}, step {step}, value_at {k}"
                        );
                    }
                }
            }
            while !clone.frames.is_empty() {
                if in_child.pop() == Some(true) {
                    clone.end_child();
                    journal.end_child();
                }
                clone.close(None);
                journal.close(None);
                assert_eq!(clone.map, journal.map.map, "seed {seed}, closing");
            }
            assert!(journal.map.journal.is_empty(), "seed {seed}: journal left");
            assert_eq!(journal.map.open, 0, "seed {seed}: mark left open");
        }
    }

    /// Without an open mark nothing is journaled, so the top level of a file costs nothing extra.
    #[test]
    fn writes_without_a_mark_are_not_journaled() {
        let mut map = ScopedMap::default();
        map.insert("a".to_string(), 1);
        map.insert("a".to_string(), 2);
        map.remove("a");
        assert!(map.journal.is_empty());
        let mark = map.mark();
        map.insert("a".to_string(), 3);
        assert_eq!(map.changed_since(&mark), vec!["a"]);
        map.restore(mark);
        assert!(map.is_empty());
        assert!(map.journal.is_empty());
    }
}
