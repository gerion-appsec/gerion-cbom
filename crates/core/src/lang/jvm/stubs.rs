// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Mocking DSL blocks. A call written inside a stubbing or verification block of
//! Mockito, mockito-kotlin or `MockK` names the call to stub or check; the test does not make
//! it there. The walk enters such a block as a *stub*: the frontends skip the JVM handlers for
//! every call and field access inside it, so it emits no finding and records no project fact,
//! and [`drop_stub_findings`] removes the query findings whose site lies inside one.
//!
//! A stub is, in a file that imports `org.mockito` (Mockito, mockito-kotlin) or `io.mockk`:
//!
//! - Mockito: a call of `when` (`when(…)`, `Mockito.when(…)`, `` `when`(…) ``,
//!   `doReturn(x).when(mock)`, a `MockedStatic`'s `when(() -> …)`), mockito-kotlin's
//!   `whenever(…)` and BDD `given(…)`, with their arguments;
//! - `MockK`: `every`, `verify`, `excludeRecords`, `verifyAll`, `verifyOrder`,
//!   `verifySequence` and their `co…` forms, and `justRun`/`coJustRun`, called without a
//!   receiver and with a lambda (`verify(signature)` on a `Signature` stays a call).
//!
//! The right-hand side of `returns`/`answers` and the arguments of `thenReturn` are outside
//! the block and stay uses: an `answers { … }` body runs when the stub is called. A call on a
//! `verify(mock)` receiver (`verify(cipher).doFinal(…)`) needs no rule: the handlers know no
//! value for that receiver.

use super::{JvmAnalysis, JvmSyntax};
use crate::finding::{Finding, FindingKind};
use crate::lang::semantic::Role;
use tree_sitter::{Node, Point};

/// Mockito and mockito-kotlin stubbing calls, whose arguments are a stub.
const MOCKITO_STUBS: &[&str] = &["when", "whenever", "given"];

/// `MockK` blocks, whose lambda is a stub.
const MOCKK_BLOCKS: &[&str] = &[
    "every",
    "coEvery",
    "verify",
    "coVerify",
    "verifyAll",
    "coVerifyAll",
    "verifyOrder",
    "coVerifyOrder",
    "verifySequence",
    "coVerifySequence",
    "excludeRecords",
    "coExcludeRecords",
    "justRun",
    "coJustRun",
];

/// Whether the site `(row, column)` lies in one of `spans` (start inclusive, end exclusive).
fn in_spans(spans: &[(Point, Point)], at: Point) -> bool {
    spans.iter().any(|&(start, end)| start <= at && at < end)
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// Whether the walk is inside a stub.
    pub(in crate::lang) fn in_stub(&self) -> bool {
        self.java.stub_depth > 0
    }

    /// Enters the call `n` as a stub when it is one; returns whether it did, so that the
    /// frontend calls [`Self::exit_stub`] on leaving it.
    pub(in crate::lang) fn enter_stub(&mut self, n: Node<'_>) -> bool {
        if !self.is_stub_call(n) {
            return false;
        }
        self.java.stub_depth += 1;
        self.java
            .stub_spans
            .push((n.start_position(), n.end_position()));
        true
    }

    /// Leaves a stub entered by [`Self::enter_stub`].
    pub(in crate::lang) fn exit_stub(&mut self) {
        self.java.stub_depth = self.java.stub_depth.saturating_sub(1);
    }

    /// Whether the call `n` is a Mockito stubbing call or a `MockK` block (module docs). The
    /// file's mock libraries are read once, at its first call: imports precede every call.
    fn is_stub_call(&mut self, n: Node<'_>) -> bool {
        let (mockito, mockk) = match self.java.mock_libraries {
            Some(libraries) => libraries,
            None => {
                let libraries = (
                    self.imports_from("org.mockito"),
                    self.imports_from("io.mockk"),
                );
                self.java.mock_libraries = Some(libraries);
                libraries
            }
        };
        if !mockito && !mockk {
            return false;
        }
        let Some(call) = S::method_call(n, self.core.code) else {
            return false;
        };
        let Some(name) = call.name else {
            return false;
        };
        let name = self.core.code[name.byte_range()].trim_matches('`');
        if MOCKITO_STUBS.contains(&name) {
            return mockito;
        }
        mockk
            && MOCKK_BLOCKS.contains(&name)
            && call.receiver.is_none()
            && S::arguments(n)
                .iter()
                .any(|a| S::role(a.kind()) == Role::Lambda)
    }
}

/// Drops the findings other than libraries whose site lies in one of `spans`, the stubs of
/// the file the findings belong to.
pub(in crate::lang) fn drop_stub_findings(spans: &[(Point, Point)], findings: &mut Vec<Finding>) {
    if spans.is_empty() {
        return;
    }
    findings.retain(|f| {
        f.kind == FindingKind::Library
            || f.location.line == 0
            || !in_spans(
                spans,
                Point {
                    row: f.location.line - 1,
                    column: f.location.offset,
                },
            )
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_include_their_start_and_exclude_their_end() {
        let span = (Point { row: 2, column: 4 }, Point { row: 4, column: 1 });
        let at = |row, column| in_spans(&[span], Point { row, column });
        assert!(at(2, 4));
        assert!(at(3, 0));
        assert!(at(4, 0));
        assert!(!at(4, 1));
        assert!(!at(2, 3));
        assert!(!in_spans(&[], Point { row: 2, column: 4 }));
    }
}
