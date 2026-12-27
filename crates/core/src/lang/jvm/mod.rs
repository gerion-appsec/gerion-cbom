// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! JVM handlers of the semantic pass, shared by the JVM languages.
//!
//! - `call`: the syntax adapter, [`CallSite`] and [`JvmSyntax`]; a JVM grammar implements
//!   `JvmSyntax` (`JavaGrammar` in `lang/java/syntax.rs`). `decl`: the structs of its
//!   declaration view ([`ClassDecl`], [`FunctionDecl`], [`VariableDecl`], …).
//! - `analysis`: [`JvmAnalysis`], the state of one walk over a JVM file, generic over the
//!   grammar; `JavaAnalysis` is its tree-sitter-java instance.
//! - `jca`: the JCA/JCE core; `jose`: the JOSE libraries; `libraries`: Bouncy Castle,
//!   liboqs-java, Shiro, Spring Security, `WebAuthn4J`, XML-DSig, `OpenSAML` and Tink;
//!   `android`: the Android keystore and `AndroidX` Security; `okhttp`: `OkHttp` TLS and pinning,
//!   Okio hashing; `tls`: TLS through Apache `HttpClient`, Netty and `HttpsURLConnection`.
//! - `names`: JCA algorithm strings (`parse_jca_string`, re-exported as
//!   `crate::utils::parse_jca_string`), curves and liboqs names.
//! - `project` and `values`: the per-file project facts and their cross-file resolution.
//! - `random`: the predictable-random rules (`java.util.Random` and friends at security uses).
//! - `stubs`: Mockito and `MockK` stubbing and verification blocks, which are not uses.
//!
//! The handlers are `impl<S: JvmSyntax> JvmAnalysis<'_, S>` blocks. The walk reaches them
//! through the Java frontend's hooks (`semantic::java_frontend`), so dispatch is static. Every
//! module here reads syntax only through `JvmSyntax`, `Grammar` and `TaintSyntax`: no
//! tree-sitter-java node kind or field name appears in `lang/jvm`.

mod analysis;
mod android;
mod call;
mod decl;
mod jca;
mod jose;
mod libraries;
pub(crate) mod names;
mod okhttp;
mod project;
mod random;
mod stubs;
mod tls;
pub(in crate::lang) mod values;

pub(in crate::lang) use analysis::{JavaAnalysis, JvmAnalysis, TopLevel};
pub(in crate::lang) use call::{CallSite, FieldAccess, JvmSyntax, MethodCall};
pub(in crate::lang) use decl::{
    Annotation, Assignment, BodyBinding, ClassDecl, Delegation, FunctionDecl, FunctionKind,
    Modifiers, ParamExtra, PrimaryConstructor, PrimaryParam, VariableDecl, VariableScope,
};
pub(in crate::lang) use libraries::parameter_set;
pub(in crate::lang) use project::JavaContext;
pub(in crate::lang) use stubs::drop_stub_findings;
