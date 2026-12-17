# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Evaluate the bundled Rego policy, compiled to Wasm, against a CBOM.

The viewer evaluates the same ``policy.wasm`` with ``@open-policy-agent/opa-wasm``.
This module follows that SDK's ABI 1.2+ path (``opa_eval``) so both hosts give
identical verdicts. The policy is built to need no host builtins.
"""

import hashlib
import json
from dataclasses import dataclass
from importlib.resources import files
from typing import Any

from wasmtime import (
    Engine,
    Func,
    FuncType,
    Global,
    Instance,
    Limits,
    Memory,
    MemoryType,
    Module,
    Store,
    WasmtimeError,
)

VERDICTS_ENTRYPOINT = "policies/quantum_safe/verdicts"
DENY_ENTRYPOINT = "policies/quantum_safe/deny"
PAGE_SIZE = 64 * 1024
INITIAL_PAGES = 5

DEFAULT_PROFILE = "default"
PROFILES = ("default", "nist-ir-8547", "cnsa-2.0")
DEFAULT_CNSA_CATEGORY = "web-browsers-servers-and-cloud-services"
CNSA_CATEGORIES = (
    "web-browsers-servers-and-cloud-services",
    "software-and-firmware-signing",
    "traditional-networking-equipment",
    "operating-systems",
    "niche-equipment",
    "custom-applications-and-legacy-equipment",
)
RESERVED_INPUT_KEYS = frozenset({"profile", "cnsa_category", "fail_before"})


class PolicyError(RuntimeError):
    """The compiled policy could not be loaded or evaluated."""


@dataclass(frozen=True)
class PolicyReport:
    """The verdicts of one policy evaluation.

    Attributes:
        verdicts: One verdict per asset the policy classifies, ordered by component index.
        denied: The verdicts the policy denies, ordered by component index.
        policy_sha256: SHA-256 of the evaluated ``policy.wasm``.
        profile: The policy profile that was evaluated.
        cnsa_category: The CNSA 2.0 category, only for the ``cnsa-2.0`` profile.
        fail_before: Deny only verdicts with a deadline at or before this year, if set.
    """

    verdicts: list[dict[str, Any]]
    denied: list[dict[str, Any]]
    policy_sha256: str
    profile: str = DEFAULT_PROFILE
    cnsa_category: str | None = None
    fail_before: int | None = None


def policy_wasm() -> bytes:
    """Return the compiled policy shipped with the package."""
    return (files("gerion_cbom") / "policy.wasm").read_bytes()


class WasmPolicy:
    """One instance of the compiled policy, with empty ``data``."""

    def __init__(self, wasm: bytes) -> None:
        """Instantiate the module and check that it needs no host builtins.

        Args:
            wasm: The compiled policy, as built by ``opa build -t wasm``.

        Raises:
            PolicyError: If the module needs a newer ABI, host builtins or an unsupported
                import.
        """
        engine = Engine()
        self._store = Store(engine)
        module = Module(engine, wasm)
        self._memory = Memory(self._store, MemoryType(Limits(INITIAL_PAGES, None)))
        imports = [self._import(item.name, item.type) for item in module.imports]
        self._exports = Instance(self._store, module, imports).exports(self._store)
        minor = self._global("opa_wasm_abi_minor_version")
        if self._global("opa_wasm_abi_version") != 1 or minor < 2:
            raise PolicyError("policy.wasm needs OPA Wasm ABI 1.2 or later")
        builtins = self._dump(self._call("builtins"))
        if builtins:
            raise PolicyError(f"policy.wasm requires host builtins: {sorted(builtins)}")
        self._entrypoints: dict[str, int] = self._dump(self._call("entrypoints"))
        self._data_addr = self._load_json(b"{}")
        self._data_heap_ptr = self._call("opa_heap_ptr_get")

    def _import(self, name: str | None, kind: Any) -> Memory | Func:
        if name == "memory":
            return self._memory
        if name == "opa_abort":
            return Func(self._store, kind, self._abort)
        if name == "opa_println":
            return Func(self._store, kind, lambda _addr: None)
        if isinstance(kind, FuncType) and name and name.startswith("opa_builtin"):
            return Func(self._store, kind, self._missing_builtin)
        raise PolicyError(f"policy.wasm imports an unsupported item: {name}")

    def _abort(self, addr: int) -> None:
        raise PolicyError(f"policy aborted: {self._read_string(addr)}")

    def _missing_builtin(self, builtin_id: int, *_args: int) -> int:
        raise PolicyError(f"policy called host builtin {builtin_id}, which is not provided")

    def _global(self, name: str) -> int:
        export = self._exports[name]
        if not isinstance(export, Global):
            raise PolicyError(f"policy.wasm export {name} is not a global")
        return int(export.value(self._store))

    def _call(self, name: str, *args: int) -> int:
        export = self._exports[name]
        if not isinstance(export, Func):
            raise PolicyError(f"policy.wasm export {name} is not a function")
        return int(export(self._store, *args))

    def _read_string(self, addr: int) -> str:
        data = self._memory.read(self._store, addr)
        end = data.find(b"\0")
        return bytes(data if end < 0 else data[:end]).decode("utf-8")

    def _dump(self, value_addr: int) -> Any:
        return json.loads(self._read_string(self._call("opa_json_dump", value_addr)))

    def _load_json(self, document: bytes) -> int:
        addr = self._call("opa_malloc", len(document))
        self._memory.write(self._store, document, addr)
        value_addr = self._call("opa_json_parse", addr, len(document))
        if value_addr == 0:
            raise PolicyError("policy.wasm could not parse its data document")
        return value_addr

    def evaluate(self, document: bytes, entrypoint: str) -> Any:
        """Evaluate one entrypoint with a JSON document as ``input``.

        Args:
            document: The JSON-encoded input document.
            entrypoint: The entrypoint path, for example ``VERDICTS_ENTRYPOINT``.

        Returns:
            The decoded result of the entrypoint, or ``None`` when it is undefined.

        Raises:
            PolicyError: If the module has no such entrypoint or the policy aborts.
        """
        if entrypoint not in self._entrypoints:
            raise PolicyError(f"policy.wasm has no entrypoint {entrypoint}")
        input_addr = self._data_heap_ptr
        heap_ptr = input_addr + len(document)
        missing = heap_ptr - self._memory.data_len(self._store)
        if missing > 0:
            self._memory.grow(self._store, -(-missing // PAGE_SIZE))
        self._memory.write(self._store, document, input_addr)
        result_addr = self._call(
            "opa_eval",
            0,
            self._entrypoints[entrypoint],
            self._data_addr,
            input_addr,
            len(document),
            heap_ptr,
            0,
        )
        result_set = json.loads(self._read_string(result_addr))
        return result_set[0]["result"] if result_set else None


def evaluate_bom(
    bom: dict[str, Any],
    wasm: bytes | None = None,
    *,
    profile: str = DEFAULT_PROFILE,
    cnsa_category: str | None = None,
    fail_before: int | None = None,
) -> PolicyReport:
    """Return the verdict of every asset the policy classifies and the denied assets.

    Args:
        bom: The CycloneDX document, read but never modified.
        wasm: The compiled policy; the one shipped with the package when ``None``.
        profile: One of ``PROFILES``.
        cnsa_category: One of ``CNSA_CATEGORIES``; only valid with the ``cnsa-2.0`` profile.
        fail_before: Deny only verdicts whose deadline is at or before this year.

    Returns:
        The verdicts and the denied assets.

    Raises:
        ValueError: If the profile, category or year is not valid.
        PolicyError: If the policy cannot be loaded or evaluated.
    """
    if profile not in PROFILES:
        raise ValueError(
            f"Unknown policy profile '{profile}'. Expected one of: {', '.join(PROFILES)}."
        )
    if cnsa_category is not None:
        if profile != "cnsa-2.0":
            raise ValueError("cnsa_category is only valid when profile is 'cnsa-2.0'.")
        if cnsa_category not in CNSA_CATEGORIES:
            raise ValueError(
                f"Unknown CNSA 2.0 category '{cnsa_category}'. Expected one of: {', '.join(CNSA_CATEGORIES)}."
            )
    if fail_before is not None and (
        isinstance(fail_before, bool) or not isinstance(fail_before, int)
    ):
        raise ValueError("fail_before must be an integer year.")

    effective_category = (cnsa_category or DEFAULT_CNSA_CATEGORY) if profile == "cnsa-2.0" else None
    policy_input: dict[str, Any] = {
        key: value for key, value in bom.items() if key not in RESERVED_INPUT_KEYS
    }
    policy_input["profile"] = profile
    if effective_category is not None:
        policy_input["cnsa_category"] = effective_category
    if fail_before is not None:
        policy_input["fail_before"] = fail_before

    wasm = policy_wasm() if wasm is None else wasm
    document = json.dumps(policy_input, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    try:
        policy = WasmPolicy(wasm)
        verdicts = policy.evaluate(document, VERDICTS_ENTRYPOINT) or []
        denied = policy.evaluate(document, DENY_ENTRYPOINT) or []
    except WasmtimeError as exc:
        raise PolicyError(f"policy evaluation failed: {exc}") from exc
    return PolicyReport(
        verdicts=sorted(verdicts, key=lambda item: item["index"]),
        denied=sorted(denied, key=lambda item: item["index"]),
        policy_sha256=hashlib.sha256(wasm).hexdigest(),
        profile=profile,
        cnsa_category=effective_category,
        fail_before=fail_before,
    )
