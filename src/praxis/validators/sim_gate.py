"""Memoized Chora ``SimGate`` validator (ADR-0017 / TECHNE-130).

Validates ``chora.model-v1`` and ``chora.receipt-v1`` nodes in Praxis ``ProcessGraph`` DAGs:
1. **Deterministic Crash-Recovery Memoization:** persists verdicts in a content-addressed
   cache keyed strictly by ``(chora_binary_sha256, model_sha256, master_seed)``. Resuming a
   crashed ``ProcessGraph`` with identical inputs hits the cache with ``0`` re-computation
   (``cache_hit == True``, ``runner_invocations == 0``), while changing any tuple element
   invalidates and re-runs cleanly.
2. **Fail-Closed Provenance & Envelope Checks (`CHORA-INV-03`):** halts before trajectory 0
   on ``unbound`` parameters (``needs_parameters``) or disallowed ``caller_assumed`` inputs
   (``provenance_rejected``); rejects ``needs_parameters``, ``provenance_rejected``,
   ``invariant_violated``, and ``budget_exceeded`` receipts; passes ``verified_envelope``
   receipts only when ``output_sha256`` and ``input_provenance_merkle_root`` verify.
3. **Sub-2 KiB Spill-Safe Verdict Envelope:** guarantees every serialized verdict payload
   returned to agent context stays strictly ``< 2,048`` bytes, spilling full trajectory and
   witness artifacts atomically to ``.praxis/artifacts/<sha256>.json`` with a compact pointer.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
import inspect
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any

from praxis._shared import atomic_write, canonical_bytes, sha256_hex
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

SIM_GATE = "sim-gate"
CHORA_MODEL_SCHEMA = "chora.model-v1"
CHORA_RECEIPT_SCHEMA = "chora.receipt-v1"
CHORA_WITNESS_SCHEMA = "chora.witness-v1"
SIM_GATE_VERDICT_SCHEMA = "praxis.sim_gate_verdict-v1"
MAX_SUMMARY_BYTES = 2048

VALID_SOURCE_KINDS = frozenset({
    "ast_extracted",
    "metron_attested",
    "noesis_cited",
    "morphe_lumped",
    "caller_assumed",
    "unbound",
})

VALID_MODES = frozenset({
    "discrete_step",
    "des_calendar",
    "ode_hybrid",
    "hybrid_des_ode",
    "boundary_hunt",
})

RECEIPT_STATUSES = frozenset({
    "verified_envelope",
    "invariant_violated",
    "needs_parameters",
    "provenance_rejected",
    "budget_exceeded",
})

_REJECTED_STATUS_REASONS: Mapping[str, str] = {
    "needs_parameters": "sim_gate_needs_parameters",
    "provenance_rejected": "sim_gate_provenance_rejected",
    "invariant_violated": "sim_gate_invariant_violated",
    "budget_exceeded": "sim_gate_budget_exceeded",
}

_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")

_PARAMETERS = frozenset({
    "model_path",
    "receipt_path",
    "output_path",
    "root",
    "chora_binary_sha256",
    "master_seed",
    "expected_provenance_merkle_root",
    "expected_output_sha256",
    "verify_provenance_merkle_root",
    "require_model",
    "allow_cache",
})

SimGateRunner = Callable[
    [Mapping[str, Any], int],
    Mapping[str, Any] | Awaitable[Mapping[str, Any]],
]


@dataclass(frozen=True)
class _Config:
    model_path: str
    receipt_path: str
    output_path: str | None
    root: str
    chora_binary_sha256: str | None
    master_seed: int | None
    expected_provenance_merkle_root: str | None
    expected_output_sha256: str | None
    verify_provenance_merkle_root: bool
    require_model: bool
    allow_cache: bool


@dataclass(frozen=True)
class CachedVerdict:
    """Content-addressed ``SimGate`` verdict cached by ``(chora_binary_sha256, model_sha256, master_seed)``."""

    chora_binary_sha256: str
    model_sha256: str
    master_seed: int
    cache_key: str
    status: CheckStatus
    reason: str
    receipt_status: str
    envelope: dict[str, Any]


def _rel_posix(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("invalid path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("path outside workspace")
    return str(path)


def _join_root(root: str, rel: str) -> str:
    return f"{root.rstrip('/')}/{rel}" if root else rel


def normalize_sha256(raw: Any) -> str | None:
    """Normalize a 64-char hex SHA-256 digest (with optional ``sha256:`` prefix), or ``None``."""
    if not isinstance(raw, str):
        return None
    match = _SHA256_RE.fullmatch(raw.strip().lower())
    return match.group(1) if match else None


def _parse_json(raw: bytes) -> Any:
    try:
        return load_value(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError, TypeError, AttributeError) as exc:
        raise ValueError("invalid JSON") from exc


def compute_model_sha256(model: Mapping[str, Any]) -> str:
    """Compute the canonical SHA-256 digest of a ``chora.model-v1`` manifest."""
    return sha256_hex(canonical_bytes(dict(model)))


def compute_output_sha256(payload: Any) -> str:
    """Compute the canonical SHA-256 digest of a Chora output payload."""
    if isinstance(payload, bytes):
        return sha256_hex(payload)
    return sha256_hex(canonical_bytes(payload))


def extract_output_payload(receipt: Mapping[str, Any]) -> Any | None:
    """Extract the canonical output payload bound by ``output_sha256``, if present inline."""
    if "output" in receipt:
        return receipt["output"]
    inline_keys = ("quantiles", "trajectories", "witness")
    present = {key: receipt[key] for key in inline_keys if key in receipt}
    return present if present else None


def compute_provenance_merkle_root(parameters: Mapping[str, Any]) -> str:
    """Compute the deterministic binary Merkle root over provenance-tagged ``chora.model-v1`` parameters."""
    if not parameters:
        return sha256_hex(b"chora.prov.empty-v1")

    leaves: list[bytes] = []
    for name in sorted(parameters):
        spec = parameters[name]
        leaf_obj: dict[str, Any] = {"name": str(name)}
        if isinstance(spec, Mapping):
            for field in ("type", "value", "status", "source_kind", "source_ref", "source_digest"):
                if field in spec:
                    leaf_obj[field] = spec[field]
        else:
            leaf_obj["raw"] = spec
        leaves.append(bytes.fromhex(sha256_hex(b"chora.prov.leaf-v1:" + canonical_bytes(leaf_obj))))

    level = leaves
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(bytes.fromhex(sha256_hex(b"chora.prov.node-v1:" + left + right)))
        level = next_level
    return level[0].hex()


def sim_gate_cache_key(chora_binary_sha256: str, model_sha256: str, master_seed: int) -> str:
    """Derive the content-addressed cache key strictly from ``(chora_binary_sha256, model_sha256, master_seed)``."""
    bin_sha = normalize_sha256(chora_binary_sha256)
    mod_sha = normalize_sha256(model_sha256)
    if bin_sha is None or mod_sha is None or type(master_seed) is not int:
        raise ValueError("invalid sim-gate cache key tuple")
    return sha256_hex(
        canonical_bytes({
            "schema": "praxis.sim_gate_cache_key-v1",
            "chora_binary_sha256": bin_sha,
            "model_sha256": mod_sha,
            "master_seed": master_seed,
        })
    )


class SimGateCache:
    """Crash-safe content-addressed cache keyed strictly by ``(chora_binary_sha256, model_sha256, master_seed)``."""

    def __init__(self, cache_dir: Path | None = None):
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self._memory: dict[str, CachedVerdict] = {}

    def _entry_path(self, key: str) -> Path | None:
        if self.cache_dir is None:
            return None
        return self.cache_dir / f"{key}.json"

    def get(
        self,
        chora_binary_sha256: str,
        model_sha256: str,
        master_seed: int,
    ) -> CachedVerdict | None:
        key = sim_gate_cache_key(chora_binary_sha256, model_sha256, master_seed)
        bin_sha = normalize_sha256(chora_binary_sha256)
        mod_sha = normalize_sha256(model_sha256)
        assert bin_sha is not None and mod_sha is not None

        in_mem = self._memory.get(key)
        if in_mem is not None:
            if (
                in_mem.chora_binary_sha256 == bin_sha
                and in_mem.model_sha256 == mod_sha
                and in_mem.master_seed == master_seed
            ):
                return in_mem
            return None

        path = self._entry_path(key)
        if path is None or not path.is_file():
            return None

        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                return None
            if (
                doc.get("schema") != "praxis.sim_gate_cache_entry-v1"
                or doc.get("cache_key") != key
                or doc.get("chora_binary_sha256") != bin_sha
                or doc.get("model_sha256") != mod_sha
                or type(doc.get("master_seed")) is not int
                or doc.get("master_seed") != master_seed
                or not isinstance(doc.get("reason"), str)
                or not isinstance(doc.get("receipt_status"), str)
                or not isinstance(doc.get("envelope"), dict)
            ):
                return None
            status = CheckStatus(doc["status"])
            if status not in (CheckStatus.PASS, CheckStatus.FAIL):
                return None
            entry = CachedVerdict(
                chora_binary_sha256=bin_sha,
                model_sha256=mod_sha,
                master_seed=master_seed,
                cache_key=key,
                status=status,
                reason=doc["reason"],
                receipt_status=doc["receipt_status"],
                envelope=dict(doc["envelope"]),
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None

        self._memory[key] = entry
        return entry

    def put(self, entry: CachedVerdict) -> None:
        if entry.status not in (CheckStatus.PASS, CheckStatus.FAIL):
            return
        self._memory[entry.cache_key] = entry
        path = self._entry_path(entry.cache_key)
        if path is not None:
            payload = {
                "schema": "praxis.sim_gate_cache_entry-v1",
                "cache_key": entry.cache_key,
                "chora_binary_sha256": entry.chora_binary_sha256,
                "model_sha256": entry.model_sha256,
                "master_seed": entry.master_seed,
                "status": entry.status.value,
                "reason": entry.reason,
                "receipt_status": entry.receipt_status,
                "envelope": entry.envelope,
            }
            atomic_write(path, canonical_bytes(payload))


def _parse_parameters(params: Mapping[str, Any]) -> _Config:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown sim-gate parameter")

    root_raw = params.get("root", "")
    if (
        not isinstance(root_raw, str)
        or root_raw.startswith("/")
        or "\x00" in root_raw
        or ".." in PurePosixPath(root_raw).parts
    ):
        raise ValueError("invalid root")
    root = root_raw.rstrip("/") + "/" if root_raw else ""

    bin_sha_raw = params.get("chora_binary_sha256")
    bin_sha: str | None = None
    if bin_sha_raw is not None:
        bin_sha = normalize_sha256(bin_sha_raw)
        if bin_sha is None:
            raise ValueError("invalid chora_binary_sha256")

    master_seed = params.get("master_seed")
    if master_seed is not None and type(master_seed) is not int:
        raise ValueError("invalid master_seed")

    exp_merkle_raw = params.get("expected_provenance_merkle_root")
    exp_merkle: str | None = None
    if exp_merkle_raw is not None:
        exp_merkle = normalize_sha256(exp_merkle_raw)
        if exp_merkle is None:
            raise ValueError("invalid expected_provenance_merkle_root")

    exp_out_raw = params.get("expected_output_sha256")
    exp_out: str | None = None
    if exp_out_raw is not None:
        exp_out = normalize_sha256(exp_out_raw)
        if exp_out is None:
            raise ValueError("invalid expected_output_sha256")

    verify_merkle = params.get("verify_provenance_merkle_root", True)
    if type(verify_merkle) is not bool:
        raise ValueError("invalid verify_provenance_merkle_root")

    require_model = params.get("require_model", False)
    if type(require_model) is not bool:
        raise ValueError("invalid require_model")

    allow_cache = params.get("allow_cache", True)
    if type(allow_cache) is not bool:
        raise ValueError("invalid allow_cache")

    out_path_raw = params.get("output_path")
    output_path = None if out_path_raw is None else _rel_posix(out_path_raw)

    return _Config(
        model_path=_rel_posix(params.get("model_path", "chora.model-v1.json")),
        receipt_path=_rel_posix(params.get("receipt_path", "chora.receipt-v1.json")),
        output_path=output_path,
        root=root,
        chora_binary_sha256=bin_sha,
        master_seed=master_seed,
        expected_provenance_merkle_root=exp_merkle,
        expected_output_sha256=exp_out,
        verify_provenance_merkle_root=verify_merkle,
        require_model=require_model,
        allow_cache=allow_cache,
    )


def _validate_model_preflight(
    model: Any,
) -> tuple[str | None, list[str], list[str], int | None]:
    """Validate ``chora.model-v1`` structure and CHORA-INV-03 provenance before trajectory 0.

    Returns ``(failure_reason, errors, missing_parameters, master_seed)``.
    """
    if not isinstance(model, Mapping):
        return "sim_gate_invalid_model", ["chora model must be a JSON object"], [], None

    errors: list[str] = []
    if model.get("schema") != CHORA_MODEL_SCHEMA:
        errors.append(f"model schema must be {CHORA_MODEL_SCHEMA!r}")

    model_id = model.get("model_id")
    if not isinstance(model_id, str) or not model_id.strip():
        errors.append("model_id must be a non-empty string")

    mode = model.get("mode")
    if not isinstance(mode, str) or mode not in VALID_MODES:
        errors.append(f"model mode must be one of {sorted(VALID_MODES)}")

    det = model.get("determinism")
    master_seed: int | None = None
    if not isinstance(det, Mapping):
        errors.append("determinism table is required")
    else:
        raw_seed = det.get("master_seed")
        if type(raw_seed) is not int:
            errors.append("determinism.master_seed must be an integer")
        else:
            master_seed = raw_seed
        trajectories = det.get("trajectories")
        if type(trajectories) is not int or trajectories < 1:
            errors.append("determinism.trajectories must be an integer >= 1")
        fp_contract = det.get("fp_contract", "off")
        if fp_contract != "off":
            errors.append("CHORA-INV-02: determinism.fp_contract must be 'off'")
        reduction = det.get("reduction", "fixed_tree_4")
        if not isinstance(reduction, str) or not reduction.strip():
            errors.append("determinism.reduction must be a non-empty string")

    prov_policy = model.get("provenance_policy", {})
    allow_caller_assumed = False
    halt_on_unbound = True
    if not isinstance(prov_policy, Mapping):
        errors.append("provenance_policy must be an object")
    else:
        aca = prov_policy.get("allow_caller_assumed", False)
        hou = prov_policy.get("halt_on_unbound", True)
        if type(aca) is not bool:
            errors.append("provenance_policy.allow_caller_assumed must be a boolean")
        else:
            allow_caller_assumed = aca
        if type(hou) is not bool:
            errors.append("provenance_policy.halt_on_unbound must be a boolean")
        else:
            halt_on_unbound = hou

    params = model.get("parameters")
    if not isinstance(params, Mapping):
        errors.append("parameters must be an object")
        return "sim_gate_invalid_model", errors, [], master_seed

    if errors:
        return "sim_gate_invalid_model", errors, [], master_seed

    missing_parameters: list[str] = []
    provenance_errors: list[str] = []
    for name in sorted(params):
        spec = params[name]
        if not isinstance(spec, Mapping):
            provenance_errors.append(f"parameter {name!r} specification must be an object")
            continue
        source_kind = spec.get("source_kind")
        status = spec.get("status")
        if source_kind not in VALID_SOURCE_KINDS:
            provenance_errors.append(f"CHORA-INV-03: parameter {name!r} has invalid source_kind {source_kind!r}")
            continue
        if status == "unbound" or source_kind == "unbound":
            missing_parameters.append(str(name))
            continue
        if "value" not in spec:
            missing_parameters.append(str(name))
            continue
        if source_kind == "caller_assumed" and not allow_caller_assumed:
            provenance_errors.append(
                f"CHORA-INV-03: parameter {name!r} uses caller_assumed while allow_caller_assumed=false"
            )

    if missing_parameters and halt_on_unbound:
        return (
            "sim_gate_needs_parameters",
            [f"CHORA-INV-03: unbound parameters halt execution before trajectory 0: {', '.join(missing_parameters)}"],
            missing_parameters,
            master_seed,
        )

    if provenance_errors:
        return "sim_gate_provenance_rejected", provenance_errors, [], master_seed

    return None, [], [], master_seed


def _compact_witness_summary(witness: Any) -> dict[str, Any] | None:
    if not isinstance(witness, Mapping):
        return None
    summary: dict[str, Any] = {}
    for key in ("schema", "trajectory_id", "invariant_id", "severity", "margin"):
        if key in witness:
            summary[key] = witness[key]
    events = witness.get("ordered_events")
    if isinstance(events, list):
        summary["event_count"] = len(events)
    return summary or None


def _compact_quantiles(quantiles: Any) -> dict[str, Any] | None:
    if not isinstance(quantiles, Mapping):
        return None
    compact: dict[str, Any] = {}
    for key in sorted(quantiles):
        val = quantiles[key]
        if isinstance(val, (int, float, str, bool)) or val is None:
            compact[str(key)] = val
    return compact or None


def _spill_artifact(artifacts_dir: Path, payload: Mapping[str, Any]) -> dict[str, Any]:
    artifact_bytes = canonical_bytes(dict(payload))
    artifact_sha256 = sha256_hex(artifact_bytes)
    dest = artifacts_dir / f"{artifact_sha256}.json"
    atomic_write(dest, artifact_bytes)
    return {
        "path": str(dest),
        "ref": f".praxis/artifacts/{artifact_sha256}.json",
        "sha256": artifact_sha256,
        "bytes": len(artifact_bytes),
    }


def _should_spill(receipt: Mapping[str, Any]) -> bool:
    if "trajectories" in receipt or "witness" in receipt:
        return True
    if "output" in receipt and len(canonical_bytes(receipt["output"])) > 512:
        return True
    return len(canonical_bytes(dict(receipt))) >= MAX_SUMMARY_BYTES


def _compact_envelope_json(envelope: dict[str, Any], *, cache_hit: bool) -> str:
    """Serialize a verdict envelope strictly under ``MAX_SUMMARY_BYTES`` (2,048 bytes)."""
    working: dict[str, Any] = {**envelope, "cache_hit": cache_hit}

    def _encode(doc: Mapping[str, Any]) -> bytes:
        return canonical_bytes(dict(doc))

    encoded = _encode(working)
    if len(encoded) < MAX_SUMMARY_BYTES:
        return encoded.decode("utf-8")

    # Progressive compaction ladder: preserve cryptographic digests & spill pointer first.
    for drop_key in ("quantiles", "witness_summary"):
        if drop_key in working:
            working.pop(drop_key, None)
            encoded = _encode(working)
            if len(encoded) < MAX_SUMMARY_BYTES:
                return encoded.decode("utf-8")

    missing = working.get("missing_parameters")
    if isinstance(missing, list) and len(missing) > 8:
        working["missing_parameters"] = [str(item)[:64] for item in missing[:8]]
        working["missing_parameters_truncated"] = True
        working["missing_parameters_total"] = len(missing)
        encoded = _encode(working)
        if len(encoded) < MAX_SUMMARY_BYTES:
            return encoded.decode("utf-8")

    errors = working.get("errors")
    if isinstance(errors, list) and errors:
        working["errors"] = [str(err)[:120] for err in errors[:3]]
        encoded = _encode(working)
        if len(encoded) < MAX_SUMMARY_BYTES:
            return encoded.decode("utf-8")

    spill = working.get("artifact_spill")
    if isinstance(spill, Mapping) and isinstance(spill.get("ref"), str):
        working["artifact_spill"] = {
            "path": spill["ref"],
            "sha256": spill["sha256"],
            "bytes": spill["bytes"],
        }
        encoded = _encode(working)
        if len(encoded) < MAX_SUMMARY_BYTES:
            return encoded.decode("utf-8")

    # Hard fallback: drop verbose fields while keeping mandatory digests & spill pointer.
    minimal: dict[str, Any] = {
        "schema": SIM_GATE_VERDICT_SCHEMA,
        "status": working.get("status", "unknown"),
        "cache_hit": cache_hit,
    }
    for key in (
        "cache_key",
        "chora_binary_sha256",
        "model_sha256",
        "master_seed",
        "input_provenance_merkle_root",
        "output_sha256",
        "artifact_spill",
    ):
        if key in working and working[key] is not None:
            minimal[key] = working[key]
    encoded = _encode(minimal)
    assert len(encoded) < MAX_SUMMARY_BYTES
    return encoded.decode("utf-8")


class SimGateValidator:
    """Memoized Praxis ``Validator`` for ``chora.model-v1`` / ``chora.receipt-v1`` DAG nodes."""

    protocol_version = 1

    def __init__(
        self,
        *,
        cache: SimGateCache | None = None,
        cache_dir: Path | None = None,
        artifacts_dir: Path | None = None,
        runner: SimGateRunner | None = None,
        chora_binary_sha256: str | None = None,
    ):
        if cache is not None and cache_dir is not None:
            raise ValueError("specify at most one of cache or cache_dir")
        if chora_binary_sha256 is not None:
            normalized = normalize_sha256(chora_binary_sha256)
            if normalized is None:
                raise ValueError("invalid chora_binary_sha256")
            self.chora_binary_sha256: str | None = normalized
        else:
            self.chora_binary_sha256 = None
        self.cache = cache if cache is not None else SimGateCache(cache_dir)
        self.artifacts_dir = Path(artifacts_dir) if artifacts_dir is not None else Path(".praxis/artifacts")
        self.runner = runner
        self.runner_invocations = 0
        self.cache_hits = 0
        self.cache_misses = 0

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            cfg = _parse_parameters(check.parameters)
        except ValueError:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_sim_gate_parameters")

        files = dict(source.files)
        model_key = _join_root(cfg.root, cfg.model_path)
        receipt_key = _join_root(cfg.root, cfg.receipt_path)

        model: dict[str, Any] | None = None
        raw_model_sha: str | None = None
        canonical_model_sha: str | None = None
        if model_key in files:
            try:
                parsed_model = _parse_json(files[model_key])
            except ValueError:
                return self._fail_envelope(
                    check.check_id,
                    "sim_gate_invalid_model",
                    "invalid_model",
                    errors=[f"{model_key} is not valid JSON"],
                )
            if not isinstance(parsed_model, dict):
                return self._fail_envelope(
                    check.check_id,
                    "sim_gate_invalid_model",
                    "invalid_model",
                    errors=[f"{model_key} must be a JSON object"],
                )
            model = parsed_model
            raw_model_sha = sha256_hex(files[model_key])
            canonical_model_sha = compute_model_sha256(model)
        elif cfg.require_model:
            return self._fail_envelope(
                check.check_id,
                "sim_gate_model_missing",
                "missing_model",
                errors=[f"required model {model_key} is missing"],
            )

        receipt: dict[str, Any] | None = None
        if receipt_key in files:
            try:
                parsed_receipt = _parse_json(files[receipt_key])
            except ValueError:
                return self._fail_envelope(
                    check.check_id,
                    "sim_gate_invalid_receipt",
                    "invalid_receipt",
                    errors=[f"{receipt_key} is not valid JSON"],
                )
            if not isinstance(parsed_receipt, dict):
                return self._fail_envelope(
                    check.check_id,
                    "sim_gate_invalid_receipt",
                    "invalid_receipt",
                    errors=[f"{receipt_key} must be a JSON object"],
                )
            receipt = parsed_receipt

        if model is None and receipt is None:
            return self._fail_envelope(
                check.check_id,
                "sim_gate_input_missing",
                "missing_input",
                errors=[f"neither {model_key} nor {receipt_key} present in snapshot"],
            )

        # Resolve expected cache key tuple components before touching runner.
        expected_binary_sha = cfg.chora_binary_sha256 or self.chora_binary_sha256
        model_seed: int | None = None
        if model is not None:
            det = model.get("determinism")
            if isinstance(det, Mapping) and type(det.get("master_seed")) is int:
                model_seed = det["master_seed"]

        resolved_binary_sha = expected_binary_sha or (
            normalize_sha256(receipt.get("chora_binary_sha256")) if receipt is not None else None
        )
        resolved_model_sha = canonical_model_sha or (
            normalize_sha256(receipt.get("model_sha256")) if receipt is not None else None
        )
        resolved_seed: int | None = cfg.master_seed
        if resolved_seed is None:
            resolved_seed = model_seed
        if resolved_seed is None and receipt is not None and type(receipt.get("master_seed")) is int:
            resolved_seed = receipt["master_seed"]

        # Content-addressed cache lookup keyed strictly by (chora_binary_sha256, model_sha256, master_seed).
        cache_tuple_ready = (
            cfg.allow_cache
            and resolved_binary_sha is not None
            and resolved_model_sha is not None
            and resolved_seed is not None
        )
        if cache_tuple_ready:
            assert resolved_binary_sha is not None and resolved_model_sha is not None and resolved_seed is not None
            cached = self.cache.get(resolved_binary_sha, resolved_model_sha, resolved_seed)
            if cached is not None and self._cache_entry_consistent_with_receipt(cached, receipt):
                self.cache_hits += 1
                stdout = _compact_envelope_json(cached.envelope, cache_hit=True)
                return CheckResult(check.check_id, cached.status, cached.reason, stdout=stdout)

        self.cache_misses += 1

        # Pre-flight model validation (CHORA-INV-02 / CHORA-INV-03): halt before trajectory 0!
        model_merkle_root: str | None = None
        if model is not None:
            preflight_reason, preflight_errors, missing_params, parsed_seed = _validate_model_preflight(model)
            if resolved_seed is None:
                resolved_seed = parsed_seed
            if preflight_reason is not None:
                receipt_status = (
                    "needs_parameters"
                    if preflight_reason == "sim_gate_needs_parameters"
                    else "provenance_rejected"
                    if preflight_reason == "sim_gate_provenance_rejected"
                    else "invalid_model"
                )
                return self._finalize_and_cache(
                    check_id=check.check_id,
                    status=CheckStatus.FAIL,
                    reason=preflight_reason,
                    receipt_status=receipt_status,
                    binary_sha=resolved_binary_sha,
                    model_sha=canonical_model_sha,
                    master_seed=resolved_seed,
                    merkle_root=None,
                    output_sha=None,
                    errors=preflight_errors,
                    missing_parameters=missing_params,
                    raw_artifact=None,
                    allow_cache=cfg.allow_cache and preflight_reason != "sim_gate_invalid_model",
                )
            model_merkle_root = compute_provenance_merkle_root(model["parameters"])

        # Invoke runner if no pre-supplied receipt exists (or when runner is attached without a workspace receipt).
        if receipt is None:
            if self.runner is None or model is None or resolved_seed is None:
                return self._fail_envelope(
                    check.check_id,
                    "sim_gate_receipt_missing",
                    "missing_receipt",
                    errors=[f"{receipt_key} is missing and no Chora runner is configured"],
                    binary_sha=resolved_binary_sha,
                    model_sha=canonical_model_sha,
                    master_seed=resolved_seed,
                )
            try:
                self.runner_invocations += 1
                produced = self.runner(model, resolved_seed)
                if inspect.isawaitable(produced):
                    produced = await produced
            except Exception as exc:
                return CheckResult(
                    check.check_id,
                    CheckStatus.UNAVAILABLE,
                    "sim_gate_runner_unavailable",
                    stdout=_compact_envelope_json(
                        {
                            "schema": SIM_GATE_VERDICT_SCHEMA,
                            "status": "unavailable",
                            "errors": [f"chora runner failed: {type(exc).__name__}"],
                        },
                        cache_hit=False,
                    ),
                )
            if not isinstance(produced, Mapping):
                return CheckResult(
                    check.check_id,
                    CheckStatus.UNAVAILABLE,
                    "sim_gate_runner_invalid_response",
                )
            receipt = dict(produced)

        return self._evaluate_receipt(
            check_id=check.check_id,
            cfg=cfg,
            files=files,
            receipt=receipt,
            model_sha=canonical_model_sha,
            raw_model_sha=raw_model_sha,
            model_merkle_root=model_merkle_root,
            expected_binary_sha=expected_binary_sha,
            expected_seed=resolved_seed,
        )

    @staticmethod
    def _cache_entry_consistent_with_receipt(
        cached: CachedVerdict,
        receipt: Mapping[str, Any] | None,
    ) -> bool:
        """Prevent a tampered workspace receipt from reusing an earlier cached verdict."""
        if receipt is None:
            return True
        rec_status = receipt.get("status")
        if rec_status != cached.receipt_status:
            return False
        cached_out = cached.envelope.get("output_sha256")
        rec_out = normalize_sha256(receipt.get("output_sha256"))
        if cached_out is not None and rec_out != cached_out:
            return False
        cached_merkle = cached.envelope.get("input_provenance_merkle_root")
        rec_merkle = normalize_sha256(receipt.get("input_provenance_merkle_root"))
        if cached_merkle is not None and rec_merkle != cached_merkle:
            return False
        return True

    def _evaluate_receipt(
        self,
        *,
        check_id: str,
        cfg: _Config,
        files: Mapping[str, bytes],
        receipt: Mapping[str, Any],
        model_sha: str | None,
        raw_model_sha: str | None,
        model_merkle_root: str | None,
        expected_binary_sha: str | None,
        expected_seed: int | None,
    ) -> CheckResult:
        rec_binary_sha = normalize_sha256(receipt.get("chora_binary_sha256"))
        rec_model_sha = normalize_sha256(receipt.get("model_sha256"))
        rec_merkle_root = normalize_sha256(receipt.get("input_provenance_merkle_root"))
        rec_output_sha = normalize_sha256(receipt.get("output_sha256"))
        raw_seed = receipt.get("master_seed")
        rec_seed = raw_seed if type(raw_seed) is int else None

        effective_binary_sha = expected_binary_sha or rec_binary_sha
        effective_model_sha = model_sha or rec_model_sha
        effective_seed = expected_seed if expected_seed is not None else rec_seed

        if receipt.get("schema") != CHORA_RECEIPT_SCHEMA:
            return self._fail_envelope(
                check_id,
                "sim_gate_invalid_receipt",
                "invalid_receipt",
                errors=[f"receipt schema must be {CHORA_RECEIPT_SCHEMA!r}"],
                binary_sha=effective_binary_sha,
                model_sha=effective_model_sha,
                master_seed=effective_seed,
            )

        rec_status = receipt.get("status")
        if not isinstance(rec_status, str) or rec_status not in RECEIPT_STATUSES:
            return self._fail_envelope(
                check_id,
                "sim_gate_invalid_receipt",
                "invalid_receipt",
                errors=[f"receipt status must be one of {sorted(RECEIPT_STATUSES)}"],
                binary_sha=effective_binary_sha,
                model_sha=effective_model_sha,
                master_seed=effective_seed,
            )

        # Fail-closed handling for rejected receipt statuses.
        if rec_status in _REJECTED_STATUS_REASONS:
            reason = _REJECTED_STATUS_REASONS[rec_status]
            missing: list[str] = []
            raw_missing = receipt.get("missing_parameters")
            if isinstance(raw_missing, list):
                missing = [str(item) for item in raw_missing if isinstance(item, str) and item]
            errors: list[str] = []
            raw_reason = receipt.get("reason")
            if isinstance(raw_reason, str) and raw_reason.strip():
                errors.append(raw_reason.strip())
            else:
                errors.append(f"chora receipt rejected with status {rec_status!r}")
            return self._finalize_and_cache(
                check_id=check_id,
                status=CheckStatus.FAIL,
                reason=reason,
                receipt_status=rec_status,
                binary_sha=effective_binary_sha,
                model_sha=effective_model_sha,
                master_seed=effective_seed,
                merkle_root=rec_merkle_root,
                output_sha=rec_output_sha,
                quantiles=_compact_quantiles(receipt.get("quantiles")),
                witness_summary=_compact_witness_summary(receipt.get("witness")),
                errors=errors,
                missing_parameters=missing,
                raw_artifact=receipt if _should_spill(receipt) else None,
                allow_cache=cfg.allow_cache,
            )

        # status == "verified_envelope": verify full cryptographic binding fail-closed.
        if rec_binary_sha is None:
            return self._fail_envelope(
                check_id,
                "sim_gate_invalid_receipt",
                rec_status,
                errors=["verified_envelope receipt missing valid chora_binary_sha256"],
                binary_sha=effective_binary_sha,
                model_sha=effective_model_sha,
                master_seed=effective_seed,
            )
        if expected_binary_sha is not None and rec_binary_sha != expected_binary_sha:
            return self._fail_envelope(
                check_id,
                "sim_gate_binary_digest_mismatch",
                rec_status,
                errors=["receipt chora_binary_sha256 does not match expected binary digest"],
                binary_sha=expected_binary_sha,
                model_sha=effective_model_sha,
                master_seed=effective_seed,
            )

        if rec_model_sha is None:
            return self._fail_envelope(
                check_id,
                "sim_gate_invalid_receipt",
                rec_status,
                errors=["verified_envelope receipt missing valid model_sha256"],
                binary_sha=rec_binary_sha,
                model_sha=effective_model_sha,
                master_seed=effective_seed,
            )
        if model_sha is not None and rec_model_sha not in {model_sha, raw_model_sha}:
            return self._fail_envelope(
                check_id,
                "sim_gate_model_digest_mismatch",
                rec_status,
                errors=["receipt model_sha256 does not match chora.model-v1 digest"],
                binary_sha=rec_binary_sha,
                model_sha=model_sha,
                master_seed=effective_seed,
            )

        if rec_seed is None:
            return self._fail_envelope(
                check_id,
                "sim_gate_invalid_receipt",
                rec_status,
                errors=["verified_envelope receipt missing integer master_seed"],
                binary_sha=rec_binary_sha,
                model_sha=effective_model_sha,
                master_seed=effective_seed,
            )
        if expected_seed is not None and rec_seed != expected_seed:
            return self._fail_envelope(
                check_id,
                "sim_gate_seed_mismatch",
                rec_status,
                errors=[f"receipt master_seed {rec_seed} does not match expected {expected_seed}"],
                binary_sha=rec_binary_sha,
                model_sha=effective_model_sha,
                master_seed=expected_seed,
            )

        # input_provenance_merkle_root verification.
        if rec_merkle_root is None:
            return self._fail_envelope(
                check_id,
                "sim_gate_provenance_merkle_missing",
                rec_status,
                errors=["verified_envelope receipt missing valid input_provenance_merkle_root"],
                binary_sha=rec_binary_sha,
                model_sha=effective_model_sha,
                master_seed=rec_seed,
            )
        if cfg.expected_provenance_merkle_root is not None and rec_merkle_root != cfg.expected_provenance_merkle_root:
            return self._fail_envelope(
                check_id,
                "sim_gate_provenance_merkle_mismatch",
                rec_status,
                errors=["receipt input_provenance_merkle_root does not match expected root"],
                binary_sha=rec_binary_sha,
                model_sha=effective_model_sha,
                master_seed=rec_seed,
                merkle_root=rec_merkle_root,
            )
        if cfg.verify_provenance_merkle_root and model_merkle_root is not None and rec_merkle_root != model_merkle_root:
            return self._fail_envelope(
                check_id,
                "sim_gate_provenance_merkle_mismatch",
                rec_status,
                errors=["receipt input_provenance_merkle_root does not match chora.model-v1 parameters"],
                binary_sha=rec_binary_sha,
                model_sha=effective_model_sha,
                master_seed=rec_seed,
                merkle_root=rec_merkle_root,
            )

        # output_sha256 verification.
        if rec_output_sha is None:
            return self._fail_envelope(
                check_id,
                "sim_gate_output_digest_missing",
                rec_status,
                errors=["verified_envelope receipt missing valid output_sha256"],
                binary_sha=rec_binary_sha,
                model_sha=effective_model_sha,
                master_seed=rec_seed,
                merkle_root=rec_merkle_root,
            )
        if cfg.expected_output_sha256 is not None and rec_output_sha != cfg.expected_output_sha256:
            return self._fail_envelope(
                check_id,
                "sim_gate_output_digest_mismatch",
                rec_status,
                errors=["receipt output_sha256 does not match expected digest"],
                binary_sha=rec_binary_sha,
                model_sha=effective_model_sha,
                master_seed=rec_seed,
                merkle_root=rec_merkle_root,
                output_sha=rec_output_sha,
            )
        if cfg.output_path is not None:
            out_key = _join_root(cfg.root, cfg.output_path)
            if out_key not in files:
                return self._fail_envelope(
                    check_id,
                    "sim_gate_output_missing",
                    rec_status,
                    errors=[f"declared output artifact {out_key} is missing"],
                    binary_sha=rec_binary_sha,
                    model_sha=effective_model_sha,
                    master_seed=rec_seed,
                    merkle_root=rec_merkle_root,
                    output_sha=rec_output_sha,
                )
            raw_out = files[out_key]
            valid_digests = {sha256_hex(raw_out)}
            try:
                valid_digests.add(compute_output_sha256(_parse_json(raw_out)))
            except ValueError:
                pass
            if rec_output_sha not in valid_digests:
                return self._fail_envelope(
                    check_id,
                    "sim_gate_output_digest_mismatch",
                    rec_status,
                    errors=[f"receipt output_sha256 does not match {out_key} bytes"],
                    binary_sha=rec_binary_sha,
                    model_sha=effective_model_sha,
                    master_seed=rec_seed,
                    merkle_root=rec_merkle_root,
                    output_sha=rec_output_sha,
                )
        else:
            inline_output = extract_output_payload(receipt)
            if inline_output is not None and compute_output_sha256(inline_output) != rec_output_sha:
                return self._fail_envelope(
                    check_id,
                    "sim_gate_output_digest_mismatch",
                    rec_status,
                    errors=["receipt output_sha256 does not match inline output payload"],
                    binary_sha=rec_binary_sha,
                    model_sha=effective_model_sha,
                    master_seed=rec_seed,
                    merkle_root=rec_merkle_root,
                    output_sha=rec_output_sha,
                )

        return self._finalize_and_cache(
            check_id=check_id,
            status=CheckStatus.PASS,
            reason="sim_gate_verified_envelope",
            receipt_status=rec_status,
            binary_sha=rec_binary_sha,
            model_sha=effective_model_sha,
            master_seed=rec_seed,
            merkle_root=rec_merkle_root,
            output_sha=rec_output_sha,
            quantiles=_compact_quantiles(receipt.get("quantiles")),
            witness_summary=_compact_witness_summary(receipt.get("witness")),
            errors=[],
            missing_parameters=[],
            raw_artifact=receipt if _should_spill(receipt) else None,
            allow_cache=cfg.allow_cache,
        )

    def _fail_envelope(
        self,
        check_id: str,
        reason: str,
        receipt_status: str,
        *,
        errors: list[str],
        binary_sha: str | None = None,
        model_sha: str | None = None,
        master_seed: int | None = None,
        merkle_root: str | None = None,
        output_sha: str | None = None,
    ) -> CheckResult:
        envelope: dict[str, Any] = {
            "schema": SIM_GATE_VERDICT_SCHEMA,
            "status": receipt_status,
            "errors": errors,
        }
        if binary_sha is not None:
            envelope["chora_binary_sha256"] = binary_sha
        if model_sha is not None:
            envelope["model_sha256"] = model_sha
        if master_seed is not None:
            envelope["master_seed"] = master_seed
        if merkle_root is not None:
            envelope["input_provenance_merkle_root"] = merkle_root
        if output_sha is not None:
            envelope["output_sha256"] = output_sha
        stdout = _compact_envelope_json(envelope, cache_hit=False)
        return CheckResult(check_id, CheckStatus.FAIL, reason, stdout=stdout)

    def _finalize_and_cache(
        self,
        *,
        check_id: str,
        status: CheckStatus,
        reason: str,
        receipt_status: str,
        binary_sha: str | None,
        model_sha: str | None,
        master_seed: int | None,
        merkle_root: str | None,
        output_sha: str | None,
        errors: list[str],
        missing_parameters: list[str],
        raw_artifact: Mapping[str, Any] | None,
        allow_cache: bool,
        quantiles: dict[str, Any] | None = None,
        witness_summary: dict[str, Any] | None = None,
    ) -> CheckResult:
        cache_key: str | None = None
        if binary_sha is not None and model_sha is not None and master_seed is not None:
            cache_key = sim_gate_cache_key(binary_sha, model_sha, master_seed)

        spill_pointer: dict[str, Any] | None = None
        if raw_artifact is not None:
            spill_pointer = _spill_artifact(self.artifacts_dir, raw_artifact)

        envelope: dict[str, Any] = {
            "schema": SIM_GATE_VERDICT_SCHEMA,
            "status": receipt_status,
        }
        if cache_key is not None:
            envelope["cache_key"] = cache_key
        if binary_sha is not None:
            envelope["chora_binary_sha256"] = binary_sha
        if model_sha is not None:
            envelope["model_sha256"] = model_sha
        if master_seed is not None:
            envelope["master_seed"] = master_seed
        if merkle_root is not None:
            envelope["input_provenance_merkle_root"] = merkle_root
        if output_sha is not None:
            envelope["output_sha256"] = output_sha
        if quantiles is not None:
            envelope["quantiles"] = quantiles
        if witness_summary is not None:
            envelope["witness_summary"] = witness_summary
        if missing_parameters:
            envelope["missing_parameters"] = missing_parameters
        if errors:
            envelope["errors"] = errors
        if spill_pointer is not None:
            envelope["artifact_spill"] = spill_pointer

        if allow_cache and cache_key is not None and binary_sha is not None and model_sha is not None and master_seed is not None:
            self.cache.put(
                CachedVerdict(
                    chora_binary_sha256=binary_sha,
                    model_sha256=model_sha,
                    master_seed=master_seed,
                    cache_key=cache_key,
                    status=status,
                    reason=reason,
                    receipt_status=receipt_status,
                    envelope=envelope,
                )
            )

        stdout = _compact_envelope_json(envelope, cache_hit=False)
        return CheckResult(check_id, status, reason, stdout=stdout)


__all__ = [
    "CHORA_MODEL_SCHEMA",
    "CHORA_RECEIPT_SCHEMA",
    "CHORA_WITNESS_SCHEMA",
    "CachedVerdict",
    "MAX_SUMMARY_BYTES",
    "RECEIPT_STATUSES",
    "SIM_GATE",
    "SIM_GATE_VERDICT_SCHEMA",
    "SimGateCache",
    "SimGateRunner",
    "SimGateValidator",
    "VALID_MODES",
    "VALID_SOURCE_KINDS",
    "compute_model_sha256",
    "compute_output_sha256",
    "compute_provenance_merkle_root",
    "extract_output_payload",
    "normalize_sha256",
    "sim_gate_cache_key",
]
