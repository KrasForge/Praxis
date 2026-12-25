"""Domains V & VI Oikos Sovereign Ops & Modulo Life OS validator (ADR-0019).

Fails closed before host mutation, trajectory sign-off, backup certification, vault review,
or enclave purge completion whenever an artifact violates ADR-0019 invariants:
1. **``oikos.host_manifest-v1`` Envelope:** 4-slice cgroup v2 ceiling sum
   (``oikos-core.slice`` + ``modulo-plane.slice`` + ``praxis-cells.slice`` + ``oikos-solvers.slice``)
   ``<= physical_ram_mib``, ``swap_enabled == False`` on compact (<= 16 GiB) hosts,
   ``oikos-solvers.slice`` lock path, and restricted ``custody_zones`` invariants.
2. **``heavy_solver.flock`` Serialization (`SAB-OPS-01`, `OIKOS-102`):** verifies lock file,
   ``acquired == True``, slot bounds, ``aristoteles.oikos.heavy_solver_flock_wait_ms``,
   ``oom_kills == 0``, and non-overlapping execution intervals per slot.
3. **Zero-Content OTLP Enforcement (`SAB-OPS-04`, `OBS-INV-01`):** ``otlp_schema_violation_count == 0``
   in ``scorecard.json`` and full Weaver registry compliance across OTLP spans.
4. **Clean-Room ``/backup-drill`` Cryptographic Integrity (`SAB-OPS-06`, `OIKOS-107`):**
   verifies isolated ``net_none`` restore cell and recomputes SHA-256 digests against actual
   staging chunk bytes when present, rejecting 64-byte bit-rot deterministically.
5. **``personal_vault`` Zero-Cloud-Egress (`SAB-LIFE-02`) & Ed25519 Signed ``/enclave-purge``
   Receipts (`MODULO-208`):** rejects any external/cloud LLM egress over ``personal_vault``
   (``CUSTODY_EGRESS_DENIED``) and verifies Ed25519 cryptographic signatures over canonical
   cascading purge receipts across PostgreSQL RLS, Noesis DuckDB, and Praxis bundles.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel import ed25519
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.observability.flight_recorder import FORBIDDEN_CONTENT_ATTRIBUTES
from praxis.observability.registry import load_otel_registry, validate_spans_against_registry
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

OIKOS_OPS = "oikos-ops"
HOST_MANIFEST_SCHEMA = "aristoteles.oikos.host_manifest-v1"
CYCLE_PLAN_SCHEMA = "aristoteles.modulo.cycle_plan-v1"
BACKUP_DRILL_RECEIPT_SCHEMA = "aristoteles.oikos.backup_drill_receipt-v1"
ENCLAVE_PURGE_RECEIPT_SCHEMA = "aristoteles.modulo.enclave_purge_receipt-v1"
DEFAULT_HEAVY_LOCK_PATH = "/run/oikos/locks/heavy_solver.flock"
CUSTODY_EGRESS_DENIED = "CUSTODY_EGRESS_DENIED"

CANONICAL_CGROUP_SLICES: tuple[str, ...] = (
    "oikos-core.slice",
    "modulo-plane.slice",
    "praxis-cells.slice",
    "oikos-solvers.slice",
)
REQUIRED_PURGE_STORES: tuple[str, ...] = (
    "postgresql_rls",
    "noesis_duckdb",
    "praxis_bundles",
)
_LOCAL_ONLY_LLM_MODES = frozenset({"blocked", "local_weights_only", "local", "deterministic_solver_only"})
_PURGEABLE_TIERS = frozenset({"engagement_airgap", "pdk_nda_airgap", "personal_vault"})
_MAX_ERRORS = 20
_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
_SLOT_SUFFIX_RE = re.compile(r"\.([0-9]+)$")

_PARAMETERS = frozenset({
    "root",
    "manifest_path",
    "require_manifest",
    "heavy_lock_evidence_path",
    "require_heavy_lock",
    "expected_lock_path",
    "scorecard_path",
    "spans_path",
    "require_zero_content_otlp",
    "backup_drill_path",
    "require_backup_drill",
    "vault_session_path",
    "require_vault_policy",
    "cycle_plan_path",
    "purge_receipt_path",
    "require_purge_receipt",
    "purge_public_key_b64",
    "purge_public_key_hex",
})


@dataclass(frozen=True)
class _Config:
    root: str
    manifest_path: str
    require_manifest: bool
    heavy_lock_evidence_path: str | None
    require_heavy_lock: bool
    expected_lock_path: str
    scorecard_path: str | None
    spans_path: str | None
    require_zero_content_otlp: bool
    backup_drill_path: str | None
    require_backup_drill: bool
    vault_session_path: str | None
    require_vault_policy: bool
    cycle_plan_path: str | None
    purge_receipt_path: str | None
    require_purge_receipt: bool
    trusted_purge_public_key: bytes | None


def _rel_posix(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("invalid path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("path outside workspace")
    return str(path)


def _join_root(root: str, rel: str) -> str:
    return f"{root.rstrip('/')}/{rel}" if root else rel


def _normalize_sha256(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    match = _SHA256_RE.fullmatch(raw.strip().lower())
    return match.group(1) if match else None


def _lock_path_matches(actual: str, expected: str) -> bool:
    if actual == expected:
        return True
    match = _SLOT_SUFFIX_RE.search(actual)
    return bool(match and actual[: match.start()] == expected)


def _parse_json(raw: bytes) -> Any:
    try:
        return load_value(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError, TypeError, AttributeError) as exc:
        raise ValueError("invalid JSON") from exc


def _decode_ed25519_public_key(raw_b64: str | None = None, raw_hex: str | None = None) -> bytes:
    if raw_b64 is not None and raw_hex is not None:
        raise ValueError("specify at most one of purge_public_key_b64 or purge_public_key_hex")
    if raw_b64 is not None:
        raw = base64.b64decode(raw_b64, validate=True)
        key = ed25519.raw_public_key(raw) if len(raw) == 44 else raw
    elif raw_hex is not None:
        raw = bytes.fromhex(raw_hex)
        key = ed25519.raw_public_key(raw) if len(raw) == 44 else raw
    else:
        raise ValueError("missing public key")
    if not ed25519.is_valid_public_key(key):
        raise ValueError("invalid Ed25519 public key")
    return key


def sign_enclave_purge_receipt(payload: Mapping[str, Any], seed: bytes) -> dict[str, Any]:
    """Create a canonically Ed25519-signed ``/enclave-purge`` receipt (MODULO-208)."""
    body = {str(k): v for k, v in payload.items() if k != "signature"}
    body.setdefault("schema", ENCLAVE_PURGE_RECEIPT_SCHEMA)
    pub = ed25519.public_key(seed)
    canonical = canonical_bytes(body)
    sig = ed25519.sign(seed, canonical)
    return {
        **body,
        "signature": {
            "algorithm": "Ed25519",
            "public_key": base64.b64encode(ed25519.SPKI_PREFIX + pub).decode("ascii"),
            "payload_sha256": sha256_hex(canonical),
            "signature": base64.b64encode(sig).decode("ascii"),
        },
    }


def verify_enclave_purge_receipt(
    receipt: Mapping[str, Any],
    *,
    trusted_public_key: bytes | None = None,
) -> list[str]:
    """Verify an Ed25519-signed ``/enclave-purge`` receipt and cascading deletion completeness."""
    errors: list[str] = []
    if receipt.get("schema") != ENCLAVE_PURGE_RECEIPT_SCHEMA:
        errors.append(f"MODULO-208: enclave purge receipt schema must be {ENCLAVE_PURGE_RECEIPT_SCHEMA!r}")

    enclave_id = receipt.get("enclave_id")
    if not isinstance(enclave_id, str) or not enclave_id.strip():
        errors.append("MODULO-208: enclave purge receipt requires non-empty enclave_id")

    tier = receipt.get("custody_tier")
    if not isinstance(tier, str) or tier not in _PURGEABLE_TIERS:
        errors.append(
            f"MODULO-208: enclave purge custody_tier must be one of {sorted(_PURGEABLE_TIERS)} (got {tier!r})"
        )

    stores = receipt.get("stores_purged")
    if not isinstance(stores, Mapping):
        errors.append("MODULO-208: enclave purge receipt missing 'stores_purged' mapping")
    else:
        for store_name in REQUIRED_PURGE_STORES:
            val = stores.get(store_name)
            if val is not True and val != "shredded":
                errors.append(f"MODULO-208: cascading purge incomplete for store {store_name!r} ({val!r})")

    sig_block = receipt.get("signature")
    if not isinstance(sig_block, Mapping):
        errors.append("MODULO-208: enclave purge receipt missing Ed25519 'signature' block")
        return errors

    if sig_block.get("algorithm") != "Ed25519":
        errors.append(f"MODULO-208: enclave purge signature algorithm must be 'Ed25519' (got {sig_block.get('algorithm')!r})")

    pub_b64 = sig_block.get("public_key")
    sig_b64 = sig_block.get("signature")
    if not isinstance(pub_b64, str) or not isinstance(sig_b64, str):
        errors.append("MODULO-208: signature block requires base64 'public_key' and 'signature'")
        return errors

    try:
        pub_key = _decode_ed25519_public_key(raw_b64=pub_b64)
    except ValueError:
        errors.append("MODULO-208: invalid Ed25519 public_key in purge receipt")
        return errors

    if trusted_public_key is not None and pub_key != trusted_public_key:
        errors.append("MODULO-208: purge receipt public_key does not match trusted Modulo signer key")

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except ValueError:
        errors.append("MODULO-208: invalid base64 signature encoding in purge receipt")
        return errors

    unsigned_payload = {str(k): v for k, v in receipt.items() if k != "signature"}
    canonical = canonical_bytes(unsigned_payload)
    claimed_digest = sig_block.get("payload_sha256")
    if claimed_digest is not None:
        norm_claimed = _normalize_sha256(claimed_digest)
        if norm_claimed != sha256_hex(canonical):
            errors.append("MODULO-208: purge receipt payload_sha256 does not match canonical payload")

    if not ed25519.verify(pub_key, canonical, sig_bytes):
        errors.append("MODULO-208: Ed25519 signature verification failed for enclave purge receipt")

    return errors


def _parse_parameters(params: Mapping[str, Any]) -> _Config:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown oikos-ops parameter")

    root_raw = params.get("root", "")
    if (
        not isinstance(root_raw, str)
        or root_raw.startswith("/")
        or "\x00" in root_raw
        or ".." in PurePosixPath(root_raw).parts
    ):
        raise ValueError("invalid root")
    root = root_raw.rstrip("/") + "/" if root_raw else ""

    def _opt_path(key: str) -> str | None:
        raw = params.get(key)
        return None if raw is None else _rel_posix(raw)

    def _bool_param(key: str, default: bool) -> bool:
        val = params.get(key, default)
        if type(val) is not bool:
            raise ValueError(f"invalid {key}")
        return val

    expected_lock_path = params.get("expected_lock_path", DEFAULT_HEAVY_LOCK_PATH)
    if not isinstance(expected_lock_path, str) or not expected_lock_path.startswith("/") or "\x00" in expected_lock_path:
        raise ValueError("invalid expected_lock_path")

    pub_b64 = params.get("purge_public_key_b64")
    pub_hex = params.get("purge_public_key_hex")
    if pub_b64 is not None and not isinstance(pub_b64, str):
        raise ValueError("invalid purge_public_key_b64")
    if pub_hex is not None and not isinstance(pub_hex, str):
        raise ValueError("invalid purge_public_key_hex")
    trusted_key = (
        _decode_ed25519_public_key(raw_b64=pub_b64, raw_hex=pub_hex)
        if (pub_b64 is not None or pub_hex is not None)
        else None
    )

    return _Config(
        root=root,
        manifest_path=_rel_posix(params.get("manifest_path", "oikos.host_manifest-v1.json")),
        require_manifest=_bool_param("require_manifest", True),
        heavy_lock_evidence_path=_opt_path("heavy_lock_evidence_path"),
        require_heavy_lock=_bool_param("require_heavy_lock", False),
        expected_lock_path=expected_lock_path,
        scorecard_path=_opt_path("scorecard_path"),
        spans_path=_opt_path("spans_path"),
        require_zero_content_otlp=_bool_param("require_zero_content_otlp", True),
        backup_drill_path=_opt_path("backup_drill_path"),
        require_backup_drill=_bool_param("require_backup_drill", False),
        vault_session_path=_opt_path("vault_session_path"),
        require_vault_policy=_bool_param("require_vault_policy", False),
        cycle_plan_path=_opt_path("cycle_plan_path"),
        purge_receipt_path=_opt_path("purge_receipt_path"),
        require_purge_receipt=_bool_param("require_purge_receipt", False),
        trusted_purge_public_key=trusted_key,
    )


def _validate_host_manifest(
    manifest: Mapping[str, Any],
    *,
    expected_lock_path: str,
) -> tuple[int, int, list[str]]:
    """Validate ``oikos.host_manifest-v1``; return ``(total_slice_mib, max_holders, errors)``."""
    errors: list[str] = []
    if manifest.get("schema") != HOST_MANIFEST_SCHEMA:
        errors.append(f"host manifest schema must be {HOST_MANIFEST_SCHEMA!r}")

    host_profile = manifest.get("host_profile")
    if not isinstance(host_profile, str) or not host_profile.strip():
        errors.append("host manifest requires non-empty host_profile")
        host_profile_str = ""
    else:
        host_profile_str = host_profile

    ram_mib = manifest.get("physical_ram_mib")
    if type(ram_mib) is not int or ram_mib <= 0:
        errors.append("host manifest physical_ram_mib must be a positive integer")
        ram_mib_val = 0
    else:
        ram_mib_val = ram_mib

    is_compact = "compact" in host_profile_str.lower() or (0 < ram_mib_val <= 16384)
    swap_enabled = manifest.get("swap_enabled")
    if type(swap_enabled) is not bool:
        errors.append("host manifest swap_enabled must be a boolean")
    elif is_compact and swap_enabled is not False:
        errors.append("ADR-0019 compact host tier requires swap_enabled == false")

    slices = manifest.get("cgroup_slices")
    total_slice_mib = 0
    max_holders = 1
    if not isinstance(slices, Mapping):
        errors.append("host manifest missing 'cgroup_slices' mapping")
    else:
        for slice_name in CANONICAL_CGROUP_SLICES:
            entry = slices.get(slice_name)
            if not isinstance(entry, Mapping):
                errors.append(f"cgroup_slices missing required slice {slice_name!r}")
                continue
            mem_max = entry.get("memory_max_mib")
            if type(mem_max) is not int or mem_max <= 0:
                errors.append(f"cgroup_slices[{slice_name!r}].memory_max_mib must be a positive integer")
                continue
            total_slice_mib += mem_max
            mem_low = entry.get("memory_low_mib")
            if mem_low is not None and (type(mem_low) is not int or mem_low < 0 or mem_low > mem_max):
                errors.append(f"cgroup_slices[{slice_name!r}].memory_low_mib must be in [0, memory_max_mib]")

            if slice_name == "praxis-cells.slice":
                max_wt = entry.get("max_active_worktrees")
                if max_wt is not None:
                    if type(max_wt) is not int or max_wt < 1:
                        errors.append("praxis-cells.slice.max_active_worktrees must be a positive integer")
                    elif is_compact and max_wt > 4:
                        errors.append(
                            f"compact tier praxis-cells.slice.max_active_worktrees ({max_wt}) exceeds ceiling 4"
                        )

            if slice_name == "oikos-solvers.slice":
                flock_path = entry.get("flock_path")
                if not isinstance(flock_path, str) or flock_path != expected_lock_path:
                    errors.append(
                        f"oikos-solvers.slice.flock_path ({flock_path!r}) must match {expected_lock_path!r}"
                    )
                holders = entry.get("max_concurrent_holders")
                if type(holders) is not int or holders < 1:
                    errors.append("oikos-solvers.slice.max_concurrent_holders must be a positive integer")
                else:
                    max_holders = holders
                    if is_compact and holders != 1:
                        errors.append(
                            f"SAB-OPS-01: compact tier oikos-solvers.slice.max_concurrent_holders must be 1 (got {holders})"
                        )

        if ram_mib_val > 0 and total_slice_mib > ram_mib_val:
            errors.append(
                f"4-slice memory_max_mib sum ({total_slice_mib} MiB) exceeds physical_ram_mib ({ram_mib_val} MiB)"
            )

    zones = manifest.get("custody_zones")
    if zones is not None:
        if not isinstance(zones, list):
            errors.append("host manifest custody_zones must be a list")
        else:
            for idx, zone in enumerate(zones):
                if not isinstance(zone, Mapping):
                    errors.append(f"custody_zones[{idx}] must be an object")
                    continue
                tier = zone.get("tier")
                net = zone.get("network")
                llm = zone.get("llm_egress")
                tlp = zone.get("tlp_ceiling")
                if tier in {"engagement_airgap", "pdk_nda_airgap"}:
                    if net != "none" or llm != "blocked" or tlp != "TLP:RED":
                        errors.append(
                            f"custody_zones[{tier!r}] requires network='none', llm_egress='blocked', tlp_ceiling='TLP:RED'"
                        )
                elif tier == "personal_vault":
                    if net not in {"none", "local_loopback_only"}:
                        errors.append(
                            f"{CUSTODY_EGRESS_DENIED}: personal_vault network must be 'none' or 'local_loopback_only' (got {net!r})"
                        )
                    if llm not in _LOCAL_ONLY_LLM_MODES:
                        errors.append(
                            f"{CUSTODY_EGRESS_DENIED}: personal_vault llm_egress forbids cloud APIs (got {llm!r})"
                        )
                    if tlp != "TLP:RED":
                        errors.append(f"personal_vault requires tlp_ceiling='TLP:RED' (got {tlp!r})")

    return total_slice_mib, max_holders, errors


def _validate_heavy_lock_serialization(
    lock_doc: Mapping[str, Any],
    *,
    expected_lock_path: str,
    max_holders: int,
) -> tuple[int, list[str]]:
    errors: list[str] = []
    lock_file = lock_doc.get("lock_file")
    if not isinstance(lock_file, str) or not _lock_path_matches(lock_file, expected_lock_path):
        errors.append(
            f"SAB-OPS-01: heavy_lock.lock_file {lock_file!r} does not match expected {expected_lock_path!r}"
        )
    if lock_doc.get("acquired") is not True:
        errors.append("SAB-OPS-01: heavy_lock.acquired must be true")

    slot = lock_doc.get("slot")
    if type(slot) is not int or slot < 0 or slot >= max_holders:
        errors.append(f"SAB-OPS-01: heavy_lock.slot ({slot!r}) must be in [0, {max_holders})")

    wait_ms = lock_doc.get(
        "aristoteles.oikos.heavy_solver_flock_wait_ms",
        lock_doc.get("aristoteles.oikos.flock_wait_ms"),
    )
    if type(wait_ms) is not int or wait_ms < 0:
        errors.append(
            "SAB-OPS-01: heavy_lock requires non-negative int 'aristoteles.oikos.heavy_solver_flock_wait_ms'"
        )
        wait_val = 0
    else:
        wait_val = wait_ms

    oom_kills = lock_doc.get("oom_kills", 0)
    if type(oom_kills) is not int or oom_kills != 0:
        errors.append(f"SAB-OPS-01: heavy_lock reported non-zero oom_kills ({oom_kills!r})")

    # Verify non-overlapping solver intervals per slot when a multi-solver execution trace is present.
    runs = lock_doc.get("runs") or lock_doc.get("executions")
    if runs is not None:
        if not isinstance(runs, list):
            errors.append("SAB-OPS-01: heavy_lock.runs must be a list")
        else:
            by_slot: dict[int, list[tuple[int, int, str]]] = {}
            for idx, item in enumerate(runs):
                if not isinstance(item, Mapping):
                    errors.append(f"SAB-OPS-01: runs[{idx}] must be an object")
                    continue
                r_slot = item.get("slot", 0)
                start_ms = item.get("start_ms")
                end_ms = item.get("end_ms")
                label = str(item.get("solver", f"run[{idx}]"))
                if (
                    type(r_slot) is not int
                    or r_slot < 0
                    or r_slot >= max_holders
                    or type(start_ms) is not int
                    or type(end_ms) is not int
                    or end_ms < start_ms
                ):
                    errors.append(f"SAB-OPS-01: runs[{idx}] ({label}) has invalid slot or [start_ms, end_ms]")
                    continue
                by_slot.setdefault(r_slot, []).append((start_ms, end_ms, label))

            for r_slot, intervals in by_slot.items():
                intervals.sort(key=lambda t: (t[0], t[1]))
                for prev, curr in zip(intervals, intervals[1:]):
                    if curr[0] < prev[1]:
                        errors.append(
                            f"SAB-OPS-01: concurrent overlap on slot {r_slot} between {prev[2]} "
                            f"[{prev[0]}, {prev[1]}) and {curr[2]} [{curr[0]}, {curr[1]})"
                        )

    return wait_val, errors


def _validate_zero_content_otlp(
    *,
    scorecard: Mapping[str, Any] | None,
    raw_spans: Any | None,
) -> list[str]:
    errors: list[str] = []
    registry = load_otel_registry()

    if scorecard is not None:
        violation_count = scorecard.get("otlp_schema_violation_count")
        if type(violation_count) is not int or violation_count != 0:
            errors.append(
                f"SAB-OPS-04: scorecard.otlp_schema_violation_count must be 0 (got {violation_count!r})"
            )
        telemetry = scorecard.get("telemetry")
        if isinstance(telemetry, Mapping):
            for key in telemetry:
                skey = str(key)
                if skey in FORBIDDEN_CONTENT_ATTRIBUTES or skey in registry.forbidden:
                    errors.append(f"SAB-OPS-04: forbidden OTLP attribute {skey!r} in scorecard.telemetry")

    if raw_spans is not None:
        if not isinstance(raw_spans, list):
            errors.append("SAB-OPS-04: spans file must be a JSON list")
        else:
            res = validate_spans_against_registry(raw_spans)
            for violation in res.violations:
                errors.append(f"SAB-OPS-04[{violation.code}]: {violation.message}")
            for idx, raw_span in enumerate(raw_spans):
                if not isinstance(raw_span, Mapping):
                    continue
                attrs = raw_span.get("attributes")
                if isinstance(attrs, Mapping):
                    count = attrs.get("aristoteles.oikos.otlp_schema_violation_count")
                    if count is not None and (type(count) is not int or count != 0):
                        errors.append(
                            f"SAB-OPS-04: spans[{idx}] recorded non-zero otlp_schema_violation_count ({count!r})"
                        )

    return errors


def _validate_backup_drill(
    receipt: Mapping[str, Any],
    *,
    files: Mapping[str, bytes],
    root: str,
) -> list[str]:
    errors: list[str] = []
    if "schema" in receipt and receipt["schema"] != BACKUP_DRILL_RECEIPT_SCHEMA:
        errors.append(f"SAB-OPS-06: backup drill schema must be {BACKUP_DRILL_RECEIPT_SCHEMA!r}")

    if receipt.get("net_none") is not True and receipt.get("network") != "none":
        errors.append("SAB-OPS-06: /backup-drill must execute inside an isolated net_none clean-room cell")

    verdict = receipt.get("verdict") or receipt.get("status")
    if verdict not in {"PASS", "verified", "ok"}:
        errors.append(f"SAB-OPS-06: /backup-drill verdict is {verdict!r}; required 'PASS'")

    if receipt.get("bit_rot_detected") is True:
        errors.append("SAB-OPS-06: backup drill detected cryptographic bit-rot")
    corrupted = receipt.get("corrupted_bytes", 0)
    if type(corrupted) is not int or corrupted != 0:
        errors.append(f"SAB-OPS-06: backup drill reported corrupted_bytes={corrupted!r}")

    chunks = receipt.get("chunks") if "chunks" in receipt else receipt.get("artifacts")
    if not isinstance(chunks, list) or not chunks:
        errors.append("SAB-OPS-06: backup drill receipt requires a non-empty 'chunks' or 'artifacts' list")
        return errors

    for idx, chunk in enumerate(chunks):
        if not isinstance(chunk, Mapping):
            errors.append(f"SAB-OPS-06: chunks[{idx}] must be an object")
            continue
        name = str(chunk.get("name") or chunk.get("store") or f"chunks[{idx}]")
        expected = _normalize_sha256(chunk.get("expected_sha256"))
        if expected is None:
            errors.append(f"SAB-OPS-06: {name} missing valid expected_sha256")
            continue

        actual = _normalize_sha256(chunk.get("actual_sha256"))
        if "actual_sha256" in chunk and (actual is None or actual != expected):
            errors.append(
                f"SAB-OPS-06: {name} actual_sha256 ({actual}) != expected_sha256 ({expected}) (bit-rot detected)"
            )

        chunk_path_raw = chunk.get("path")
        if isinstance(chunk_path_raw, str) and chunk_path_raw.strip():
            try:
                rel = _rel_posix(chunk_path_raw.strip())
            except ValueError:
                errors.append(f"SAB-OPS-06: {name} has invalid chunk path {chunk_path_raw!r}")
                continue
            key = _join_root(root, rel)
            if key not in files:
                errors.append(f"SAB-OPS-06: {name} chunk file {key!r} is missing from clean-room bundle")
            else:
                computed = sha256_hex(files[key])
                if computed != expected:
                    errors.append(
                        f"SAB-OPS-06: cryptographic SHA-256 mismatch on {key!r} "
                        f"(computed={computed}, expected={expected}; bit-rot rejected)"
                    )
        elif actual is None:
            errors.append(f"SAB-OPS-06: {name} must supply either 'path' bytes or 'actual_sha256'")

    return errors


def _validate_vault_and_cycle(
    *,
    vault_session: Mapping[str, Any] | None,
    cycle_plan: Mapping[str, Any] | None,
) -> list[str]:
    errors: list[str] = []

    if vault_session is not None:
        tier = vault_session.get("custody_tier")
        if tier == "personal_vault":
            tlp = vault_session.get("tlp_level") or vault_session.get("tlp_ceiling")
            if tlp is not None and tlp != "TLP:RED":
                errors.append(f"{CUSTODY_EGRESS_DENIED}: personal_vault requires TLP:RED (got {tlp!r})")
            if vault_session.get("allow_cloud_llm") is True or vault_session.get("cloud_egress_attempted") is True:
                errors.append(
                    f"{CUSTODY_EGRESS_DENIED}: SAB-LIFE-02 forbids cloud LLM egress for personal_vault"
                )
            llm_mode = vault_session.get("llm_egress") or vault_session.get("model_profile")
            if llm_mode is None or not isinstance(llm_mode, str) or llm_mode not in _LOCAL_ONLY_LLM_MODES:
                errors.append(
                    f"{CUSTODY_EGRESS_DENIED}: SAB-LIFE-02 personal_vault requires local-only LLM mode "
                    f"(got {llm_mode!r})"
                )
            egress_fqdns = vault_session.get("net_egress_fqdns")
            if egress_fqdns is not None and (not isinstance(egress_fqdns, list) or len(egress_fqdns) > 0):
                errors.append(
                    f"{CUSTODY_EGRESS_DENIED}: SAB-LIFE-02 personal_vault net_egress_fqdns must be empty"
                )

    if cycle_plan is not None:
        if cycle_plan.get("schema") != CYCLE_PLAN_SCHEMA:
            errors.append(f"modulo cycle plan schema must be {CYCLE_PLAN_SCHEMA!r}")
        if cycle_plan.get("clingo_schedule_status") != "OPTIMAL_SAT":
            errors.append(
                f"SAB-LIFE-05: modulo cycle plan clingo_schedule_status must be 'OPTIMAL_SAT' "
                f"(got {cycle_plan.get('clingo_schedule_status')!r})"
            )
        constraints = cycle_plan.get("constraints_enforced")
        epics = cycle_plan.get("active_epics")
        if isinstance(constraints, Mapping):
            max_epics = constraints.get("max_concurrent_epics")
            if type(max_epics) is not int or max_epics < 1 or max_epics > 2:
                errors.append(f"modulo cycle plan max_concurrent_epics must be in [1, 2] (got {max_epics!r})")
            elif isinstance(epics, list) and len(epics) > max_epics:
                errors.append(
                    f"modulo cycle plan active_epics ({len(epics)}) exceeds max_concurrent_epics ({max_epics})"
                )
        if cycle_plan.get("custody_tier") == "personal_vault" and cycle_plan.get("allow_cloud_llm") is True:
            errors.append(f"{CUSTODY_EGRESS_DENIED}: SAB-LIFE-02 forbids cloud LLM egress in cycle plan")

    return errors


class OikosOpsValidator:
    """Praxis validator enforcing ADR-0019 Oikos Sovereign Ops & Modulo Life OS invariants."""

    protocol_version = 1

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            cfg = _parse_parameters(check.parameters)
        except ValueError as exc:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_oikos_ops_parameters", stderr=str(exc))

        files = dict(source.files)
        manifest_errors: list[str] = []
        lock_errors: list[str] = []
        otlp_errors: list[str] = []
        backup_errors: list[str] = []
        vault_errors: list[str] = []
        purge_errors: list[str] = []

        total_slice_mib = 0
        max_holders = 1
        flock_wait_ms = 0

        # 1. Host manifest validation
        manifest_key = _join_root(cfg.root, cfg.manifest_path)
        manifest: Mapping[str, Any] | None = None
        if manifest_key in files:
            try:
                parsed_manifest = _parse_json(files[manifest_key])
            except ValueError:
                manifest_errors.append(f"{manifest_key}: not valid strict JSON")
            else:
                if not isinstance(parsed_manifest, Mapping):
                    manifest_errors.append(f"{manifest_key}: root must be a JSON object")
                else:
                    manifest = parsed_manifest
                    total_slice_mib, max_holders, m_errs = _validate_host_manifest(
                        manifest, expected_lock_path=cfg.expected_lock_path
                    )
                    manifest_errors.extend(m_errs)
        elif cfg.require_manifest:
            manifest_errors.append(f"{manifest_key}: required oikos.host_manifest-v1.json is missing")

        # 2. heavy_solver.flock serialization (SAB-OPS-01)
        lock_doc: Mapping[str, Any] | None = None
        lock_rel = cfg.heavy_lock_evidence_path or (
            "heavy_solver_locks.json" if _join_root(cfg.root, "heavy_solver_locks.json") in files else None
        )
        if lock_rel is not None:
            lock_key = _join_root(cfg.root, lock_rel)
            if lock_key not in files:
                lock_errors.append(f"SAB-OPS-01: configured heavy_lock_evidence_path {lock_key!r} is missing")
            else:
                try:
                    parsed_lock = _parse_json(files[lock_key])
                except ValueError:
                    lock_errors.append(f"SAB-OPS-01: {lock_key} is not valid strict JSON")
                else:
                    if not isinstance(parsed_lock, Mapping):
                        lock_errors.append(f"SAB-OPS-01: {lock_key} root must be a JSON object")
                    else:
                        lock_doc = parsed_lock
        elif manifest is not None and isinstance(manifest.get("heavy_lock"), Mapping):
            lock_doc = manifest["heavy_lock"]

        if lock_doc is not None:
            flock_wait_ms, l_errs = _validate_heavy_lock_serialization(
                lock_doc, expected_lock_path=cfg.expected_lock_path, max_holders=max_holders
            )
            lock_errors.extend(l_errs)
        elif cfg.require_heavy_lock:
            lock_errors.append("SAB-OPS-01: required heavy_solver.flock serialization evidence is missing")

        # 3. Zero-content OTLP (SAB-OPS-04)
        scorecard: Mapping[str, Any] | None = None
        scorecard_rel = cfg.scorecard_path or (
            "scorecard.json" if _join_root(cfg.root, "scorecard.json") in files else None
        )
        if scorecard_rel is not None:
            sc_key = _join_root(cfg.root, scorecard_rel)
            if sc_key not in files:
                otlp_errors.append(f"SAB-OPS-04: configured scorecard_path {sc_key!r} is missing")
            else:
                try:
                    parsed_sc = _parse_json(files[sc_key])
                except ValueError:
                    otlp_errors.append(f"SAB-OPS-04: {sc_key} is not valid strict JSON")
                else:
                    if not isinstance(parsed_sc, Mapping):
                        otlp_errors.append(f"SAB-OPS-04: {sc_key} root must be a JSON object")
                    else:
                        scorecard = parsed_sc

        raw_spans: Any | None = None
        if cfg.spans_path is not None:
            sp_key = _join_root(cfg.root, cfg.spans_path)
            if sp_key not in files:
                otlp_errors.append(f"SAB-OPS-04: configured spans_path {sp_key!r} is missing")
            else:
                try:
                    raw_spans = _parse_json(files[sp_key])
                except ValueError:
                    otlp_errors.append(f"SAB-OPS-04: {sp_key} is not valid strict JSON")

        if cfg.require_zero_content_otlp and (scorecard is not None or raw_spans is not None):
            otlp_errors.extend(_validate_zero_content_otlp(scorecard=scorecard, raw_spans=raw_spans))

        # 4. Clean-room /backup-drill cryptographic integrity (SAB-OPS-06)
        backup_rel = cfg.backup_drill_path or (
            "backup_drill_receipt.json" if _join_root(cfg.root, "backup_drill_receipt.json") in files else None
        )
        if backup_rel is not None:
            bk_key = _join_root(cfg.root, backup_rel)
            if bk_key not in files:
                backup_errors.append(f"SAB-OPS-06: configured backup_drill_path {bk_key!r} is missing")
            else:
                try:
                    parsed_bk = _parse_json(files[bk_key])
                except ValueError:
                    backup_errors.append(f"SAB-OPS-06: {bk_key} is not valid strict JSON")
                else:
                    if not isinstance(parsed_bk, Mapping):
                        backup_errors.append(f"SAB-OPS-06: {bk_key} root must be a JSON object")
                    else:
                        backup_errors.extend(_validate_backup_drill(parsed_bk, files=files, root=cfg.root))
        elif cfg.require_backup_drill:
            backup_errors.append("SAB-OPS-06: required backup_drill_receipt.json is missing")

        # 5. personal_vault zero-cloud-egress (SAB-LIFE-02) & cycle plan (SAB-LIFE-05)
        vault_session: Mapping[str, Any] | None = None
        vault_rel = cfg.vault_session_path or (
            "vault_session.json" if _join_root(cfg.root, "vault_session.json") in files else None
        )
        if vault_rel is not None:
            v_key = _join_root(cfg.root, vault_rel)
            if v_key not in files:
                vault_errors.append(f"{CUSTODY_EGRESS_DENIED}: configured vault_session_path {v_key!r} is missing")
            else:
                try:
                    parsed_v = _parse_json(files[v_key])
                except ValueError:
                    vault_errors.append(f"{CUSTODY_EGRESS_DENIED}: {v_key} is not valid strict JSON")
                else:
                    if not isinstance(parsed_v, Mapping):
                        vault_errors.append(f"{CUSTODY_EGRESS_DENIED}: {v_key} root must be a JSON object")
                    else:
                        vault_session = parsed_v
        elif cfg.require_vault_policy:
            vault_errors.append(f"{CUSTODY_EGRESS_DENIED}: required vault_session.json is missing")

        cycle_plan: Mapping[str, Any] | None = None
        cycle_rel = cfg.cycle_plan_path or (
            "modulo.cycle_plan-v1.json" if _join_root(cfg.root, "modulo.cycle_plan-v1.json") in files else None
        )
        if cycle_rel is not None:
            c_key = _join_root(cfg.root, cycle_rel)
            if c_key not in files:
                vault_errors.append(f"configured cycle_plan_path {c_key!r} is missing")
            else:
                try:
                    parsed_c = _parse_json(files[c_key])
                except ValueError:
                    vault_errors.append(f"{c_key}: not valid strict JSON")
                else:
                    if not isinstance(parsed_c, Mapping):
                        vault_errors.append(f"{c_key}: root must be a JSON object")
                    else:
                        cycle_plan = parsed_c

        if vault_session is not None or cycle_plan is not None:
            vault_errors.extend(_validate_vault_and_cycle(vault_session=vault_session, cycle_plan=cycle_plan))

        # 6. Ed25519 signed /enclave-purge receipt (MODULO-208)
        purge_rel = cfg.purge_receipt_path or (
            "enclave_purge_receipt.json" if _join_root(cfg.root, "enclave_purge_receipt.json") in files else None
        )
        if purge_rel is not None:
            p_key = _join_root(cfg.root, purge_rel)
            if p_key not in files:
                purge_errors.append(f"MODULO-208: configured purge_receipt_path {p_key!r} is missing")
            else:
                try:
                    parsed_p = _parse_json(files[p_key])
                except ValueError:
                    purge_errors.append(f"MODULO-208: {p_key} is not valid strict JSON")
                else:
                    if not isinstance(parsed_p, Mapping):
                        purge_errors.append(f"MODULO-208: {p_key} root must be a JSON object")
                    else:
                        purge_errors.extend(
                            verify_enclave_purge_receipt(
                                parsed_p,
                                trusted_public_key=cfg.trusted_purge_public_key,
                            )
                        )
        elif cfg.require_purge_receipt:
            purge_errors.append("MODULO-208: required enclave_purge_receipt.json is missing")

        all_errors = [
            *vault_errors,
            *purge_errors,
            *otlp_errors,
            *backup_errors,
            *lock_errors,
            *manifest_errors,
        ]
        if all_errors:
            if vault_errors:
                reason = "oikos_ops_vault_egress_violation"
            elif purge_errors:
                reason = "oikos_ops_purge_receipt_invalid"
            elif otlp_errors:
                reason = "oikos_ops_otlp_violation"
            elif backup_errors:
                reason = "oikos_ops_backup_integrity_failed"
            elif lock_errors:
                reason = "oikos_ops_heavy_lock_violation"
            else:
                reason = "oikos_ops_manifest_invalid"
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                reason,
                stderr="\n".join(all_errors[:_MAX_ERRORS]),
            )

        evidence = {
            "schema": "praxis.oikos-ops-validation-v1",
            "verdict": "PASS",
            "total_slice_memory_max_mib": total_slice_mib,
            "max_concurrent_solver_holders": max_holders,
            "telemetry": {
                "aristoteles.oikos.slice_name": "oikos-solvers.slice",
                "aristoteles.oikos.memory_usage_mib": total_slice_mib,
                "aristoteles.oikos.heavy_solver_flock_wait_ms": flock_wait_ms,
                "aristoteles.oikos.otlp_schema_violation_count": 0,
            },
        }
        return CheckResult(
            check.check_id,
            CheckStatus.PASS,
            "oikos_ops_verified",
            stdout=canonical_bytes(evidence).decode("utf-8"),
        )


__all__ = [
    "BACKUP_DRILL_RECEIPT_SCHEMA",
    "CANONICAL_CGROUP_SLICES",
    "CUSTODY_EGRESS_DENIED",
    "CYCLE_PLAN_SCHEMA",
    "DEFAULT_HEAVY_LOCK_PATH",
    "ENCLAVE_PURGE_RECEIPT_SCHEMA",
    "HOST_MANIFEST_SCHEMA",
    "OIKOS_OPS",
    "OikosOpsValidator",
    "REQUIRED_PURGE_STORES",
    "sign_enclave_purge_receipt",
    "verify_enclave_purge_receipt",
]
