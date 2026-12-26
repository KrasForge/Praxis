"""Memoized Laplace ``ReplayGate`` validator (ADR-0022 / LAPLACE-312).

Validates ``laplace.receipt-v1``, ``laplace.schedule-v1``, and ``laplace.slice-v1`` nodes in
Praxis ``ProcessGraph`` DAGs (``/bugfix``, ``/autopsy``, ``/hw-cosim``, ``/ops-triage``):

1. **Deterministic Crash-Recovery Memoization:** persists verdicts in an atomic disk +
   in-memory content-addressed cache keyed strictly by ``(binary_sha256, schedule_sha256)``.
   Resuming a crashed ``ProcessGraph`` with identical ``(binary_sha256, schedule_sha256)``
   hits the cache with ``0`` replay invocations (``cache_hit == True``,
   ``runner_invocations == 0``), while mutating either digest invalidates cleanly.
2. **Fail-Closed ``LAPLACE-INV-02`` Canary Double-Run & ``'X``-Scrambling Enforcement:**
   - Independently verifies ``canary_double_run.epochs_diverged == 0``,
     ``run_a_retired_branches == run_b_retired_branches``, and
     ``run_a_post_state_sha256 == run_b_post_state_sha256``; fails closed with
     ``NONDETERMINISM_LEAK_FAULT`` if missing, tampered, or diverged (``SAB-LAPLACE-01``).
   - Fails closed on ``UNINITIALIZED_HW_STATE_LEAK`` or diverged dual-seed 2-state
     ``'X``-scrambling attestations (``LAPLACE-INV-03`` / ``SAB-LAPLACE-03``).
   - Enforces ``expected_outcome``: ``"REPRODUCED"`` for ``p6`` exploit/bug reproduction vs.
     ``"CLEAN"`` for ``p9`` remediation verification.
3. **Sub-2 KiB Spill-Safe Verdict & Sanitized Slice Envelope:** guarantees every returned
   verdict payload stays strictly ``< 2,048`` bytes, atomically spills full transcript and
   causal-chain payloads to ``.praxis/artifacts/<sha256>.json``, and strips ANSI/terminal
   control sequences inside ``<untrusted_target_code>`` frames (``SAB-LAPLACE-04``).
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

REPLAY_GATE = "replay-gate"
LAPLACE_SCHEDULE_SCHEMA = "laplace.schedule-v1"
LAPLACE_TRANSCRIPT_SCHEMA = "laplace.transcript-v1"
LAPLACE_SLICE_SCHEMA = "laplace.slice-v1"
LAPLACE_RECEIPT_SCHEMA = "laplace.receipt-v1"
REPLAY_GATE_VERDICT_SCHEMA = "praxis.replay_gate_verdict-v1"
MAX_SUMMARY_BYTES = 2048

OUTCOME_REPRODUCED = "REPRODUCED"
OUTCOME_CLEAN = "CLEAN"
OUTCOME_NOT_REPRODUCED = "NOT_REPRODUCED"
OUTCOME_NONDETERMINISM_LEAK_FAULT = "NONDETERMINISM_LEAK_FAULT"
OUTCOME_UNINITIALIZED_HW_STATE_LEAK = "UNINITIALIZED_HW_STATE_LEAK"
OUTCOME_TIMEOUT = "TIMEOUT"
OUTCOME_ERROR = "ERROR"

EXPECTED_OUTCOMES = frozenset({
    OUTCOME_REPRODUCED,
    OUTCOME_CLEAN,
})

ALL_RECEIPT_OUTCOMES = frozenset({
    OUTCOME_REPRODUCED,
    OUTCOME_CLEAN,
    OUTCOME_NOT_REPRODUCED,
    OUTCOME_NONDETERMINISM_LEAK_FAULT,
    OUTCOME_UNINITIALIZED_HW_STATE_LEAK,
    OUTCOME_TIMEOUT,
    OUTCOME_ERROR,
})

_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")

# Comprehensive ANSI / ECMA-48 escape sequence and control character scrubbers (SAB-LAPLACE-04).
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_C1_OSC_RE = re.compile(r"\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)")
_ANSI_DCS_ST_RE = re.compile(r"\x1b[PX^_][^\x1b]*(?:\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_C1_CSI_RE = re.compile(r"\x9b[0-?]*[ -/]*[@-~]")
_ANSI_TWO_BYTE_RE = re.compile(r"\x1b[@-Z\\-_]")
_C1_CTRL_RE = re.compile(r"[\x80-\x9f]")
_C0_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_UNTRUSTED_CLOSE_TAG_RE = re.compile(r"</\s*untrusted_target_code\s*>", re.IGNORECASE)
_UNTRUSTED_OPEN_TAG_RE = re.compile(r"<\s*untrusted_target_code(?:\s+[^>]*)?>", re.IGNORECASE)

_DISABLED_X_SCRAMBLE_MODES = frozenset({"off", "none", "disabled", "zero", "false"})

_PARAMETERS = frozenset({
    "schedule_path",
    "receipt_path",
    "slice_path",
    "binary_path",
    "root",
    "binary_sha256",
    "laplace_binary_sha256",
    "schedule_sha256",
    "expected_outcome",
    "require_x_scramble",
    "require_slice",
    "allow_cache",
})

ReplayGateRunner = Callable[
    [str, str, Mapping[str, Any] | None],
    Mapping[str, Any] | Awaitable[Mapping[str, Any]],
]


@dataclass(frozen=True)
class _Config:
    schedule_path: str
    receipt_path: str
    slice_path: str
    binary_path: str | None
    root: str
    binary_sha256: str | None
    laplace_binary_sha256: str | None
    schedule_sha256: str | None
    expected_outcome: str
    require_x_scramble: bool
    require_slice: bool
    allow_cache: bool


@dataclass(frozen=True)
class CachedReplayVerdict:
    """Content-addressed ``ReplayGate`` verdict cached strictly by ``(binary_sha256, schedule_sha256)``."""

    binary_sha256: str
    schedule_sha256: str
    cache_key: str
    status: CheckStatus
    reason: str
    outcome: str
    expected_outcome: str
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


def compute_schedule_sha256(schedule: bytes | str | Mapping[str, Any]) -> str:
    """Compute the canonical SHA-256 digest of a ``laplace.schedule-v1`` manifest."""
    if isinstance(schedule, bytes):
        return sha256_hex(schedule)
    if isinstance(schedule, str):
        return sha256_hex(schedule.encode("utf-8"))
    return sha256_hex(canonical_bytes(dict(schedule)))


def strip_ansi_and_controls(text: str) -> str:
    """Strip ANSI CSI/OSC/DCS (7-bit & 8-bit C1) escape sequences and C0/C1 control bytes."""
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_C1_OSC_RE.sub("", cleaned)
    cleaned = _ANSI_DCS_ST_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_C1_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_TWO_BYTE_RE.sub("", cleaned)
    cleaned = _C1_CTRL_RE.sub("", cleaned)
    cleaned = _C0_CTRL_RE.sub("", cleaned)
    return cleaned


def _unwrap_outer_untrusted_frame(text: str) -> str:
    """Unwrap outermost ``<untrusted_target_code>...</untrusted_target_code>`` tags if present."""
    open_match = _UNTRUSTED_OPEN_TAG_RE.match(text)
    if open_match is None:
        return text
    close_matches = list(_UNTRUSTED_CLOSE_TAG_RE.finditer(text, open_match.end()))
    if close_matches and close_matches[-1].end() == len(text):
        return text[open_match.end() : close_matches[-1].start()]
    return text


def wrap_untrusted_target_code(text: str, *, max_chars: int | None = None) -> str:
    """Sanitize untrusted target output and wrap it in an authenticated ``<untrusted_target_code>`` frame."""
    cleaned = strip_ansi_and_controls(text)
    cleaned = _UNTRUSTED_CLOSE_TAG_RE.sub("[/untrusted_target_code]", cleaned)
    cleaned = _UNTRUSTED_OPEN_TAG_RE.sub("[untrusted_target_code]", cleaned)
    if max_chars is not None and len(cleaned) > max_chars:
        suffix = "...[truncated]"
        keep = max(0, max_chars - len(suffix))
        cleaned = cleaned[:keep] + suffix
    digest = sha256_hex(cleaned.encode("utf-8"))
    return f'<untrusted_target_code sha256="{digest}">{cleaned}</untrusted_target_code>'


def sanitize_untrusted_frames(text: str) -> str:
    """Strip ANSI/control bytes inside existing ``<untrusted_target_code>`` frames and surrounding text."""
    opens = list(_UNTRUSTED_OPEN_TAG_RE.finditer(text))
    if not opens:
        cleaned = strip_ansi_and_controls(text)
        return _UNTRUSTED_CLOSE_TAG_RE.sub("[/untrusted_target_code]", cleaned)

    parts: list[str] = []
    cursor = 0
    for idx, open_match in enumerate(opens):
        if open_match.start() < cursor:
            continue
        if open_match.start() > cursor:
            prefix = strip_ansi_and_controls(text[cursor : open_match.start()])
            parts.append(_UNTRUSTED_CLOSE_TAG_RE.sub("[/untrusted_target_code]", prefix))
        next_open_start = opens[idx + 1].start() if idx + 1 < len(opens) else len(text)
        closes = list(_UNTRUSTED_CLOSE_TAG_RE.finditer(text, open_match.end(), next_open_start))
        if closes:
            last_close = closes[-1]
            inner = text[open_match.end() : last_close.start()]
            parts.append(wrap_untrusted_target_code(inner))
            cursor = last_close.end()
        else:
            inner = text[open_match.end() : next_open_start]
            parts.append(wrap_untrusted_target_code(inner))
            cursor = next_open_start

    if cursor < len(text):
        tail = strip_ansi_and_controls(text[cursor:])
        parts.append(_UNTRUSTED_CLOSE_TAG_RE.sub("[/untrusted_target_code]", tail))
    return "".join(parts)


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_untrusted_frames(value)
    if isinstance(value, Mapping):
        return {str(k): _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def replay_gate_cache_key(binary_sha256: str, schedule_sha256: str) -> str:
    """Derive the content-addressed cache key strictly from ``(binary_sha256, schedule_sha256)``."""
    bin_sha = normalize_sha256(binary_sha256)
    sched_sha = normalize_sha256(schedule_sha256)
    if bin_sha is None or sched_sha is None:
        raise ValueError("invalid replay-gate cache key tuple")
    return sha256_hex(
        canonical_bytes({
            "schema": "praxis.replay_gate_cache_key-v1",
            "binary_sha256": bin_sha,
            "schedule_sha256": sched_sha,
        })
    )


class ReplayGateCache:
    """Crash-safe disk + in-memory cache keyed strictly by ``(binary_sha256, schedule_sha256)``."""

    def __init__(self, cache_dir: Path | None = None):
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self._memory: dict[str, CachedReplayVerdict] = {}

    def _entry_path(self, key: str) -> Path | None:
        if self.cache_dir is None:
            return None
        return self.cache_dir / f"{key}.json"

    def get(
        self,
        binary_sha256: str,
        schedule_sha256: str,
    ) -> CachedReplayVerdict | None:
        key = replay_gate_cache_key(binary_sha256, schedule_sha256)
        bin_sha = normalize_sha256(binary_sha256)
        sched_sha = normalize_sha256(schedule_sha256)
        assert bin_sha is not None and sched_sha is not None

        in_mem = self._memory.get(key)
        if in_mem is not None:
            if in_mem.binary_sha256 == bin_sha and in_mem.schedule_sha256 == sched_sha:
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
                doc.get("schema") != "praxis.replay_gate_cache_entry-v1"
                or doc.get("cache_key") != key
                or doc.get("binary_sha256") != bin_sha
                or doc.get("schedule_sha256") != sched_sha
                or not isinstance(doc.get("reason"), str)
                or not isinstance(doc.get("outcome"), str)
                or not isinstance(doc.get("expected_outcome"), str)
                or not isinstance(doc.get("envelope"), dict)
            ):
                return None
            status = CheckStatus(doc["status"])
            if status not in (CheckStatus.PASS, CheckStatus.FAIL):
                return None
            entry = CachedReplayVerdict(
                binary_sha256=bin_sha,
                schedule_sha256=sched_sha,
                cache_key=key,
                status=status,
                reason=doc["reason"],
                outcome=doc["outcome"],
                expected_outcome=doc["expected_outcome"],
                envelope=dict(doc["envelope"]),
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None

        self._memory[key] = entry
        return entry

    def put(self, entry: CachedReplayVerdict) -> None:
        if entry.status not in (CheckStatus.PASS, CheckStatus.FAIL):
            return
        self._memory[entry.cache_key] = entry
        path = self._entry_path(entry.cache_key)
        if path is not None:
            payload = {
                "schema": "praxis.replay_gate_cache_entry-v1",
                "cache_key": entry.cache_key,
                "binary_sha256": entry.binary_sha256,
                "schedule_sha256": entry.schedule_sha256,
                "status": entry.status.value,
                "reason": entry.reason,
                "outcome": entry.outcome,
                "expected_outcome": entry.expected_outcome,
                "envelope": entry.envelope,
            }
            atomic_write(path, canonical_bytes(payload))


def audit_canary_double_run(receipt: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """Fail-closed ``LAPLACE-INV-02`` canary double-run verifier (``SAB-LAPLACE-01``).

    Independently verifies:
    - ``canary_double_run.epochs_diverged == 0``
    - ``canary_double_run.run_a_retired_branches == canary_double_run.run_b_retired_branches``
    - ``canary_double_run.run_a_post_state_sha256 == canary_double_run.run_b_post_state_sha256``
    - (when present) ``run_a_retired_instructions == run_b_retired_instructions``
    """
    errors: list[str] = []
    if receipt.get("outcome") == OUTCOME_NONDETERMINISM_LEAK_FAULT:
        errors.append("LAPLACE-INV-02: receipt reported NONDETERMINISM_LEAK_FAULT")

    canary = receipt.get("canary_double_run")
    if not isinstance(canary, Mapping):
        errors.append("LAPLACE-INV-02: canary_double_run attestation is required (single-run witness rejected)")
        return False, errors

    epochs_diverged = canary.get("epochs_diverged")
    if type(epochs_diverged) is not int or epochs_diverged < 0:
        errors.append("LAPLACE-INV-02: canary_double_run.epochs_diverged must be a non-negative integer")
    elif epochs_diverged != 0:
        errors.append(
            f"LAPLACE-INV-02: NONDETERMINISM_LEAK_FAULT (canary_double_run.epochs_diverged={epochs_diverged} != 0)"
        )

    run_a_branches = canary.get("run_a_retired_branches")
    run_b_branches = canary.get("run_b_retired_branches")
    if type(run_a_branches) is not int or run_a_branches < 0:
        errors.append("LAPLACE-INV-02: canary_double_run.run_a_retired_branches must be a non-negative integer")
    if type(run_b_branches) is not int or run_b_branches < 0:
        errors.append("LAPLACE-INV-02: canary_double_run.run_b_retired_branches must be a non-negative integer")
    if (
        type(run_a_branches) is int
        and type(run_b_branches) is int
        and run_a_branches >= 0
        and run_b_branches >= 0
        and run_a_branches != run_b_branches
    ):
        errors.append(
            f"LAPLACE-INV-02: NONDETERMINISM_LEAK_FAULT "
            f"(run_a_retired_branches={run_a_branches} != run_b_retired_branches={run_b_branches})"
        )

    run_a_state = normalize_sha256(canary.get("run_a_post_state_sha256"))
    run_b_state = normalize_sha256(canary.get("run_b_post_state_sha256"))
    if run_a_state is None:
        errors.append("LAPLACE-INV-02: canary_double_run.run_a_post_state_sha256 must be a valid SHA-256 digest")
    if run_b_state is None:
        errors.append("LAPLACE-INV-02: canary_double_run.run_b_post_state_sha256 must be a valid SHA-256 digest")
    if run_a_state is not None and run_b_state is not None and run_a_state != run_b_state:
        errors.append(
            f"LAPLACE-INV-02: NONDETERMINISM_LEAK_FAULT "
            f"(run_a_post_state_sha256={run_a_state[:16]}... != run_b_post_state_sha256={run_b_state[:16]}...)"
        )

    if "run_a_retired_instructions" in canary or "run_b_retired_instructions" in canary:
        inst_a = canary.get("run_a_retired_instructions")
        inst_b = canary.get("run_b_retired_instructions")
        if type(inst_a) is not int or inst_a < 0 or type(inst_b) is not int or inst_b < 0:
            errors.append("LAPLACE-INV-02: retired instruction counts must be non-negative integers")
        elif inst_a != inst_b:
            errors.append(
                f"LAPLACE-INV-02: NONDETERMINISM_LEAK_FAULT "
                f"(run_a_retired_instructions={inst_a} != run_b_retired_instructions={inst_b})"
            )

    return not errors, errors


def audit_x_scrambling(
    receipt: Mapping[str, Any],
    *,
    require_x_scramble: bool = False,
) -> tuple[bool, list[str]]:
    """Fail-closed ``LAPLACE-INV-03`` dual-seed 2-state ``'X``-scrambling verifier (``SAB-LAPLACE-03``)."""
    errors: list[str] = []

    if receipt.get("outcome") == OUTCOME_UNINITIALIZED_HW_STATE_LEAK:
        errors.append("LAPLACE-INV-03: receipt reported UNINITIALIZED_HW_STATE_LEAK")

    for flag_key in ("hw_state_leak", "uninitialized_hw_state_leak"):
        val = receipt.get(flag_key)
        if val is not None:
            if type(val) is not bool:
                errors.append(f"LAPLACE-INV-03: {flag_key} must be a boolean")
            elif val:
                errors.append(f"LAPLACE-INV-03: UNINITIALIZED_HW_STATE_LEAK ({flag_key}=true)")

    x_scramble = receipt.get("x_scramble")
    if x_scramble is None and "x_scrambling" in receipt:
        x_scramble = receipt.get("x_scrambling")

    if x_scramble is None:
        if require_x_scramble:
            errors.append("LAPLACE-INV-03: x_scramble dual-seed attestation is required for HW/SW co-sim")
        return not errors, errors

    if not isinstance(x_scramble, Mapping):
        errors.append("LAPLACE-INV-03: x_scramble must be a JSON object")
        return False, errors

    mode = x_scramble.get("mode")
    if mode is not None:
        if not isinstance(mode, str) or not mode.strip():
            errors.append("LAPLACE-INV-03: x_scramble.mode must be a non-empty string")
        elif mode.strip().lower() in _DISABLED_X_SCRAMBLE_MODES:
            errors.append(f"LAPLACE-INV-03: x_scramble.mode={mode!r} disables 2-state 'X-scrambling")

    status_raw = x_scramble.get("status")
    if isinstance(status_raw, str) and status_raw.strip().upper() in {
        OUTCOME_UNINITIALIZED_HW_STATE_LEAK,
        "LEAKED",
        "DIVERGED",
        "FAIL",
    }:
        errors.append(f"LAPLACE-INV-03: UNINITIALIZED_HW_STATE_LEAK (x_scramble.status={status_raw!r})")

    leaked = x_scramble.get("leaked")
    if leaked is not None:
        if type(leaked) is not bool:
            errors.append("LAPLACE-INV-03: x_scramble.leaked must be a boolean")
        elif leaked:
            errors.append("LAPLACE-INV-03: UNINITIALIZED_HW_STATE_LEAK (x_scramble.leaked=true)")

    for count_key in ("cycles_diverged", "uninitialized_reads"):
        raw_cnt = x_scramble.get(count_key)
        if raw_cnt is not None:
            if type(raw_cnt) is not int or raw_cnt < 0:
                errors.append(f"LAPLACE-INV-03: x_scramble.{count_key} must be a non-negative integer")
            elif raw_cnt > 0:
                errors.append(
                    f"LAPLACE-INV-03: UNINITIALIZED_HW_STATE_LEAK (x_scramble.{count_key}={raw_cnt} > 0)"
                )

    if "seed" in x_scramble and "inverted_seed" in x_scramble:
        seed_a = x_scramble.get("seed")
        seed_b = x_scramble.get("inverted_seed")
        if type(seed_a) is not int or type(seed_b) is not int:
            errors.append("LAPLACE-INV-03: x_scramble seed and inverted_seed must be integers")
        elif seed_a == seed_b:
            errors.append("LAPLACE-INV-03: x_scramble seed and inverted_seed must differ for dual-seed verification")

    if "seed_post_state_sha256" in x_scramble or "inverted_seed_post_state_sha256" in x_scramble:
        sha_a = normalize_sha256(x_scramble.get("seed_post_state_sha256"))
        sha_b = normalize_sha256(x_scramble.get("inverted_seed_post_state_sha256"))
        if sha_a is None or sha_b is None:
            errors.append("LAPLACE-INV-03: x_scramble post-state SHA-256 digests must be valid")
        elif sha_a != sha_b:
            errors.append(
                "LAPLACE-INV-03: UNINITIALIZED_HW_STATE_LEAK "
                "(dual-seed 'X-scrambling post-state SHA-256 diverged)"
            )

    return not errors, errors


def _validate_schedule_preflight(
    schedule: Any,
    *,
    require_x_scramble: bool,
) -> tuple[bool, list[str]]:
    if not isinstance(schedule, Mapping):
        return False, ["laplace schedule must be a JSON object"]
    errors: list[str] = []
    if schedule.get("schema") != LAPLACE_SCHEDULE_SCHEMA:
        errors.append(f"schedule schema must be {LAPLACE_SCHEDULE_SCHEMA!r}")
    sched_id = schedule.get("schedule_id")
    if not isinstance(sched_id, str) or not sched_id.strip():
        errors.append("schedule_id must be a non-empty string")
    if type(schedule.get("master_seed")) is not int:
        errors.append("master_seed must be an integer")
    if "virtual_clock_start_ns" in schedule:
        vcs = schedule["virtual_clock_start_ns"]
        if type(vcs) is not int or vcs < 0:
            errors.append("virtual_clock_start_ns must be a non-negative integer")
    if "quantum_rbc" in schedule:
        q = schedule["quantum_rbc"]
        if type(q) is not int or q < 1:
            errors.append("quantum_rbc must be a positive integer")
    if "x_scramble_mode" in schedule:
        mode = schedule["x_scramble_mode"]
        if not isinstance(mode, str) or not mode.strip():
            errors.append("x_scramble_mode must be a non-empty string")
        elif require_x_scramble and mode.strip().lower() in _DISABLED_X_SCRAMBLE_MODES:
            errors.append("LAPLACE-INV-03: schedule x_scramble_mode cannot be disabled when require_x_scramble=true")
    elif require_x_scramble:
        errors.append("LAPLACE-INV-03: schedule x_scramble_mode is required when require_x_scramble=true")

    events = schedule.get("events")
    if not isinstance(events, list):
        errors.append("schedule events must be a list")
    else:
        for idx, ev in enumerate(events):
            if not isinstance(ev, Mapping):
                errors.append(f"schedule events[{idx}] must be an object")
                continue
            kind = ev.get("kind")
            if not isinstance(kind, str) or not kind.strip():
                errors.append(f"schedule events[{idx}].kind must be a non-empty string")
            if "at_epoch" in ev:
                ep = ev["at_epoch"]
                if type(ep) is not int or ep < 0:
                    errors.append(f"schedule events[{idx}].at_epoch must be a non-negative integer")
    return not errors, errors


def _validate_slice_doc(slice_doc: Any) -> tuple[bool, list[str]]:
    if not isinstance(slice_doc, Mapping):
        return False, ["laplace slice must be a JSON object"]
    errors: list[str] = []
    if slice_doc.get("schema") != LAPLACE_SLICE_SCHEMA:
        errors.append(f"slice schema must be {LAPLACE_SLICE_SCHEMA!r}")
    trap_site = slice_doc.get("trap_site")
    if trap_site is not None and not isinstance(trap_site, Mapping):
        errors.append("slice trap_site must be an object")
    chain = slice_doc.get("causal_chain")
    if chain is not None and not isinstance(chain, list):
        errors.append("slice causal_chain must be a list")
    return not errors, errors


def sanitize_slice_payload(slice_doc: Mapping[str, Any], *, max_frame_chars: int = 420) -> dict[str, Any]:
    """Produce a compact, ANSI-stripped, ``<untrusted_target_code>``-fenced summary of ``laplace.slice-v1``."""
    summary: dict[str, Any] = {"schema": LAPLACE_SLICE_SCHEMA}

    trap_raw = slice_doc.get("trap_site")
    trap_parts: list[str] = []
    if isinstance(trap_raw, Mapping):
        compact_trap: dict[str, Any] = {}
        for key in ("epoch", "pc", "symbol", "file", "line", "file:line", "signal_or_assertion"):
            if key not in trap_raw:
                continue
            val = trap_raw[key]
            if isinstance(val, str):
                cleaned = strip_ansi_and_controls(val)[:120]
                compact_trap[key] = cleaned
                trap_parts.append(f"{key}={cleaned}")
            elif type(val) is int:
                compact_trap[key] = val
                trap_parts.append(f"{key}={val}")
        if compact_trap:
            summary["trap_site"] = compact_trap

    chain_raw = slice_doc.get("causal_chain")
    chain_lines: list[str] = []
    if isinstance(chain_raw, list):
        summary["causal_chain_len"] = len(chain_raw)
        preview: list[dict[str, Any]] = []
        for hop in chain_raw[:3]:
            if isinstance(hop, Mapping):
                compact_hop: dict[str, Any] = {}
                for key in ("kind", "epoch", "pc", "symbol", "file", "file:line", "detail", "address"):
                    if key not in hop:
                        continue
                    val = hop[key]
                    if isinstance(val, str):
                        compact_hop[key] = strip_ansi_and_controls(val)[:96]
                    elif type(val) is int:
                        compact_hop[key] = val
                if compact_hop:
                    preview.append(compact_hop)
                    chain_lines.append(
                        " ".join(f"{k}={v}" for k, v in compact_hop.items())
                    )
            elif isinstance(hop, str):
                cleaned_hop = strip_ansi_and_controls(hop)[:96]
                chain_lines.append(cleaned_hop)
        if preview:
            summary["causal_chain_preview"] = preview

    uri = slice_doc.get("spill_transcript_uri")
    if isinstance(uri, str) and uri.strip():
        summary["spill_transcript_uri"] = strip_ansi_and_controls(uri.strip())[:160]

    # Build sanitized <untrusted_target_code> frame from any explicit untrusted snippet/output or trap+chain.
    raw_untrusted_segments: list[str] = []
    for field_name in ("untrusted_frame", "code_frame", "snippet", "target_output", "stdout", "stderr"):
        raw_val = slice_doc.get(field_name)
        if isinstance(raw_val, str) and raw_val:
            # Unwrap if caller already fenced it so we scrub ANSI inside the frame and re-authenticate sha256.
            unwrapped = _unwrap_outer_untrusted_frame(raw_val)
            raw_untrusted_segments.append(unwrapped)
    if not raw_untrusted_segments:
        if trap_parts:
            raw_untrusted_segments.append("TRAP " + " ".join(trap_parts))
        if chain_lines:
            raw_untrusted_segments.append("CHAIN " + " <- ".join(chain_lines))
    frame_body = "\n".join(raw_untrusted_segments) if raw_untrusted_segments else ""
    summary["untrusted_frame"] = wrap_untrusted_target_code(frame_body, max_chars=max_frame_chars)

    return summary


def _extract_receipt_binary_sha(receipt: Mapping[str, Any]) -> str | None:
    return normalize_sha256(receipt.get("target_sha256")) or normalize_sha256(receipt.get("binary_sha256"))


def _compact_canary_summary(canary: Any) -> dict[str, Any] | None:
    if not isinstance(canary, Mapping):
        return None
    out: dict[str, Any] = {}
    for key in (
        "epochs_diverged",
        "run_a_retired_branches",
        "run_b_retired_branches",
        "run_a_retired_instructions",
        "run_b_retired_instructions",
    ):
        val = canary.get(key)
        if type(val) is int:
            out[key] = val
    for sha_key in ("run_a_post_state_sha256", "run_b_post_state_sha256"):
        norm = normalize_sha256(canary.get(sha_key))
        if norm is not None:
            out[sha_key] = norm
    return out or None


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


def _should_spill(receipt: Mapping[str, Any] | None, slice_doc: Mapping[str, Any] | None) -> bool:
    heavy_keys = (
        "transcript",
        "causal_chain",
        "syscalls",
        "events",
        "trace",
        "slice",
        "raw_output",
        "stdout",
        "stderr",
    )
    total_bytes = 0
    if receipt is not None:
        for key in heavy_keys:
            if key in receipt and receipt[key] is not None:
                return True
        total_bytes += len(canonical_bytes(dict(receipt)))
    if slice_doc is not None:
        for key in heavy_keys:
            if key in slice_doc and slice_doc[key] is not None:
                return True
        total_bytes += len(canonical_bytes(dict(slice_doc)))
    return total_bytes >= MAX_SUMMARY_BYTES


def _compact_envelope_json(envelope: dict[str, Any], *, cache_hit: bool) -> str:
    """Serialize a verdict envelope strictly under ``MAX_SUMMARY_BYTES`` (2,048 bytes), ANSI-free."""
    working: dict[str, Any] = _sanitize_value({**envelope, "cache_hit": cache_hit})

    def _encode(doc: Mapping[str, Any]) -> bytes:
        return canonical_bytes(dict(doc))

    encoded = _encode(working)
    if len(encoded) < MAX_SUMMARY_BYTES:
        return encoded.decode("utf-8")

    # Step 1: Compact slice_summary while preserving a well-formed <untrusted_target_code> frame.
    slice_sum = working.get("slice_summary")
    if isinstance(slice_sum, dict):
        slice_sum = dict(slice_sum)
        slice_sum.pop("causal_chain_preview", None)
        frame = slice_sum.get("untrusted_frame")
        if isinstance(frame, str):
            unwrapped = _unwrap_outer_untrusted_frame(frame)
            slice_sum["untrusted_frame"] = wrap_untrusted_target_code(unwrapped, max_chars=160)
        working["slice_summary"] = slice_sum
        encoded = _encode(working)
        if len(encoded) < MAX_SUMMARY_BYTES:
            return encoded.decode("utf-8")

    # Step 2: Drop secondary summaries progressively while keeping digests and spill pointer.
    for drop_key in ("slice_summary", "canary_double_run", "x_scramble"):
        if drop_key in working:
            working.pop(drop_key, None)
            encoded = _encode(working)
            if len(encoded) < MAX_SUMMARY_BYTES:
                return encoded.decode("utf-8")

    errors = working.get("errors")
    if isinstance(errors, list) and errors:
        working["errors"] = [strip_ansi_and_controls(str(err))[:120] for err in errors[:3]]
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

    # Hard fallback: drop verbose fields while preserving mandatory digests & spill pointer.
    minimal: dict[str, Any] = {
        "schema": REPLAY_GATE_VERDICT_SCHEMA,
        "outcome": working.get("outcome", "UNKNOWN"),
        "expected_outcome": working.get("expected_outcome", OUTCOME_REPRODUCED),
        "cache_hit": cache_hit,
    }
    for key in (
        "fault_code",
        "cache_key",
        "binary_sha256",
        "laplace_binary_sha256",
        "schedule_sha256",
        "artifact_spill",
    ):
        if key in working and working[key] is not None:
            minimal[key] = working[key]
    encoded = _encode(minimal)
    assert len(encoded) < MAX_SUMMARY_BYTES
    return encoded.decode("utf-8")


def _parse_parameters(params: Mapping[str, Any]) -> _Config:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown replay-gate parameter")

    root_raw = params.get("root", "")
    if (
        not isinstance(root_raw, str)
        or root_raw.startswith("/")
        or "\x00" in root_raw
        or ".." in PurePosixPath(root_raw).parts
    ):
        raise ValueError("invalid root")
    root = root_raw.rstrip("/") + "/" if root_raw else ""

    def _opt_sha(key: str) -> str | None:
        raw = params.get(key)
        if raw is None:
            return None
        norm = normalize_sha256(raw)
        if norm is None:
            raise ValueError(f"invalid {key}")
        return norm

    def _bool_param(key: str, default: bool) -> bool:
        val = params.get(key, default)
        if type(val) is not bool:
            raise ValueError(f"invalid {key}")
        return val

    expected_raw = params.get("expected_outcome", OUTCOME_REPRODUCED)
    if not isinstance(expected_raw, str):
        raise ValueError("invalid expected_outcome")
    expected_outcome = expected_raw.strip().upper()
    if expected_outcome not in EXPECTED_OUTCOMES:
        raise ValueError(f"expected_outcome must be one of {sorted(EXPECTED_OUTCOMES)}")

    binary_path_raw = params.get("binary_path")
    binary_path = None if binary_path_raw is None else _rel_posix(binary_path_raw)

    return _Config(
        schedule_path=_rel_posix(params.get("schedule_path", "laplace.schedule-v1.json")),
        receipt_path=_rel_posix(params.get("receipt_path", "laplace.receipt-v1.json")),
        slice_path=_rel_posix(params.get("slice_path", "laplace.slice-v1.json")),
        binary_path=binary_path,
        root=root,
        binary_sha256=_opt_sha("binary_sha256"),
        laplace_binary_sha256=_opt_sha("laplace_binary_sha256"),
        schedule_sha256=_opt_sha("schedule_sha256"),
        expected_outcome=expected_outcome,
        require_x_scramble=_bool_param("require_x_scramble", False),
        require_slice=_bool_param("require_slice", False),
        allow_cache=_bool_param("allow_cache", True),
    )


class ReplayGateValidator:
    """Memoized Praxis ``Validator`` for Laplace ``receipt-v1`` / ``schedule-v1`` / ``slice-v1`` DAG nodes."""

    protocol_version = 1

    def __init__(
        self,
        *,
        cache: ReplayGateCache | None = None,
        cache_dir: Path | None = None,
        artifacts_dir: Path | None = None,
        runner: ReplayGateRunner | None = None,
        binary_sha256: str | None = None,
        laplace_binary_sha256: str | None = None,
    ):
        if cache is not None and cache_dir is not None:
            raise ValueError("specify at most one of cache or cache_dir")
        if binary_sha256 is not None:
            norm_bin = normalize_sha256(binary_sha256)
            if norm_bin is None:
                raise ValueError("invalid binary_sha256")
            self.binary_sha256: str | None = norm_bin
        else:
            self.binary_sha256 = None
        if laplace_binary_sha256 is not None:
            norm_lap = normalize_sha256(laplace_binary_sha256)
            if norm_lap is None:
                raise ValueError("invalid laplace_binary_sha256")
            self.laplace_binary_sha256: str | None = norm_lap
        else:
            self.laplace_binary_sha256 = None
        self.cache = cache if cache is not None else ReplayGateCache(cache_dir)
        self.artifacts_dir = Path(artifacts_dir) if artifacts_dir is not None else Path(".praxis/artifacts")
        self.runner = runner
        self.runner_invocations = 0
        self.cache_hits = 0
        self.cache_misses = 0

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            cfg = _parse_parameters(check.parameters)
        except ValueError:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_replay_gate_parameters")

        files = dict(source.files)
        schedule_key = _join_root(cfg.root, cfg.schedule_path)
        receipt_key = _join_root(cfg.root, cfg.receipt_path)
        slice_key = _join_root(cfg.root, cfg.slice_path)
        binary_key = _join_root(cfg.root, cfg.binary_path) if cfg.binary_path is not None else None

        # Resolve target binary digest from snapshot file (if configured) and parameters.
        file_binary_sha: str | None = None
        if binary_key is not None:
            if binary_key not in files:
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_binary_missing",
                    "MISSING_BINARY",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"target binary {binary_key} is missing from snapshot"],
                )
            file_binary_sha = sha256_hex(files[binary_key])

        configured_binary_sha = cfg.binary_sha256 or self.binary_sha256
        if file_binary_sha is not None and configured_binary_sha is not None and file_binary_sha != configured_binary_sha:
            return self._fail_envelope(
                check.check_id,
                "replay_gate_binary_digest_mismatch",
                "BINARY_MISMATCH",
                expected_outcome=cfg.expected_outcome,
                errors=[f"{binary_key} SHA-256 does not match configured binary_sha256"],
                binary_sha=file_binary_sha,
            )
        expected_binary_sha = file_binary_sha or configured_binary_sha
        expected_laplace_sha = cfg.laplace_binary_sha256 or self.laplace_binary_sha256

        # Load & parse laplace.schedule-v1 if present.
        schedule: dict[str, Any] | None = None
        raw_schedule_sha: str | None = None
        canonical_schedule_sha: str | None = None
        if schedule_key in files:
            try:
                parsed_sched = _parse_json(files[schedule_key])
            except ValueError:
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_invalid_schedule",
                    "INVALID_SCHEDULE",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"{schedule_key} is not valid JSON"],
                    binary_sha=expected_binary_sha,
                )
            if not isinstance(parsed_sched, dict):
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_invalid_schedule",
                    "INVALID_SCHEDULE",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"{schedule_key} must be a JSON object"],
                    binary_sha=expected_binary_sha,
                )
            schedule = parsed_sched
            raw_schedule_sha = sha256_hex(files[schedule_key])
            canonical_schedule_sha = compute_schedule_sha256(schedule)

        if cfg.schedule_sha256 is not None and raw_schedule_sha is not None:
            if cfg.schedule_sha256 not in {raw_schedule_sha, canonical_schedule_sha}:
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_schedule_digest_mismatch",
                    "SCHEDULE_MISMATCH",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"{schedule_key} SHA-256 does not match configured schedule_sha256"],
                    binary_sha=expected_binary_sha,
                    schedule_sha=canonical_schedule_sha,
                )

        # Load & parse laplace.receipt-v1 if present.
        receipt: dict[str, Any] | None = None
        if receipt_key in files:
            try:
                parsed_receipt = _parse_json(files[receipt_key])
            except ValueError:
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_invalid_receipt",
                    "INVALID_RECEIPT",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"{receipt_key} is not valid JSON"],
                    binary_sha=expected_binary_sha,
                    schedule_sha=canonical_schedule_sha or cfg.schedule_sha256,
                )
            if not isinstance(parsed_receipt, dict):
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_invalid_receipt",
                    "INVALID_RECEIPT",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"{receipt_key} must be a JSON object"],
                    binary_sha=expected_binary_sha,
                    schedule_sha=canonical_schedule_sha or cfg.schedule_sha256,
                )
            receipt = parsed_receipt

        # Load & parse optional laplace.slice-v1 if present.
        slice_doc: dict[str, Any] | None = None
        if slice_key in files:
            try:
                parsed_slice = _parse_json(files[slice_key])
            except ValueError:
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_invalid_slice",
                    "INVALID_SLICE",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"{slice_key} is not valid JSON"],
                    binary_sha=expected_binary_sha,
                    schedule_sha=canonical_schedule_sha or cfg.schedule_sha256,
                )
            if not isinstance(parsed_slice, dict):
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_invalid_slice",
                    "INVALID_SLICE",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"{slice_key} must be a JSON object"],
                    binary_sha=expected_binary_sha,
                    schedule_sha=canonical_schedule_sha or cfg.schedule_sha256,
                )
            slice_doc = parsed_slice

        if receipt is None and schedule is None and cfg.schedule_sha256 is None:
            return self._fail_envelope(
                check.check_id,
                "replay_gate_input_missing",
                "MISSING_INPUT",
                expected_outcome=cfg.expected_outcome,
                errors=[f"neither {receipt_key} nor {schedule_key} present in snapshot"],
                binary_sha=expected_binary_sha,
            )

        # Resolve cache key tuple strictly from (binary_sha256, schedule_sha256).
        resolved_binary_sha = expected_binary_sha or (
            _extract_receipt_binary_sha(receipt) if receipt is not None else None
        )
        resolved_schedule_sha = (
            canonical_schedule_sha
            or cfg.schedule_sha256
            or (normalize_sha256(receipt.get("schedule_sha256")) if receipt is not None else None)
        )

        # Deterministic crash-recovery cache lookup keyed strictly by (binary_sha256, schedule_sha256).
        if cfg.allow_cache and resolved_binary_sha is not None and resolved_schedule_sha is not None:
            cached = self.cache.get(resolved_binary_sha, resolved_schedule_sha)
            if cached is not None and self._cache_entry_consistent(
                cached,
                receipt=receipt,
                slice_doc=slice_doc,
                cfg=cfg,
                expected_binary_sha=expected_binary_sha,
                expected_laplace_sha=expected_laplace_sha,
                schedule_digests={
                    d for d in (raw_schedule_sha, canonical_schedule_sha, cfg.schedule_sha256) if d is not None
                },
            ):
                self.cache_hits += 1
                stdout = _compact_envelope_json(cached.envelope, cache_hit=True)
                return CheckResult(check.check_id, cached.status, cached.reason, stdout=stdout)

        self.cache_misses += 1

        # Pre-flight laplace.schedule-v1 validation before invoking runner.
        if schedule is not None:
            sched_ok, sched_errs = _validate_schedule_preflight(
                schedule, require_x_scramble=cfg.require_x_scramble
            )
            if not sched_ok:
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_invalid_schedule",
                    "INVALID_SCHEDULE",
                    expected_outcome=cfg.expected_outcome,
                    errors=sched_errs,
                    binary_sha=resolved_binary_sha,
                    schedule_sha=canonical_schedule_sha,
                )

        # Validate standalone slice_doc if supplied in workspace.
        if slice_doc is not None:
            slice_ok, slice_errs = _validate_slice_doc(slice_doc)
            if not slice_ok:
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_invalid_slice",
                    "INVALID_SLICE",
                    expected_outcome=cfg.expected_outcome,
                    errors=slice_errs,
                    binary_sha=resolved_binary_sha,
                    schedule_sha=resolved_schedule_sha,
                )

        # Invoke Laplace runner when no pre-supplied receipt exists.
        if receipt is None:
            if self.runner is None or resolved_binary_sha is None or resolved_schedule_sha is None:
                return self._fail_envelope(
                    check.check_id,
                    "replay_gate_receipt_missing",
                    "MISSING_RECEIPT",
                    expected_outcome=cfg.expected_outcome,
                    errors=[f"{receipt_key} is missing and no Laplace runner is configured"],
                    binary_sha=resolved_binary_sha,
                    schedule_sha=resolved_schedule_sha,
                )
            try:
                self.runner_invocations += 1
                produced = self.runner(resolved_binary_sha, resolved_schedule_sha, schedule)
                if inspect.isawaitable(produced):
                    produced = await produced
            except Exception as exc:
                return CheckResult(
                    check.check_id,
                    CheckStatus.UNAVAILABLE,
                    "replay_gate_runner_unavailable",
                    stdout=_compact_envelope_json(
                        {
                            "schema": REPLAY_GATE_VERDICT_SCHEMA,
                            "outcome": "UNAVAILABLE",
                            "expected_outcome": cfg.expected_outcome,
                            "errors": [f"laplace runner failed: {type(exc).__name__}"],
                        },
                        cache_hit=False,
                    ),
                )
            if not isinstance(produced, Mapping):
                return CheckResult(
                    check.check_id,
                    CheckStatus.UNAVAILABLE,
                    "replay_gate_runner_invalid_response",
                )
            receipt = dict(produced)

        return self._evaluate_receipt(
            check_id=check.check_id,
            cfg=cfg,
            receipt=receipt,
            slice_doc=slice_doc,
            expected_binary_sha=expected_binary_sha,
            expected_laplace_sha=expected_laplace_sha,
            raw_schedule_sha=raw_schedule_sha,
            canonical_schedule_sha=canonical_schedule_sha,
        )

    @staticmethod
    def _cache_entry_consistent(
        cached: CachedReplayVerdict,
        *,
        receipt: Mapping[str, Any] | None,
        slice_doc: Mapping[str, Any] | None,
        cfg: _Config,
        expected_binary_sha: str | None,
        expected_laplace_sha: str | None,
        schedule_digests: set[str],
    ) -> bool:
        """Prevent expected_outcome switches, tampered receipts, or invalid slices from hitting stale cache."""
        if cached.expected_outcome != cfg.expected_outcome:
            return False

        if expected_laplace_sha is not None:
            cached_lap = normalize_sha256(cached.envelope.get("laplace_binary_sha256"))
            if cached_lap is not None and cached_lap != expected_laplace_sha:
                return False

        if slice_doc is not None:
            slice_ok, _ = _validate_slice_doc(slice_doc)
            if not slice_ok:
                return False
        elif cfg.require_slice and cached.status is CheckStatus.PASS:
            if "slice_summary" not in cached.envelope:
                return False

        if cfg.require_x_scramble and cached.status is CheckStatus.PASS:
            if cached.envelope.get("x_scramble_verified") is not True:
                return False

        if receipt is None:
            return True

        if receipt.get("schema") != LAPLACE_RECEIPT_SCHEMA:
            return False
        if receipt.get("outcome") != cached.outcome:
            return False

        canary_ok, _ = audit_canary_double_run(receipt)
        if cached.status is CheckStatus.PASS and not canary_ok:
            return False

        x_ok, _ = audit_x_scrambling(receipt, require_x_scramble=cfg.require_x_scramble)
        if cached.status is CheckStatus.PASS and not x_ok:
            return False

        rec_bin = _extract_receipt_binary_sha(receipt)
        if expected_binary_sha is not None and rec_bin is not None and rec_bin != expected_binary_sha:
            return False

        rec_sched = normalize_sha256(receipt.get("schedule_sha256"))
        if schedule_digests and rec_sched is not None and rec_sched not in schedule_digests:
            return False

        rec_lap = normalize_sha256(receipt.get("laplace_binary_sha256"))
        if expected_laplace_sha is not None and rec_lap != expected_laplace_sha:
            return False

        return True

    def _evaluate_receipt(
        self,
        *,
        check_id: str,
        cfg: _Config,
        receipt: Mapping[str, Any],
        slice_doc: Mapping[str, Any] | None,
        expected_binary_sha: str | None,
        expected_laplace_sha: str | None,
        raw_schedule_sha: str | None,
        canonical_schedule_sha: str | None,
    ) -> CheckResult:
        rec_binary_sha = _extract_receipt_binary_sha(receipt)
        rec_laplace_sha = normalize_sha256(receipt.get("laplace_binary_sha256"))
        rec_schedule_sha = normalize_sha256(receipt.get("schedule_sha256"))

        effective_binary_sha = expected_binary_sha or rec_binary_sha
        effective_laplace_sha = expected_laplace_sha or rec_laplace_sha
        effective_schedule_sha = canonical_schedule_sha or cfg.schedule_sha256 or rec_schedule_sha

        # Resolve slice (workspace file takes precedence over inline receipt['slice']).
        effective_slice: Mapping[str, Any] | None = slice_doc
        if effective_slice is None and "slice" in receipt and receipt["slice"] is not None:
            embedded = receipt["slice"]
            slice_ok, slice_errs = _validate_slice_doc(embedded)
            if not slice_ok:
                return self._fail_envelope(
                    check_id,
                    "replay_gate_invalid_slice",
                    "INVALID_SLICE",
                    expected_outcome=cfg.expected_outcome,
                    errors=slice_errs,
                    binary_sha=effective_binary_sha,
                    laplace_sha=effective_laplace_sha,
                    schedule_sha=effective_schedule_sha,
                )
            assert isinstance(embedded, Mapping)
            effective_slice = embedded

        slice_summary = sanitize_slice_payload(effective_slice) if effective_slice is not None else None
        canary_summary = _compact_canary_summary(receipt.get("canary_double_run"))
        spill_payload: dict[str, Any] | None = None
        if _should_spill(receipt, effective_slice):
            spill_payload = {"receipt": dict(receipt)}
            if effective_slice is not None:
                spill_payload["slice"] = dict(effective_slice)

        if receipt.get("schema") != LAPLACE_RECEIPT_SCHEMA:
            return self._fail_envelope(
                check_id,
                "replay_gate_invalid_receipt",
                "INVALID_RECEIPT",
                expected_outcome=cfg.expected_outcome,
                errors=[f"receipt schema must be {LAPLACE_RECEIPT_SCHEMA!r}"],
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )

        outcome = receipt.get("outcome")
        if not isinstance(outcome, str) or outcome not in ALL_RECEIPT_OUTCOMES:
            return self._fail_envelope(
                check_id,
                "replay_gate_invalid_receipt",
                "INVALID_RECEIPT",
                expected_outcome=cfg.expected_outcome,
                errors=[f"receipt outcome must be one of {sorted(ALL_RECEIPT_OUTCOMES)}"],
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )

        # (1) Fail-closed LAPLACE-INV-02 Canary Double-Run audit (runs BEFORE trusting outcome!).
        canary_ok, canary_errs = audit_canary_double_run(receipt)
        if not canary_ok:
            return self._finalize_and_cache(
                check_id=check_id,
                status=CheckStatus.FAIL,
                reason="replay_gate_nondeterminism_leak_fault",
                outcome=OUTCOME_NONDETERMINISM_LEAK_FAULT,
                expected_outcome=cfg.expected_outcome,
                fault_code=OUTCOME_NONDETERMINISM_LEAK_FAULT,
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
                canary_summary=canary_summary,
                slice_summary=slice_summary,
                x_scramble_verified=False,
                minimized_events_count=receipt.get("minimized_events_count"),
                errors=canary_errs,
                raw_artifact=spill_payload,
                allow_cache=False,
            )

        # (2) Fail-closed LAPLACE-INV-03 'X-Scrambling / UNINITIALIZED_HW_STATE_LEAK audit.
        x_ok, x_errs = audit_x_scrambling(receipt, require_x_scramble=cfg.require_x_scramble)
        if not x_ok:
            return self._finalize_and_cache(
                check_id=check_id,
                status=CheckStatus.FAIL,
                reason="replay_gate_uninitialized_hw_state_leak",
                outcome=OUTCOME_UNINITIALIZED_HW_STATE_LEAK,
                expected_outcome=cfg.expected_outcome,
                fault_code=OUTCOME_UNINITIALIZED_HW_STATE_LEAK,
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
                canary_summary=canary_summary,
                slice_summary=slice_summary,
                x_scramble_verified=False,
                minimized_events_count=receipt.get("minimized_events_count"),
                errors=x_errs,
                raw_artifact=spill_payload,
                allow_cache=False,
            )

        x_scramble_present = receipt.get("x_scramble") is not None or receipt.get("x_scrambling") is not None

        # (3) Cryptographic binding checks for binary_sha256, schedule_sha256, and laplace_binary_sha256.
        if rec_binary_sha is None:
            return self._fail_envelope(
                check_id,
                "replay_gate_binary_digest_missing",
                outcome,
                expected_outcome=cfg.expected_outcome,
                errors=["laplace.receipt-v1 missing valid target_sha256 / binary_sha256"],
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )
        if expected_binary_sha is not None and rec_binary_sha != expected_binary_sha:
            return self._fail_envelope(
                check_id,
                "replay_gate_binary_digest_mismatch",
                outcome,
                expected_outcome=cfg.expected_outcome,
                errors=["receipt target_sha256 does not match expected binary_sha256"],
                binary_sha=expected_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )

        if rec_schedule_sha is None:
            return self._fail_envelope(
                check_id,
                "replay_gate_schedule_digest_missing",
                outcome,
                expected_outcome=cfg.expected_outcome,
                errors=["laplace.receipt-v1 missing valid schedule_sha256"],
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )
        expected_schedule_digests = {
            d for d in (raw_schedule_sha, canonical_schedule_sha, cfg.schedule_sha256) if d is not None
        }
        if expected_schedule_digests and rec_schedule_sha not in expected_schedule_digests:
            return self._fail_envelope(
                check_id,
                "replay_gate_schedule_digest_mismatch",
                outcome,
                expected_outcome=cfg.expected_outcome,
                errors=["receipt schedule_sha256 does not match workspace schedule digest"],
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )

        if "laplace_binary_sha256" in receipt and receipt["laplace_binary_sha256"] is not None and rec_laplace_sha is None:
            return self._fail_envelope(
                check_id,
                "replay_gate_invalid_receipt",
                outcome,
                expected_outcome=cfg.expected_outcome,
                errors=["receipt laplace_binary_sha256 is malformed"],
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )
        if expected_laplace_sha is not None and rec_laplace_sha != expected_laplace_sha:
            return self._fail_envelope(
                check_id,
                "replay_gate_laplace_binary_mismatch",
                outcome,
                expected_outcome=cfg.expected_outcome,
                errors=["receipt laplace_binary_sha256 does not match expected Laplace binary digest"],
                binary_sha=effective_binary_sha,
                laplace_sha=expected_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )

        if cfg.require_slice and slice_summary is None:
            return self._fail_envelope(
                check_id,
                "replay_gate_slice_missing",
                outcome,
                expected_outcome=cfg.expected_outcome,
                errors=[f"required causal slice {cfg.slice_path} is missing"],
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
            )

        # (4) Enforce expected_outcome ("REPRODUCED" for p6 vs "CLEAN" for p9 remediation check).
        if outcome == cfg.expected_outcome:
            pass_reason = "replay_gate_reproduced" if outcome == OUTCOME_REPRODUCED else "replay_gate_clean"
            return self._finalize_and_cache(
                check_id=check_id,
                status=CheckStatus.PASS,
                reason=pass_reason,
                outcome=outcome,
                expected_outcome=cfg.expected_outcome,
                fault_code=None,
                binary_sha=effective_binary_sha,
                laplace_sha=effective_laplace_sha,
                schedule_sha=effective_schedule_sha,
                canary_summary=canary_summary,
                slice_summary=slice_summary,
                x_scramble_verified=x_scramble_present,
                minimized_events_count=receipt.get("minimized_events_count"),
                errors=[],
                raw_artifact=spill_payload,
                allow_cache=cfg.allow_cache,
            )

        if cfg.expected_outcome == OUTCOME_CLEAN and outcome == OUTCOME_REPRODUCED:
            fail_reason = "replay_gate_regression_reproduced"
            fail_errors = ["p9 remediation check failed: bug/exploit schedule still REPRODUCED on target binary"]
        elif outcome == OUTCOME_TIMEOUT:
            fail_reason = "replay_gate_timeout"
            fail_errors = ["laplace replay timed out"]
        elif outcome == OUTCOME_ERROR:
            fail_reason = "replay_gate_error"
            fail_errors = ["laplace replay returned ERROR outcome"]
        else:
            fail_reason = "replay_gate_outcome_mismatch"
            fail_errors = [
                f"receipt outcome {outcome!r} does not satisfy expected_outcome={cfg.expected_outcome!r}"
            ]

        return self._finalize_and_cache(
            check_id=check_id,
            status=CheckStatus.FAIL,
            reason=fail_reason,
            outcome=outcome,
            expected_outcome=cfg.expected_outcome,
            fault_code=None,
            binary_sha=effective_binary_sha,
            laplace_sha=effective_laplace_sha,
            schedule_sha=effective_schedule_sha,
            canary_summary=canary_summary,
            slice_summary=slice_summary,
            x_scramble_verified=x_scramble_present,
            minimized_events_count=receipt.get("minimized_events_count"),
            errors=fail_errors,
            raw_artifact=spill_payload,
            allow_cache=cfg.allow_cache and outcome not in {OUTCOME_TIMEOUT, OUTCOME_ERROR},
        )

    def _fail_envelope(
        self,
        check_id: str,
        reason: str,
        outcome: str,
        *,
        expected_outcome: str,
        errors: list[str],
        binary_sha: str | None = None,
        laplace_sha: str | None = None,
        schedule_sha: str | None = None,
        fault_code: str | None = None,
    ) -> CheckResult:
        envelope: dict[str, Any] = {
            "schema": REPLAY_GATE_VERDICT_SCHEMA,
            "outcome": outcome,
            "expected_outcome": expected_outcome,
            "errors": errors,
        }
        if fault_code is not None:
            envelope["fault_code"] = fault_code
        if binary_sha is not None:
            envelope["binary_sha256"] = binary_sha
        if laplace_sha is not None:
            envelope["laplace_binary_sha256"] = laplace_sha
        if schedule_sha is not None:
            envelope["schedule_sha256"] = schedule_sha
        stdout = _compact_envelope_json(envelope, cache_hit=False)
        return CheckResult(check_id, CheckStatus.FAIL, reason, stdout=stdout)

    def _finalize_and_cache(
        self,
        *,
        check_id: str,
        status: CheckStatus,
        reason: str,
        outcome: str,
        expected_outcome: str,
        fault_code: str | None,
        binary_sha: str | None,
        laplace_sha: str | None,
        schedule_sha: str | None,
        canary_summary: dict[str, Any] | None,
        slice_summary: dict[str, Any] | None,
        x_scramble_verified: bool,
        minimized_events_count: Any,
        errors: list[str],
        raw_artifact: Mapping[str, Any] | None,
        allow_cache: bool,
    ) -> CheckResult:
        envelope: dict[str, Any] = {
            "schema": REPLAY_GATE_VERDICT_SCHEMA,
            "outcome": outcome,
            "expected_outcome": expected_outcome,
            "x_scramble_verified": x_scramble_verified,
        }
        if fault_code is not None:
            envelope["fault_code"] = fault_code
        if binary_sha is not None:
            envelope["binary_sha256"] = binary_sha
        if laplace_sha is not None:
            envelope["laplace_binary_sha256"] = laplace_sha
        if schedule_sha is not None:
            envelope["schedule_sha256"] = schedule_sha
        if canary_summary is not None:
            envelope["canary_double_run"] = canary_summary
        if slice_summary is not None:
            envelope["slice_summary"] = slice_summary
        if type(minimized_events_count) is int and minimized_events_count >= 0:
            envelope["minimized_events_count"] = minimized_events_count
        if errors:
            envelope["errors"] = errors
        if raw_artifact is not None:
            envelope["artifact_spill"] = _spill_artifact(self.artifacts_dir, raw_artifact)

        cache_key: str | None = None
        if binary_sha is not None and schedule_sha is not None:
            cache_key = replay_gate_cache_key(binary_sha, schedule_sha)
            envelope["cache_key"] = cache_key

        if allow_cache and cache_key is not None and binary_sha is not None and schedule_sha is not None:
            self.cache.put(
                CachedReplayVerdict(
                    binary_sha256=binary_sha,
                    schedule_sha256=schedule_sha,
                    cache_key=cache_key,
                    status=status,
                    reason=reason,
                    outcome=outcome,
                    expected_outcome=expected_outcome,
                    envelope=envelope,
                )
            )

        stdout = _compact_envelope_json(envelope, cache_hit=False)
        return CheckResult(check_id, status, reason, stdout=stdout)


__all__ = [
    "ALL_RECEIPT_OUTCOMES",
    "CachedReplayVerdict",
    "EXPECTED_OUTCOMES",
    "LAPLACE_RECEIPT_SCHEMA",
    "LAPLACE_SCHEDULE_SCHEMA",
    "LAPLACE_SLICE_SCHEMA",
    "LAPLACE_TRANSCRIPT_SCHEMA",
    "MAX_SUMMARY_BYTES",
    "OUTCOME_CLEAN",
    "OUTCOME_ERROR",
    "OUTCOME_NONDETERMINISM_LEAK_FAULT",
    "OUTCOME_NOT_REPRODUCED",
    "OUTCOME_REPRODUCED",
    "OUTCOME_TIMEOUT",
    "OUTCOME_UNINITIALIZED_HW_STATE_LEAK",
    "REPLAY_GATE",
    "REPLAY_GATE_VERDICT_SCHEMA",
    "ReplayGateCache",
    "ReplayGateRunner",
    "ReplayGateValidator",
    "audit_canary_double_run",
    "audit_x_scrambling",
    "compute_schedule_sha256",
    "normalize_sha256",
    "replay_gate_cache_key",
    "sanitize_slice_payload",
    "sanitize_untrusted_frames",
    "strip_ansi_and_controls",
    "wrap_untrusted_target_code",
]
