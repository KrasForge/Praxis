"""Ed25519 Checkpoint Resumption & ``409 ArtifactDrift`` Gate (ADR-0016 / MODULO-227 / SAB-PRAXIS-03).

Parks a ``ProcessGraph`` checkpoint cleanly while releasing active worktree leases, computes
SHA-256 digests over reviewed capsule artifacts (e.g. ``changes/<id>/spec.md``,
``changes/<id>/spec.toml``), and on resume verifies:
1. The ``Modulo #044/#047`` Ed25519 approval signature against configured trusted signers.
2. Exact SHA-256 match between the parked checkpoint, the signed approval receipt, and the
   current workspace files on disk.

If even a single line of a reviewed capsule file mutated after review card posting, resumption
aborts fail-closed with :class:`ArtifactDriftError` (``status_code=409``, ``code="ArtifactDrift"``).
"""

from __future__ import annotations

import base64
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Any

from praxis._shared import canonical_bytes, fresh_uuid, sha256_hex, utc_now
from praxis.host.decisions import DecisionSigner
from praxis.kernel import ed25519
from praxis.workspaces.cell_manager import WorktreeCellManager

APPROVAL_RECEIPT_FORMAT = "modulo.checkpoint.approval.v1"
_MISSING_SENTINEL = "<missing>"
_VALID_DECISIONS = frozenset({"APPROVE", "REJECT"})


class CheckpointResumeError(ValueError):
    """Base error for checkpoint parking and Ed25519 resumption failures."""

    def __init__(self, status_code: int, code: str, message: str = "", *, details: dict[str, Any] | None = None) -> None:
        self.status_code = status_code
        self.code = code
        self.details = details or {}
        super().__init__(message or f"HTTP {status_code} {code}")


class CheckpointSignatureError(CheckpointResumeError):
    """Raised fail-closed (HTTP 403) when an Ed25519 approval signature is missing or invalid."""

    def __init__(self, code: str = "invalid_approval_signature", message: str = "") -> None:
        super().__init__(403, code, message or f"HTTP 403 {code}")


class ArtifactDriftError(CheckpointResumeError):
    """Raised fail-closed (HTTP 409 ``ArtifactDrift``) when reviewed capsule artifacts mutated."""

    def __init__(
        self,
        *,
        checkpoint_id: str,
        expected_digest: str,
        actual_digest: str,
        drifted_files: Sequence[str] = (),
        message: str | None = None,
    ) -> None:
        self.checkpoint_id = checkpoint_id
        self.expected_digest = expected_digest
        self.actual_digest = actual_digest
        self.drifted_files = tuple(sorted(set(drifted_files)))
        msg = message or (
            f"HTTP 409 ArtifactDrift on checkpoint {checkpoint_id!r}: "
            f"expected={expected_digest[:16]}.. actual={actual_digest[:16]}.. "
            f"drifted={list(self.drifted_files)}"
        )
        super().__init__(
            409,
            "ArtifactDrift",
            msg,
            details={
                "checkpoint_id": checkpoint_id,
                "expected_digest": expected_digest,
                "actual_digest": actual_digest,
                "drifted_files": list(self.drifted_files),
            },
        )


def _normalize_artifact_path(rel_path: str) -> str:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        raise ValueError(f"invalid artifact path: {rel_path!r}")
    parsed = PurePosixPath(rel_path)
    if parsed.is_absolute() or ".." in parsed.parts or str(parsed) == ".":
        raise ValueError(f"artifact path must be relative inside workspace: {rel_path!r}")
    return str(parsed)


def compute_artifact_manifest(
    workspace_root: Path,
    artifact_paths: Sequence[str],
    *,
    require_existing: bool = True,
) -> tuple[dict[str, str], str]:
    """Compute per-file SHA-256 digests and aggregate manifest SHA-256 over capsule files."""
    if not artifact_paths:
        raise ValueError("artifact_paths must be non-empty")
    root = workspace_root.resolve()
    normalized = sorted({_normalize_artifact_path(p) for p in artifact_paths})

    per_file: dict[str, str] = {}
    for rel in normalized:
        candidate = root / rel
        if candidate.is_symlink():
            raise ValueError(f"symlink forbidden in reviewed artifact path: {rel!r}")
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            raise ValueError(f"artifact path escapes workspace root: {rel!r}")
        if not resolved.is_file():
            if require_existing:
                raise FileNotFoundError(f"reviewed artifact not found: {rel}")
            per_file[rel] = _MISSING_SENTINEL
        else:
            per_file[rel] = sha256_hex(resolved.read_bytes())

    aggregate = sha256_hex(
        canonical_bytes({"files": [[path, digest] for path, digest in sorted(per_file.items())]})
    )
    return per_file, aggregate


def _receipt_signing_payload(
    *,
    fmt: str,
    checkpoint_id: str,
    graph_id: str,
    node_id: str,
    artifact_sha256: str,
    decision: str,
    actor: str,
    key_id: str,
    decided_at: str,
) -> bytes:
    return canonical_bytes({
        "format": fmt,
        "checkpoint_id": checkpoint_id,
        "graph_id": graph_id,
        "node_id": node_id,
        "artifact_sha256": artifact_sha256,
        "decision": decision,
        "actor": actor,
        "key_id": key_id,
        "decided_at": decided_at,
    })


@dataclass(frozen=True)
class ParkedCheckpoint:
    """Persisted state of a paused ``ProcessGraph`` review checkpoint."""

    checkpoint_id: str
    graph_id: str
    node_id: str
    workspace_root: str
    artifact_paths: tuple[str, ...]
    file_digests: dict[str, str]
    artifact_sha256: str
    released_cell_id: str | None
    parked_at: str
    status: str = "parked"


@dataclass(frozen=True)
class ApprovalReceipt:
    """Ed25519-signed Modulo ``#044``/``#047`` human checkpoint decision receipt."""

    checkpoint_id: str
    graph_id: str
    node_id: str
    artifact_sha256: str
    decision: str
    actor: str
    key_id: str
    decided_at: str
    signature_b64: str
    format: str = APPROVAL_RECEIPT_FORMAT

    def signing_bytes(self) -> bytes:
        return _receipt_signing_payload(
            fmt=self.format,
            checkpoint_id=self.checkpoint_id,
            graph_id=self.graph_id,
            node_id=self.node_id,
            artifact_sha256=self.artifact_sha256,
            decision=self.decision,
            actor=self.actor,
            key_id=self.key_id,
            decided_at=self.decided_at,
        )


@dataclass(frozen=True)
class ResumeResult:
    """Outcome of verifying a signed approval receipt and resuming a parked checkpoint."""

    checkpoint_id: str
    graph_id: str
    node_id: str
    resumed: bool
    decision: str
    actor: str
    signer_id: str
    artifact_sha256: str


def sign_approval_receipt(
    checkpoint: ParkedCheckpoint,
    *,
    seed: bytes,
    actor: str,
    decision: str = "APPROVE",
    decided_at: str | None = None,
    artifact_sha256_override: str | None = None,
) -> ApprovalReceipt:
    """Sign an :class:`ApprovalReceipt` with a 32-byte Ed25519 seed (pure stdlib)."""
    if decision not in _VALID_DECISIONS:
        raise ValueError(f"unsupported decision: {decision!r}")
    pub = ed25519.public_key(seed)
    key_id = sha256_hex(ed25519.SPKI_PREFIX + pub)
    ts = decided_at or utc_now()
    digest = artifact_sha256_override if artifact_sha256_override is not None else checkpoint.artifact_sha256
    payload = _receipt_signing_payload(
        fmt=APPROVAL_RECEIPT_FORMAT,
        checkpoint_id=checkpoint.checkpoint_id,
        graph_id=checkpoint.graph_id,
        node_id=checkpoint.node_id,
        artifact_sha256=digest,
        decision=decision,
        actor=actor,
        key_id=key_id,
        decided_at=ts,
    )
    sig = ed25519.sign(seed, payload)
    return ApprovalReceipt(
        checkpoint_id=checkpoint.checkpoint_id,
        graph_id=checkpoint.graph_id,
        node_id=checkpoint.node_id,
        artifact_sha256=digest,
        decision=decision,
        actor=actor,
        key_id=key_id,
        decided_at=ts,
        signature_b64=base64.b64encode(sig).decode("ascii"),
    )


class CheckpointResumeCoordinator:
    """Parks ``ProcessGraph`` checkpoints, releases worktree leases, and enforces ``409 ArtifactDrift``."""

    def __init__(
        self,
        *,
        signers: Sequence[DecisionSigner],
        cell_manager: WorktreeCellManager | None = None,
    ) -> None:
        self._signers: dict[str, DecisionSigner] = {s.key_id: s for s in signers}
        self._cell_manager = cell_manager
        self._checkpoints: dict[str, ParkedCheckpoint] = {}

    def get(self, checkpoint_id: str) -> ParkedCheckpoint | None:
        return self._checkpoints.get(checkpoint_id)

    def pause(
        self,
        *,
        graph_id: str,
        node_id: str,
        workspace_root: Path,
        artifact_paths: Sequence[str],
        cell_id: str | None = None,
        checkpoint_id: str | None = None,
    ) -> ParkedCheckpoint:
        """Hash reviewed capsule artifacts, release worktree lease if held, and park checkpoint."""
        if not graph_id or not node_id:
            raise ValueError("graph_id and node_id must be non-empty strings")
        cp_id = checkpoint_id or f"cp-{fresh_uuid()[:12]}"
        if cp_id in self._checkpoints:
            raise CheckpointResumeError(409, "checkpoint_already_exists")

        file_digests, aggregate_sha = compute_artifact_manifest(
            workspace_root,
            artifact_paths,
            require_existing=True,
        )

        released_cell: str | None = None
        if cell_id is not None and self._cell_manager is not None:
            self._cell_manager.release(cell_id)
            released_cell = cell_id

        checkpoint = ParkedCheckpoint(
            checkpoint_id=cp_id,
            graph_id=graph_id,
            node_id=node_id,
            workspace_root=str(workspace_root.resolve()),
            artifact_paths=tuple(sorted(file_digests)),
            file_digests=file_digests,
            artifact_sha256=aggregate_sha,
            released_cell_id=released_cell,
            parked_at=utc_now(),
            status="parked",
        )
        self._checkpoints[cp_id] = checkpoint
        return checkpoint

    def resume(
        self,
        checkpoint_id: str,
        receipt: ApprovalReceipt,
        *,
        workspace_root: Path | None = None,
    ) -> ResumeResult:
        """Verify Ed25519 signature and current workspace SHA-256; abort with ``409 ArtifactDrift`` on drift."""
        cp = self._checkpoints.get(checkpoint_id)
        if cp is None:
            raise CheckpointResumeError(404, "checkpoint_not_found")
        if cp.status != "parked":
            raise CheckpointResumeError(409, f"checkpoint_not_parked:{cp.status}")

        if receipt.format != APPROVAL_RECEIPT_FORMAT:
            raise CheckpointResumeError(422, "invalid_receipt_format")
        if receipt.decision not in _VALID_DECISIONS:
            raise CheckpointResumeError(422, "invalid_receipt_decision")
        if (receipt.checkpoint_id, receipt.graph_id, receipt.node_id) != (cp.checkpoint_id, cp.graph_id, cp.node_id):
            raise CheckpointResumeError(409, "checkpoint_binding_mismatch")

        # Step 1: Verify Ed25519 signature against trusted Modulo signers.
        signer = self._signers.get(receipt.key_id)
        if signer is None:
            raise CheckpointSignatureError("unknown_approval_signer")
        try:
            sig_bytes = base64.b64decode(receipt.signature_b64, validate=True)
        except ValueError:
            raise CheckpointSignatureError("malformed_approval_signature") from None
        if not ed25519.verify(signer.public_key, receipt.signing_bytes(), sig_bytes):
            raise CheckpointSignatureError("invalid_approval_signature")

        # Step 2: Verify receipt digest matches parked checkpoint digest.
        if receipt.artifact_sha256 != cp.artifact_sha256:
            self._checkpoints[checkpoint_id] = replace(cp, status="drifted")
            raise ArtifactDriftError(
                checkpoint_id=checkpoint_id,
                expected_digest=cp.artifact_sha256,
                actual_digest=receipt.artifact_sha256,
                drifted_files=cp.artifact_paths,
                message="HTTP 409 ArtifactDrift: signed receipt artifact_sha256 does not match parked checkpoint",
            )

        # Step 3 (SAB-PRAXIS-03): Re-hash current workspace artifacts right before resuming.
        ws_root = workspace_root if workspace_root is not None else Path(cp.workspace_root)
        current_files, current_sha = compute_artifact_manifest(
            ws_root,
            cp.artifact_paths,
            require_existing=False,
        )
        if current_sha != cp.artifact_sha256:
            drifted = [
                rel
                for rel in cp.artifact_paths
                if current_files.get(rel) != cp.file_digests.get(rel)
            ]
            self._checkpoints[checkpoint_id] = replace(cp, status="drifted")
            raise ArtifactDriftError(
                checkpoint_id=checkpoint_id,
                expected_digest=cp.artifact_sha256,
                actual_digest=current_sha,
                drifted_files=drifted,
            )

        resumed = receipt.decision == "APPROVE"
        self._checkpoints[checkpoint_id] = replace(cp, status="resumed" if resumed else "rejected")
        return ResumeResult(
            checkpoint_id=cp.checkpoint_id,
            graph_id=cp.graph_id,
            node_id=cp.node_id,
            resumed=resumed,
            decision=receipt.decision,
            actor=f"{signer.client}/{receipt.actor}",
            signer_id=signer.id,
            artifact_sha256=current_sha,
        )


__all__ = [
    "APPROVAL_RECEIPT_FORMAT",
    "ApprovalReceipt",
    "ArtifactDriftError",
    "CheckpointResumeCoordinator",
    "CheckpointResumeError",
    "CheckpointSignatureError",
    "ParkedCheckpoint",
    "ResumeResult",
    "compute_artifact_manifest",
    "sign_approval_receipt",
]
