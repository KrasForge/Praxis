from collections.abc import Iterable, Mapping
from typing import Any
import re

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.contracts import Check, Contract
from praxis.transport.http import JSONTransport
from praxis.validators.policy import VerificationReport
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

LOGOS_PROOF = "logos-proof"
_PARAMETERS = frozenset({"proofs", "repository", "root", "allow_bounded"})
_PROVEN = "PROVEN_UNBOUNDED"
_BOUNDED = "VERIFIED_BOUNDED"
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,99}")
_RECEIPT = re.compile(r"sha256:[0-9a-f]{64}")
_MAX_PROOFS = 8
_MAX_FILES = 10_000


def _parameters(params: Mapping[str, Any]) -> tuple[list[str], str, str, bool]:
    proofs, repository, root = params.get("proofs"), params.get("repository"), params.get("root", "")
    bounded = params.get("allow_bounded", True)
    if (
        set(params) - _PARAMETERS
        or not isinstance(proofs, list) or not 1 <= len(proofs) <= _MAX_PROOFS
        or any(not isinstance(p, str) or not _NAME.fullmatch(p) for p in proofs) or len(set(proofs)) != len(proofs)
        or not isinstance(repository, str) or not _NAME.fullmatch(repository)
        or not isinstance(root, str) or root.startswith("/") or (root and not root.endswith("/"))
        or type(bounded) is not bool
    ):
        raise ValueError("invalid logos parameters")
    return proofs, repository, root, bounded


class LogosValidator:
    """Asks Logos whether named proofs hold and still speak about the files of this snapshot.

    Logos compares the digests of the snapshot with those each proof was made for. Only a FRESH proof with a
    passing receipt passes; a stale, refuted, unknown, timed out or unseen one does not.
    """

    protocol_version = 1

    def __init__(self, transport: JSONTransport, path: str = "/mcp"):
        self.transport, self.path = transport, path

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            proofs, repository, root, bounded = _parameters(check.parameters)
        except ValueError:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_logos_parameters")
        observed = {path[len(root):]: f"sha256:{sha256_hex(raw)}" for path, raw in source.files if path.startswith(root)}
        if len(observed) > _MAX_FILES:
            return CheckResult(check.check_id, CheckStatus.ERROR, "logos_snapshot_too_large")
        request = {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "check_contract_drift", "arguments": {"proofs": proofs, "observed": {repository: observed}}},
        }
        try:
            reply = await self.transport.request("POST", self.path, request)
        except Exception:
            return CheckResult(check.check_id, CheckStatus.UNAVAILABLE, "logos_unavailable")
        try:
            found = self._proofs(reply, proofs)
        except (AttributeError, KeyError, TypeError, ValueError):
            return CheckResult(check.check_id, CheckStatus.UNAVAILABLE, "logos_answer_invalid")
        evidence = canonical_bytes({"proofs": found}).decode()
        passing = {_PROVEN, _BOUNDED} if bounded else {_PROVEN}
        if any(p["freshness"] != "FRESH" for p in found):
            return CheckResult(check.check_id, CheckStatus.FAIL, "logos_proof_stale", stdout=evidence)
        if any(p["status"] not in passing or p["receipt_id"] is None for p in found):
            return CheckResult(check.check_id, CheckStatus.FAIL, "logos_proof_not_passing", stdout=evidence)
        return CheckResult(check.check_id, CheckStatus.PASS, "logos_proofs_fresh", stdout=evidence)

    @staticmethod
    def _proofs(reply: Mapping[str, Any], wanted: list[str]) -> list[dict[str, Any]]:
        result = reply["result"]
        if result.get("isError"):
            raise ValueError("logos refused the call")
        by_id = {p["id"]: p for p in result["structuredContent"]["proofs"]}
        found = []
        for name in wanted:
            proof = by_id[name]
            freshness, status, receipt = proof["freshness"], proof["status"], proof.get("receipt_id")
            if not isinstance(freshness, str) or not isinstance(status, str):
                raise ValueError("incomplete proof")
            found.append({"id": name, "freshness": freshness, "status": status,
                          "receipt_id": receipt if isinstance(receipt, str) and _RECEIPT.fullmatch(receipt) else None})
        return found


def proven(contract: Contract, report: VerificationReport | None) -> frozenset[str]:
    """The proofs that a verification established for the whole workspace, whatever else the task wrote there."""
    if report is None or not report.approved:
        return frozenset()
    passed = {r.check_id for r in report.results if r.status is CheckStatus.PASS}
    checks: Iterable[Check] = (*contract.invariants, *contract.validators)
    # A check of a subdirectory may have looked at an untouched copy.
    return frozenset(
        name for check in checks
        if check.validator == LOGOS_PROOF and check.check_id in passed and not check.parameters.get("root")
        for name in check.parameters["proofs"]
    )
