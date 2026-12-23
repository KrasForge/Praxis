from dataclasses import dataclass

from praxis.kernel.contracts import Contract
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput


@dataclass(frozen=True)
class VerificationReport:
    snapshot_id: str
    approved: bool
    results: tuple[CheckResult, ...]
    required_failures: tuple[str, ...]
    advisory_failures: tuple[str, ...]
    missing_outputs: tuple[str, ...]
    quorum_passed: bool


def evaluate(
    contract: Contract,
    source: ValidationInput,
    results: tuple[CheckResult, ...],
) -> VerificationReport:
    all_checks = (*contract.invariants, *contract.validators)
    defined_ids = {chk.check_id for chk in all_checks}

    by_id: dict[str, CheckResult] = {}
    for res in results:
        if res.check_id in by_id or res.check_id not in defined_ids:
            raise ValueError("duplicate or unknown validator result")
        by_id[res.check_id] = res

    for missing_id in defined_ids - by_id.keys():
        by_id[missing_id] = CheckResult(missing_id, CheckStatus.UNAVAILABLE, "validator_unavailable")

    required_ids = (
        {chk.check_id for chk in contract.invariants}
        | {chk.check_id for chk in contract.validators if chk.required}
        | set(contract.acceptance_checks)
    )
    advisory_ids = defined_ids - required_ids

    required_failures = tuple(sorted(cid for cid in required_ids if by_id[cid].status is not CheckStatus.PASS))
    advisory_failures = tuple(sorted(cid for cid in advisory_ids if by_id[cid].status is not CheckStatus.PASS))

    present_files = {rel_path for rel_path, _ in source.files}
    missing_outputs = tuple(sorted(path for path in contract.required_outputs if path not in present_files))

    if contract.quorum is None:
        quorum_passed = True
    else:
        quorum_hits = sum(1 for cid in contract.quorum_checks if by_id[cid].status is CheckStatus.PASS)
        quorum_passed = quorum_hits >= contract.quorum

    approved = not required_failures and not missing_outputs and quorum_passed
    ordered_results = tuple(by_id[cid] for cid in sorted(by_id))
    return VerificationReport(
        snapshot_id=source.snapshot_id,
        approved=approved,
        results=ordered_results,
        required_failures=required_failures,
        advisory_failures=advisory_failures,
        missing_outputs=missing_outputs,
        quorum_passed=quorum_passed,
    )


def retryable_failure(contract: Contract, report: VerificationReport) -> bool:
    """Whether only validators that gave no answer stand between this output and an approval."""
    if report.approved or report.missing_outputs:
        return False
    by_id = {res.check_id: res for res in report.results}
    if not all(by_id[cid].retryable for cid in report.required_failures):
        return False
    if contract.quorum is None:
        return True
    return sum(by_id[cid].retryable or by_id[cid].status is CheckStatus.PASS for cid in contract.quorum_checks) >= contract.quorum
