from dataclasses import dataclass, field
import json
from typing import Any

from praxis._shared import check_nonneg_metrics, dump_json, ensure_v1
from praxis.executors.outcomes import Outcome
from praxis.kernel.claims import Claim
from praxis.kernel.effects import Effect
from praxis.kernel.lifecycle import TERMINAL, State
from praxis.kernel.references import Reference, ReferenceKind
from praxis.kernel.usage import MEASURES
from praxis.observability.errors import RuntimeErrorRecord, classify
from praxis.validators.policy import VerificationReport
from praxis.validators.protocol import CheckResult

_VERIFICATION_TUPLE_FIELDS = ("required_failures", "advisory_failures", "missing_outputs")
_COLLECTION_MODELS: tuple[tuple[str, type[Any]], ...] = (
    ("artifacts", Reference),
    ("evidence", Reference),
    ("claims", Claim),
    ("effects", Effect),
)


def _require_list(raw: Any) -> list[Any]:
    if not isinstance(raw, list):
        raise ValueError("expected JSON array")
    return raw


def _decode_verification(raw: Any) -> VerificationReport:
    if not isinstance(raw, dict):
        raise ValueError("expected verification object")
    fields = dict(raw)
    fields["results"] = tuple(CheckResult.from_json(json.dumps(item)) for item in _require_list(fields["results"]))
    for key in _VERIFICATION_TUPLE_FIELDS:
        fields[key] = tuple(_require_list(fields[key]))
    return VerificationReport(**fields)


@dataclass(frozen=True)
class ProcessResult:
    process_id: str
    attempt_id: str
    state: State
    outcome: Outcome
    conclusion: str | None = None
    verification: VerificationReport | None = None
    artifacts: tuple[Reference, ...] = ()
    evidence: tuple[Reference, ...] = ()
    claims: tuple[Claim, ...] = ()
    unresolved_questions: tuple[str, ...] = ()
    effects: tuple[Effect, ...] = ()
    usage: dict[str, int] = field(default_factory=dict)
    schema_version: int = 1
    error: RuntimeErrorRecord | None = None

    def __post_init__(self) -> None:
        valid_ids = isinstance(self.process_id, str) and bool(self.process_id) and isinstance(self.attempt_id, str) and bool(self.attempt_id)
        if not valid_ids or not isinstance(self.state, State) or self.state not in TERMINAL:
            raise ValueError("terminal process identity and state required")
        if not isinstance(self.outcome, Outcome):
            raise ValueError("structured outcome required")
        if self.error is None:
            object.__setattr__(self, "error", classify(self.outcome, self.state))
        elif not isinstance(self.error, RuntimeErrorRecord) or self.state is State.COMPLETED:
            raise ValueError("invalid result error")

        report = self.verification
        if report is not None and not isinstance(report, VerificationReport):
            raise ValueError("inconsistent verification report")
        approved = report is not None and report.approved is True
        if self.state is not self.outcome.process_state(verified=approved):
            raise ValueError("result_state_outcome_verification_mismatch")
        if report is not None and approved and (report.required_failures or report.missing_outputs or not report.quorum_passed):
            raise ValueError("inconsistent verification report")

        if self.conclusion is not None and not isinstance(self.conclusion, str):
            raise ValueError("invalid conclusion")
        bad_artifacts = any(not isinstance(item, Reference) or item.kind is not ReferenceKind.ARTIFACT for item in self.artifacts)
        bad_evidence = any(not isinstance(item, Reference) or item.kind is not ReferenceKind.EVIDENCE for item in self.evidence)
        if bad_artifacts or bad_evidence:
            raise ValueError("invalid result reference kind")
        for claim in self.claims:
            claim.validate_evidence(self.evidence)
        if any(not isinstance(item, str) for item in self.unresolved_questions):
            raise ValueError("invalid unresolved question")
        check_nonneg_metrics(self.usage, MEASURES, "invalid result resource usage")
        ensure_v1(self.schema_version, "unsupported result version")

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "ProcessResult":
        try:
            doc = json.loads(raw)
            if not isinstance(doc, dict):
                raise ValueError("result must be an object")
            doc["state"] = State(doc["state"])
            doc["outcome"] = Outcome.from_json(json.dumps(doc["outcome"]))
            if doc.get("error") is not None:
                doc["error"] = RuntimeErrorRecord.from_json(json.dumps(doc["error"]))
            for key, model in _COLLECTION_MODELS:
                doc[key] = tuple(model.from_json(json.dumps(entry)) for entry in _require_list(doc.get(key, [])))
            doc["unresolved_questions"] = tuple(_require_list(doc.get("unresolved_questions", [])))
            if doc.get("verification") is not None:
                doc["verification"] = _decode_verification(doc["verification"])
            return cls(**doc)
        except (TypeError, ValueError, KeyError, AttributeError, RecursionError) as exc:
            raise ValueError("invalid process result") from exc
