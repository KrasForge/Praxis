"""PRAXIS-05: multi-model tournaments commit only a verified, selected candidate."""

import asyncio

import pytest

from praxis.evaluators.protocol import Evaluation, FakeEvaluator
from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.kernel.speculation import Speculation
from praxis.kernel.tournament import Entrant, run_tournament
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.protocol import CheckResult, CheckStatus
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory


class Model(FakeExecutor):
    """Stands in for one model: writes its own answer into the staging workspace."""

    def __init__(self, name, answer):
        super().__init__()
        self.name, self.answer = name, answer

    @property
    def descriptor(self):
        return ExecutorFeatures(self.name, frozenset({"cancel"}))

    async def start(self, request: ExecutionRequest) -> ControlResult:
        self.requests[request.attempt_id] = request
        (request.workspace_path / "answer.md").write_text(self.answer)
        self.results[request.attempt_id] = Outcome(OutcomeStatus.COMPLETED, "answered", stdout=self.answer)
        return ControlResult(True, True, "started")

    async def collect_result(self, attempt_id):
        return self.results[attempt_id]


class RejectsUncited:
    protocol_version = 1

    async def validate(self, source, check):
        text = dict(source.files)["answer.md"].decode()
        status = CheckStatus.FAIL if "uncited" in text else CheckStatus.PASS
        return CheckResult(check.check_id, status, "checked")


def run(tmp_path, answers, scores):
    async def go():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        authority = Authority(execution_defaults=frozenset(answers))
        executors = {name: Model(name, text) for name, text in answers.items()}
        kernel = Kernel(SQLiteStore(tmp_path / "db"), workspaces, executors, authority=authority,
                        validators={"evidence": RejectsUncited()})
        canonical = CanonicalDirectory(tmp_path / "canonical")
        parent = kernel.create(ProcessSpec("compare models", "model-a", budget={"wall_milliseconds": 10_000}))
        contract = Contract(required_outputs=("answer.md",), validators=(Check("evidence", "evidence"),))
        base = ProcessSpec("answer the question", "model-a", contract={**__import__("json").loads(contract.to_json())})

        def prepare(process_id):
            authority.issue(process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
            authority.issue(process_id, Resource.WORKSPACE, frozenset({"commit"}), process_id)
        speculation = Speculation(kernel)
        entrants = tuple(Entrant(name, name, {"harness": {"model": f"anthropic/{name}"}}) for name in answers)

        class Judge(FakeEvaluator):
            async def evaluate(self, request):
                by_entrant = {c.candidate_id: names for c, names in zip(speculation.groups[request.group_id].candidates, answers)}
                return Evaluation("judge", "ok", tuple((identity, scores[by_entrant[identity]])
                                                       for identity, _ in request.candidates))
        result = await run_tournament(speculation, parent.process_id, base, entrants,
                                      (Judge(Evaluation("judge", "ok")),), canonical=canonical, prepare=prepare)
        answer = (canonical.path / "answer.md").read_text() if (canonical.path / "answer.md").exists() else None
        completed = [e for e in kernel.events if e.type == "tournament.completed"]
        children = [kernel.processes[c["process_id"]] for c in result.entrants]
        return result, answer, completed, children
    return asyncio.run(go())


def test_a_candidate_that_fails_verification_never_commits_even_with_the_top_score(tmp_path):
    result, answer, events, _ = run(tmp_path, {"model-a": "uncited guess", "model-b": "cited answer [1]"},
                                    {"model-a": 10.0, "model-b": 1.0})
    assert result.winner == "model-b" and answer == "cited answer [1]"
    entrants = {e["entrant"]: e for e in result.entrants}
    assert entrants["model-a"]["approved"] is False and entrants["model-a"]["selected"] is False
    assert entrants["model-a"]["scores"] == {}                      # never eligible for scoring
    assert entrants["model-b"]["approved"] is True and entrants["model-b"]["scores"] == {"judge": 1.0}


def test_scores_states_and_the_winner_are_journaled_on_the_parent_with_split_budgets(tmp_path):
    result, answer, [event], children = run(tmp_path, {"model-a": "cited A", "model-b": "cited B"},
                                            {"model-a": 3.0, "model-b": 2.0})
    assert result.winner == "model-a" and answer == "cited A"
    assert event.payload["winner"] == "model-a" and event.payload["status"] == "selected"
    assert [e["scores"] for e in event.payload["entrants"]] == [{"judge": 3.0}, {"judge": 2.0}]
    assert all(child.spec.budget == {"wall_milliseconds": 5_000} for child in children)
    assert [child.spec.metadata["praxis.tournament"]["entrant"] for child in children] == ["model-a", "model-b"]


def test_no_verified_candidate_means_no_commit(tmp_path):
    result, answer, [event], _ = run(tmp_path, {"model-a": "uncited a", "model-b": "uncited b"},
                                     {"model-a": 5.0, "model-b": 4.0})
    assert result.winner is None and answer is None
    assert event.payload["status"] != "selected"


def test_a_tournament_needs_two_distinct_entrants(tmp_path):
    async def go():
        kernel = Kernel(SQLiteStore(tmp_path / "db"), LocalWorkspaces(tmp_path / "ws"), {},
                        authority=Authority())
        parent = kernel.create(ProcessSpec("p", "x"))
        with pytest.raises(ValueError, match="two or more"):
            await run_tournament(Speculation(kernel), parent.process_id, ProcessSpec("o", "x"),
                                 (Entrant("a", "x"),), ())
    asyncio.run(go())
