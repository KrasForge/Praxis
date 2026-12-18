import asyncio
import json
from pathlib import Path
from typing import Any

from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceHandle


def check_duplicate(
    requests: dict[str, ExecutionRequest],
    request: ExecutionRequest,
) -> ControlResult | None:
    existing = requests.get(request.attempt_id)
    if existing is None:
        return None
    identical = existing == request
    return ControlResult(True, identical, "duplicate" if identical else "identity_conflict")


def verify_workspace(workspaces: LocalWorkspaces, request: ExecutionRequest) -> Path:
    handle = WorkspaceHandle(request.workspace_id, request.process_id, "local")
    granted = workspaces.path_for(handle, request.process_id)
    if request.workspace_path.resolve() != granted:
        raise ValueError("workspace grant mismatch")
    return granted


def extract_sdk_options(
    metadata: dict[str, Any],
    namespace: str,
    allowed_keys: frozenset[str],
) -> dict[str, str]:
    raw = metadata.get(namespace, {})
    if not isinstance(raw, dict) or not raw.keys() <= allowed_keys:
        raise ValueError("invalid adapter options")
    for val in raw.values():
        if not isinstance(val, str) or not val:
            raise ValueError("invalid adapter option value")
    return dict(raw)


def encode_prompt(request: ExecutionRequest, *, ensure_ascii: bool = True) -> str:
    payload = {"objective": request.spec.objective, "inputs": request.spec.inputs}
    return json.dumps(payload, ensure_ascii=ensure_ascii, allow_nan=False)


async def collect_task(tasks: dict[str, asyncio.Task[Outcome]], attempt_id: str) -> Outcome:
    task = tasks.get(attempt_id)
    if task is None:
        return Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")
    return await asyncio.shield(task)
