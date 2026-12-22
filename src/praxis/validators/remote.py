import base64
from typing import Any

from praxis._shared import sha256_hex
from praxis.kernel.contracts import Check
from praxis.transport.http import JSONTransport, TransportError
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

_ECHOED = ("process_id", "attempt_id", "snapshot_id", "check_id")
_KEYS = frozenset({"schema", "schema_version", *_ECHOED, "status", "reason", "stdout"})
_VERDICTS = frozenset({CheckStatus.PASS, CheckStatus.FAIL})
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024


class RemoteValidator:
    """Asks another service for the verdict on a snapshot.

    Only an answer to exactly this question counts. No answer, a refused request or an answer that
    does not fit is never a pass: `unavailable` may succeed when tried again, `error` will not.
    """

    protocol_version = 1

    def __init__(self, transport: JSONTransport, path: str, max_bytes: int = MAX_SNAPSHOT_BYTES):
        self.transport = transport
        self.path = path
        self.max_bytes = max_bytes

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        if sum(len(content) for _, content in source.files) > self.max_bytes:
            return CheckResult(check.check_id, CheckStatus.ERROR, "remote_validator.snapshot_too_large")
        asked = dict(zip(_ECHOED, (source.process_id, source.attempt_id, source.snapshot_id, check.check_id), strict=True))
        body = {
            "schema": "praxis.validation-request",
            "schema_version": 1,
            **{key: asked[key] for key in _ECHOED[:3]},
            "check": {"check_id": check.check_id, "parameters": check.parameters},
            "files": [
                {"path": path, "sha256": sha256_hex(content), "content_base64": base64.b64encode(content).decode("ascii")}
                for path, content in source.files
            ],
        }
        try:
            answer = await self.transport.request("POST", self.path, body)
        except TransportError as exc:
            retryable = exc.code == "transport_unavailable" or (exc.status is not None and (exc.status >= 500 or exc.status == 429))
            status = CheckStatus.UNAVAILABLE if retryable else CheckStatus.ERROR
            suffix = f"_{exc.status}" if exc.status is not None else ""
            return CheckResult(check.check_id, status, f"remote_validator.{exc.code}{suffix}")
        return _verdict(answer, asked)


def _verdict(answer: dict[str, Any], asked: dict[str, str]) -> CheckResult:
    refused = CheckResult(asked["check_id"], CheckStatus.ERROR, "remote_validator.invalid_answer")
    if set(answer) - _KEYS or answer.get("schema") != "praxis.validation-result":
        return refused
    if type(answer.get("schema_version")) is not int or answer["schema_version"] != 1:
        return refused
    if any(answer.get(key) != value for key, value in asked.items()):
        return refused
    detail = answer.get("stdout", "")
    try:
        status = CheckStatus(answer.get("status"))
        if status not in _VERDICTS or not isinstance(detail, str):
            return refused
        return CheckResult(asked["check_id"], status, answer.get("reason", ""), detail)
    except (ValueError, TypeError):
        return refused
