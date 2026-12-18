from dataclasses import dataclass

from praxis._shared import ensure_finite_num, ensure_int


class RetryError(ValueError):
    code = "retry_denied"


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    backoff_seconds: float = 0
    retryable_reasons: frozenset[str] = frozenset({"executor_error", "executor_unavailable", "deadline_exceeded"})

    def __post_init__(self) -> None:
        ensure_int(self.max_attempts, "invalid attempt limit", minimum=1)
        ensure_finite_num(self.backoff_seconds, "invalid retry backoff", minimum=0)
