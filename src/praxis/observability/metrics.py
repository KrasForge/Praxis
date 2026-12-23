from dataclasses import dataclass
import math
from types import MappingProxyType

from praxis.executors.outcomes import OutcomeStatus
from praxis.kernel.effects import EffectKind, EffectStatus
from praxis.kernel.lifecycle import State
from praxis.kernel.usage import MEASURES

METRICS_VERSION = 1

LABEL_VALUES = MappingProxyType(
    {
        "executor": frozenset({"fake", "local", "shell", "codex", "claude", "deepseek", "remote", "unknown"}),
        "state": frozenset(item.value for item in State),
        "outcome": frozenset(item.value for item in OutcomeStatus),
        "effect_kind": frozenset(item.value for item in EffectKind),
        "effect_status": frozenset(item.value for item in EffectStatus),
        "failure_class": frozenset({"transport", "executor", "contract", "policy", "budget", "unknown"}),
    }
)


@dataclass(frozen=True)
class MetricDefinition:
    kind: str
    unit: str
    labels: frozenset[str] = frozenset()


_STATIC_METRICS = (
    ("praxis_processes_created_total", "counter", "processes", ("executor",)),
    ("praxis_processes_current", "gauge", "processes", ("state",)),
    ("praxis_attempts_total", "counter", "attempts", ("executor",)),
    ("praxis_retries_total", "counter", "attempts", ("executor",)),
    ("praxis_failures_total", "counter", "outcomes", ("failure_class",)),
    ("praxis_executor_outcomes_total", "counter", "outcomes", ("executor", "outcome")),
    ("praxis_queue_depth", "gauge", "processes", ()),
    ("praxis_queue_wait_seconds", "histogram", "seconds", ("executor",)),
    ("praxis_execution_seconds", "histogram", "seconds", ("executor",)),
    ("praxis_metrics_events_skipped_total", "counter", "events", ()),
    # Live values of a host's remote dispatch, set when the metrics are read (not journal projections).
    ("praxis_dispatch_queue_pending", "gauge", "processes", ()),
    ("praxis_dispatch_running", "gauge", "processes", ()),
    # Counted when a late result is refused. A refusal leaves no event, so a restart starts this at zero.
    ("praxis_stale_generation_rejections_total", "counter", "results", ()),
    ("praxis_effects_total", "counter", "transitions", ("effect_kind", "effect_status")),
)

CATALOG = MappingProxyType(
    {
        **{name: MetricDefinition(kind, unit, frozenset(keys)) for name, kind, unit, keys in _STATIC_METRICS},
        **{f"praxis_usage_{res}_total": MetricDefinition("counter", res) for res in sorted(MEASURES)},
    }
)


@dataclass(frozen=True)
class Aggregate:
    count: int
    total: float
    minimum: float
    maximum: float


class Metrics:
    def __init__(self) -> None:
        self.series: dict[tuple[str, tuple[tuple[str, str], ...]], Aggregate] = {}

    def emit(self, name: str, value: float, **labels: str) -> None:
        defn = CATALOG.get(name)
        if defn is None:
            raise ValueError("unknown_metric")
        if labels.keys() != defn.labels or not all(val in LABEL_VALUES[k] for k, val in labels.items()):
            raise ValueError("invalid_metric_labels")
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError("invalid_metric_value")
        series_key = (name, tuple(sorted(labels.items())))
        existing = self.series.get(series_key)
        if existing is None or defn.kind == "gauge":
            self.series[series_key] = Aggregate(1, value, value, value)
            return
        self.series[series_key] = Aggregate(
            existing.count + 1,
            existing.total + value,
            min(existing.minimum, value),
            max(existing.maximum, value),
        )

    def render(self) -> str:
        """Prometheus text exposition 0.0.4. A histogram aggregate has no buckets, so it is a summary."""
        lines: list[str] = []
        for name, defn in CATALOG.items():
            entries = sorted((pairs, agg) for (series, pairs), agg in self.series.items() if series == name)
            if not entries:
                continue
            histogram = defn.kind == "histogram"
            lines.append(f"# TYPE {name} {'summary' if histogram else defn.kind}")
            for pairs, agg in entries:
                # Label values come from the closed allowlist above, so none needs escaping.
                labels = "{" + ",".join(f'{key}="{val}"' for key, val in pairs) + "}" if pairs else ""
                if histogram:
                    lines += [f"{name}_sum{labels} {agg.total}", f"{name}_count{labels} {agg.count}"]
                else:
                    lines.append(f"{name}{labels} {agg.total}")
        return "\n".join(lines) + "\n"

    def value(self, name: str, **labels: str) -> float:
        entry = self.series.get((name, tuple(sorted(labels.items()))))
        return 0 if entry is None else entry.total
