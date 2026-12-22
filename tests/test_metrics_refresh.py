"""One journal event must not be able to stop the metrics for good."""

from praxis.kernel.events import Event
from praxis.kernel.usage import MEASURES
from praxis.observability.runtime import RuntimeMetrics
from praxis.storage.protocol import StoredEvent


def projected(*events):
    stored = tuple(StoredEvent(i + 1, ev) for i, ev in enumerate(events))
    return RuntimeMetrics(lambda after: tuple(s for s in stored if s.cursor > after), lambda pid: "remote")


def usage(**values):
    return Event("p", "usage.recorded", {"attempt_id": "a", "usage_id": "u", "values": values})


def test_every_measure_the_ledger_accepts_is_a_metric():
    metrics = projected(usage(**{name: 7 for name in sorted(MEASURES)})).refresh()
    for name in MEASURES:
        assert metrics.value(f"praxis_usage_{name}_total") == 7


def test_an_event_that_cannot_be_projected_is_counted_once_and_later_events_still_count():
    metrics = projected(usage(tokens=5), usage(measure_of_a_newer_version=1), Event("p", "scheduler.placed", {}), usage(tokens=6))
    for _ in range(2):          # a second scrape neither fails nor counts again
        collector = metrics.refresh()
        assert collector.value("praxis_usage_tokens_total") == 11
        assert collector.value("praxis_metrics_events_skipped_total") == 2
    assert metrics.cursor == 4
