---
type: Operations
title: Observability
description: Metrics projected from the journal, the health snapshot, optional trace export, and the redaction of secrets in every output.
tags: [metrics, health, tracing, redaction, logging]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:37:35.345Z
sources:
  - id: openwiki-source-97322ee1995afc29c51aa324
    resource: repo://src/praxis/host/__main__.py
  - id: openwiki-source-1f0cc164127f3c5b3f8f61fd
    resource: repo://src/praxis/observability/health.py
  - id: openwiki-source-63ee47efb318bb92293a9114
    resource: repo://src/praxis/observability/metrics.py
  - id: openwiki-source-0290a4407964e344e7739112
    resource: repo://src/praxis/observability/redaction.py
  - id: openwiki-source-2c4529e49806b9ad2428818c
    resource: repo://src/praxis/observability/runtime.py
  - id: openwiki-source-c4c850775b44a54ecbe1616c
    resource: repo://src/praxis/observability/spans.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Observability

The journal is the record of what happened. Metrics, health and traces are views for operating the service.

## Metrics

`RuntimeMetrics` projects journal events into counters, and the host serves them at `/metrics`. The catalog is closed: names and label values come from fixed lists, so no process ID or user can become a label. A custom executor appears as `unknown`.

| Metric | Watch for |
| --- | --- |
| `praxis_failures_total{failure_class}` | `contract` is rejected output, `transport` is infrastructure |
| `praxis_dispatch_queue_pending`, `praxis_dispatch_running` | Waiting for workers |
| `praxis_stale_generation_rejections_total` | Late results of workers that lost their lease |
| `praxis_effects_total{effect_kind,effect_status}` | Transitions of effects |
| `praxis_metrics_events_skipped_total` | Events that could not be projected; should stay 0 |

Most counters are rebuilt from the journal after a restart. The refusals of stale results start again at 0, because they leave no event. Durations are exported as summaries without quantiles.

## Health

`GET /v1/health` reports `healthy`, `degraded`, `saturated` or `unavailable`, and why: blocked processes with a reason, budgets used to 90 % or more, and executors and workers.

One waiting process is enough for `degraded`. The route needs the `health` role and answers 200 in every state, so do not restart the host because of the status text.

`effect_uncertain` needs a person: reconcile that effect.

## Traces

Two things are called trace:

- **Lineage traces** are derived from process IDs, are stored with events and are checked on answers from workers.
- **Request spans** follow a `traceparent` header between services. They are exported only if `OTEL_EXPORTER_OTLP_ENDPOINT` is set.

Spans contain the method, a route pattern, the peer and the status, but no query, body or identifier. If the collector is down, spans are lost and nothing else happens. Scrapes, probes and worker calls get a span only if the caller sends a trace.

## Redaction

`RedactionPolicy` replaces registered secret values wherever they occur, longest first. `clean` also hides the values of fields with names such as `password`, `authorization` or `api_key`. The host uses it for API answers, streams and its `praxis` log.

It cannot recognize a secret that was never registered and stands in a harmless field. Do not print secrets in a task: its output is stored in the journal.

## Errors

`errors.classify` maps an outcome to one of six codes, for example `contract_rejected` or `transport_unavailable`. For the exact cause use the outcome's `reason`.
