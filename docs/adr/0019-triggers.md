# ADR 0019: Events, schedules and webhooks start workflows, once each

- Status: Accepted
- Issue: KrasForge/Praxis#360

## Context

Work started only when a client submitted it. Schedules, webhooks and events ran in Modulo's
own engine, which goes away. Senders repeat what they are not sure about, and the host can
die at any moment.

## Decision

1. An event, the record that it was seen, and the runs it starts are one SQLite transaction.
   The identity of the event decides whether it is new. The graphs then start as after any restart.
2. Schedules and webhooks go the same way. The identity of a scheduled event is its instant, so
   a crash between the run and the note of the next time does no harm.
3. An event is signed. The signature binds owner, type and content, and the signer may act for
   users of its own client only. mTLS and the token say who is connected; the signature
   says who made the event, also when a bridge carries it.
4. A run gets the authority of its nodes, checked against the trigger, which was checked against
   the host. Both checks happen again at every start.
5. An event names the graph that caused it. The depth of the chain has a fixed limit. An
   unknown cause, or one of another owner, is refused.
6. Over a limit nothing is stored and the sender gets 429. An event that was dropped silently would be worse than
   one that comes again.
7. The secret of a webhook is derived from a key of the host and the identity of the trigger. The
   database holds no secret.

## Consequences

- A trigger pins the digest of its workflow. A new version needs a new trigger.
- Praxis trusts a signer to name the cause. A signer that hides it can still build a chain, which the
  limit per minute slows down.
- `hook.key` belongs in the backup. Without it every webhook needs a new secret.
- A refusal is a counter per sender and reason, not a row per event, so a flood fills no disk.

## Compatibility

New routes, tables and optional configuration. Hosts without triggers behave as before. The
tables belong to the trigger service; the stored layout stays 3.

## Verification

`tests/test_triggers.py` lets the store die before every statement and before the commit, starts
the host again, repeats the event and counts one run. It also covers both clock changes in Berlin,
outages under each rule, foreign owners, chains and floods.
