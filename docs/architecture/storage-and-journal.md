---
type: Architecture
title: Storage and journal
description: The SQLite store behind processes and events, its ordering guarantees, generations, layout upgrades with a backup, and version negotiation.
tags: [storage, sqlite, journal, migration, compatibility]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-fda319cf3aa7fc4e6107f6cd
    resource: repo://src/praxis/compatibility.py
  - id: openwiki-source-f2f8f99ef4e3005b5a9c26b4
    resource: repo://src/praxis/kernel/effects.py
  - id: openwiki-source-b0f47a194f234289528ea37b
    resource: repo://src/praxis/storage/generations.py
  - id: openwiki-source-9810dec2e09028c327d8f5d8
    resource: repo://src/praxis/storage/migrations.py
  - id: openwiki-source-34b04dbe962f18fed88beab0
    resource: repo://src/praxis/storage/sqlite.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Storage and journal

`SQLiteStore` keeps processes, events, checkpoints, effects and generations in one file. It opens with foreign keys, write-ahead logging and `synchronous=FULL`.

## Ordering

A state change and its event are saved in one transaction. Events get an increasing `cursor`, which is also the position clients resume from. An event ID can be stored again only with the same body; a different body is a conflict.

Transactions can nest. The outermost one commits, and inner ones are savepoints. This is how a whole graph is admitted at once through ordinary store calls.

`EventJournal` is the in-memory view of the stored events. It writes to the store first and then mirrors the event.

## Generations

Each time work is handed out, the process gets a new row in `process_generations` with the next number, the attempt and the holder. Older rows are tombstoned in the same transaction. A unique index allows only one row per process that is not tombstoned, so even a bug cannot store two holders.

| State | Meaning |
| --- | --- |
| `active` | The holder may renew and hand in a result |
| `settled` | The result is in; nothing more is accepted |
| `tombstoned` | Somebody else got the process, or it was given up |

`require` checks number, holder, state and expiry together, and otherwise raises `stale_generation`. See [remote workers](../execution/remote-workers.md).

## Upgrades

The layout version is in `PRAGMA user_version`; the current layout is 3. When an older store is opened, a copy is written next to it as `<file>.layout<n>-<time>.bak` and checked with `integrity_check`. Then all missing migrations run in one transaction. If the backup fails, the store is not upgraded.

A store with a newer layout is refused. To go back to an older release, stop the host and restore the backup; work done since then is not in it.

To add a migration, append a `Migration` with the next number. Published statements must not change.

## Wire versions

`compatibility.VERSIONS` lists the versions of each document: process graphs and receipts are version 2, effects are 1 or 2, and the others are version 1. `negotiate` picks the highest common version or fails. Closed schemas reject unknown fields, so a new field needs a new version.

An effect becomes version 2 only when it first enters a compensation state, because a version 1 reader does not know those.
