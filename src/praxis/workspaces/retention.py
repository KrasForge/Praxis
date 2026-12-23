from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import time

from praxis._shared import dump_json, ensure_int
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import TERMINAL
from praxis.kernel.process import Process
from praxis.storage.journal import EventJournal
from praxis.storage.protocol import ProcessStore, StoreError
from praxis.workspaces.local import LocalWorkspaces, _file_lock, remove_tree
from praxis.workspaces.protocol import WorkspaceError, WorkspaceHandle
from praxis.workspaces.quarantine import quarantined
from praxis.workspaces.transaction import CanonicalDirectory, staged_transactions

_ACTIVE_EFFECT_EVENTS = frozenset({"effect.proposed", "effect.approved", "effect.applying"})
DAY_SECONDS = 86_400
_MAX_RETENTION_VALUE = 36_500
_TERMINAL_NAMES = frozenset(st.value for st in TERMINAL)


class RetentionError(ValueError):
    code = "invalid_retention_policy"


@dataclass(frozen=True)
class RetentionPolicy:
    workspace_days: int | None = None
    canonical_revisions: int | None = None

    def __post_init__(self) -> None:
        for attr in ("workspace_days", "canonical_revisions"):
            limit = getattr(self, attr)
            if limit is not None:
                ensure_int(
                    limit,
                    f"{attr} must be an integer from 0 to {_MAX_RETENTION_VALUE}",
                    minimum=0,
                    maximum=_MAX_RETENTION_VALUE,
                    err=RetentionError,
                )


@dataclass(frozen=True)
class RetentionItem:
    kind: str
    identity: str
    reason: str
    process_id: str | None = None
    bytes: int = 0


@dataclass(frozen=True)
class RetentionReport:
    dry_run: bool
    swept_at: str
    removed: tuple[RetentionItem, ...]
    kept: tuple[RetentionItem, ...]

    @property
    def removed_bytes(self) -> int:
        return sum(item.bytes for item in self.removed)

    def to_json(self) -> str:
        return dump_json({**asdict(self), "removed_bytes": self.removed_bytes})


def _to_epoch(iso_ts: str) -> float:
    return datetime.fromisoformat(iso_ts).timestamp()


def _disk_bytes(target: Path) -> int:
    if target.is_symlink() or target.is_file():
        return target.lstat().st_size
    size = 0
    for base, _, filenames in os.walk(target):
        base_path = Path(base)
        for fname in filenames:
            try:
                size += (base_path / fname).lstat().st_size
            except OSError:
                continue
    return size


_size = _disk_bytes


def _load_known_processes(store: ProcessStore) -> dict[str, Process]:
    loaded: dict[str, Process] = {}
    for pid in store.list_processes():
        try:
            loaded[pid] = store.load(pid)
        except StoreError:
            continue
    return loaded


def _artifact_snapshot(raw_effect: object) -> str | None:
    if not isinstance(raw_effect, str):
        return None
    try:
        body = json.loads(raw_effect)
    except ValueError:
        return None
    if not isinstance(body, dict) or body.get("kind") != "artifact_publish":
        return None
    payload = body.get("payload")
    ref = payload.get("artifact_ref") if isinstance(payload, dict) else None
    return ref.split(":", 1)[0] if isinstance(ref, str) and ":" in ref else None


def _summarize_events(
    events: tuple[Event, ...],
) -> tuple[dict[str, float], dict[str, float], set[str], set[str], dict[str, str], set[str]]:
    created: dict[str, float] = {}
    terminal_at: dict[str, float] = {}
    latest_effect: dict[str, tuple[str, str, str | None]] = {}
    approved_snapshot: dict[str, str] = {}
    materialized: set[str] = set()
    for ev in events:
        if ev.type == "process.created":
            created[ev.process_id] = _to_epoch(ev.timestamp)
        elif ev.type == "process.state" and ev.payload.get("state") in _TERMINAL_NAMES:
            terminal_at[ev.process_id] = _to_epoch(ev.timestamp)
        elif ev.type == "contract.evaluated":
            snap = ev.payload.get("snapshot_id")
            if ev.payload.get("approved") is True and isinstance(snap, str):
                approved_snapshot[ev.process_id] = snap
            else:
                approved_snapshot.pop(ev.process_id, None)
        elif ev.type == "plan.materialized":
            materialized.add(ev.process_id)
        elif ev.type.startswith("effect."):
            eff_id = ev.payload.get("effect_id")
            if isinstance(eff_id, str):
                latest_effect[eff_id] = (ev.process_id, ev.type, _artifact_snapshot(ev.payload.get("effect")))
    uncertain = {pid for pid, ev_type, _ in latest_effect.values() if ev_type == "effect.applying"}
    # An artifact_publish effect that may still apply reads its bytes from the snapshot.
    active_artifacts = {snap for _, ev_type, snap in latest_effect.values() if snap is not None and ev_type in _ACTIVE_EFFECT_EVENTS}
    return created, terminal_at, uncertain, active_artifacts, approved_snapshot, materialized


def _awaits_materialization(proc: Process) -> bool:
    """A completed planner whose verified plan has not been materialized yet still needs its snapshot."""
    from praxis.kernel.lifecycle import State
    from praxis.kernel.planning import _contract_requires_plan_check

    if proc.state is not State.COMPLETED:
        return False
    try:
        return _contract_requires_plan_check(proc.spec.contract)
    except (ValueError, TypeError, KeyError):
        return False


class _RetentionSweep:
    def __init__(
        self,
        store: ProcessStore,
        workspaces: LocalWorkspaces,
        policy: RetentionPolicy,
        clock: float,
        dry_run: bool,
    ) -> None:
        self.store = store
        self.workspaces = workspaces
        self.policy = policy
        self.clock = clock
        self.dry_run = dry_run
        self.removed: list[RetentionItem] = []
        self.kept: list[RetentionItem] = []
        self.processes = _load_known_processes(store)
        all_events = tuple(rec.event for rec in store.read_events())
        self.pending, _ = staged_transactions(all_events)
        (
            self.created, self.terminal_at, self.uncertain, self.active_artifacts, self.approved_snapshot, self.materialized,
        ) = _summarize_events(all_events)

    def _cutoff(self) -> float:
        assert self.policy.workspace_days is not None
        return self.clock - self.policy.workspace_days * DAY_SECONDS

    def _keep_reason(self, ws_id: str, owner: str, staged_ws: set[str], cutoff: float) -> str | None:
        proc = self.processes.get(owner)
        if proc is None:
            return "unowned"
        if proc.state not in TERMINAL:
            return "process_active"
        if ws_id in staged_ws:
            return "staged_transaction"
        if owner in self.uncertain:
            return "uncertain_effect"
        if self.terminal_at.get(owner, self.clock) > cutoff:
            return "within_retention"
        return None

    def _confirm_expired(self, owner: str, cutoff: float) -> bool:
        try:
            proc = self.store.load(owner)
        except StoreError:
            return False
        if proc.state not in TERMINAL:
            return False
        last_state: Event | None = None
        for rec in self.store.read_events(owner):
            if rec.event.type == "process.state":
                last_state = rec.event
        return (
            last_state is not None
            and last_state.payload.get("state") in _TERMINAL_NAMES
            and _to_epoch(last_state.timestamp) <= cutoff
        )

    def prune_workspaces(self) -> None:
        cutoff = self._cutoff()
        staged_ws = {str(meta.get("workspace_id")) for meta in self.pending.values()}
        for rec_file in sorted(self.workspaces.records.glob("*.json")):
            ws_id = rec_file.stem
            try:
                owner = json.loads(rec_file.read_text())["process_id"]
                if not isinstance(owner, str):
                    raise ValueError("owner")
            except (KeyError, OSError, TypeError, ValueError):
                self.kept.append(RetentionItem("workspace", ws_id, "unreadable_record"))
                continue
            reason = self._keep_reason(ws_id, owner, staged_ws, cutoff)
            if reason is not None:
                self.kept.append(RetentionItem("workspace", ws_id, reason, owner))
                continue
            ws_dir = self.workspaces.data / ws_id
            byte_count = _disk_bytes(ws_dir) if ws_dir.exists() else 0
            if not self.dry_run:
                if not self._confirm_expired(owner, cutoff):
                    self.kept.append(RetentionItem("workspace", ws_id, "process_active", owner))
                    continue
                try:
                    self.workspaces.destroy(WorkspaceHandle(ws_id, owner, "local"))
                except WorkspaceError:
                    if ws_dir.exists() or ws_dir.is_symlink():
                        self.kept.append(RetentionItem("workspace", ws_id, "invalid_workspace", owner))
                        continue
                    rec_file.unlink()
            self.removed.append(RetentionItem("workspace", ws_id, "terminal_expired", owner, byte_count))

    def prune_quarantine(self) -> None:
        cutoff = self._cutoff()
        for entry, owner in quarantined(self.workspaces):
            if entry.stat().st_mtime > cutoff:
                self.kept.append(RetentionItem("quarantine", entry.name, "within_retention", owner))
                continue
            self.removed.append(RetentionItem("quarantine", entry.name, "expired", owner, _disk_bytes(entry)))
            if not self.dry_run:
                remove_tree(entry)

    def prune_snapshots(self) -> None:
        cutoff = self._cutoff()
        has_old_live = any(
            proc.state not in TERMINAL and self.created.get(pid, self.clock) <= cutoff
            for pid, proc in self.processes.items()
        )
        if has_old_live:
            self.kept.append(RetentionItem("snapshot", "*", "long_running_process"))
            return
        pinned_snaps: set[str] = set()
        for meta in self.pending.values():
            pinned_snaps.add(str(meta.get("snapshot_id")))
            pinned_snaps.add(str(meta.get("baseline_snapshot_id")))
        for pid in self.processes:
            cp = self.store.load_checkpoint(pid)
            if cp is not None:
                pinned_snaps.add(cp.workspace_snapshot_id)
        pinned_snaps |= self.active_artifacts
        for pid, proc in self.processes.items():
            snap = self.approved_snapshot.get(pid)
            if snap is not None and pid not in self.materialized and _awaits_materialization(proc):
                pinned_snaps.add(snap)
        manifests_dir = self.workspaces.root / "snapshots"
        blobs_dir = self.workspaces.root / "blobs"
        if not manifests_dir.is_dir():
            return
        with self.workspaces.snapshot_lock(exclusive=True):
            surviving: list[Path] = []
            for manifest in sorted(manifests_dir.iterdir()):
                st = manifest.stat()
                if manifest.name in pinned_snaps or st.st_mtime > cutoff:
                    surviving.append(manifest)
                    continue
                self.removed.append(RetentionItem("snapshot", manifest.name, "unreferenced_expired", bytes=st.st_size))
                if not self.dry_run:
                    manifest.unlink()
            live_blobs: set[str] = set()
            for manifest in surviving:
                try:
                    entries = json.loads(manifest.read_bytes())
                    for _, digest in entries:
                        live_blobs.add(str(digest))
                except (OSError, TypeError, ValueError):
                    self.kept.append(RetentionItem("blob", "*", "unreadable_manifest"))
                    return
            if not blobs_dir.is_dir():
                return
            for blob in sorted(blobs_dir.iterdir()):
                st = blob.stat()
                if blob.name in live_blobs or st.st_mtime > cutoff:
                    continue
                self.removed.append(RetentionItem("blob", blob.name, "unreferenced_expired", bytes=st.st_size))
                if not self.dry_run:
                    blob.unlink()

    def prune_revisions(self, root: Path) -> None:
        assert self.policy.canonical_revisions is not None
        try:
            canon = CanonicalDirectory.open(root)
        except (OSError, WorkspaceError):
            self.kept.append(RetentionItem("revision", str(root), "canonical_missing"))
            return
        canon_key = str(canon.root)
        pinned_revs = {
            str(meta.get("baseline_revision"))
            for meta in self.pending.values()
            if meta.get("canonical_root") == canon_key
        }
        with _file_lock(canon.root / "lock", exclusive=True):
            active = canon.revision
            superseded: list[tuple[float, Path, str | None]] = []
            for ver_dir in canon.versions.iterdir():
                if not ver_dir.is_dir() or ver_dir.is_symlink() or ver_dir.name == active:
                    continue
                ts = ver_dir.stat().st_mtime
                owner: str | None = None
                receipt = ver_dir / "commit.json"
                if receipt.is_file():
                    try:
                        ev = Event.from_json(receipt.read_text())
                        ts, owner = _to_epoch(ev.timestamp), ev.process_id
                    except (OSError, ValueError):
                        pass
                superseded.append((ts, ver_dir, owner))
            superseded.sort(key=lambda row: row[0], reverse=True)
            for _, ver_dir, owner in superseded[self.policy.canonical_revisions :]:
                if ver_dir.name in pinned_revs:
                    self.kept.append(RetentionItem("revision", ver_dir.name, "staged_baseline", owner))
                    continue
                self.removed.append(
                    RetentionItem("revision", ver_dir.name, "superseded", owner, _disk_bytes(ver_dir))
                )
                if not self.dry_run:
                    shutil.rmtree(ver_dir)


def sweep(
    store: ProcessStore,
    workspaces: LocalWorkspaces,
    policy: RetentionPolicy,
    *,
    canonical: Iterable[Path] = (),
    dry_run: bool = True,
    now: float | None = None,
    journal: list[Event] | None = None,
) -> RetentionReport:
    clock = time.time() if now is None else now
    runner = _RetentionSweep(store, workspaces, policy, clock, dry_run)
    if policy.workspace_days is not None:
        runner.prune_workspaces()
        runner.prune_quarantine()
        runner.prune_snapshots()
    if policy.canonical_revisions is not None:
        for root in canonical:
            runner.prune_revisions(Path(root))
    swept_at = datetime.fromtimestamp(clock, timezone.utc).isoformat()
    report = RetentionReport(dry_run, swept_at, tuple(runner.removed), tuple(runner.kept))
    if not dry_run:
        sink = EventJournal(store) if journal is None else journal
        for item in report.removed:
            if item.process_id is not None and item.process_id in runner.processes:
                sink.append(
                    Event(
                        item.process_id,
                        "retention.removed",
                        {"kind": item.kind, "identity": item.identity, "reason": item.reason, "bytes": item.bytes},
                    )
                )
        audit_dir = workspaces.root / "retention"
        audit_dir.mkdir(exist_ok=True, mode=0o700)
        (audit_dir / f"{int(clock * 1000)}.json").write_text(report.to_json())
    return report
