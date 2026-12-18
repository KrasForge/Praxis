"""Migrated public-interface tests for canonical revision retention."""

from pathlib import Path

from praxis.storage.sqlite import SQLiteStore
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.retention import RetentionPolicy, sweep
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction


def test_retention_revisions_dry_run_and_corrupt_receipt(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "runtime.db")
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    try:
        canonical = CanonicalDirectory(tmp_path / "canonical")
        other = LocalWorkspaces(tmp_path / "other")

        def publish(text: str) -> str:
            handle = other.create("pub")
            tx = WorkspaceTransaction(other, handle, canonical)
            (other.path_for(handle, "pub") / "f").write_text(text, encoding="utf-8", newline="\n")
            snap = other.snapshot(handle)
            ev = tx.commit(VerificationReport(snap.snapshot_id, True, (), (), (), (), True))
            return str(ev.payload["revision"])

        rev1 = publish("one")
        rev2 = publish("two")
        assert canonical.revision == rev2

        # Corrupt rev1's commit.json so sweep falls back to mtime and owner=None.
        (canonical.versions / rev1 / "commit.json").write_text("{invalid-json", encoding="utf-8", newline="\n")

        # Dry run reports superseded revisions without deleting them.
        preview = sweep(
            store,
            workspaces,
            RetentionPolicy(canonical_revisions=0),
            canonical=[canonical.root],
            dry_run=True,
        )
        assert rev1 in {item.identity for item in preview.removed}
        assert (canonical.versions / rev1).is_dir()

        # Applied sweep removes the superseded revision with corrupt receipt.
        applied = sweep(
            store,
            workspaces,
            RetentionPolicy(canonical_revisions=0),
            canonical=[canonical.root],
            dry_run=False,
        )
        assert rev1 in {item.identity for item in applied.removed}
        assert not (canonical.versions / rev1).exists()
        assert (canonical.versions / rev2).is_dir()
    finally:
        store.close()
