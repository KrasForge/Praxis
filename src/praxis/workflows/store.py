"""Installed workflows: one owner, one name, one version, one digest, and never another content under the same three."""

from collections.abc import Callable
from typing import Any

from praxis._shared import sha256_hex, utc_now
from praxis.kernel.grants import AuthorityGrant
from praxis.storage.sqlite import SQLiteStore
from praxis.workflows.document import Workflow, parse_workflow

MAX_PER_OWNER = 500


class WorkflowStoreError(ValueError):
    def __init__(self, status: int, code: str):
        self.status, self.code = status, code
        super().__init__(code)


class WorkflowService:
    def __init__(self, store: SQLiteStore, ceiling: Callable[[], AuthorityGrant]):
        self.store, self.ceiling = store, ceiling
        # Whatever depends on an installed workflow says so here, and keeps it from being removed.
        self.in_use: Callable[[str, str, str], bool] = lambda owner, name, version: False
        with store._transaction() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS workflows (owner TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, "
                "digest TEXT NOT NULL, source TEXT NOT NULL, installed_at TEXT NOT NULL, PRIMARY KEY (owner, name, version))"
            )

    def install(self, owner: str, source: str, digest: str | None = None) -> dict[str, Any]:
        raw = source.encode()
        if digest is not None and digest != sha256_hex(raw):
            raise WorkflowStoreError(409, "workflow_digest_mismatch")
        workflow = parse_workflow(raw)
        workflow.check(self.ceiling())
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT digest FROM workflows WHERE owner=? AND name=? AND version=?", (owner, workflow.name, workflow.version)
            ).fetchone()
            if row is not None and row[0] != workflow.digest:
                raise WorkflowStoreError(409, "workflow_version_conflict")
            if row is None:
                if conn.execute("SELECT COUNT(*) FROM workflows WHERE owner=?", (owner,)).fetchone()[0] >= MAX_PER_OWNER:
                    raise WorkflowStoreError(409, "too_many_workflows")
                conn.execute(
                    "INSERT INTO workflows VALUES (?,?,?,?,?,?)",
                    (owner, workflow.name, workflow.version, workflow.digest, source, utc_now()),
                )
        return {**workflow.describe(), "duplicate": row is not None}

    def _row(self, owner: str, name: str, version: str) -> tuple[str, str, str]:
        with self.store._transaction() as conn:
            row = conn.execute(
                "SELECT digest, source, installed_at FROM workflows WHERE owner=? AND name=? AND version=?", (owner, name, version)
            ).fetchone()
        if row is None:
            raise WorkflowStoreError(404, "workflow_not_found")
        return str(row[0]), str(row[1]), str(row[2])

    def load(self, owner: str, name: str, version: str, digest: str) -> Workflow:
        """The workflow, if it is exactly the one the caller means."""
        found, source, _ = self._row(owner, name, version)
        if found != digest or sha256_hex(source.encode()) != digest:
            raise WorkflowStoreError(409, "workflow_digest_mismatch")
        return parse_workflow(source.encode())

    def inspect(self, owner: str, name: str, version: str) -> dict[str, Any]:
        _, source, installed_at = self._row(owner, name, version)
        return {**parse_workflow(source.encode()).describe(), "installed_at": installed_at, "source": source}

    def list(self, owner: str) -> list[dict[str, Any]]:
        with self.store._transaction() as conn:
            rows = conn.execute(
                "SELECT source, installed_at FROM workflows WHERE owner=? ORDER BY name, installed_at, version", (owner,)
            ).fetchall()
        return [{**parse_workflow(source.encode()).describe(), "installed_at": at} for source, at in rows]

    def remove(self, owner: str, name: str, version: str) -> None:
        self._row(owner, name, version)
        if self.in_use(owner, name, version):
            raise WorkflowStoreError(409, "workflow_in_use")
        with self.store._transaction() as conn:
            conn.execute("DELETE FROM workflows WHERE owner=? AND name=? AND version=?", (owner, name, version))
