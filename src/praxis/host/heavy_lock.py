"""Shared heavy-solver flock semaphore compatible with Oikos ``heavy_solver.flock`` slots.

Slot files follow the exact naming and JSON holder metadata layout used by Oikos:
  <lock_file>          (slot 0, default ``<lock_dir>/heavy_solver.flock``)
  <lock_file>.<N>      (slot N, 1 <= N < slots)
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
import contextlib
import errno
import fcntl
import json
import os
from pathlib import Path
import time
from typing import Any
from urllib.parse import urlsplit

from praxis.kernel.contracts import Check
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput, Validator

DEFAULT_LOCK_FILENAME = "heavy_solver.flock"
DEFAULT_HEAVY_SERVICES = frozenset({
    "METRON", "METRON_MCP", "LOGOS", "AUDIT_CORE", "BASANOS", "LAPLACE", "CHORA", "MORPHE", "MEV_SIM",
})
_SERVICE_ALIASES = {
    "LOGOS_PROOF": "LOGOS",
    "LAPLACE_REPLAY": "LAPLACE",
    "BASANOS": "AUDIT_CORE",
    "BASANOS_AUDIT": "AUDIT_CORE",
    "MEV_SIM_RUNNER": "MEV_SIM",
    "MORPHE_SIGNOFF": "MORPHE",
    "MORPHE_EDA": "MORPHE",
    "SIM_GATE": "CHORA",
    "PROOF_GATE": "LOGOS",
    "REPLAY_GATE": "LAPLACE",
}
PAUSE_REASONS = frozenset({
    "suspended",
    "effect_release",
    "modulo_gate",
    "waiting_approval",
    "harness_paused",
})


class HeavySlotAborted(Exception):
    """Raised when a process stops waiting for a heavy slot (e.g., cancelled while pending)."""


def normalize_service(name: str) -> str:
    return name.strip().replace("-", "_").upper()


def trigger_heavy_override(metadata: Mapping[str, Any]) -> bool | None:
    """Return explicit heavy boolean set by a declarative trigger, or ``None`` if unset."""
    trigger = metadata.get("praxis_trigger")
    if isinstance(trigger, Mapping) and type(trigger.get("heavy")) is bool:
        return bool(trigger["heavy"])
    return None


def slot_files(lock_file: Path, slots: int) -> tuple[Path, ...]:
    """Return the slot-file paths ``<lock_file>``, ``<lock_file>.1``, ..., ``<lock_file>.<slots-1>``."""
    return tuple(
        lock_file if index == 0 else lock_file.with_name(f"{lock_file.name}.{index}")
        for index in range(max(0, slots))
    )


class HeavyLock:
    """Exclusive ``fcntl.flock`` slot semaphore shared with Oikos single-server heavy tasks."""

    def __init__(
        self,
        lock_file: Path,
        *,
        slots: int = 1,
        wait_seconds: float = 300.0,
        services: Iterable[str] = DEFAULT_HEAVY_SERVICES,
        poll_seconds: float = 0.05,
    ):
        if slots < 1:
            raise ValueError("slots must be >= 1")
        if wait_seconds < 0:
            raise ValueError("wait_seconds must be >= 0")
        if poll_seconds <= 0:
            raise ValueError("poll_seconds must be > 0")
        self.lock_file = Path(lock_file)
        self.slots = slots
        self.wait_seconds = float(wait_seconds)
        self.services = frozenset(normalize_service(item) for item in services if item.strip())
        self.poll_seconds = float(poll_seconds)
        self._held: dict[str, tuple[int, int]] = {}
        self._notes: dict[str, str] = {}
        self._reclaimed: set[str] = set()

    def is_held_by(self, process_id: str) -> bool:
        return process_id in self._held

    def held_processes(self) -> frozenset[str]:
        return frozenset(self._held)

    def was_reclaimed(self, process_id: str) -> bool:
        return process_id in self._reclaimed

    def note_for(self, process_id: str, default: str = "") -> str:
        return self._notes.get(process_id, default)

    def matches(self, name: str, *, base_url: str | None = None) -> bool:
        norm = normalize_service(name)
        if norm in self.services or _SERVICE_ALIASES.get(norm, norm) in self.services:
            return True
        if base_url:
            host = urlsplit(base_url).hostname or ""
            first_label = normalize_service(host.split(".", 1)[0]) if host else ""
            if first_label and first_label in self.services:
                return True
        return False

    def acquire_nowait(self, note: str = "") -> tuple[int, int] | None:
        """Acquire one exclusive heavy slot without blocking. Returns ``(slot_index, fd)`` or ``None``."""
        self.lock_file.parent.mkdir(parents=True, exist_ok=True)
        for index, path in enumerate(slot_files(self.lock_file, self.slots)):
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o664)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                os.close(fd)
                if error.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                continue
            try:
                os.ftruncate(fd, 0)
                payload = json.dumps({"pid": os.getpid(), "task": note, "since": int(time.time())}).encode("utf-8")
                os.write(fd, payload)
            except BaseException:
                self.release(fd)
                raise
            return index, fd
        return None

    @staticmethod
    def release(handle: int | None) -> None:
        if handle is None:
            return
        try:
            fcntl.flock(handle, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(handle)
        except OSError:
            pass

    @contextlib.asynccontextmanager
    async def slot(self, note: str = "") -> AsyncIterator[int]:
        """Acquire an exclusive heavy slot without blocking the event loop; release on exit/cancel/error."""
        deadline = time.monotonic() + self.wait_seconds
        got = self.acquire_nowait(note=note)
        while got is None and time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            await asyncio.sleep(min(self.poll_seconds, max(0.0, remaining)))
            got = self.acquire_nowait(note=note)
        if got is None:
            raise TimeoutError(f"all {self.slots} heavy slots at {self.lock_file} are busy")
        index, fd = got
        try:
            yield index
        finally:
            self.release(fd)

    async def acquire_for(
        self,
        process_id: str,
        note: str = "",
        *,
        stop_waiting: Callable[[], bool] | None = None,
    ) -> int:
        """Acquire an exclusive slot bound to ``process_id`` so pauses/gates can reclaim it immediately."""
        existing = self._held.get(process_id)
        if existing is not None:
            return existing[0]
        deadline = time.monotonic() + self.wait_seconds
        got = self.acquire_nowait(note=note)
        while got is None and time.monotonic() < deadline:
            if stop_waiting is not None and stop_waiting():
                raise HeavySlotAborted(process_id)
            remaining = deadline - time.monotonic()
            await asyncio.sleep(min(self.poll_seconds, max(0.0, remaining)))
            if stop_waiting is not None and stop_waiting():
                raise HeavySlotAborted(process_id)
            got = self.acquire_nowait(note=note)
        if got is None:
            raise TimeoutError(f"all {self.slots} heavy slots at {self.lock_file} are busy")
        index, fd = got
        self._held[process_id] = (index, fd)
        self._notes[process_id] = note
        self._reclaimed.discard(process_id)
        return index

    def release_for(self, process_id: str, *, reason: str = "completed") -> bool:
        """Immediately release the heavy slot held by ``process_id`` (if any)."""
        entry = self._held.pop(process_id, None)
        if entry is None:
            if reason not in PAUSE_REASONS:
                self._reclaimed.discard(process_id)
                self._notes.pop(process_id, None)
            return False
        _, fd = entry
        self.release(fd)
        if reason in PAUSE_REASONS:
            self._reclaimed.add(process_id)
        else:
            self._reclaimed.discard(process_id)
            self._notes.pop(process_id, None)
        return True

    @contextlib.asynccontextmanager
    async def process_slot(
        self,
        process_id: str,
        note: str = "",
        *,
        stop_waiting: Callable[[], bool] | None = None,
    ) -> AsyncIterator[int]:
        """Acquire a process-bound heavy slot that releases immediately on pause, gate, cancel, or completion."""
        index = await self.acquire_for(process_id, note=note, stop_waiting=stop_waiting)
        try:
            yield index
        finally:
            self.release_for(process_id, reason="finished")


class HeavyLockedValidator:
    """Wraps a Validator so heavy solver checks hold a ``HeavyLock`` slot for their duration."""

    protocol_version = 1

    def __init__(
        self,
        inner: Validator,
        lock: HeavyLock,
        service: str,
        bypass: Callable[[str], bool] | None = None,
    ):
        self.inner = inner
        self.lock = lock
        self.service = service
        self.bypass = bypass

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        if self.bypass is not None and self.bypass(source.process_id):
            return await self.inner.validate(source, check)
        if self.lock.is_held_by(source.process_id):
            return await self.inner.validate(source, check)
        try:
            async with self.lock.slot(note=f"praxis:{self.service}"):
                return await self.inner.validate(source, check)
        except TimeoutError:
            return CheckResult(check.check_id, CheckStatus.UNAVAILABLE, "heavy_slot_busy")
