import asyncio
import contextlib
import os
import re
import signal
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.executors.limits import SandboxLimits
from praxis.executors.outcomes import OutcomeStatus
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.validators.command import SnapshotCopy, run_in_copy, snapshot_copy
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

LAPLACE_REPLAY = "laplace-replay"
_RECEIPT = "laplace.check-receipt-v1"
_PARAMETERS = frozenset({"target", "args", "files", "seeds", "beside", "stop_after", "run_seconds", "build", "build_seconds"})
_WORD = re.compile(r"[^\s\",\x00-\x1f\x7f]{1,256}")
_PROGRAM = re.compile(r"[a-z0-9_]{1,64}")
_INSIDE = re.compile(r"/[^:\x00]{1,200}")
_MAX_SEEDS = 64
_MAX_OUTPUT = 1 << 20
_STOP_SECONDS = 5.0


@dataclass(frozen=True)
class _Wanted:
    target: str
    args: tuple[str, ...]
    files: tuple[tuple[str, str], ...]
    seeds: tuple[int, int]
    beside: tuple[str, ...]
    stop_after: int
    run_seconds: float
    build: tuple[str, ...]
    build_seconds: float


def _relative(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("invalid path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("path outside the workspace")
    return str(path)


def _words(value: Any, pattern: re.Pattern[str], most: int) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > most or any(not isinstance(x, str) or not pattern.fullmatch(x) for x in value):
        raise ValueError("invalid words")
    return tuple(value)


def _seconds(value: Any, most: float) -> float:
    if type(value) not in (int, float) or not 0 < value <= most:
        raise ValueError("invalid seconds")
    return float(value)


def _parameters(params: Mapping[str, Any]) -> _Wanted:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown parameter")
    seeds, files, after = params.get("seeds", [1, 4]), params.get("files", {}), params.get("stop_after", 0)
    if (
        not isinstance(seeds, list) or len(seeds) != 2 or any(type(s) is not int for s in seeds)
        or not 0 <= seeds[0] <= seeds[1] < 2**32 or seeds[1] - seeds[0] >= _MAX_SEEDS
        or not isinstance(files, Mapping) or len(files) > 64
        or any(not isinstance(to, str) or not _INSIDE.fullmatch(to) or ".." in to.split("/") for to in files.values())
        or type(after) is not int or not 0 <= after <= 100_000
    ):
        raise ValueError("invalid laplace parameters")
    build = params.get("build", [])
    if not isinstance(build, list) or any(not isinstance(x, str) or "\x00" in x for x in build):
        raise ValueError("invalid build command")
    return _Wanted(
        _relative(params.get("target")), _words(params.get("args", []), _WORD, 64),
        tuple((_relative(here), to) for here, to in files.items()), (seeds[0], seeds[1]),
        _words(params.get("beside", []), _PROGRAM, 8), after, _seconds(params.get("run_seconds", 60), 600),
        tuple(build), _seconds(params.get("build_seconds", 120), 1800),
    )


def _regular_file(root: Path, relative: str) -> Path | None:
    """The file, unless it or a directory above it is a link: a build could point one out of the copy."""
    path = root / relative
    try:
        return path if path.is_file() and path.resolve(strict=True) == root.resolve(strict=True) / relative else None
    except OSError:
        return None


class LaplaceReplayValidator:
    """Asks Laplace whether a program of the snapshot still fails.

    ``laplace-check`` runs the program in a machine without a network, once per schedule seed, and replays each
    recording. Only a receipt for exactly this program and these seeds, with every run good and no epoch diverged,
    passes. The program itself never runs on this computer; its build command runs in the sandbox.
    """

    protocol_version = 1

    def __init__(self, command: Sequence[str], *, timeout: float = 900.0, allow_build: bool = False, limits: SandboxLimits = SandboxLimits()):
        self.command, self.timeout, self.allow_build, self.limits = tuple(command), timeout, allow_build, limits
        self._one = asyncio.Lock()  # each machine has its memory and a processor

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            wanted = _parameters(check.parameters)
        except ValueError:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_laplace_parameters")
        if wanted.build and not self.allow_build:
            return CheckResult(check.check_id, CheckStatus.UNAVAILABLE, "laplace_build_not_allowed")
        with snapshot_copy(source) as copy:
            if wanted.build:
                built = await run_in_copy(copy, list(wanted.build), wanted.build_seconds, limits=self.limits)
                if isinstance(built, str):
                    return CheckResult(check.check_id, CheckStatus.ERROR, built)
                if built.status is not OutcomeStatus.COMPLETED:
                    failed = built.status is OutcomeStatus.FAILED
                    return CheckResult(
                        check.check_id, CheckStatus.FAIL if failed else CheckStatus.ERROR,
                        "laplace_build_failed" if failed else built.reason, built.stdout, built.stderr, built.exit_code,
                    )
            return await self._try(copy, wanted, check.check_id)

    async def _try(self, copy: SnapshotCopy, wanted: _Wanted, check_id: str) -> CheckResult:
        target = _regular_file(copy.path, wanted.target)
        files = [(_regular_file(copy.path, here), to) for here, to in wanted.files]
        if target is None or any(here is None for here, _ in files):
            return CheckResult(check_id, CheckStatus.FAIL, "laplace_target_missing")
        digest = sha256_hex(target.read_bytes())
        first, last = wanted.seeds
        with TemporaryDirectory(prefix="praxis-laplace-") as work:
            argv = [*self.command, "--dir", work, "--seeds", f"{first}-{last}", "--timeout", f"{wanted.run_seconds:g}",
                    "--stop-after", str(wanted.stop_after), "--beside", ",".join(wanted.beside)]
            for here, to in files:
                argv += ["--file", f"{here}:{to}"]
            async with self._one:
                ran = await self._run([*argv, "--", str(target), *wanted.args], work)
        if isinstance(ran, str):
            return CheckResult(check_id, CheckStatus.UNAVAILABLE, ran)
        code, out, err = ran
        if code not in (0, 1):
            return CheckResult(check_id, CheckStatus.ERROR, "laplace_could_not_try", stderr=err[-2000:], exit_code=code)
        try:
            receipt, good, diverged = _judge(out, digest, wanted)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            return CheckResult(check_id, CheckStatus.UNAVAILABLE, "laplace_answer_invalid", exit_code=code)
        if diverged:
            return CheckResult(check_id, CheckStatus.FAIL, "laplace_replay_diverged", stdout=receipt, exit_code=code)
        if not good or code != 0:
            return CheckResult(check_id, CheckStatus.FAIL, "laplace_program_failed", stdout=receipt, exit_code=code)
        return CheckResult(check_id, CheckStatus.PASS, "laplace_replay_clean", stdout=receipt, exit_code=code)

    async def _run(self, argv: list[str], work: str) -> tuple[int, str, str] | str:
        # Nothing of this process' environment but where programs are: it holds the host's credentials.
        env = {"PATH": os.environ.get("PATH", os.defpath), "LANG": "C.UTF-8", "TMPDIR": work}
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env=env, cwd=work, start_new_session=True, limit=_MAX_OUTPUT,
            )
        except (OSError, ValueError):
            return "laplace_unavailable"
        assert proc.stdout is not None and proc.stderr is not None
        try:
            async with asyncio.timeout(self.timeout):
                out, err = await asyncio.gather(_read(proc.stdout), _read(proc.stderr))
                code = await proc.wait()
        except TimeoutError:
            return "laplace_deadline_exceeded"
        except ValueError:
            return "laplace_answer_invalid"
        finally:
            await _stop(proc)
        return code, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def _read(stream: asyncio.StreamReader) -> bytes:
    data = bytearray()
    while chunk := await stream.read(65536):
        data += chunk
        if len(data) > _MAX_OUTPUT:
            raise ValueError("too much output")
    return bytes(data)


async def _stop(proc: asyncio.subprocess.Process) -> None:
    """SIGTERM lets laplace-check end its machine and remove its files; what stays gets SIGKILL."""
    if proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGTERM)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), _STOP_SECONDS)
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    await proc.wait()


def _judge(text: str, digest: str, wanted: _Wanted) -> tuple[str, bool, bool]:
    """(the receipt as evidence, whether every run is good, whether a replay diverged); ValueError for a wrong receipt."""
    receipt = load_value(text)
    runs = receipt["runs"]
    first, last = wanted.seeds
    if (
        receipt["schema"] != _RECEIPT or receipt["program"]["sha256"] != digest or receipt["seeds"] != [first, last]
        or receipt["args"] != list(wanted.args) or receipt["stop_after"] != wanted.stop_after
        or receipt["beside"] != ",".join(wanted.beside) or receipt["verdict"] not in ("pass", "fail")
        or not isinstance(runs, list) or not runs
    ):
        raise ValueError("a receipt for something else")
    for run in runs:
        if type(run["ok"]) is not bool or any(type(run[k]) is not int or run[k] < 0 for k in ("seed", "epochs_checked", "epochs_diverged")):
            raise ValueError("incomplete run")
    seeds = [run["seed"] for run in runs]
    if seeds != list(range(first, last + 1))[:len(seeds)]:
        raise ValueError("other seeds")
    complete = len(seeds) == last - first + 1
    good = receipt["verdict"] == "pass" and complete and all(r["ok"] and r["epochs_checked"] >= 1 for r in runs)
    diverged = any(r["epochs_diverged"] for r in runs) or receipt["epochs_diverged"] != 0
    return canonical_bytes(receipt).decode(), good, diverged
