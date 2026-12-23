import asyncio
from collections.abc import Mapping
import os
from pathlib import Path
import tempfile

from praxis.kernel.effect_service import EffectReceipt
from praxis.kernel.effects import Effect, EffectKind

TRAILER = "Praxis-Effect"
COMPENSATION_TRAILER = "Praxis-Compensates"
# Repository configuration must never run helpers or background work on the controller.
_SAFE_CONFIG = (
    f"core.hooksPath={os.devnull}",
    "commit.gpgSign=false",
    "core.fsmonitor=false",
    "core.untrackedCache=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "diff.external=",
    "core.pager=cat",
)


class GitError(RuntimeError):
    pass


class GitCommitAdapter:
    kind = EffectKind.GIT_COMMIT

    def __init__(
        self,
        repositories: Mapping[str, str],
        *,
        author_name: str = "Praxis",
        author_email: str = "praxis@localhost",
        timeout: float = 30.0,
        git: str = "git",
    ):
        if not repositories:
            raise ValueError("at least one repository required")
        self.repositories = {alias: Path(loc).resolve() for alias, loc in repositories.items()}
        self.author_name = author_name
        self.author_email = author_email
        self.author = (author_name, author_email)
        self.timeout = timeout
        self.git = git
        self.locks = {alias: asyncio.Lock() for alias in self.repositories}

    def _git_env(self, repo_dir: Path) -> dict[str, str]:
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(repo_dir),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": self.author_name,
            "GIT_AUTHOR_EMAIL": self.author_email,
            "GIT_COMMITTER_NAME": self.author_name,
            "GIT_COMMITTER_EMAIL": self.author_email,
            "LC_ALL": "C",
        }

    async def _exec(
        self,
        repo_dir: Path,
        *subargs: str,
        input_text: str | None = None,
        require_ok: bool = True,
    ) -> tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(
            self.git,
            "-C",
            str(repo_dir),
            *(arg for entry in _SAFE_CONFIG for arg in ("-c", entry)),
            *subargs,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self._git_env(repo_dir),
        )
        try:
            raw_in = None if input_text is None else input_text.encode()
            out, _ = await asyncio.wait_for(proc.communicate(raw_in), self.timeout)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise GitError("git_timeout") from None
        rc = -1 if proc.returncode is None else proc.returncode
        if require_ok and rc != 0:
            raise GitError(f"git {subargs[0]} failed")
        return rc, out.decode(errors="replace")

    async def _current_head(self, repo_dir: Path) -> str:
        rc, out = await self._exec(repo_dir, "rev-parse", "--verify", "HEAD", require_ok=False)
        return out.strip() if rc == 0 else ""

    async def apply(self, effect: Effect) -> EffectReceipt:
        repo_dir = self.repositories.get(effect.target)
        if repo_dir is None:
            return EffectReceipt(False, "unknown_repository")
        async with self.locks[effect.target]:
            return await self._commit(repo_dir, effect)

    async def compensate(self, effect: Effect, receipt: EffectReceipt) -> EffectReceipt:
        """Put a commit on top that takes the change back. History stays; later commits stay too."""
        repo_dir = self.repositories.get(effect.target)
        if repo_dir is None or receipt.external_id is None:
            return EffectReceipt(False, "unknown_repository" if repo_dir is None else "unknown_commit")
        async with self.locks[effect.target]:
            # Anything uncommitted belongs to someone else and must not end up in this commit.
            _, dirty = await self._exec(repo_dir, "status", "--porcelain", "--untracked-files=no")
            if dirty.strip():
                return EffectReceipt(False, "worktree_dirty")
            rc, _ = await self._exec(repo_dir, "merge-base", "--is-ancestor", receipt.external_id, "HEAD", require_ok=False)
            if rc != 0:
                return EffectReceipt(False, "commit_not_on_branch")
            with tempfile.TemporaryDirectory(prefix="praxis-revert-") as scratch:
                patch = str(Path(scratch) / "patch")
                await self._exec(
                    repo_dir, "show", "--format=", "--binary", "--full-index", "--no-renames", "--no-ext-diff", "--no-textconv",
                    "--src-prefix=a/", "--dst-prefix=b/", f"--output={patch}", receipt.external_id,
                )
                # Unlike a merge, this changes everything or nothing.
                rc, _ = await self._exec(repo_dir, "apply", "-R", "--index", "--whitespace=nowarn", patch, require_ok=False)
            if rc != 0:
                return EffectReceipt(False, "compensation_conflict")
            subject = str(effect.payload["message"]).strip().splitlines()[0]
            message = (
                f'Revert "{subject}"\n\nThis reverts commit {receipt.external_id}.\n\n'
                f"{COMPENSATION_TRAILER}: {effect.idempotency_key}\n"
            )
            await self._exec(repo_dir, "commit", "--quiet", "--no-verify", "--cleanup=verbatim", "--file", "-", input_text=message)
            return EffectReceipt(True, "reverted", await self._current_head(repo_dir))

    async def lookup_compensation(self, idempotency_key: str) -> EffectReceipt | None:
        sha = await self._find(COMPENSATION_TRAILER, idempotency_key)
        return EffectReceipt(False, "not_reverted") if sha is None else EffectReceipt(True, "reverted", sha)

    async def _commit(self, repo_dir: Path, effect: Effect) -> EffectReceipt:
        if await self._current_head(repo_dir) != effect.payload["expected_head"]:
            return EffectReceipt(False, "head_moved")
        message = effect.payload.get("message")
        if not isinstance(message, str) or not message.strip() or "\x00" in message or any(
            trailer.lower() + ":" in message.lower() for trailer in (TRAILER, COMPENSATION_TRAILER)
        ):
            return EffectReceipt(False, "invalid_commit_message")
        await self._exec(repo_dir, "add", "--all")
        diff_rc, _ = await self._exec(repo_dir, "diff", "--cached", "--quiet", "--no-ext-diff", "--no-textconv", require_ok=False)
        if diff_rc == 0:
            return EffectReceipt(False, "nothing_to_commit")
        commit_msg = f"{message.rstrip()}\n\n{TRAILER}: {effect.idempotency_key}\n"
        await self._exec(repo_dir, "commit", "--quiet", "--no-verify", "--cleanup=verbatim", "--file", "-", input_text=commit_msg)
        return EffectReceipt(True, "committed", await self._current_head(repo_dir))

    async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
        sha = await self._find(TRAILER, idempotency_key)
        return EffectReceipt(False, "not_committed") if sha is None else EffectReceipt(True, "committed", sha)

    async def _find(self, trailer: str, idempotency_key: str) -> str | None:
        if not isinstance(idempotency_key, str) or not idempotency_key or any(c in idempotency_key for c in "\n\r\x00"):
            return None
        marker = f"--grep={trailer}: {idempotency_key}"
        fmt = f"--format=%H%x1f%ce%x1f%(trailers:key={trailer},valueonly,separator=%x1f)%x1e"
        for repo_dir in self.repositories.values():
            rc, out = await self._exec(repo_dir, "log", fmt, "--fixed-strings", marker, require_ok=False)
            if rc != 0:
                continue
            for record in out.split("\x1e"):
                fields = record.strip("\n").split("\x1f")
                if len(fields) < 3 or not fields[0]:
                    continue
                commit_sha, committer, trailers = fields[0], fields[1], [v.strip() for v in fields[2:]]
                # Exact trailer value, written by this adapter's committer identity: a commit body
                # that merely mentions the key, or a longer key with the same prefix, never matches.
                if committer == self.author_email and trailers == [idempotency_key]:
                    return commit_sha
        return None
