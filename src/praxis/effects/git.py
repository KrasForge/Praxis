import asyncio
from collections.abc import Mapping
import os
from pathlib import Path

from praxis.kernel.effect_service import EffectReceipt
from praxis.kernel.effects import Effect, EffectKind

TRAILER = "Praxis-Effect"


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
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "commit.gpgSign=false",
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
        if await self._current_head(repo_dir) != effect.payload["expected_head"]:
            return EffectReceipt(False, "head_moved")
        await self._exec(repo_dir, "add", "--all")
        diff_rc, _ = await self._exec(repo_dir, "diff", "--cached", "--quiet", require_ok=False)
        if diff_rc == 0:
            return EffectReceipt(False, "nothing_to_commit")
        commit_msg = f"{effect.payload['message'].rstrip()}\n\n{TRAILER}: {effect.idempotency_key}\n"
        await self._exec(repo_dir, "commit", "--quiet", "--no-verify", "--file", "-", input_text=commit_msg)
        return EffectReceipt(True, "committed", await self._current_head(repo_dir))

    async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
        marker = f"--grep={TRAILER}: {idempotency_key}"
        for repo_dir in self.repositories.values():
            rc, out = await self._exec(
                repo_dir,
                "log",
                "--format=%H",
                "--fixed-strings",
                marker,
                "-n",
                "1",
                require_ok=False,
            )
            commit_sha = out.strip()
            if rc == 0 and commit_sha:
                return EffectReceipt(True, "committed", commit_sha)
        return EffectReceipt(False, "not_committed")
