"""Build and qualify the wheel in a fresh environment using locked dependencies."""

import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

_CHECK = "import pathlib,sys,praxis; p=pathlib.Path(praxis.__file__); assert p.is_relative_to(sys.prefix) and p.with_name('py.typed').is_file(); print('installed wheel:', praxis.__version__)"


def main() -> None:
    repo = Path(__file__).resolve().parents[1]
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")}

    def run(*args: str, quiet: bool = False) -> None:
        subprocess.run(args, cwd=repo, env=env, check=True, stdout=subprocess.DEVNULL if quiet else None)

    with TemporaryDirectory(prefix="praxis-qualification-") as tmp:
        root = Path(tmp)
        run("uv", "build", "--out-dir", str(root / "dist"))
        wheel, reqs = str(next((root / "dist").glob("*.whl"))), str(root / "requirements.txt")
        run("uv", "export", "--locked", "--no-emit-project", "--output-file", reqs, quiet=True)
        run("uv", "venv", "--python", sys.executable, str(root / "venv"))
        bdir, ext = root / "venv" / ("Scripts" if os.name == "nt" else "bin"), ".exe" if os.name == "nt" else ""
        py, cli = str(bdir / f"python{ext}"), str(bdir / f"praxis{ext}")
        run("uv", "pip", "install", "--python", py, "-r", reqs, wheel)
        for cmd in ((py, "-c", _CHECK), (py, "-m", "pytest", "-q"), (py, "-m", "ruff", "check", "."), (py, "-m", "mypy"), (py, "examples/demo.py"), (cli, "--version")):
            run(*cmd)
    print("Clean wheel qualification passed.")


if __name__ == "__main__":
    main()
