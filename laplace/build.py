"""Puts CPython, the Praxis sources and the nodes into a Laplace scenario. Needs only this computer's /usr/bin/python3."""

import json
from pathlib import Path
import py_compile
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
PYTHON = "/usr/bin/python3"
FIND = """
import sys, runpy
sys.path[:0] = [{here!r}, {src!r}, {tests!r}]
import host, asyncio, concurrent.futures.thread, http.client, sqlite3, encodings.idna, encodings.latin_1, encodings.ascii, urllib.request
import praxis.remote.lease_worker, praxis.client.http, praxis.host.remote, praxis.workspaces.quarantine
for m in list(sys.modules.values()):
    f = getattr(m, '__file__', None)
    if f and f.startswith('/usr/'): print('@@' + f)
"""


# Known bugs, to see that the rules of the scenario would notice them.
BUGS = {
    # Both checks of a generation: either one alone still refuses a late result.
    "fence": ("praxis/storage/generations.py", {
        "        found = self.current(process_id)\n": "        found = self.current(process_id)\n        return found\n",
        " AND generation=? AND state='active'\",\n                (process_id, generation),": " AND state='active'\", (process_id,),"}),
    "names": ("praxis/_shared.py", {
        "    fd = os.open(directory, os.O_RDONLY)": "    return\n    fd = os.open(directory, os.O_RDONLY)"}),
    "sync": ("praxis/storage/sqlite.py", {"synchronous=FULL": "synchronous=OFF"}),
}


def build(out: Path, bug: str | None = None) -> Path:
    shutil.rmtree(out / "image", ignore_errors=True)
    root = HERE.parent
    code = FIND.format(here=str(HERE), src=str(root / "src"), tests=str(root / "tests"))
    found = subprocess.run([PYTHON, "-I", "-S", "-B", "-c", code], stdout=subprocess.PIPE, text=True, check=True).stdout
    files = {f: Path(f) for f in sorted({x[2:] for x in found.splitlines() if x.startswith("@@")})}
    files |= {"/praxis/" + str(p.relative_to(root / "src")): p for p in (root / "src").rglob("*.py")}
    files |= {"/praxis/" + p.name: p for p in (*HERE.glob("*.py"), root / "tests" / "asgi_server.py") if p.name != "build.py"}
    if bug is not None:
        inside, changes = BUGS[bug]
        source = files[f"/praxis/{inside}"].read_text()
        for old, new in changes.items():
            if source.count(old) != 1:
                raise SystemExit(f"the planted bug {bug} no longer fits {inside}")
            source = source.replace(old, new)
        files[f"/praxis/{inside}"] = out / f"{bug}.py"
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{bug}.py").write_text(source)
    image = {PYTHON: str(Path(PYTHON).resolve())}
    for inside, path in files.items():
        image[inside] = str(path.resolve())
        if inside.endswith(".py"):  # compiled here, so that the machine does not have to
            tag = Path(inside).with_suffix(f".{subprocess_tag()}.pyc").name
            target = out / "image" / (inside.lstrip("/").replace("/", "_") + "c")
            target.parent.mkdir(parents=True, exist_ok=True)
            subprocess_compile(path, target, inside)
            image[str(Path(inside).parent / "__pycache__" / tag)] = str(target)
    run = [f"{PYTHON} -I -S /praxis/{name}.py" for name in ("host", "worker", "worker", "reader")]
    scenario = {
        "name": "praxis",
        "about": "the Praxis host with its SQLite journal, two lease workers and a reader of the event stream",
        "run": run, "end": ["2m"], "memory": "1100M", "image": image,
        "oracles": ["healthy"], "never": ["^VIOLATION", "^TRACE ", "^up .*integrity=(?!ok)"],
        "states": ["^claimed gen=", "^published task=", "^retried", "^reads after"],
        "faults": {"horizon": "8s", "net": [1, 2, 3, 4], "disk": [1], "power": [1, 2, 3, 4], "pause": [1, 2, 3, 4], "slow": True},
    }
    (out / "praxis.json").write_text(json.dumps(scenario, indent=1))
    return out / "praxis.json"


def subprocess_tag() -> str:
    global _TAG
    if not _TAG:
        _TAG = subprocess.run([PYTHON, "-c", "import sys; print(sys.implementation.cache_tag)"], stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    return _TAG


_TAG = ""


def subprocess_compile(path: Path, target: Path, inside: str) -> None:
    py_compile.compile(str(path), str(target), dfile=inside, doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
