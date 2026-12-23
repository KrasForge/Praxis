from collections.abc import Mapping
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import ssl
import tempfile
from typing import Any
from uuid import UUID, uuid4


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def fresh_uuid() -> str:
    return str(uuid4())


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_text(value: Any, message: str, *, no_nul: bool = False, err: type[Exception] = ValueError) -> str:
    if not isinstance(value, str) or not value.strip() or (no_nul and "\x00" in value):
        raise err(message)
    return value


def ensure_int(
    value: Any,
    message: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
    err: type[Exception] = ValueError,
) -> int:
    if type(value) is not int:
        raise err(message)
    if minimum is not None and value < minimum:
        raise err(message)
    if maximum is not None and value > maximum:
        raise err(message)
    return value


def ensure_v1(value: Any, message: str, err: type[Exception] = ValueError) -> None:
    if type(value) is not int or value != 1:
        raise err(message)


def ensure_finite_num(
    value: Any,
    message: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
    err: type[Exception] = ValueError,
) -> float:
    if type(value) not in (int, float) or not math.isfinite(value):
        raise err(message)
    if minimum is not None and value < minimum:
        raise err(message)
    if maximum is not None and value > maximum:
        raise err(message)
    return float(value)


def parse_aware_iso(value: Any, message: str, err: type[Exception] = ValueError) -> datetime:
    if not isinstance(value, str):
        raise err(message)
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise err(message) from None
    if dt.utcoffset() is None:
        raise err(message)
    return dt


def ensure_uuid(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("invalid UUID")
    UUID(value)
    return value


def check_nonneg_metrics(values: Any, allowed: frozenset[str], message: str) -> None:
    if not isinstance(values, dict) or not values.keys() <= allowed:
        raise ValueError(message)
    for amount in values.values():
        if type(amount) is not int or amount < 0:
            raise ValueError(message)


def is_rel_posix(path: Any) -> bool:
    if not isinstance(path, str) or not path or "\x00" in path or path == ".":
        return False
    parsed = PurePosixPath(path)
    return not parsed.is_absolute() and ".." not in parsed.parts and str(parsed) == path


def dump_json(obj: Any) -> str:
    payload = asdict(obj) if hasattr(obj, "__dataclass_fields__") else obj
    return json.dumps(payload, sort_keys=True, allow_nan=False)


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def make_dirs(directory: Path) -> None:
    """``mkdir -p`` whose new names survive a power loss."""
    missing = [d for d in (directory, *directory.parents) if not d.exists()]
    directory.mkdir(parents=True, exist_ok=True)
    for made in missing:
        fsync_dir(made.parent)


def atomic_write(dest: Path, content: bytes, *, prefix: str = ".tmp-") -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=prefix)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, dest)
        fsync_dir(dest.parent)
    finally:
        Path(tmp_name).unlink(missing_ok=True)


def client_ssl_context(
    ca_file: str | None = None, certfile: str | None = None, keyfile: str | None = None
) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if certfile is not None:
        ctx.load_cert_chain(certfile, keyfile)
    return ctx


def read_secret_token(
    token_env: str | None, token_file: str | None, environ: Mapping[str, str], label: str
) -> str | None:
    if token_env is not None:
        token = environ.get(token_env, "")
    elif token_file is not None:
        token = Path(token_file).read_text().strip()
    else:
        return None
    if not token:
        raise ValueError(f"{label} is empty or missing")
    return token
