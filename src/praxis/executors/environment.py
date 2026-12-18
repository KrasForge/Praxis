"""Screening for untrusted workload environment variables.

``ProcessSpec.environment`` comes from the submitter. Some variables are consumed by the
host dynamic loader, language runtimes or HTTP stacks before the workload's own code runs,
so they could execute code on the host or redirect credentialed traffic. Those keys are
refused for every executor that launches host processes or provider clients.
"""

from collections.abc import Mapping

_PREFIXES = ("LD_", "GLIBC_", "PYTHON", "DYLD_")
_SUFFIXES = ("_PROXY", "_BASE_URL")
_EXACT = frozenset({"GCONV_PATH", "LOCPATH", "NODE_OPTIONS", "NODE_PATH", "HOSTALIASES", "RESOLV_HOST_CONF", "MALLOC_CHECK_"})


def is_unsafe_key(key: str) -> bool:
    upper = key.upper()
    return upper in _EXACT or upper.startswith(_PREFIXES) or upper.endswith(_SUFFIXES) or upper.startswith("ALL_PROXY")


def unsafe_keys(environment: Mapping[str, str]) -> tuple[str, ...]:
    return tuple(sorted(key for key in environment if is_unsafe_key(key)))


def check_environment(environment: Mapping[str, str]) -> None:
    """Raise ``ValueError("unsafe_environment")`` when a hijacking key is present."""
    if unsafe_keys(environment):
        raise ValueError("unsafe_environment")
