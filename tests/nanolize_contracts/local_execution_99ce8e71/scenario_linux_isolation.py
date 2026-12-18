"""Behavioral scenarios for LinuxIsolation."""

from pathlib import Path
import sys

import praxis.executors.isolation
from praxis.executors.isolation import LinuxIsolation


def normalize_command(cmd: list[str], base: Path) -> list[str]:
    bwrap = praxis.executors.isolation.shutil.which("bwrap") or ""
    base_str = str(base)
    normalized = []
    for item in cmd:
        if bwrap and item == bwrap:
            normalized.append("<bwrap>")
        else:
            normalized.append(item.replace(base_str, "<tmp>"))
    return normalized


def rel_pair(pair: tuple[Path | None, Path], base: Path) -> tuple[str | None, str]:
    resolved, where = pair
    rel_resolved = resolved.relative_to(base).as_posix() if resolved is not None else None
    rel_where = where.relative_to(base).as_posix()
    return (rel_resolved, rel_where)


def scenario_empty_runtime_roots_command(tmp_path):
    base = tmp_path.resolve()
    ws = base / "ws"
    ws.mkdir()
    cmd = LinuxIsolation(runtime_roots=()).command(["/bin/echo", "--ro-bind", "two words", ""], ws)
    return normalize_command(cmd, base)


def scenario_deduplicated_roots_aliases_and_missing(tmp_path):
    base = tmp_path.resolve()
    ws = base / "ws"
    ws.mkdir()
    rt = base / "rt"
    rt.mkdir()
    alias1 = base / "alias1"
    alias1.symlink_to(rt)
    alias2 = base / "alias2"
    alias2.symlink_to(rt)
    missing = base / "missing"
    dangling = base / "dangling"
    dangling.symlink_to(base / "no_target")
    cmd = LinuxIsolation(runtime_roots=(missing, dangling, alias1, rt, alias2, rt)).command(["/bin/true"], ws)
    return normalize_command(cmd, base)


def scenario_command_preserves_caller_argv_and_resolves_python(tmp_path):
    base = tmp_path.resolve()
    ws = base / "ws"
    ws.mkdir()
    argv = [sys.executable, "-c", "print(1)"]
    cmd = LinuxIsolation(runtime_roots=()).command(argv, ws)
    sep = cmd.index("--")
    return {
        "caller_unchanged": argv == [sys.executable, "-c", "print(1)"],
        "python_resolved": cmd[sep + 1] == str(Path(sys.executable).resolve()),
        "tail_args": cmd[sep + 2 :],
    }


def scenario_workspace_regular_file_rejected(tmp_path):
    base = tmp_path.resolve()
    regular = base / "file_ws"
    regular.write_bytes(b"data")
    return LinuxIsolation(runtime_roots=()).command(["/bin/true"], regular)


def scenario_workspace_symlink_parent_rejected(tmp_path):
    base = tmp_path.resolve()
    real_parent = base / "real_parent"
    ws = real_parent / "ws"
    ws.mkdir(parents=True)
    link_parent = base / "link_parent"
    link_parent.symlink_to(real_parent)
    return LinuxIsolation(runtime_roots=()).command(["/bin/true"], link_parent / "ws")


def scenario_workspace_relative_dot_rejected():
    return LinuxIsolation(runtime_roots=()).command(["/bin/true"], Path("."))


def scenario_runtime_root_child_of_workspace_rejected(tmp_path):
    base = tmp_path.resolve()
    ws = base / "ws"
    child = ws / "child"
    child.mkdir(parents=True)
    return LinuxIsolation(runtime_roots=(child,)).command(["/bin/true"], ws)


def scenario_runtime_root_symlink_to_workspace_parent_rejected(tmp_path):
    base = tmp_path.resolve()
    outer = base / "outer"
    ws = outer / "ws"
    ws.mkdir(parents=True)
    link = base / "link_outer"
    link.symlink_to(outer)
    return LinuxIsolation(runtime_roots=(link,)).command(["/bin/true"], ws)


def scenario_executable_path_through_root_alias_and_dir_symlink(tmp_path):
    base = tmp_path.resolve()
    rt = base / "rt"
    (rt / "bin").mkdir(parents=True)
    tool = rt / "bin" / "tool"
    tool.write_bytes(b"#!/bin/sh\n")
    (rt / "sbin").symlink_to("bin")
    alias = base / "rt_alias"
    alias.symlink_to(rt)
    iso = LinuxIsolation(runtime_roots=(alias,))
    return {
        "via_alias": rel_pair(iso.executable_path(str(alias / "bin" / "tool")), base),
        "via_alias_dir_link": rel_pair(iso.executable_path(str(alias / "sbin" / "tool")), base),
    }


def scenario_executable_path_multihop_and_cross_root(tmp_path):
    base = tmp_path.resolve()
    rt1 = base / "rt1"
    rt2 = base / "rt2"
    (rt1 / "a").mkdir(parents=True)
    (rt1 / "b").mkdir()
    rt2.mkdir()
    tool1 = rt1 / "b" / "tool1"
    tool1.write_bytes(b"#!/bin/sh\n")
    tool2 = rt2 / "tool2"
    tool2.write_bytes(b"#!/bin/sh\n")
    (rt1 / "a" / "hop1").symlink_to("../b/hop2")
    (rt1 / "b" / "hop2").symlink_to(tool1)
    (rt1 / "a" / "cross").symlink_to(tool2)
    iso = LinuxIsolation(runtime_roots=(rt1, rt2))
    return {
        "multihop": rel_pair(iso.executable_path(str(rt1 / "a" / "hop1")), base),
        "cross_root": rel_pair(iso.executable_path(str(rt1 / "a" / "cross")), base),
    }


def scenario_executable_path_escapes_and_nonfiles(tmp_path):
    base = tmp_path.resolve()
    rt = base / "rt"
    outside = base / "outside"
    (rt / "bin").mkdir(parents=True)
    (outside / "sub").mkdir(parents=True)
    real_tool = rt / "bin" / "real"
    real_tool.write_bytes(b"#!/bin/sh\n")
    outside_tool = outside / "sub" / "tool"
    outside_tool.write_bytes(b"#!/bin/sh\n")
    (rt / "bin" / "rel_escape").symlink_to("../../outside/sub/tool")
    (rt / "dir_escape").symlink_to(outside)
    (outside / "alt").symlink_to(real_tool)
    (rt / "bin" / "via_alt").symlink_to(outside / "alt")
    (rt / "bin" / "broken").symlink_to(rt / "bin" / "missing")
    (rt / "bin" / "cyc_a").symlink_to("cyc_b")
    (rt / "bin" / "cyc_b").symlink_to("cyc_a")

    iso = LinuxIsolation(runtime_roots=(rt,))
    return {
        "rel_escape": rel_pair(iso.executable_path(str(rt / "bin" / "rel_escape")), base),
        "dir_escape": rel_pair(iso.executable_path(str(rt / "dir_escape" / "sub" / "tool")), base),
        "via_alt": rel_pair(iso.executable_path(str(rt / "bin" / "via_alt")), base),
        "broken": rel_pair(iso.executable_path(str(rt / "bin" / "broken")), base),
        "directory": rel_pair(iso.executable_path(str(rt / "bin")), base),
        "cycle_is_none": iso.executable_path(str(rt / "bin" / "cyc_a"))[0] is None,
        "empty_roots_is_none": LinuxIsolation(runtime_roots=()).executable_path(str(real_tool))[0] is None,
        "missing_bare_is_none": iso.executable_path("praxis_missing_binary_999")[0] is None,
    }
