"""Behavioral contract tests for LinuxIsolation."""

from pathlib import Path
import sys

import pytest

import praxis.executors.isolation
from praxis.executors.isolation import LinuxIsolation


def test_default_runtime_roots_equality_and_bwrap_binary(tmp_path):
    base = tmp_path.resolve()
    ws = base / "ws"
    ws.mkdir()

    default = LinuxIsolation()
    assert default.runtime_roots == (
        Path("/usr"),
        Path("/bin"),
        Path("/lib"),
        Path("/lib64"),
        Path(sys.base_prefix),
    )
    assert LinuxIsolation((base,)) == LinuxIsolation((base,))
    assert LinuxIsolation((base,)) != LinuxIsolation(())

    bwrap = praxis.executors.isolation.shutil.which("bwrap")
    assert isinstance(bwrap, str) and bool(bwrap)
    cmd = LinuxIsolation(runtime_roots=()).command(["/bin/true"], ws)
    assert cmd[0] == bwrap


def test_command_exact_structure_empty_roots_and_argv_handling(tmp_path):
    base = tmp_path.resolve()
    ws = base / "ws"
    ws.mkdir()
    bwrap = praxis.executors.isolation.shutil.which("bwrap")
    assert bwrap is not None

    isolation = LinuxIsolation(runtime_roots=())
    raw_argv = ["/bin/echo", "--ro-bind", "two words", ""]
    cmd = isolation.command(raw_argv, ws)
    assert cmd == [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--bind",
        str(ws),
        str(ws),
        "--chdir",
        str(ws),
        "--",
        "/bin/echo",
        "--ro-bind",
        "two words",
        "",
    ]

    py_argv = [sys.executable, "-c", "print(1)"]
    py_cmd = isolation.command(py_argv, ws)
    assert py_argv == [sys.executable, "-c", "print(1)"]
    sep = py_cmd.index("--")
    assert py_cmd[sep + 1 :] == [str(Path(sys.executable).resolve()), "-c", "print(1)"]

    target = base / "real_bin"
    target.write_bytes(b"#!/bin/sh\n")
    link = base / "link_bin"
    link.symlink_to(target)
    link_cmd = isolation.command([str(link), "arg1"], ws)
    assert link_cmd[link_cmd.index("--") + 1 :] == [str(link), "arg1"]


def test_command_rejects_invalid_workspaces(tmp_path):
    base = tmp_path.resolve()
    real_parent = base / "real_parent"
    ws = real_parent / "ws"
    ws.mkdir(parents=True)
    parent_link = base / "parent_link"
    parent_link.symlink_to(real_parent)
    ws_link = base / "ws_link"
    ws_link.symlink_to(ws)
    regular_file = base / "not_a_dir"
    regular_file.write_bytes(b"content")

    isolation = LinuxIsolation(runtime_roots=())
    invalid_workspaces = [
        regular_file,
        base / "missing_ws",
        ws_link,
        ws / ".." / "ws",
        parent_link / "ws",
        Path("."),
    ]
    for bad_ws in invalid_workspaces:
        with pytest.raises(ValueError, match="^invalid_isolation_workspace$"):
            isolation.command(["/bin/true"], bad_ws)


def test_command_rejects_unsafe_runtime_mounts(tmp_path):
    base = tmp_path.resolve()
    outer = base / "outer"
    ws = outer / "ws"
    child = ws / "child"
    child.mkdir(parents=True)

    link_root = base / "link_root"
    link_root.symlink_to(Path("/"))
    link_ws = base / "link_ws"
    link_ws.symlink_to(ws)
    link_parent = base / "link_parent"
    link_parent.symlink_to(outer)
    link_child = base / "link_child"
    link_child.symlink_to(child)

    unsafe_roots = [
        Path("/"),
        ws,
        outer,
        base,
        child,
        link_root,
        link_ws,
        link_parent,
        link_child,
    ]
    for bad_root in unsafe_roots:
        with pytest.raises(ValueError, match="^unsafe_runtime_mount$"):
            LinuxIsolation(runtime_roots=(bad_root,)).command(["/bin/true"], ws)


def test_command_deduplicates_roots_recreates_aliases_and_skips_missing(tmp_path):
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

    bwrap = praxis.executors.isolation.shutil.which("bwrap")
    assert bwrap is not None

    cmd = LinuxIsolation(runtime_roots=(missing, dangling, alias1, rt, alias2, rt)).command(["/bin/true"], ws)
    assert cmd == [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        str(rt),
        str(rt),
        "--symlink",
        str(rt),
        str(alias1),
        "--symlink",
        str(rt),
        str(alias2),
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--bind",
        str(ws),
        str(ws),
        "--chdir",
        str(ws),
        "--",
        "/bin/true",
    ]

    solo_alias_cmd = LinuxIsolation(runtime_roots=(alias1,)).command(["/bin/true"], ws)
    assert solo_alias_cmd[5:11] == ["--ro-bind", str(rt), str(rt), "--symlink", str(rt), str(alias1)]


def test_executable_path_aliases_directory_symlinks_and_multihop_chains(tmp_path):
    base = tmp_path.resolve()
    rt1 = base / "rt1"
    rt2 = base / "rt2"
    (rt1 / "bin").mkdir(parents=True)
    (rt1 / "a").mkdir()
    (rt1 / "b").mkdir()
    rt2.mkdir()

    tool1 = rt1 / "bin" / "tool1"
    tool1.write_bytes(b"#!/bin/sh\n")
    tool2 = rt2 / "tool2"
    tool2.write_bytes(b"#!/bin/sh\n")

    alias = base / "rt1_alias"
    alias.symlink_to(rt1)

    (rt1 / "sbin").symlink_to("bin")
    (rt1 / "a" / "hop1").symlink_to("../b/hop2")
    (rt1 / "b" / "hop2").symlink_to(rt1 / "sbin" / "tool1")
    (rt1 / "bin" / "cross").symlink_to(tool2)

    iso_alias = LinuxIsolation(runtime_roots=(alias,))
    assert iso_alias.executable_path(str(alias / "bin" / "tool1")) == (tool1, tool1)
    assert iso_alias.executable_path(str(alias / "sbin" / "tool1")) == (tool1, tool1)
    assert iso_alias.executable_path(str(rt1 / "a" / "hop1")) == (tool1, tool1)

    iso_both = LinuxIsolation(runtime_roots=(rt1, rt2))
    assert iso_both.executable_path(str(rt1 / "bin" / "cross")) == (tool2, tool2)


def test_executable_path_escapes_cycles_nonfiles_empty_roots_and_bare_names(tmp_path):
    base = tmp_path.resolve()
    rt = base / "rt"
    outside = base / "outside"
    (rt / "bin").mkdir(parents=True)
    (outside / "sub").mkdir(parents=True)

    real_tool = rt / "bin" / "real"
    real_tool.write_bytes(b"#!/bin/sh\n")
    outside_tool = outside / "sub" / "tool"
    outside_tool.write_bytes(b"#!/bin/sh\n")
    sibling_file = base / "sibling"
    sibling_file.write_bytes(b"#!/bin/sh\n")

    (rt / "bin" / "rel_escape").symlink_to("../../outside/sub/tool")
    (rt / "dir_escape").symlink_to(outside)
    (outside / "alt").symlink_to(real_tool)
    (rt / "bin" / "via_alt").symlink_to(outside / "alt")
    (rt / "bin" / "broken").symlink_to(rt / "bin" / "does_not_exist")
    (rt / "bin" / "self_loop").symlink_to("self_loop")
    (rt / "bin" / "cyc_a").symlink_to("cyc_b")
    (rt / "bin" / "cyc_b").symlink_to("cyc_a")

    iso = LinuxIsolation(runtime_roots=(rt,))

    assert iso.executable_path(str(rt / "bin" / "rel_escape")) == (None, outside_tool)
    assert iso.executable_path(str(rt / "dir_escape" / "sub" / "tool")) == (None, outside_tool)
    assert iso.executable_path(str(rt / "bin" / "via_alt")) == (None, outside / "alt")
    assert iso.executable_path(str(rt / "bin" / "broken")) == (None, rt / "bin" / "does_not_exist")
    assert iso.executable_path(str(rt / "bin")) == (None, rt / "bin")
    assert iso.executable_path(str(base)) == (None, base)
    assert iso.executable_path(str(sibling_file)) == (None, sibling_file)
    assert iso.executable_path(str(rt / "bin" / "self_loop"))[0] is None
    assert iso.executable_path(str(rt / "bin" / "cyc_a"))[0] is None
    assert iso.executable_path("praxis_missing_binary_999")[0] is None
    assert iso.executable_path("true")[0] is None
    assert iso.executable_path(sys.executable) == (None, Path(sys.executable).resolve())

    assert LinuxIsolation(runtime_roots=()).executable_path(str(real_tool))[0] is None

    default_iso = LinuxIsolation()
    resolved_py, where_py = default_iso.executable_path(sys.executable)
    assert resolved_py == Path(sys.executable).resolve()
    assert where_py == resolved_py

    resolved_true, where_true = default_iso.executable_path("true")
    assert resolved_true is not None
    assert resolved_true == where_true
    assert resolved_true.is_file()
