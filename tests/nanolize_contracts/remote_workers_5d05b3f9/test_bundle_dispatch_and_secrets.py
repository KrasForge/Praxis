import base64
import json
from uuid import NAMESPACE_URL, uuid5

import pytest

from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Capability, Resource
from praxis.kernel.lineage import Lineage
from praxis.kernel.spec import ProcessSpec
from praxis.observability.redaction import REDACTED, RedactionPolicy
from praxis.observability.tracing import TraceContext
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.dispatch import Dispatch
from praxis.remote.secrets import WorkerSecrets
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceError


def make_dispatch(**overrides) -> Dispatch:
    process_id = overrides.get("process_id", "proc-1")
    attempt_id = overrides.get("attempt_id", "att-1")
    lineage_proc = process_id if isinstance(process_id, str) and process_id else "proc-1"
    lineage_att = attempt_id if isinstance(attempt_id, str) and attempt_id else "att-1"
    defaults = {
        "worker_id": "w1",
        "generation": 1,
        "process_id": process_id,
        "attempt_id": attempt_id,
        "executor": "fake",
        "spec_json": ProcessSpec("run task", "fake").to_json(),
        "workspace_json": WorkspaceBundle(()).to_json(),
        "lineage_json": Lineage(lineage_proc, lineage_att).to_json(),
        "parent_id": None,
        "protocol_version": 1,
        "trace_json": None,
        "authority_json": None,
    }
    defaults.update(overrides)
    return Dispatch(**defaults)


def test_workspace_bundle_validation_limits_and_json():
    empty = WorkspaceBundle(())
    assert empty.to_json() == '{"entries": []}'
    assert WorkspaceBundle.from_json(empty.to_json()) == empty

    # Entry count boundary: 4096 accepted, 4097 rejected.
    max_entries = tuple((f"f{index}", "", 0o644) for index in range(4096))
    assert len(WorkspaceBundle(max_entries).entries) == 4096
    with pytest.raises(ValueError, match="^workspace_bundle_too_large$"):
        WorkspaceBundle(max_entries + (("f4096", "", 0o644),))
    with pytest.raises(ValueError, match="^workspace_bundle_too_large$"):
        WorkspaceBundle([])

    for bad_entries in (
        (("a", ""),),
        (("a", "", 0o644, "extra"),),
        (["a", "", 0o644],),
    ):
        with pytest.raises(ValueError, match="^invalid_bundle_entry$"):
            WorkspaceBundle(bad_entries)

    for bad_path_entries in (
        (("", None, 0o755),),
        ((".", None, 0o755),),
        (("/abs", None, 0o755),),
        (("../escape", None, 0o755),),
        (("a/../b", None, 0o755),),
        (("a//b", None, 0o755),),
        (("a/./b", None, 0o755),),
        (("a/", None, 0o755),),
        (("a\\b", None, 0o755),),
        (("a\x00b", None, 0o755),),
        ((123, None, 0o755),),
        (("dup.txt", "", 0o644), ("dup.txt", "", 0o644)),
    ):
        with pytest.raises(ValueError, match="^invalid_bundle_path$"):
            WorkspaceBundle(bad_path_entries)

    # Mode boundaries: 0o000 and 0o777 valid; negatives, > 0o777, booleans, strings rejected.
    assert WorkspaceBundle((("zero", "", 0o000), ("full", "", 0o777))).entries[0][2] == 0
    for bad_mode in (-1, 0o1000, True, False, "644"):
        with pytest.raises(ValueError, match="^invalid_bundle_mode$"):
            WorkspaceBundle((("file.txt", "", bad_mode),))

    for bad_content in (123, b"bytes"):
        with pytest.raises(ValueError, match="^invalid_bundle_content$"):
            WorkspaceBundle((("file.txt", bad_content, 0o644),))

    for bad_b64 in ("not!base64", "abc"):
        with pytest.raises(ValueError):
            WorkspaceBundle((("file.txt", bad_b64, 0o644),))

    # Decoded byte size limit: exact 8 MiB allowed, 8 MiB + 1 rejected.
    four_mib = base64.b64encode(b"x" * (4 * 1024 * 1024)).decode("ascii")
    four_mib_plus = base64.b64encode(b"x" * (4 * 1024 * 1024 + 1)).decode("ascii")
    assert len(WorkspaceBundle((("a", four_mib, 0o644), ("b", four_mib, 0o644))).entries) == 2
    with pytest.raises(ValueError, match="^workspace_bundle_too_large$"):
        WorkspaceBundle((("a", four_mib, 0o644), ("b", four_mib_plus, 0o644)))

    # File-directory conflicts in both orders and across nested depths.
    for conflicting in (
        (("a", "", 0o644), ("a/b", "", 0o644)),
        (("a/b", "", 0o644), ("a", "", 0o644)),
        (("a", "", 0o644), ("a/b/c", "", 0o644)),
    ):
        with pytest.raises(ValueError, match="^bundle_file_directory_conflict$"):
            WorkspaceBundle(conflicting)

    for bad_json in ("[]", "{}", '{"entries": [], "extra": 1}', '{"entries": "bad"}'):
        with pytest.raises(ValueError, match="^invalid_workspace_bundle$"):
            WorkspaceBundle.from_json(bad_json)
    with pytest.raises(ValueError):
        WorkspaceBundle.from_json("{bad")


def test_workspace_bundle_capture_restore_binary_modes_empty_and_symlink_guard(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    source_handle = provider.create("src-proc")
    source_root = provider.path_for(source_handle, "src-proc")

    empty_dir = source_root / "empty_dir" / "inner_empty"
    empty_dir.mkdir(parents=True)
    empty_dir.chmod(0o750)

    script_dir = source_root / "bin"
    script_dir.mkdir()
    script_file = script_dir / "run.sh"
    script_file.write_text("#!/bin/sh\necho ok\n", encoding="utf-8", newline="\n")
    script_file.chmod(0o755)

    binary_payload = bytes(range(256))
    data_dir = source_root / "data"
    data_dir.mkdir()
    binary_file = data_dir / "blob.bin"
    binary_file.write_bytes(binary_payload)
    binary_file.chmod(0o640)

    captured = WorkspaceBundle.capture(provider, source_handle)
    roundtripped = WorkspaceBundle.from_json(captured.to_json())
    assert roundtripped == captured

    target_handle = provider.create("dst-proc")
    target_root = provider.path_for(target_handle, "dst-proc")
    stale_dir = target_root / "stale" / "deep"
    stale_dir.mkdir(parents=True)
    (stale_dir / "old.txt").write_text("stale", encoding="utf-8")
    (target_root / "root_old.txt").write_text("root-stale", encoding="utf-8")

    roundtripped.restore(provider, target_handle)
    assert not (target_root / "stale").exists()
    assert not (target_root / "root_old.txt").exists()
    assert (target_root / "empty_dir" / "inner_empty").is_dir()
    assert ((target_root / "empty_dir" / "inner_empty").stat().st_mode & 0o777) == 0o750
    assert (target_root / "bin" / "run.sh").read_text(encoding="utf-8") == "#!/bin/sh\necho ok\n"
    assert ((target_root / "bin" / "run.sh").stat().st_mode & 0o777) == 0o755
    assert (target_root / "data" / "blob.bin").read_bytes() == binary_payload
    assert ((target_root / "data" / "blob.bin").stat().st_mode & 0o777) == 0o640

    # Restoring an empty bundle removes all files and directories.
    WorkspaceBundle(()).restore(provider, target_handle)
    assert list(target_root.iterdir()) == []

    # Symlinks inside a workspace are rejected on both capture and restore.
    (target_root / "kept.txt").write_text("stay", encoding="utf-8")
    (target_root / "link").symlink_to(target_root / "kept.txt")
    with pytest.raises(WorkspaceError):
        WorkspaceBundle.capture(provider, target_handle)
    with pytest.raises(WorkspaceError):
        WorkspaceBundle(()).restore(provider, target_handle)
    assert (target_root / "kept.txt").read_text(encoding="utf-8") == "stay"


def test_dispatch_execution_id_determinism_validation_and_roundtrip():
    authority = Authority()
    authority.configure_process("proc-1")
    authority.configure_process("proc-2")
    grant_p1 = authority.issue("proc-1", Resource.SECRET, frozenset({"read"}), "svc/token")
    grant_p2 = authority.issue("proc-2", Resource.SECRET, frozenset({"read"}), "svc/token")
    trace = TraceContext("0123456789abcdef0123456789abcdef", "0123456789abcdef")

    dispatch = make_dispatch(
        parent_id="parent-1",
        trace_json=trace.to_json(),
        authority_json=json.dumps([json.loads(grant_p1.to_json())], sort_keys=True),
    )
    expected_id = str(uuid5(NAMESPACE_URL, "praxis:proc-1:att-1"))
    assert dispatch.execution_id == expected_id
    assert make_dispatch(worker_id="other-worker", generation=9).execution_id == expected_id
    assert make_dispatch(attempt_id="att-2").execution_id != expected_id
    assert make_dispatch(process_id="proc-2").execution_id != expected_id

    serialized = dispatch.to_json()
    assert list(json.loads(serialized).keys()) == sorted(json.loads(serialized).keys())
    assert Dispatch.from_json(serialized) == dispatch

    for field_name in ("worker_id", "process_id", "attempt_id", "executor"):
        for bad_val in ("", None, 123):
            with pytest.raises(ValueError, match="^invalid_dispatch_identity$"):
                make_dispatch(**{field_name: bad_val})

    for bad_gen in (0, -1, True):
        with pytest.raises(ValueError, match="^incompatible_dispatch$"):
            make_dispatch(generation=bad_gen)
    for bad_proto in (0, 2, True):
        with pytest.raises(ValueError, match="^incompatible_dispatch$"):
            make_dispatch(protocol_version=bad_proto)

    with pytest.raises(ValueError, match="^dispatch_cannot_assert_authority$"):
        make_dispatch(spec_json=ProcessSpec("t", "fake", capabilities=[{"resource": "secret"}]).to_json())

    with pytest.raises(ValueError):
        make_dispatch(workspace_json='{"entries": "bad"}')

    with pytest.raises(ValueError):
        make_dispatch(trace_json='{"bad": true}')

    with pytest.raises(ValueError, match="^invalid_dispatch_authority$"):
        make_dispatch(authority_json='{"not": "list"}')

    with pytest.raises(ValueError, match="^dispatch_authority_recipient_mismatch$"):
        make_dispatch(authority_json=json.dumps([json.loads(grant_p2.to_json())]))

    with pytest.raises(ValueError, match="^dispatch_lineage_mismatch$"):
        make_dispatch(lineage_json=Lineage("other-proc", "att-1").to_json())
    with pytest.raises(ValueError, match="^dispatch_lineage_mismatch$"):
        make_dispatch(lineage_json=Lineage("proc-1", "other-att").to_json())

    for bad_raw in ("{bad", "[]", json.dumps({"worker_id": "w1"}), json.dumps({**json.loads(serialized), "extra": 1})):
        with pytest.raises(ValueError, match="^invalid_dispatch$"):
            Dispatch.from_json(bad_raw)


def test_worker_secrets_grants_bindings_wildcards_limits_and_redaction(tmp_path):
    class RecordingProvider:
        def __init__(self, mapping: dict):
            self.mapping = mapping
            self.calls: list[str] = []

        def resolve(self, name: str):
            self.calls.append(name)
            return self.mapping[name]

    spec = ProcessSpec("task", "fake")
    req_none = ExecutionRequest("p", "a", spec, "w", tmp_path, authority_json=None)
    req_empty_str = ExecutionRequest("p", "a", spec, "w", tmp_path, authority_json="")
    req_empty_list = ExecutionRequest("p", "a", spec, "w", tmp_path, authority_json="[]")

    mixed_grants = json.dumps([
        "non-dict-ignored",
        {"resource": "network", "actions": ["connect"], "scope": "example.com"},
        {"resource": "secret", "actions": ["write"], "scope": "svc/write-only"},
        {"resource": "secret", "actions": [], "scope": "svc/no-actions"},
        {"resource": "secret", "actions": ["read"], "scope": "svc/partial-grant-ignored"},
        json.loads(Capability(Resource.SECRET, frozenset({"read"}), "svc/first", "kernel", "p").to_json()),
        json.loads(Capability(Resource.SECRET, frozenset({"read"}), "svc/second", "kernel", "p").to_json()),
        json.loads(Capability(Resource.SECRET, frozenset({"read"}), "svc/other", "kernel", "other-process").to_json()),
    ])
    req_mixed = ExecutionRequest("p", "a", spec, "w", tmp_path, authority_json=mixed_grants)

    provider = RecordingProvider({"svc/first": "sec-alpha-123", "svc/second": "sec-beta-456"})
    redaction = RedactionPolicy()
    secrets = WorkerSecrets(provider, redaction=redaction)

    assert secrets.granted(req_none) == ()
    assert secrets.granted(req_empty_str) == ()
    assert secrets.granted(req_empty_list) == ()
    assert secrets.granted(req_mixed) == ("svc/first", "svc/second")

    # Binding validation runs even when no grants exist.
    for bad_bindings in (
        {"": "svc/first"},
        {"1BAD": "svc/first"},
        {"BAD-NAME": "svc/first"},
        {"BAD SPACE": "svc/first"},
        {123: "svc/first"},
        {"GOOD": ""},
        {"GOOD": None},
    ):
        with pytest.raises(ValueError, match="^invalid_secret_binding$"):
            secrets.environment(req_none, bad_bindings)

    assert secrets.environment(req_mixed, {}) == {}
    assert provider.calls == []

    # Resolves only granted names in sorted key order, including valid underscore-prefixed env keys.
    env = secrets.environment(
        req_mixed,
        {
            "Z_FIRST": "svc/first",
            "A_SKIPPED": "svc/write-only",
            "_SECOND_2": "svc/second",
        },
    )
    assert env == {"Z_FIRST": "sec-alpha-123", "_SECOND_2": "sec-beta-456"}
    assert provider.calls == ["svc/first", "svc/second"]

    # Resolved secrets are registered with the shared redaction policy.
    scrubbed = redaction.scrub({"out": "a=sec-alpha-123 b=sec-beta-456"})
    assert scrubbed == {"out": f"a={REDACTED} b={REDACTED}"}

    # Wildcard secret grant matches arbitrary secret names in sorted binding key order.
    wild_provider = RecordingProvider({"s/z": "val-z", "s/a": "val-a"})
    wild_req = ExecutionRequest(
        "p", "a", spec, "w", tmp_path,
        authority_json=json.dumps([json.loads(Capability(Resource.SECRET, frozenset({"read"}), "*", "kernel", "p").to_json())]),
    )
    wild_env = WorkerSecrets(wild_provider).environment(wild_req, {"Z_VAR": "s/z", "A_VAR": "s/a"})
    assert wild_env == {"A_VAR": "val-a", "Z_VAR": "val-z"}
    assert wild_provider.calls == ["s/a", "s/z"]

    # Provider errors map to a stable error without leaking backend details.
    class FailingProvider:
        def resolve(self, name: str) -> str:
            raise RuntimeError(f"backend error for {name} with sensitive detail")

    with pytest.raises(ValueError) as caught:
        WorkerSecrets(FailingProvider()).environment(req_mixed, {"TOKEN": "svc/first"})
    assert str(caught.value) == "secret_provider_unavailable"

    # Secret value boundaries: 65536 bytes accepted; 65537, empty, NUL, non-str rejected.
    max_val = "k" * 65536
    assert WorkerSecrets(RecordingProvider({"svc/first": max_val})).environment(
        req_mixed, {"MAX": "svc/first"}
    ) == {"MAX": max_val}

    for bad_value in ("", "has\x00nul", "k" * 65537, 999, None):
        with pytest.raises(ValueError, match="^invalid_secret_value$"):
            WorkerSecrets(RecordingProvider({"svc/first": bad_value})).environment(
                req_mixed, {"BAD": "svc/first"}
            )
