"""Behavioral scenarios for CommandValidator."""

import asyncio
import sys

from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check
from praxis.validators.command import CommandValidator
from praxis.validators.protocol import CheckResult, ValidationInput


def result_tuple(result: CheckResult) -> tuple[str, str, str, str, str, int | None]:
    return (
        result.check_id,
        result.status.value,
        result.reason,
        result.stdout,
        result.stderr,
        result.exit_code,
    )


def scenario_authorization_deny_grant_revoke_sequence():
    authority = Authority()
    validator = CommandValidator(authority)
    source = ValidationInput("p1", "a1", "s1", (("f.txt", b"ok"),))
    check = Check("c-auth", "command", parameters={"argv": [sys.executable, "-c", "print('ok')"]})

    denied_initial = asyncio.run(validator.validate(source, check))

    authority.issue("p1", Resource.SECRET, frozenset({"read"}), "validator.command")
    authority.issue("p1", Resource.EXECUTOR, frozenset({"shell"}), "validator.command")
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.other")
    authority.issue("p2", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    denied_wrong_grants = asyncio.run(validator.validate(source, check))

    grant = authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    allowed = asyncio.run(validator.validate(source, check))

    authority.revoke(grant.capability_id, actor="kernel", reason="revoked")
    denied_after_revoke = asyncio.run(validator.validate(source, check))

    return {
        "protocol_version": validator.protocol_version,
        "denied_initial": result_tuple(denied_initial),
        "denied_wrong_grants": result_tuple(denied_wrong_grants),
        "allowed": result_tuple(allowed),
        "denied_after_revoke": result_tuple(denied_after_revoke),
    }


def scenario_authorization_precedes_argv_validation():
    validator = CommandValidator(Authority())
    source = ValidationInput("p1", "a1", "s1", ())
    check = Check("c-order", "command", parameters={"argv": []})
    return result_tuple(asyncio.run(validator.validate(source, check)))


def scenario_parameter_validation_errors():
    authority = Authority()
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    validator = CommandValidator(authority)
    source = ValidationInput("p1", "a1", "s1", ())

    cases = [
        ("missing_argv", {}),
        ("empty_argv", {"argv": []}),
        ("str_argv", {"argv": "echo"}),
        ("non_str_elem", {"argv": ["echo", 123]}),
        ("nul_argv", {"argv": ["/bin/true\x00"]}),
        ("bad_stdin", {"argv": ["/bin/true"], "stdin": 123}),
        ("zero_timeout", {"argv": ["/bin/true"], "timeout": 0}),
        ("neg_timeout", {"argv": ["/bin/true"], "timeout": -1}),
        ("bool_timeout", {"argv": ["/bin/true"], "timeout": True}),
        ("missing_bin", {"argv": ["/nonexistent-praxis-validator-xyz"]}),
    ]
    return [
        (label, result_tuple(asyncio.run(validator.validate(source, Check(label, "command", parameters=params)))))
        for label, params in cases
    ]


def scenario_nested_binary_files_and_stdin_forwarding():
    authority = Authority()
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    validator = CommandValidator(authority)
    source = ValidationInput(
        "p1",
        "a1",
        "s1",
        (("dir/sub/data.bin", b"\x00\x01\xff"), ("note.txt", b"hello")),
    )
    code = (
        "from pathlib import Path\n"
        "import sys\n"
        "raw = Path('dir/sub/data.bin').read_bytes()\n"
        "txt = Path('note.txt').read_text(encoding='utf-8')\n"
        "print(list(raw), txt, sys.stdin.read())\n"
    )
    check = Check("c-files", "command", parameters={"argv": [sys.executable, "-c", code], "stdin": "piped"})
    return result_tuple(asyncio.run(validator.validate(source, check)))


def scenario_empty_files_and_repeated_copy_isolation():
    authority = Authority()
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    validator = CommandValidator(authority)

    empty_source = ValidationInput("p1", "a1", "s0", ())
    list_code = "from pathlib import Path; print(sorted(p.name for p in Path('.').iterdir()))"
    empty_res = asyncio.run(
        validator.validate(empty_source, Check("c-empty", "command", parameters={"argv": [sys.executable, "-c", list_code]}))
    )

    source = ValidationInput("p1", "a1", "s1", (("input.txt", b"original"),))
    mut_code = "from pathlib import Path; Path('input.txt').write_bytes(b'changed'); Path('extra.txt').write_bytes(b'1')"
    mut_res = asyncio.run(
        validator.validate(source, Check("c-mut", "command", parameters={"argv": [sys.executable, "-c", mut_code]}))
    )
    read_code = "from pathlib import Path; print(Path('input.txt').read_text(encoding='utf-8'), Path('extra.txt').exists())"
    read_res = asyncio.run(
        validator.validate(source, Check("c-read", "command", parameters={"argv": [sys.executable, "-c", read_code]}))
    )
    return {
        "empty": result_tuple(empty_res),
        "after_mutation_call": result_tuple(mut_res),
        "second_call_clean": result_tuple(read_res),
        "source_intact": source.files == (("input.txt", b"original"),),
    }


def scenario_nonzero_exit_and_timeout_outcomes():
    authority = Authority()
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    validator = CommandValidator(authority)
    source = ValidationInput("p1", "a1", "s1", (("in.txt", b"data"),))

    fail_code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(5)"
    fail_res = asyncio.run(
        validator.validate(source, Check("c-fail", "command", parameters={"argv": [sys.executable, "-c", fail_code]}))
    )
    timeout_res = asyncio.run(
        validator.validate(
            source,
            Check("c-to", "command", parameters={"argv": [sys.executable, "-c", "import time; time.sleep(30)"], "timeout": 0.15}),
        )
    )
    return {
        "nonzero": result_tuple(fail_res),
        "timeout": (timeout_res.check_id, timeout_res.status.value, timeout_res.reason, timeout_res.stdout, timeout_res.stderr),
    }
