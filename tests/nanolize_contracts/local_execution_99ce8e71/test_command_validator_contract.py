"""Behavioral contract tests for CommandValidator."""

import asyncio
import sys

from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check
from praxis.validators.command import CommandValidator
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput, Validator


def test_validator_protocol_and_authorization_lifecycle():
    authority = Authority()
    validator = CommandValidator(authority)
    assert CommandValidator.protocol_version == 1
    assert validator.protocol_version == 1
    assert isinstance(validator, Validator)

    source = ValidationInput("p1", "a1", "s1", (("f.txt", b"ok"),))
    ok_check = Check("c-seq", "command", parameters={"argv": [sys.executable, "-c", "print('ok')"]})

    # Authorization is denied when no capability exists, and precedes argv validation
    assert asyncio.run(validator.validate(source, ok_check)) == CheckResult(
        "c-seq", CheckStatus.UNAVAILABLE, "capability_denied", "", "", None
    )
    bad_argv_check = Check("c-auth-first", "command", parameters={"argv": []})
    assert asyncio.run(validator.validate(source, bad_argv_check)) == CheckResult(
        "c-auth-first", CheckStatus.UNAVAILABLE, "capability_denied", "", "", None
    )

    # Wrong resource, wrong action, wrong scope, and wrong process_id are all denied
    authority.issue("p1", Resource.SECRET, frozenset({"read"}), "validator.command")
    authority.issue("p1", Resource.EXECUTOR, frozenset({"shell"}), "validator.command")
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.other")
    authority.issue("p2", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    assert asyncio.run(validator.validate(source, ok_check)) == CheckResult(
        "c-seq", CheckStatus.UNAVAILABLE, "capability_denied", "", "", None
    )

    # Grant exact capability -> PASS, then revoke -> UNAVAILABLE again
    grant = authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    assert asyncio.run(validator.validate(source, ok_check)) == CheckResult(
        "c-seq", CheckStatus.PASS, "exit_zero", "ok\n", "", 0
    )

    authority.revoke(grant.capability_id, actor="kernel", reason="done")
    assert asyncio.run(validator.validate(source, ok_check)) == CheckResult(
        "c-seq", CheckStatus.UNAVAILABLE, "capability_denied", "", "", None
    )


def test_parameter_validation_and_unavailable_executable():
    authority = Authority()
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    validator = CommandValidator(authority)
    source = ValidationInput("p1", "a1", "s1", ())

    for bad_params in (
        {},
        {"argv": None},
        {"argv": []},
        {"argv": "echo hi"},
        {"argv": 123},
        {"argv": [123]},
        {"argv": ["echo", None]},
    ):
        res = asyncio.run(validator.validate(source, Check("c-argv", "command", parameters=bad_params)))
        assert res == CheckResult("c-argv", CheckStatus.ERROR, "invalid_validator_argv", "", "", None)

    for nul_argv in (["/bin/true\x00"], [sys.executable, "-c", "a\x00b"]):
        res = asyncio.run(validator.validate(source, Check("c-nul", "command", parameters={"argv": nul_argv})))
        assert res == CheckResult("c-nul", CheckStatus.ERROR, "invalid_argv", "", "", None)

    for bad_stdin in (123, None, ["a"], True):
        res = asyncio.run(
            validator.validate(
                source,
                Check("c-stdin", "command", parameters={"argv": ["/bin/true"], "stdin": bad_stdin}),
            )
        )
        assert res == CheckResult("c-stdin", CheckStatus.ERROR, "invalid_stdin", "", "", None)

    for bad_timeout in (0, 0.0, -1, -0.5, True, False, "5"):
        res = asyncio.run(
            validator.validate(
                source,
                Check("c-to", "command", parameters={"argv": ["/bin/true"], "timeout": bad_timeout}),
            )
        )
        assert res == CheckResult("c-to", CheckStatus.ERROR, "invalid_timeout", "", "", None)

    for missing in (["/nonexistent-praxis-validator-bin"], ["nonexistent_praxis_bare_cmd_999"]):
        res = asyncio.run(validator.validate(source, Check("c-miss", "command", parameters={"argv": missing})))
        assert res == CheckResult("c-miss", CheckStatus.ERROR, "executor_unavailable", "", "", None)


def test_materialization_empty_nested_binary_stdin_and_repeated_copy_isolation():
    authority = Authority()
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    validator = CommandValidator(authority)

    # Empty ValidationInput materializes an empty directory
    empty_source = ValidationInput("p1", "a1", "s0", ())
    list_check = Check(
        "c-empty",
        "command",
        parameters={"argv": [sys.executable, "-c", "from pathlib import Path; print(sorted(p.name for p in Path('.').iterdir()))"]},
    )
    assert asyncio.run(validator.validate(empty_source, list_check)) == CheckResult(
        "c-empty", CheckStatus.PASS, "exit_zero", "[]\n", "", 0
    )

    # Nested subdirectories, raw binary bytes (including NUL and high bytes), and stdin forwarding
    nested_source = ValidationInput(
        "p1",
        "a1",
        "s1",
        (("a/b/data.bin", b"\x00\x01\xff"), ("top.txt", b"original")),
    )
    verify_code = (
        "from pathlib import Path\n"
        "import sys\n"
        "assert Path('a/b/data.bin').read_bytes() == b'\\x00\\x01\\xff'\n"
        "assert Path('top.txt').read_bytes() == b'original'\n"
        "print('verified:' + sys.stdin.read())\n"
    )
    nested_check = Check(
        "c-nested",
        "command",
        parameters={"argv": [sys.executable, "-c", verify_code], "stdin": "stdin-payload"},
    )
    assert asyncio.run(validator.validate(nested_source, nested_check)) == CheckResult(
        "c-nested", CheckStatus.PASS, "exit_zero", "verified:stdin-payload\n", "", 0
    )

    # Repeated calls get fresh disposable copies: mutations in call 1 are invisible to call 2
    mutate_code = (
        "from pathlib import Path\n"
        "Path('top.txt').write_bytes(b'mutated')\n"
        "Path('extra.txt').write_bytes(b'leak')\n"
    )
    mutate_check = Check("c-mut", "command", parameters={"argv": [sys.executable, "-c", mutate_code]})
    assert asyncio.run(validator.validate(nested_source, mutate_check)) == CheckResult(
        "c-mut", CheckStatus.PASS, "exit_zero", "", "", 0
    )

    inspect_code = (
        "from pathlib import Path\n"
        "print(Path('top.txt').read_text(encoding='utf-8'), Path('extra.txt').exists())\n"
    )
    inspect_check = Check("c-check", "command", parameters={"argv": [sys.executable, "-c", inspect_code]})
    assert asyncio.run(validator.validate(nested_source, inspect_check)) == CheckResult(
        "c-check", CheckStatus.PASS, "exit_zero", "original False\n", "", 0
    )
    assert nested_source.files == (("a/b/data.bin", b"\x00\x01\xff"), ("top.txt", b"original"))


def test_outcome_mapping_nonzero_timeout_output_limit_and_sandbox(tmp_path):
    authority = Authority()
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    validator = CommandValidator(authority)
    source = ValidationInput("p1", "a1", "s1", (("in.txt", b"data"),))

    # Non-zero exit maps to FAIL with exact stdout, stderr, and exit_code
    fail_code = "import sys; print('out-line'); print('err-line', file=sys.stderr); sys.exit(3)"
    assert asyncio.run(
        validator.validate(source, Check("c-fail", "command", parameters={"argv": [sys.executable, "-c", fail_code]}))
    ) == CheckResult("c-fail", CheckStatus.FAIL, "exit_nonzero", "out-line\n", "err-line\n", 3)

    # Timeout maps to ERROR with reason deadline_exceeded
    timeout_res = asyncio.run(
        validator.validate(
            source,
            Check("c-to", "command", parameters={"argv": [sys.executable, "-c", "import time; time.sleep(30)"], "timeout": 0.15}),
        )
    )
    assert timeout_res.check_id == "c-to"
    assert timeout_res.status == CheckStatus.ERROR
    assert timeout_res.reason == "deadline_exceeded"

    # Output exceeding default 1 MiB limit maps to FAIL / output_limit_exceeded
    flood_code = "import os\nwhile True: os.write(1, b'x' * 65536)"
    flood_res = asyncio.run(
        validator.validate(source, Check("c-flood", "command", parameters={"argv": [sys.executable, "-c", flood_code]}))
    )
    assert flood_res.check_id == "c-flood"
    assert flood_res.status == CheckStatus.FAIL
    assert flood_res.reason == "output_limit_exceeded"
    assert len(flood_res.stdout) == 1048576

    # Validator runs inside LinuxIsolation sandbox and cannot read host files outside its temp workspace
    canary = tmp_path.resolve() / "host_secret.txt"
    canary.write_text("host-only", encoding="utf-8")
    escape_code = (
        "from pathlib import Path\n"
        "import sys\n"
        "try:\n"
        "    Path(sys.argv[1]).read_text(encoding='utf-8')\n"
        "except OSError:\n"
        "    print('sandboxed')\n"
        "else:\n"
        "    print('escaped')\n"
    )
    iso_res = asyncio.run(
        validator.validate(
            source,
            Check("c-iso", "command", parameters={"argv": [sys.executable, "-c", escape_code, str(canary)]}),
        )
    )
    assert iso_res == CheckResult("c-iso", CheckStatus.PASS, "exit_zero", "sandboxed\n", "", 0)
