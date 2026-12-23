"""PRAXIS-INV-06: limits, what the sandbox can reach, and the one way out."""

import asyncio
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

from praxis.executors import egress as egress_module
from praxis.executors.egress import EgressGrants, EgressProxy
from praxis.executors.isolation import LinuxIsolation
from praxis.executors.limits import SandboxLimits
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.grants import AuthorityGrant
from praxis.kernel.spec import ProcessSpec
from praxis.workspaces.local import LocalWorkspaces

SMALL = SandboxLimits(cpu_seconds=20, memory_mb=4096, open_files=128)


async def execute(root, code, *, grant=None, limits=SMALL, egress=None, pid="p", env=None):
    workspaces = LocalWorkspaces(root / "ws")
    handle = workspaces.create(pid)
    path = workspaces.path_for(handle, pid)
    executor = LocalProcessExecutor(workspaces, limits=limits, egress=egress)
    spec = ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", code], "timeout": 30}, environment=env or {})
    started = await executor.start(ExecutionRequest(
        pid, "a", spec, handle.workspace_id, path, grant_json=None if grant is None else grant.to_json()))
    if not started.applied:
        return started
    outcome = await executor.collect_result("a")
    assert executor.proxies == {}
    return outcome


LIMITS = "import resource as r; print(*(r.getrlimit(k) for k in (r.RLIMIT_CPU, r.RLIMIT_AS, r.RLIMIT_NOFILE, r.RLIMIT_CORE)))"


@pytest.mark.parametrize("grant,cpu,memory", [
    (None, 20, 4096), (AuthorityGrant(cpu_sec=5, mem_mb=1024), 5, 1024), (AuthorityGrant(cpu_sec=999, mem_mb=99999), 20, 4096),
])
def test_limits_are_hard_and_a_grant_only_lowers_them(tmp_path, grant, cpu, memory):
    out = asyncio.run(execute(tmp_path, LIMITS, grant=grant)).stdout.strip()
    size = memory * 1024 * 1024
    assert out == f"({cpu}, {cpu}) ({size}, {size}) (128, 128) (0, 0)"


def test_cpu_and_memory_limits_bite(tmp_path):
    async def both():
        return await asyncio.gather(
            execute(tmp_path / "a", "while True: pass", grant=AuthorityGrant(cpu_sec=1)),
            execute(tmp_path / "b", "bytearray(3 * 1024**3)", grant=AuthorityGrant(mem_mb=1024)))
    spinning, hungry = asyncio.run(both())
    assert spinning.status.value != "completed" and hungry.status.value != "completed" and "MemoryError" in hungry.stderr


def test_without_prlimit_nothing_starts(tmp_path, monkeypatch):
    import shutil
    which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None if name == "prlimit" else which(name, *a, **k))
    assert asyncio.run(execute(tmp_path, "print(1)")).reason == "executor_unavailable"


def test_the_host_stays_out_of_reach(tmp_path):
    code = f"""
import os, pathlib
for target in ({str(tmp_path / 'outside')!r}, '/usr/praxis', '/etc/praxis', {str(Path.home() / 'praxis-escape')!r}):
    try:
        pathlib.Path(target).write_text('x')
        print('wrote', target)
    except OSError:
        print('refused', target)
print(os.path.exists({str(Path.home() / '.ssh')!r}), os.path.exists('/etc/shadow'), os.path.exists('/run/praxis-egress'))
"""
    done = asyncio.run(execute(tmp_path, code))
    lines = done.stdout.splitlines()
    # The sandbox root is a private tmpfs: a write may succeed there, but it ends with the sandbox.
    assert "refused /usr/praxis" in lines and "refused /etc/praxis" in lines and lines[-1] == "False False False"
    assert not (tmp_path / "outside").exists() and not (Path.home() / "praxis-escape").exists()


def test_a_granted_path_is_readable_and_nothing_beside_it(tmp_path):
    data, other = tmp_path / "data", tmp_path / "other"
    for folder in (data, other):
        folder.mkdir()
        (folder / "f").write_text(folder.name)
    code = f"""
import os
print(open({str(data / 'f')!r}).read(), os.path.exists({str(other)!r}))
try:
    open({str(data / 'f')!r}, 'w')
except OSError:
    print('read-only')
"""
    grant = AuthorityGrant(fs_read=frozenset({str(data)}))
    assert asyncio.run(execute(tmp_path, code, grant=grant)).stdout.split() == ["data", "False", "read-only"]
    link = tmp_path / "link"
    link.symlink_to(other)
    refused = asyncio.run(execute(tmp_path, code, grant=AuthorityGrant(fs_read=frozenset({str(link)}))))
    assert refused.reason == "executor_unavailable"


def test_the_sandbox_dies_with_its_parent(tmp_path):
    workspace = tmp_path / "w"
    workspace.mkdir()
    code = "import time,pathlib; pathlib.Path('up').touch(); time.sleep(120)"
    command = [*SMALL.command(), *LinuxIsolation().command([sys.executable, "-c", code], workspace.resolve())]
    parent = subprocess.Popen([sys.executable, "-c", f"import subprocess; subprocess.run({command!r})"])
    deadline = time.monotonic() + 15
    while not (workspace / "up").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert (workspace / "up").exists()

    def alive():
        found = []
        for entry in Path("/proc").iterdir():
            try:
                if entry.name.isdigit() and str(workspace).encode() in (entry / "cmdline").read_bytes():
                    found.append(int(entry.name))
            except OSError:
                pass
        return [pid for pid in found if pid not in (parent.pid, os.getpid())]
    assert alive()
    os.kill(parent.pid, signal.SIGKILL)
    parent.wait()
    while alive() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert alive() == []


def network(authority, pid, *hosts):
    for host in hosts:
        authority.issue(pid, Resource.NETWORK, frozenset({"connect"}), host)


CLIENT = """
import os, socket, sys
proxy = os.environ.get('HTTPS_PROXY')
def direct(kind, address):
    try:
        s = socket.socket(socket.AF_INET, kind); s.settimeout(3); s.connect(address); s.send(b'x')
        return 'open'
    except OSError:
        return 'closed'
print('tcp', direct(socket.SOCK_STREAM, ('1.1.1.1', 443)), 'udp', direct(socket.SOCK_DGRAM, ('1.1.1.1', 53)))
try:
    socket.getaddrinfo('example.com', 443); print('dns open')
except OSError:
    print('dns closed')
if proxy:
    for target in sys.stdin.read().split() or os.environ['TARGETS'].split():
        s = socket.create_connection(('127.0.0.1', 3128)); s.sendall(f'CONNECT {target} HTTP/1.1\\r\\n\\r\\n'.encode())
        head = s.recv(4096).decode().split('\\r\\n')
        line = head[0]
        if ' 200 ' in line:
            s.sendall(b'ping'); line += ' ' + s.recv(100).decode()
        else:
            line += ' ' + next(h for h in head if h.startswith('X-Praxis-Egress'))
        print(target, line); s.close()
else:
    print('no proxy')
"""


def test_only_a_granted_host_is_reachable_and_every_connection_is_journaled(tmp_path, monkeypatch):
    async def run():
        async def echo(reader, writer):
            writer.write(b"pong:" + await reader.read(100))
            await writer.drain()
            writer.close()
        upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = upstream.sockets[0].getsockname()[1]
        original = EgressProxy.__init__
        monkeypatch.setattr(EgressProxy, "__init__", lambda self, allows, record: original(self, allows, record, frozenset({port})))
        monkeypatch.setattr(egress_module, "_reachable", lambda host, address: host != "metadata.test")
        loop = asyncio.get_running_loop()

        async def names(host, port_, **kwargs):
            return [(2, 1, 6, "", ("127.0.0.1", port_))]
        monkeypatch.setattr(loop, "getaddrinfo", names)
        authority = Authority()
        network(authority, "p", "api.test", "metadata.test")
        targets = f"api.test:{port} evil.test:{port} metadata.test:{port} api.test:{port + 1}"
        done = await execute(tmp_path, CLIENT, egress=EgressGrants(authority), env={"TARGETS": targets})
        upstream.close()
        return port, done, [e for e in authority.events if e.type.startswith("egress.")]
    port, done, events = asyncio.run(run())
    lines = done.stdout.splitlines()
    assert lines[:2] == ["tcp closed udp closed", "dns closed"], done
    assert lines[2].endswith("200 Connection established pong:ping")
    assert "403" in lines[3] and "egress_not_granted" in lines[3]
    assert "address_not_allowed" in lines[4] and "egress_not_granted" in lines[5]
    assert [(e.type, e.payload["target"].partition(":")[0]) for e in events] == [
        ("egress.opened", "api.test"), ("egress.refused", "evil.test"), ("egress.refused", "metadata.test"), ("egress.refused", "api.test")]


def test_without_a_grant_there_is_no_socket_and_no_proxy(tmp_path):
    authority = Authority()
    network(authority, "someone-else", "api.test")
    done = asyncio.run(execute(tmp_path, CLIENT, egress=EgressGrants(authority)))
    assert done.stdout.splitlines() == ["tcp closed udp closed", "dns closed", "no proxy"]


def test_a_revoked_grant_ends_at_the_next_connection():
    authority = Authority()
    network(authority, "p", "*.test")
    grants = EgressGrants(authority)
    assert grants.allows("p", "a.test") and not grants.allows("p", "test.evil")
    authority.revoke(next(iter(authority.grants)), actor="kernel", reason="done")
    assert not grants.allows("p", "a.test")


@pytest.mark.parametrize("host,address,ok", [
    ("api.test", "93.184.216.34", True), ("api.test", "127.0.0.1", False), ("api.test", "169.254.169.254", False),
    ("api.test", "::1", False), ("api.test", "::ffff:127.0.0.1", False), ("127.0.0.1", "127.0.0.1", True), ("api.test", "10.0.0.7", True),
])
def test_a_name_may_not_lead_back_to_this_machine(host, address, ok):
    assert egress_module._reachable(host, address) is ok


def test_the_contract_with_techne():
    assert egress_module.MOUNT == "/run/praxis-egress" and egress_module.PROXY_URL == "http://127.0.0.1:3128"
    assert set(egress_module.PROXY_ENV) == {
        "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"}
