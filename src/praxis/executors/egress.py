"""One way out of a sandbox without a network: a UNIX socket behind which this proxy checks every host.

The sandbox keeps its empty network namespace. The proxy speaks HTTP ``CONNECT`` only and opens a tunnel only
to a host inside a ``network:connect`` grant. Tools talk TCP, so ``RELAY`` runs next to the command and carries
loopback connections to the socket. The mount point, the variables and the refusal header are those of Techne.
"""

import asyncio
from collections.abc import Callable
import contextlib
from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import ssl
import tempfile
from typing import Any, Protocol

from praxis.executors.isolation import EGRESS_MOUNT as MOUNT
from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource, scope_contains

RELAY_PORT = 3128
PROXY_URL = f"http://127.0.0.1:{RELAY_PORT}"
PROXY_ENV = {
    **{name: PROXY_URL for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")},
    **{name: f"{MOUNT}/ca.pem" for name in (
        "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS",
    )},
}
_HEAD_LIMIT = 8 * 1024
_CONNECT_TIMEOUT_S = 15.0
_MAX_CONNECTIONS = 1024
_CA_FILES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem")

# Runs in the sandbox as `python -I -S -c RELAY argv...` and exits with the command's own code.
RELAY = f"""
import socket, subprocess, sys, threading
def pump(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass
def carry(client):
    with client, socket.socket(socket.AF_UNIX) as proxy:
        proxy.connect("{MOUNT}/proxy.sock")
        up = threading.Thread(target=pump, args=(client, proxy), daemon=True)
        up.start()
        pump(proxy, client)
        up.join()
def accept(server):
    while True:
        threading.Thread(target=carry, args=(server.accept()[0],), daemon=True).start()
server = socket.create_server(("127.0.0.1", {RELAY_PORT}))
threading.Thread(target=accept, args=(server,), daemon=True).start()
try:
    code = subprocess.call(sys.argv[1:])
except OSError as exc:
    print(exc, file=sys.stderr)
    code = 127
sys.exit(code if code >= 0 else 128 - code)
"""


def _ca_bundle() -> Path | None:
    paths = ssl.get_default_verify_paths()
    return next((Path(p) for p in (paths.cafile, *_CA_FILES) if p and Path(p).is_file()), None)


def _is_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host == "localhost"
    return True


def _reachable(host: str, address: str) -> bool:
    """A granted name must not lead to this machine or to a link-local metadata service."""
    ip = ipaddress.ip_address(address.partition("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return _is_literal(host) or not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)


@dataclass(frozen=True)
class EgressPolicy:
    allows: Callable[[str], bool]
    record: Callable[[str, dict[str, Any]], None]


class EgressSource(Protocol):
    def policy(self, request: ExecutionRequest) -> EgressPolicy | None:
        """``None``: this process gets no way out."""


class EgressGrants:
    """The network grants of a process, read again for every connection, so a revoked one ends at once."""

    def __init__(self, authority: Authority):
        self.authority = authority

    def scopes(self, process_id: str) -> tuple[str, ...]:
        return tuple(
            cap.scope for cap in self.authority.view(process_id)
            if cap.resource is Resource.NETWORK and "connect" in cap.actions
        )

    def allows(self, process_id: str, host: str) -> bool:
        return any(scope_contains(Resource.NETWORK, scope, host) for scope in self.scopes(process_id))

    def policy(self, request: ExecutionRequest) -> EgressPolicy | None:
        pid = request.process_id
        if not self.scopes(pid):
            return None
        return EgressPolicy(lambda host: self.allows(pid, host), lambda kind, payload: self.authority._emit(pid, kind, payload))


class EgressProxy:
    """One proxy for one attempt."""

    def __init__(
        self,
        allows: Callable[[str], bool],
        record: Callable[[str, dict[str, Any]], None],
        ports: frozenset[int] = frozenset({443}),
    ):
        self.allows, self.record, self.ports = allows, record, ports
        self.directory: Path | None = None
        self.connections = 0
        self._server: asyncio.Server | None = None
        self._tunnels: set[asyncio.Task[None]] = set()

    async def start(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="egress-"))  # 0700, and short: a socket path has 108 bytes
        self.directory = directory
        bundle = _ca_bundle()
        if bundle is not None:
            shutil.copyfile(bundle, directory / "ca.pem")
        self._server = await asyncio.start_unix_server(self._accept, directory / "proxy.sock", limit=_HEAD_LIMIT)
        return directory

    async def aclose(self) -> None:
        if self._server is not None:
            self._server.close()
        for task in list(self._tunnels):
            task.cancel()
        await asyncio.gather(*self._tunnels, return_exceptions=True)
        if self.directory is not None:
            shutil.rmtree(self.directory, ignore_errors=True)
            self.directory = None

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._tunnels.add(task)
        try:
            await self._serve(reader, writer)
        except (OSError, TimeoutError, asyncio.CancelledError):
            pass
        finally:
            self._tunnels.discard(task)
            writer.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        if self.connections > _MAX_CONNECTIONS:  # the journal must not grow with a loop in the sandbox
            if self.connections == _MAX_CONNECTIONS + 1:
                self.record("egress.refused", {"target": "*", "reason": "connection_limit"})
            await self._refuse(writer, "429 Too Many Connections", "connection_limit")
            return
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _CONNECT_TIMEOUT_S)
            method, target, _ = head.split(b"\r\n", 1)[0].decode("ascii").split(" ")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
            await self._deny(writer, "400 Bad Request", "?", "malformed_request")
            return
        if method != "CONNECT":
            await self._deny(writer, "405 Method Not Allowed", target, "only_connect")
            return
        host, _, port = target.rpartition(":")
        host = host.removeprefix("[").removesuffix("]")
        if not port.isdecimal() or int(port) not in self.ports or not self.allows(host):
            await self._deny(writer, "403 EgressForbidden", target, "egress_not_granted")
            return
        try:
            found = await asyncio.wait_for(
                asyncio.get_running_loop().getaddrinfo(host, int(port), type=socket.SOCK_STREAM), _CONNECT_TIMEOUT_S
            )
            addresses = list(dict.fromkeys(str(info[4][0]) for info in found))
        except (OSError, TimeoutError, UnicodeError):
            await self._deny(writer, "502 Bad Gateway", target, "upstream_unreachable")
            return
        if not addresses or not all(_reachable(host, address) for address in addresses):
            await self._deny(writer, "403 EgressForbidden", target, "address_not_allowed")
            return
        # Connect to the address that was checked: a second lookup could answer differently.
        for address in addresses:
            try:
                upstream, sink = await asyncio.wait_for(asyncio.open_connection(address, int(port)), _CONNECT_TIMEOUT_S)
                break
            except (OSError, TimeoutError):
                continue
        else:
            await self._deny(writer, "502 Bad Gateway", target, "upstream_unreachable")
            return
        try:
            self.record("egress.opened", {"target": target, "address": address})
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(self._pump(reader, sink), self._pump(upstream, writer))
        finally:
            sink.close()

    async def _deny(self, writer: asyncio.StreamWriter, status: str, target: str, reason: str) -> None:
        self.record("egress.refused", {"target": target[:300], "reason": reason})
        await self._refuse(writer, status, reason)

    @staticmethod
    async def _refuse(writer: asyncio.StreamWriter, status: str, reason: str) -> None:
        body = json.dumps({"error": status.partition(" ")[2], "reason": reason}).encode() + b"\n"
        writer.write(
            f"HTTP/1.1 {status}\r\nX-Praxis-Egress: {reason}\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n".encode() + body
        )
        await writer.drain()

    @staticmethod
    async def _pump(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError):
            while data := await source.read(65536):
                sink.write(data)
                await sink.drain()
            if sink.can_write_eof():
                sink.write_eof()
