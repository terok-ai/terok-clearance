# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The verdict helper — a minimal varlink server wrapping ``terok-shield``.

One process, one socket, one method (``Apply``).  In the
per-container-supervisor model the helper runs inside the
[`Sandbox`][terok_sandbox.Sandbox] supervisor alongside the hub, on a
per-container socket; the standalone ``terok-clearance-hub serve-verdict``
entry point is kept for integration testing.

Stateless: no authz decisions, no approvals, no fan-out.
The hub forwards only what one of its own approvals names; the
helper exists solely to isolate the hostile exec path from the
hardened receive path.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import sys
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path

from asyncvarlink import VarlinkInterfaceRegistry, VarlinkUnixServer, create_unix_server
from asyncvarlink.serviceinterface import VarlinkServiceInterface
from terok_util import find_host_tool

from terok_clearance.verdict.interface import Verdict1Interface, VerdictRefused
from terok_clearance.verdict.socket import default_verdict_socket_path
from terok_clearance.wire.socket import bind_hardened

_log = logging.getLogger(__name__)


# ── ``terok-shield allow|deny`` exec path ─────────────────────────
#
# The exec path lives here because the verdict helper process is the
# only thing that ever calls it — and the one thing the hub *cannot*
# do under process-level hardening.  ``podman unshare nsenter nft``
# (which shield exec's under the covers) requires the caller's
# user+mount namespace to match the pause process's, and any
# seccomp-based or mount-ns-isolating sandbox breaks that setns.  The
# verdict helper runs unhardened; the hub, freed from this exec, can
# be hardened independently.

#: Upper bound on a single ``terok-shield allow|deny`` invocation.  Shield
#: holds an nft lock and can also block on a slow podman pause; clients
#: have their own reply timeout, so failing-fast here surfaces the real
#: outcome instead of letting the RPC call hang.
_SHIELD_CLI_TIMEOUT_S = 10.0

#: Cap on what we forward of shield's stderr to the hub.  Desktop popups
#: can't render multi-kilobyte bodies; clients truncate too.  Prevents a
#: shield crash dump from travelling end-to-end as a varlink error
#: parameter.
_SNIPPET_MAX_LEN = 512

#: The exit status of a ``terok-shield`` that refused a verdict and changed
#: nothing.  After any other failure the ruleset may have changed.
_SHIELD_REFUSED = 3


async def run_shield(
    shield_binary: str | None, container: str, dest: str, action: str
) -> tuple[bool, str]:
    """Invoke ``terok-shield <action> <container> <dest>``; return ``(ok, snippet)``.

    Shield gets `_SHIELD_CLI_TIMEOUT_S`, and then ends with all it has started.
    A failure or a timeout folds into ``(False, reason)``: nobody knows what
    shield did until then.  ``snippet`` has at most `_SNIPPET_MAX_LEN` characters:
    the error that shield ended with, or the start of its stderr if it named none.

    Raises [`VerdictRefused`][terok_clearance.verdict.interface.VerdictRefused]
    when shield refused the verdict, or could not be started at all.
    """
    if not shield_binary:
        raise VerdictRefused(reason="terok-shield not found on PATH")
    # A pipe would stay open as long as any child of shield does.  With a file,
    # the end of shield itself decides; in memory, a full disk cannot spoil it.
    with open(os.memfd_create("terok-shield-stderr"), "r+b") as stderr:  # NOSONAR S7493 - in memory
        try:
            proc = await asyncio.create_subprocess_exec(
                shield_binary,
                action,
                container,
                dest,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=stderr,
                start_new_session=True,
            )
        except OSError as exc:
            _log.exception("failed to spawn terok-shield")
            raise VerdictRefused(reason=f"spawn failed: {exc}") from exc
        try:
            await asyncio.wait_for(proc.wait(), timeout=_SHIELD_CLI_TIMEOUT_S)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            await proc.wait()
            _log.warning("shield %s timed out after %gs", action, _SHIELD_CLI_TIMEOUT_S)
            return False, f"timed out after {_SHIELD_CLI_TIMEOUT_S}s"
        stderr.seek(0)
        said = stderr.read().decode(errors="replace")
    _log_lines, _, error = f"\n{said}".partition("\nError: ")
    snippet = (error or said).strip()[:_SNIPPET_MAX_LEN]
    ok = proc.returncode == 0
    if not ok:
        snippet = snippet or f"terok-shield ended with status {proc.returncode}"
        _log.warning("shield %s failed: %s", action, snippet)
    if proc.returncode == _SHIELD_REFUSED:
        raise VerdictRefused(reason=snippet)
    return ok, snippet


def find_shield_binary() -> str | None:
    """Locate ``terok-shield`` — sibling venv first, then PATH, then ``None``.

    The sibling check handles the pipx / uv case where terok-shield
    ships in the same venv as terok-clearance; we prefer it over PATH
    so a shell-rc ``PATH`` shim can't redirect verdicts through a
    different installation.  ``is_file`` alone would happily return a
    non-executable artifact, so the exec-bit check prevents a broken
    install from failing every verdict instead of falling through to
    PATH's working copy.
    """
    sibling = Path(sys.executable).parent / "terok-shield"
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return str(sibling)
    return find_host_tool("terok-shield")


class VerdictServer:
    """Per-process wrapper around the ``Apply`` varlink interface.

    The hub is the only legitimate client; ``SO_PEERCRED`` on the unix
    socket rejects peers with a different UID, and
    [`bind_hardened`][terok_clearance.wire.socket.bind_hardened] leaves the
    socket mode ``0600`` for the lifetime of the server.
    """

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        shield_binary: str | None = None,
        socket_context: Callable[[], AbstractContextManager[None]] | None = None,
    ) -> None:
        """Configure the socket + shield executable path.

        *socket_context* — see
        [`ClearanceHub`][terok_clearance.ClearanceHub];
        forwarded to
        [`bind_hardened`][terok_clearance.wire.socket.bind_hardened] so
        the verdict socket can carry a custom SELinux type.
        """
        self._socket_path = socket_path or default_verdict_socket_path()
        self._shield_binary = shield_binary or find_shield_binary()
        self._socket_context = socket_context
        self._server: VarlinkUnixServer | None = None

    async def start(self) -> None:
        """Bind the varlink server and start accepting hub verdict calls."""
        registry = VarlinkInterfaceRegistry()
        registry.register_interface(Verdict1Interface(apply_verdict=self._apply))
        registry.register_interface(
            VarlinkServiceInterface(
                vendor="terok",
                product="terok-clearance-verdict",
                version=_own_version(),
                url="https://github.com/terok-ai/terok-clearance",
                registry=registry,
            )
        )

        async def _factory(path: str) -> object:
            return await create_unix_server(registry.protocol_factory, path=path)

        self._server = await bind_hardened(
            _factory,
            self._socket_path,
            "verdict",
            socket_context=self._socket_context,
        )
        _log.info("verdict helper online at %s", self._socket_path)

    async def stop(self) -> None:
        """Close the varlink server; existing in-flight Apply calls finish first."""
        if self._server is None:
            return
        self._server.close()
        with contextlib.suppress(AttributeError):
            self._server.close_clients()
        with contextlib.suppress(TimeoutError, Exception):
            await asyncio.wait_for(self._server.wait_closed(), timeout=1.0)
        self._server = None

    async def _apply(self, container: str, dest: str, action: str) -> tuple[bool, str]:
        """Forward one verdict to [`run_shield`][terok_clearance.verdict.server.run_shield], no validation."""
        return await run_shield(self._shield_binary, container, dest, action)


async def serve() -> None:
    """Bring the verdict helper online and stay up until SIGINT/SIGTERM.

    Mirrors [`terok_clearance.hub.server.serve`][terok_clearance.hub.server.serve] so the CLI layer
    can dispatch both entrypoints through the same ``asyncio.run``
    pattern.
    """
    from terok_clearance.runtime.service import configure_logging, wait_for_shutdown_signal

    configure_logging()
    server = VerdictServer()
    await server.start()
    try:
        await wait_for_shutdown_signal()
    finally:
        await server.stop()


def _own_version() -> str:
    """Return the package version for varlink ``GetInfo`` — best-effort."""
    try:
        from importlib.metadata import version

        return version("terok-clearance")
    except Exception:  # pragma: no cover - only hits if metadata is missing
        return "0.0.0"
