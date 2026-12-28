# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Varlink connections of a client, one for each call or stream.

A call with a connection of its own can time out, be cancelled or lose its
peer without disturbing any other call.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import socket
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

from asyncvarlink import (
    VarlinkClientProtocol,
    VarlinkInterface,
    VarlinkInterfaceProxy,
    VarlinkTransport,
)

from terok_clearance.domain.approvals import ApprovalRefused, DecisionOutcome

#: How long a client tries to connect, and how long it waits between two tries.
_CONNECT_TIMEOUT_S = 5.0
_CONNECT_RETRY_S = 0.01


class NotConnected(ConnectionError):
    """There was no connection, so nothing was sent."""


class Connections:
    """Open connections to one socket, and close them all when their owner stops."""

    def __init__(self, socket_path: Path) -> None:
        """Remember where the server listens."""
        self._socket_path = socket_path
        self._open: set[VarlinkClientProtocol] = set()
        self._closed = False

    @contextlib.asynccontextmanager
    async def open(self, interface: type[VarlinkInterface]) -> AsyncIterator[VarlinkInterfaceProxy]:
        """Connect, and close the connection however the block ends.

        Raises [`NotConnected`][terok_clearance.wire.connections.NotConnected]
        when the server is not there or takes no connection in time, and after
        [`close`][terok_clearance.wire.connections.Connections.close].
        """
        if self._closed:
            raise NotConnected("the client has stopped")
        protocol = VarlinkClientProtocol()
        self._open.add(protocol)
        try:
            await self._connect(protocol)
            yield protocol.make_proxy(interface)
        finally:
            self._open.discard(protocol)
            protocol.close()

    async def decide(
        self,
        interface: type[VarlinkInterface],
        ask: Callable[[VarlinkInterfaceProxy], Awaitable[DecisionOutcome]],
        *,
        timeout_s: float,
    ) -> DecisionOutcome:
        """Send one decision with *ask*, once, and say what is known about it.

        Raises [`ApprovalRefused`][terok_clearance.domain.approvals.ApprovalRefused]
        when the decision had no effect: the peer refused it, or there was no
        connection.  When the answer is late, lost or unreadable, the peer may
        still have acted, so the outcome is not ``ok``.
        """
        try:
            async with self.open(interface) as peer, asyncio.timeout(timeout_s):
                return await ask(peer)
        except NotConnected as exc:
            raise ApprovalRefused(f"Nothing was sent: {exc}") from exc
        except ApprovalRefused:
            raise
        except TimeoutError:
            return DecisionOutcome(False, f"No answer in {timeout_s:g} s")
        except Exception as exc:  # noqa: BLE001 - whatever it is; the peer may have acted
            return DecisionOutcome(False, f"No clear answer: {str(exc) or type(exc).__name__}")

    def close(self) -> None:
        """Close every connection, also one that is still being made, and make no more."""
        self._closed = True
        while self._open:
            self._open.pop().close()

    async def _connect(self, protocol: VarlinkClientProtocol) -> None:
        """Connect *protocol*, and wait for a place while the server's queue is full.

        A full queue refuses a non-blocking connect at once.  asyncio takes
        that for a connection, and the first message on it is lost.  The owner
        can stop at any time, also just before the transport is in place.
        """
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            async with asyncio.timeout(_CONNECT_TIMEOUT_S):
                while (error := sock.connect_ex(str(self._socket_path))) == errno.EAGAIN:
                    if self._closed:
                        break
                    await asyncio.sleep(_CONNECT_RETRY_S)
            if error:
                raise OSError(error, os.strerror(error))
        except OSError as exc:
            sock.close()
            raise NotConnected(exc.strerror or str(exc) or "timed out") from exc
        except BaseException:
            sock.close()
            raise
        VarlinkTransport(asyncio.get_running_loop(), sock, sock, protocol)
        await asyncio.sleep(0)
        if self._closed:
            raise NotConnected("the client has stopped")
