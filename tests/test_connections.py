# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""A decision is sent once over a connection of its own, and its outcome is never guessed."""

from __future__ import annotations

import asyncio
import json
import socket
from collections.abc import AsyncIterator, Iterator
from contextlib import suppress
from pathlib import Path

import pytest
from asyncvarlink import VarlinkInterfaceProxy

from terok_clearance.domain.approvals import ApprovalRefused, DecisionOutcome
from terok_clearance.verdict.interface import Verdict1Interface
from terok_clearance.wire import connections as connections_module
from terok_clearance.wire.connections import Connections

from .conftest import CONTAINER, eventually, open_sockets

ACCEPTED = b'{"parameters":{"ok":true,"stderr":""}}\0'

#: What the server does with a request, by the destination that the request names.
#: ``HELD`` gets its answer when the test releases it, and any other one at once.
HELD = "held.example"
HANGS_UP = "hangs-up.example"
ANSWERS = {
    HANGS_UP: b"",
    "untyped-error.example": b'{"error":"org.example.Broken","parameters":{}}\0',
    "not-json.example": b"?\0",
    "wrong-shape.example": b'{"parameters":{"ok":"yes"}}\0',
}


class _Server:
    """A varlink peer with a listen queue of one, which records what it is asked."""

    def __init__(self, path: Path) -> None:
        """Prepare a server for *path*."""
        self.path = path
        self.requests: list[str] = []
        self.release = asyncio.Event()

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Answer the one request of a connection."""
        with suppress(asyncio.IncompleteReadError, ConnectionError):
            request = json.loads((await reader.readuntil(b"\0"))[:-1])
            dest = request["parameters"]["dest"]
            self.requests.append(dest)
            if dest == HELD:
                await self.release.wait()
            writer.write(ANSWERS.get(dest, ACCEPTED))
            await writer.drain()
        writer.close()


@pytest.fixture
async def server(tmp_path: Path) -> AsyncIterator[_Server]:
    """A running server."""
    server = _Server(tmp_path / "server.sock")
    listener = await asyncio.start_unix_server(server.serve, str(server.path), backlog=1)
    try:
        yield server
    finally:
        server.release.set()
        listener.close()
        async with asyncio.timeout(2):
            await listener.wait_closed()


@pytest.fixture
def full_queue(tmp_path: Path) -> Iterator[Path]:
    """The socket of a server that accepts nothing and has no place left in its queue."""
    path = tmp_path / "full.sock"
    waiting = []
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(0)
        while True:
            waiting.append(client := socket.socket(socket.AF_UNIX))
            client.setblocking(False)
            if client.connect_ex(str(path)):
                break
        yield path
    for client in waiting:
        client.close()


async def _decide(
    connections: Connections, dest: str = "good.example", *, timeout_s: float = 2.0
) -> DecisionOutcome:
    """Send one decision about *dest*."""

    async def ask(peer: VarlinkInterfaceProxy) -> DecisionOutcome:
        reply = await peer.Apply(container=CONTAINER, dest=dest, action="allow")
        return DecisionOutcome(reply["ok"], reply["stderr"])

    return await connections.decide(Verdict1Interface, ask, timeout_s=timeout_s)


# ── delivery ───────────────────────────────────────────────────────────


async def test_simultaneous_decisions_all_land(server: _Server) -> None:
    """More decisions than the server's queue has places all arrive, each once."""
    connections = Connections(server.path)
    dests = [f"host-{n}.example" for n in range(40)]

    outcomes = await asyncio.gather(*(_decide(connections, dest) for dest in dests))

    assert all(outcome.ok for outcome in outcomes)
    assert sorted(server.requests) == sorted(dests)


@pytest.mark.parametrize("path", ["absent.sock", "refusing.sock"])
async def test_without_a_server_nothing_is_sent(tmp_path: Path, path: str) -> None:
    """A missing socket, and one that nobody listens on, refuse the decision."""
    with socket.socket(socket.AF_UNIX) as unheard:
        unheard.bind(str(tmp_path / "refusing.sock"))
        with pytest.raises(ApprovalRefused, match="Nothing was sent"):
            await _decide(Connections(tmp_path / path))


async def test_a_queue_that_stays_full_is_a_refusal(
    full_queue: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A decision that gets no connection in time was not sent."""
    monkeypatch.setattr(connections_module, "_CONNECT_TIMEOUT_S", 0.05)
    with pytest.raises(ApprovalRefused, match="Nothing was sent"):
        await _decide(Connections(full_queue))


@pytest.mark.parametrize("dest", [HELD, HANGS_UP, "untyped-error.example"])
async def test_a_decision_without_a_clear_answer_is_not_confirmed(
    server: _Server, dest: str
) -> None:
    """No answer, a lost one and an unknown error say nothing about the effect; nothing repeats."""
    outcome = await _decide(Connections(server.path), dest, timeout_s=0.05)

    assert not outcome.ok
    assert outcome.detail
    assert server.requests == [dest]


@pytest.mark.parametrize("dest", ["not-json.example", "wrong-shape.example"])
async def test_an_unreadable_answer_is_not_confirmed(server: _Server, dest: str) -> None:
    """An answer that cannot be read says nothing about the effect either."""
    outcome = await _decide(Connections(server.path), dest)

    assert not outcome.ok
    assert server.requests == [dest]


# ── independence ───────────────────────────────────────────────────────


@pytest.mark.parametrize("ending", ["fails", "is cancelled", "times out"])
async def test_the_end_of_one_call_leaves_the_others_alone(server: _Server, ending: str) -> None:
    """A call that ends early takes no other call of the same owner with it."""
    connections = Connections(server.path)
    async with asyncio.TaskGroup() as calls:
        other = calls.create_task(_decide(connections, HELD))
        await eventually(lambda: server.requests == [HELD])
        first = calls.create_task(
            _decide(
                connections,
                HANGS_UP if ending == "fails" else HELD,
                timeout_s=0.05 if ending == "times out" else 2,
            )
        )
        await eventually(lambda: len(server.requests) == 2)
        if ending == "is cancelled":
            first.cancel()
        await asyncio.wait([first])
        assert not other.done()
        server.release.set()

    assert other.result().ok


@pytest.mark.parametrize("stage", ["queue", "handover", "answer"])
async def test_a_cancelled_call_closes_its_socket(
    server: _Server, full_queue: Path, stage: str
) -> None:
    """Cancelling leaves no socket, whether the call waits for a place, is just connected or asks."""
    before = open_sockets()
    call = asyncio.create_task(
        _decide(Connections(full_queue if stage == "queue" else server.path), HELD)
    )
    if stage == "handover":  # the call connects in its first step and is cancelled right after it
        asyncio.get_running_loop().call_soon(call.cancel)
    else:
        await eventually(lambda: open_sockets() > before)
        if stage == "answer":
            await eventually(lambda: server.requests)
        call.cancel()

    with pytest.raises(asyncio.CancelledError):
        await call

    server.release.set()
    await eventually(lambda: open_sockets() == before)
    assert server.requests == ([HELD] if stage == "answer" else [])


# ── closing ────────────────────────────────────────────────────────────


async def test_close_ends_a_call_that_waits_for_its_answer(server: _Server) -> None:
    """The peer may still act on what it was sent, so the outcome is not confirmed."""
    connections = Connections(server.path)
    call = asyncio.create_task(_decide(connections, HELD))
    await eventually(lambda: server.requests)

    connections.close()

    async with asyncio.timeout(1):
        assert not (await call).ok


async def test_close_ends_a_call_that_waits_for_a_place(full_queue: Path) -> None:
    """A call that has no connection yet ends as well, without sending anything."""
    before = open_sockets()
    connections = Connections(full_queue)
    call = asyncio.create_task(_decide(connections))
    await eventually(lambda: open_sockets() > before)

    connections.close()

    async with asyncio.timeout(0.5):
        with pytest.raises(ApprovalRefused, match="Nothing was sent"):
            await call


async def test_close_right_after_the_connect_sends_nothing(server: _Server) -> None:
    """A connection that is just made when its owner stops carries no decision any more."""
    connections = Connections(server.path)
    call = asyncio.create_task(_decide(connections))
    asyncio.get_running_loop().call_soon(connections.close)

    with pytest.raises(ApprovalRefused, match="Nothing was sent"):
        await call
    assert server.requests == []


async def test_a_call_after_close_sends_nothing(server: _Server) -> None:
    """An owner that has stopped decides nothing more."""
    connections = Connections(server.path)
    connections.close()

    with pytest.raises(ApprovalRefused, match="Nothing was sent"):
        await _decide(connections)
    assert server.requests == []
