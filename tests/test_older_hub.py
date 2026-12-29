# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""ClearanceClient against a hub of release 0.8.4, which reports blocks and verdicts as events.

The interface of that release is written out here, so that the tests hold the
client to what such a hub says on the wire.
"""

import asyncio
from collections.abc import AsyncGenerator, AsyncIterator
from pathlib import Path

import pytest
from asyncvarlink import (
    TypedVarlinkErrorReply,
    VarlinkInterface,
    VarlinkInterfaceRegistry,
    create_unix_server,
    varlinkmethod,
)

from terok_clearance.client.client import ClearanceClient
from terok_clearance.domain.approvals import ApprovalRefused
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.wire.interface import ShieldApproval

from .conftest import CONTAINER, DEST_IP, DOMAIN, DOMAIN_ALT, eventually

INTERFACE = "org.terok.Clearance1"
OTHER_CONTAINER = "sandbox-beta"


class UnknownRequest(TypedVarlinkErrorReply, interface=INTERFACE, paramprefix=""):
    """The hub has no such request."""

    class Parameters:
        """What the error carries."""

        request_id: str


class ShieldCliFailed(TypedVarlinkErrorReply, interface=INTERFACE, paramprefix=""):
    """Shield failed."""

    class Parameters:
        """What the error carries."""

        action: str
        stderr: str


class _OlderHub(VarlinkInterface, name=INTERFACE):
    """The hub: it streams what the test reports, and records the verdicts it is given."""

    def __init__(self) -> None:
        """Start without subscribers."""
        self._subscribers: list[asyncio.Queue[ClearanceEvent]] = []
        self.verdicts: list[tuple[str, str, str, str]] = []
        self.error: TypedVarlinkErrorReply | None = None

    @varlinkmethod(return_parameter="event", delay_generator=False)
    async def Subscribe(self) -> AsyncIterator[ClearanceEvent]:  # noqa: N802
        """Stream the events from now on."""
        self._subscribers.append(queue := asyncio.Queue())
        while True:
            yield await queue.get()

    @varlinkmethod(return_parameter="ok")
    async def Verdict(  # noqa: N802
        self, *, container: str, request_id: str, dest: str, action: str
    ) -> bool:
        """Record the verdict, and answer as the test has chosen."""
        self.verdicts.append((container, request_id, dest, action))
        if self.error:
            raise self.error
        return True

    async def subscribed(self) -> None:
        """Wait until both streams of a client are there."""
        await eventually(lambda: len(self._subscribers) == 2)

    def report(self, type_: str, request_id: str = "", **fields: object) -> None:
        """Send one event to every subscriber."""
        event = ClearanceEvent(type_, **{"container": CONTAINER} | fields, request_id=request_id)
        for queue in self._subscribers:
            queue.put_nowait(event)

    def block(self, request_id: str, **fields: object) -> None:
        """Report a blocked connection."""
        details = {"dest": DEST_IP, "domain": DOMAIN, "port": 443, "proto": 6} | fields
        self.report("connection_blocked", request_id, **details)


class _Ui:
    """A client of the hub, and the approvals it was told last."""

    def __init__(self, path: Path) -> None:
        """Prepare a client for the hub at *path*."""
        self.client = ClearanceClient(socket_path=path)
        self.approvals: list[ShieldApproval] | None = None

    async def take(self, approvals: list[ShieldApproval] | None) -> None:
        """Keep the present approvals."""
        self.approvals = approvals

    async def ignore(self, _event: ClearanceEvent) -> None:
        """Take no notice of an event."""

    async def one(self, **expected: object) -> ShieldApproval:
        """Wait until there is one approval, with the *expected* fields, and return it."""

        def holds() -> bool:
            return len(self.approvals or ()) == 1 and all(
                getattr(self.approvals[0], name) == value for name, value in expected.items()
            )

        await eventually(holds)
        return self.approvals[0]


@pytest.fixture
async def hub(tmp_path: Path) -> AsyncGenerator[_OlderHub]:
    """A running hub."""
    hub = _OlderHub()
    registry = VarlinkInterfaceRegistry()
    registry.register_interface(hub)
    server = await create_unix_server(registry.protocol_factory, path=str(tmp_path / "hub.sock"))
    try:
        yield hub
    finally:
        server.close()
        server.close_clients()


@pytest.fixture
async def ui(hub: _OlderHub, tmp_path: Path) -> AsyncGenerator[_Ui]:
    """A client that follows the hub."""
    ui = _Ui(tmp_path / "hub.sock")
    await ui.client.start(ui.ignore, on_approvals=ui.take)
    await hub.subscribed()
    try:
        yield ui
    finally:
        await ui.client.stop()


async def test_a_repeated_block_is_one_approval(hub: _OlderHub, ui: _Ui) -> None:
    """Blocks become approvals; the same destination again counts, another one is asked apart."""
    assert ui.approvals == []

    hub.block("reader:1")
    first = await ui.one(state="pending", reports=1)
    hub.block("reader:2", port=80)
    again = await ui.one(state="pending", reports=2)
    hub.block("reader:3", domain=DOMAIN_ALT)
    await eventually(lambda: len(ui.approvals) == 2)

    assert first.event.domain == DOMAIN
    assert again.revision == first.revision
    assert {approval.event.domain for approval in ui.approvals} == {DOMAIN, DOMAIN_ALT}


@pytest.mark.parametrize(("domain", "dest"), [(DOMAIN, DOMAIN), ("", DEST_IP)])
async def test_a_decision_names_the_newest_request(
    hub: _OlderHub, ui: _Ui, domain: str, dest: str
) -> None:
    """``Verdict`` gets the container, the last request ID, and the name or else the address."""
    hub.block("reader:1", domain=domain)
    hub.block("reader:2", domain=domain)
    approval = await ui.one(reports=2)

    assert (await ui.client.decide(approval, "deny")).ok
    assert hub.verdicts == [(CONTAINER, "reader:2", dest, "deny")]


async def test_an_error_of_shield_is_not_confirmed(hub: _OlderHub, ui: _Ui) -> None:
    """``ShieldCliFailed`` leaves the effect open, and its words reach the operator, safe to show."""
    hub.block("reader:1")
    hub.error = ShieldCliFailed(action="allow", stderr="nft\x1b[2J\nlock" + "!" * 600)

    outcome = await ui.client.decide(await ui.one(), "allow")

    assert not outcome.ok
    assert outcome.detail.startswith("nft [2J lock!!!")
    assert len(outcome.detail) == 512


async def test_an_unknown_request_is_refused(hub: _OlderHub, ui: _Ui) -> None:
    """``UnknownRequest`` says that the hub did nothing."""
    hub.block("reader:1")
    hub.error = UnknownRequest(request_id="reader:1")

    with pytest.raises(ApprovalRefused, match="no longer open"):
        await ui.client.decide(await ui.one(), "allow")


@pytest.mark.parametrize(("ok", "state"), [(True, "applied"), (False, "unknown")])
async def test_a_verdict_settles_until_the_next_block(
    hub: _OlderHub, ui: _Ui, ok: bool, state: str
) -> None:
    """Whoever gave it, a verdict ends the question, and a later block is a new question."""
    hub.block("reader:1")
    asked = await ui.one(state="pending")

    hub.report("verdict_applied", "reader:1", action="allow", ok=ok, reason="" if ok else "lock")
    await ui.one(state=state, action="allow", detail="" if ok else "lock")

    hub.block("reader:2")
    again = await ui.one(state="pending", action="", detail="", reports=1)
    assert again.revision != asked.revision


async def test_a_verdict_settles_a_question_that_was_repeated_meanwhile(
    hub: _OlderHub, ui: _Ui
) -> None:
    """The verdict on an earlier request of a question answers the whole question."""
    hub.block("reader:1")
    hub.block("reader:2")
    await ui.one(reports=2)

    hub.report("verdict_applied", "reader:1", action="allow", ok=True)

    await ui.one(state="applied")


@pytest.mark.parametrize("event", ["shield_down", "shield_disengaged", "container_exited"])
async def test_the_end_of_a_shield_drops_the_approvals_of_its_container(
    hub: _OlderHub, ui: _Ui, event: str
) -> None:
    """Approvals of another container stay, and other events drop none."""
    hub.block("reader:1")
    hub.block("reader:2", container=OTHER_CONTAINER)
    hub.report("shield_up")
    hub.report("container_started")
    hub.block("reader:3")
    await eventually(lambda: [approval.reports for approval in ui.approvals] == [1, 2])

    hub.report(event)

    assert (await ui.one()).event.container == OTHER_CONTAINER
