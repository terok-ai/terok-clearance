# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""End-to-end ClearanceClient ↔ ClearanceHub tests over a real varlink socket.

Spins a [`ClearanceHub`][terok_clearance.ClearanceHub] on a throwaway unix socket in a
per-test-temp directory, points a [`ClearanceClient`][terok_clearance.ClearanceClient] at it, and
exercises both streams and the calls.  The reader→hub
side is driven by a raw unix-socket writer (mimicking terok-shield's
``SocketEmitter``) so the tests don't depend on any real reader
subprocess.

Shield exec is stubbed at the hub level so no actual ``terok-shield``
binary is spawned.
"""

from __future__ import annotations

import asyncio
import json
import socket
from collections.abc import AsyncIterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import terok_clearance.client.client as client_module
from terok_clearance.client.client import (
    ClearanceClient,
    container_mutes,
    set_container_mute,
)
from terok_clearance.client.subscriber import EventSubscriber
from terok_clearance.domain.approvals import ApprovalRefused, DecisionOutcome
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.hub.server import ClearanceHub
from terok_clearance.wire.interface import ShieldApproval, UnknownContainer

from .conftest import (
    CONTAINER,
    CONTAINER_FULL_ID,
    CONTAINER_NAME,
    CONTAINER_SHORT_ID,
    DEST_IP,
    DOMAIN,
    DOMAIN_ALT,
    OTHER_SHORT_ID,
    TIER_REFUSAL_ADVICE,
    TIER_REFUSAL_STDERR,
    eventually,
    open_sockets,
)

# ── Fixtures ──────────────────────────────────────────────────────────


@dataclass
class _Received:
    """What the two callbacks of a client were given, in order."""

    events: list[ClearanceEvent] = field(default_factory=list)
    approvals: list[list[ShieldApproval] | None] = field(default_factory=list)

    async def on_event(self, event: ClearanceEvent) -> None:
        """Take one event."""
        self.events.append(event)

    async def on_approvals(self, approvals: list[ShieldApproval] | None) -> None:
        """Take the present approvals."""
        self.approvals.append(approvals)

    async def approval(self, **expected: object) -> ShieldApproval:
        """Wait until the hub holds one approval, with the *expected* fields, and return it."""

        def holds() -> bool:
            now = self.approvals[-1] if self.approvals else None
            return len(now or ()) == 1 and all(
                getattr(now[0], name) == value for name, value in expected.items()
            )

        await eventually(holds)
        return self.approvals[-1][0]

    async def event(self, type_: str) -> None:
        """Wait until the last event is a *type_*."""
        await eventually(lambda: self.events and self.events[-1].type == type_)


async def _start_hub(runtime_dir: Path, **options: object) -> ClearanceHub:
    """Start a [`ClearanceHub`][terok_clearance.ClearanceHub] with a stubbed shield exec."""
    h = ClearanceHub(
        clearance_socket=runtime_dir / "clearance.sock",
        reader_socket=runtime_dir / "reader.sock",
        **options,
    )
    h._verdict_client.apply = AsyncMock(return_value=DecisionOutcome(True))
    await h.start()
    return h


async def _connected(hub: ClearanceHub) -> None:
    """Wait until *hub* serves an event stream, so that no event can be missed."""
    await eventually(lambda: hub._subscribers)


@pytest.fixture
async def hub(private_runtime_dir: Path) -> AsyncIterator[ClearanceHub]:
    """A started hub for any container, where every verdict succeeds."""
    h = await _start_hub(private_runtime_dir)
    try:
        yield h
    finally:
        await h.stop()


@pytest.fixture
async def client(hub: ClearanceHub) -> AsyncIterator[tuple[ClearanceClient, _Received]]:
    """A connected [`ClearanceClient`][terok_clearance.ClearanceClient] + what it has received."""
    received = _Received()
    c = ClearanceClient(socket_path=hub._clearance_socket)
    await c.start(received.on_event, on_approvals=received.on_approvals)
    await _connected(hub)
    try:
        yield c, received
    finally:
        await c.stop()


def _emit_reader_event(sock_path: Path, *payloads: dict) -> None:
    """Write JSON lines to the hub's reader socket — same shape the real reader uses."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(str(sock_path))
    s.sendall("".join(json.dumps(payload) + "\n" for payload in payloads).encode())
    s.close()


def _pending(request_id: str, container: str = CONTAINER_SHORT_ID, domain: str = DOMAIN) -> dict:
    """A reader ``pending`` line keyed the way the shield reader keys it: by short id."""
    return {
        "type": "pending",
        "container": container,
        "id": request_id,
        "dest": DEST_IP,
        "port": 443,
        "proto": 6,
        "domain": domain,
    }


# ── Streams ───────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_connection_blocked_reaches_subscriber(
    hub: ClearanceHub, client: tuple[ClearanceClient, _Received]
) -> None:
    """A reader 'pending' event surfaces as an approval, and only as that."""
    _, received = client
    _emit_reader_event(
        hub._reader_socket,
        _pending(f"{CONTAINER}:1", CONTAINER),
        {"type": "container_started", "container": CONTAINER},
    )
    block = (await received.approval(state="pending")).event
    assert block.container == CONTAINER
    assert block.request_id == f"{CONTAINER}:1"
    assert block.domain == DOMAIN
    await received.event("container_started")
    assert len(received.events) == 1


@pytest.mark.asyncio
async def test_multiple_event_types_flow_through(
    hub: ClearanceHub, client: tuple[ClearanceClient, _Received]
) -> None:
    """Lifecycle + shield-state events land with the right discriminator, in order."""
    _, received = client
    types = ["container_started", "shield_down", "container_exited"]
    _emit_reader_event(
        hub._reader_socket, *({"type": type_, "container": CONTAINER} for type_ in types)
    )
    await received.event("container_exited")
    assert [e.type for e in received.events] == types


# ── Decisions ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("outcome", "state"),
    [(DecisionOutcome(True), "applied"), (DecisionOutcome(False, "nft lock"), "unknown")],
)
async def test_verdict_outcome_returns_and_fans_out(
    hub: ClearanceHub,
    client: tuple[ClearanceClient, _Received],
    outcome: DecisionOutcome,
    state: str,
) -> None:
    """The caller gets the outcome of shield, and every subscriber sees it."""
    hub._verdict_client.apply = AsyncMock(return_value=outcome)
    c, received = client
    _emit_reader_event(hub._reader_socket, _pending(f"{CONTAINER}:1", CONTAINER))

    assert await c.decide(await received.approval(), "allow") == outcome

    await received.approval(state=state, action="allow", detail=outcome.detail)
    hub._verdict_client.apply.assert_awaited_once_with(CONTAINER, DOMAIN, "allow")


@pytest.mark.asyncio
@pytest.mark.parametrize("wrong", ["revision", "action"])
async def test_verdict_that_fits_no_approval_is_refused(
    hub: ClearanceHub, client: tuple[ClearanceClient, _Received], wrong: str
) -> None:
    """An old revision and an unknown action reach no shield."""
    c, received = client
    _emit_reader_event(hub._reader_socket, _pending(f"{CONTAINER}:1", CONTAINER))
    asked = await received.approval()
    if wrong == "revision":
        asked = replace(asked, revision="of an earlier hub")

    with pytest.raises(ApprovalRefused):
        await c.decide(asked, "maybe" if wrong == "action" else "allow")

    hub._verdict_client.apply.assert_not_awaited()
    await received.approval(state="pending")


@pytest.mark.asyncio
async def test_a_tier_refusal_explains_itself_in_the_popup(hub: ClearanceHub) -> None:
    """The security tier's "use an override" line reaches the operator, not just a log.

    The whole path: the reader's prompt, the operator's Allow click, the
    subscriber's ``Decide``, shield's refusal, and the hub's approval, which
    is pending again and can be answered once more.
    """
    hub._verdict_client.apply = AsyncMock(side_effect=ApprovalRefused(TIER_REFUSAL_STDERR))
    notifier = AsyncMock()
    notifier.notify = AsyncMock(return_value=1)
    subscriber = EventSubscriber(notifier, socket_path=hub._clearance_socket)
    await subscriber.start()
    try:
        _emit_reader_event(hub._reader_socket, _pending(f"{CONTAINER}:1", CONTAINER))
        await eventually(lambda: notifier.on_action.await_count)
        click = notifier.on_action.await_args.args[1]
        click("allow")
        await eventually(lambda: TIER_REFUSAL_ADVICE in notifier.notify.await_args.kwargs["body"])
        popup = notifier.notify.await_args.kwargs
    finally:
        await subscriber.stop()

    assert popup["summary"] == f"Blocked: {DOMAIN}"
    assert [action for action, _ in popup["actions"]] == ["allow", "deny"]


# ── Client lifecycle ──────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_start_without_a_hub_raises_and_leaves_nothing(tmp_path: Path) -> None:
    """A hub that is down at the start is an error, and no stream keeps trying."""
    tasks, sockets = asyncio.all_tasks(), open_sockets()
    c = ClearanceClient(socket_path=tmp_path / "absent.sock")

    with pytest.raises(OSError):
        await c.start(AsyncMock(), on_approvals=AsyncMock())

    assert asyncio.all_tasks() == tasks
    assert open_sockets() == sockets


@pytest.mark.asyncio
async def test_stop_ends_the_streams_and_the_calls(
    hub: ClearanceHub, client: tuple[ClearanceClient, _Received]
) -> None:
    """After ``stop`` nothing of the client runs, and a verdict on its way is not confirmed."""
    c, received = client
    _emit_reader_event(hub._reader_socket, _pending(f"{CONTAINER}:1", CONTAINER))
    asked = await received.approval()
    release = asyncio.Event()

    async def slow(*_: str) -> DecisionOutcome:
        await release.wait()
        return DecisionOutcome(True)

    hub._verdict_client.apply = slow
    decision = asyncio.create_task(c.decide(asked, "allow"))
    await received.approval(state="applying")

    await c.stop()

    async with asyncio.timeout(1):
        assert not (await decision).ok
    release.set()
    await eventually(lambda: not _client_tasks())


@pytest.mark.asyncio
async def test_stop_during_the_start_leaves_no_stream(hub: ClearanceHub) -> None:
    """A client that is stopped while it connects does not come to life afterwards."""
    c = ClearanceClient(socket_path=hub._clearance_socket)
    starting = asyncio.create_task(c.start(AsyncMock(), on_approvals=AsyncMock()))
    stopping = asyncio.create_task(c.stop())
    await asyncio.gather(starting, stopping, return_exceptions=True)
    try:
        assert not _client_tasks()
    finally:
        await c.stop()


def _client_tasks() -> list[asyncio.Task]:
    """The tasks that run code of a client."""
    return [
        task
        for task in asyncio.all_tasks()
        if task.get_coro().__qualname__.startswith("ClearanceClient.")
    ]


# ── Reconnect loop ────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_reconnects_after_hub_restart(
    private_runtime_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both streams find the next hub; there are no approvals in between, and all of them after."""
    monkeypatch.setattr(client_module, "_FIRST_PAUSE_S", 0.01)
    received = _Received()
    hub_1 = await _start_hub(private_runtime_dir)
    c = ClearanceClient(socket_path=hub_1._clearance_socket)
    await c.start(received.on_event, on_approvals=received.on_approvals)
    _emit_reader_event(hub_1._reader_socket, _pending(f"{CONTAINER}:1"))
    await received.approval()

    # Drop the hub, stand a fresh one up on the same path.
    await hub_1.stop()
    await eventually(lambda: received.approvals[-1] is None)
    hub_2 = await _start_hub(private_runtime_dir)
    try:
        _emit_reader_event(
            hub_2._reader_socket,
            _pending(f"{CONTAINER}:2"),
            _pending(f"{CONTAINER}:3", domain=DOMAIN_ALT),
        )
        await eventually(lambda: len(received.approvals[-1] or ()) == 2)
        await _connected(hub_2)
        _emit_reader_event(
            hub_2._reader_socket, {"type": "container_started", "container": CONTAINER}
        )
        await received.event("container_started")
    finally:
        await c.stop()
        await hub_2.stop()


@pytest.mark.asyncio
async def test_a_connection_that_worked_resets_the_pause(
    private_runtime_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a long outage, an idle hub that restarts is found as soon as after the first loss."""
    monkeypatch.setattr(client_module, "_FIRST_PAUSE_S", 0.01)
    monkeypatch.setattr(client_module, "_LONGEST_PAUSE_S", 60)
    time = asyncio.get_running_loop().time
    hub = await _start_hub(private_runtime_dir)
    c = ClearanceClient(socket_path=hub._clearance_socket)
    await c.start(AsyncMock())
    try:
        await _connected(hub)
        await hub.stop()
        outage = time() + 0.35  # by now the pause has grown to 0.32 s, and the next one is 0.64 s
        await eventually(lambda: time() > outage)
        hub = await _start_hub(private_runtime_dir)
        await _connected(hub)

        for _ in range(2):
            await hub.stop()
            hub = await _start_hub(private_runtime_dir)
            async with asyncio.timeout(0.3):
                await _connected(hub)
    finally:
        await c.stop()
        await hub.stop()


@pytest.mark.asyncio
async def test_poke_reconnect_cuts_the_pause(
    private_runtime_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A poke makes both streams try again at once, however long the pause still is."""
    monkeypatch.setattr(client_module, "_FIRST_PAUSE_S", 60)
    received = _Received()
    hub = await _start_hub(private_runtime_dir)
    c = ClearanceClient(socket_path=hub._clearance_socket)
    await c.start(received.on_event, on_approvals=received.on_approvals)
    try:
        await _connected(hub)
        await eventually(lambda: received.approvals)
        await hub.stop()
        await eventually(lambda: received.approvals[-1] is None)
        hub = await _start_hub(private_runtime_dir)

        c.poke_reconnect()

        await _connected(hub)
        await eventually(lambda: received.approvals[-1] == [])
    finally:
        await c.stop()
        await hub.stop()


@pytest.mark.asyncio
async def test_poke_reconnect_is_noop_when_healthy(
    hub: ClearanceHub, client: tuple[ClearanceClient, _Received]
) -> None:
    """Poking a connected client must not disturb its live streams."""
    c, received = client
    c.poke_reconnect()
    _emit_reader_event(
        hub._reader_socket,
        {"type": "container_started", "container": CONTAINER},
        _pending(f"{CONTAINER}:1"),
    )
    await received.event("container_started")
    await received.approval()
    assert None not in received.approvals


@pytest.mark.asyncio
async def test_callback_exception_is_logged_but_stream_survives(hub: ClearanceHub) -> None:
    """A raising callback ends neither stream — what comes next still arrives."""
    on_event = AsyncMock(side_effect=[RuntimeError("first event blows up"), None])
    on_approvals = AsyncMock(side_effect=[RuntimeError("first list blows up"), None])
    c = ClearanceClient(socket_path=hub._clearance_socket)
    await c.start(on_event, on_approvals=on_approvals)
    try:
        await _connected(hub)
        await eventually(lambda: on_approvals.await_count == 1)
        _emit_reader_event(
            hub._reader_socket,
            {"type": "container_started", "container": CONTAINER},
            {"type": "shield_up", "container": CONTAINER},
            _pending(f"{CONTAINER}:1"),
        )
        await eventually(lambda: on_event.await_count == on_approvals.await_count == 2)
        assert on_event.await_args.args[0].type == "shield_up"
        assert len(on_approvals.await_args.args[0]) == 1
    finally:
        await c.stop()


# ── Mute: identity, read-back and failure semantics ───────────────────


@pytest.fixture
async def container_hub(private_runtime_dir: Path) -> AsyncIterator[ClearanceHub]:
    """A started hub built for one container, as the supervisor builds it, seeded muted."""
    h = await _start_hub(
        private_runtime_dir,
        container=CONTAINER_SHORT_ID,
        aliases=(CONTAINER_FULL_ID, CONTAINER_NAME),
        muted=[CONTAINER_SHORT_ID],
    )
    try:
        yield h
    finally:
        await h.stop()


@pytest.mark.asyncio
async def test_set_mute_stops_the_prompts_end_to_end(
    hub: ClearanceHub, client: tuple[ClearanceClient, _Received]
) -> None:
    """A muted container's refusal never reaches the subscriber; unmuting restores it."""
    c, received = client

    assert await c.set_mute(CONTAINER_SHORT_ID, True) is True
    _emit_reader_event(
        hub._reader_socket,
        _pending(f"{CONTAINER_SHORT_ID}:1"),
        {"type": "container_started", "container": CONTAINER_SHORT_ID},
    )
    await received.event("container_started")

    assert await c.set_mute(CONTAINER_SHORT_ID, False) is False
    _emit_reader_event(hub._reader_socket, _pending(f"{CONTAINER_SHORT_ID}:2"))
    approval = await received.approval()
    assert (approval.event.request_id, approval.reports) == (f"{CONTAINER_SHORT_ID}:2", 1)


@pytest.mark.asyncio
async def test_client_reads_the_mute_set_back(
    hub: ClearanceHub, client: tuple[ClearanceClient, _Received]
) -> None:
    """``mutes()`` reports the hub's state in the keys events carry."""
    c, _ = client

    assert await c.mutes() == frozenset()
    await c.set_mute(CONTAINER_SHORT_ID, True)

    assert await c.mutes() == frozenset({CONTAINER_SHORT_ID})


@pytest.mark.asyncio
async def test_set_mute_without_a_connection_is_unknown(tmp_path: Path) -> None:
    """With no connection the hub heard nothing, so the answer is "unknown", not a guess."""
    c = ClearanceClient(socket_path=tmp_path / "absent.sock")

    assert await c.set_mute(CONTAINER_SHORT_ID, True) is None
    assert await c.mutes() is None


@pytest.mark.asyncio
async def test_set_mute_refused_by_the_hub_is_unknown(container_hub: ClearanceHub) -> None:
    """A refused mute must not be reported as applied — the prompts are still coming."""
    c = ClearanceClient(socket_path=container_hub._clearance_socket)

    assert await c.set_mute(OTHER_SHORT_ID, True) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(b"", id="dropped"),
        pytest.param(
            b'{"error":"org.varlink.service.MethodNotFound","parameters":{"method":"Mutes"}}\0',
            id="predates",
        ),
    ],
)
async def test_mute_without_an_answer_is_unknown(tmp_path: Path, reply: bytes) -> None:
    """A hub that went away mid-call, or that has no such method, is never "not muted"."""

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\0")
        writer.write(reply)
        writer.close()

    c = ClearanceClient(socket_path=tmp_path / "hub.sock")
    async with await asyncio.start_unix_server(answer, str(tmp_path / "hub.sock")):
        assert await c.set_mute(CONTAINER_SHORT_ID, True) is None
        assert await c.mutes() is None


@pytest.mark.asyncio
async def test_stop_ends_a_mute_call(tmp_path: Path) -> None:
    """The call that still waits is over, and a later one sends nothing."""
    asked: list[bytes] = []

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        asked.append(await reader.readuntil(b"\0"))
        await reader.read()
        writer.close()

    c = ClearanceClient(socket_path=tmp_path / "hub.sock")
    async with (
        asyncio.timeout(1),
        await asyncio.start_unix_server(silent, str(tmp_path / "hub.sock")),
    ):
        muting = asyncio.create_task(c.set_mute(CONTAINER_SHORT_ID, True))
        await eventually(lambda: asked)

        await c.stop()

        assert await muting is None
        assert await c.mutes() is None
    assert len(asked) == 1


@pytest.mark.asyncio
async def test_one_shots_need_no_subscription(hub: ClearanceHub) -> None:
    """Mute and read-back each run over their own connection, with no event stream open."""
    sock = hub._clearance_socket

    assert await set_container_mute(sock, CONTAINER_SHORT_ID, True) is True
    assert await container_mutes(sock) == frozenset({CONTAINER_SHORT_ID})
    assert await set_container_mute(sock, CONTAINER_SHORT_ID, False) is False
    assert await container_mutes(sock) == frozenset()


@pytest.mark.asyncio
async def test_one_shots_raise_when_the_hub_is_unreachable(private_runtime_dir: Path) -> None:
    """A one-shot caller has nothing else to show, so an absent hub is an error."""
    absent = private_runtime_dir / "absent.sock"

    with pytest.raises(OSError):
        await set_container_mute(absent, CONTAINER_SHORT_ID, True)
    with pytest.raises(OSError):
        await container_mutes(absent)


@pytest.mark.asyncio
async def test_launch_default_mutes_from_the_first_event(
    container_hub: ClearanceHub,
) -> None:
    """A hub seeded muted drops the first refusal, and says so when asked."""
    received = _Received()
    c = ClearanceClient(socket_path=container_hub._clearance_socket)
    await c.start(received.on_event, on_approvals=received.on_approvals)
    try:
        await _connected(container_hub)
        _emit_reader_event(
            container_hub._reader_socket,
            _pending(f"{CONTAINER_SHORT_ID}:1"),
            {"type": "container_started", "container": CONTAINER_SHORT_ID},
        )
        await received.event("container_started")
        assert await c.mutes() == frozenset({CONTAINER_SHORT_ID})
        assert not any(received.approvals)
    finally:
        await c.stop()


@pytest.mark.asyncio
async def test_one_shot_mute_by_alias_lands_on_the_short_id(
    container_hub: ClearanceHub,
) -> None:
    """The podman name is a registered alias: it unmutes the short id, the key events carry."""
    sock = container_hub._clearance_socket

    assert await set_container_mute(sock, CONTAINER_NAME, False) is False

    assert await container_mutes(sock) == frozenset()


@pytest.mark.asyncio
async def test_one_shot_mute_of_a_foreign_container_raises(
    container_hub: ClearanceHub,
) -> None:
    """A key this hub cannot match comes back as UnknownContainer, not as a quiet success."""
    from asyncvarlink import VarlinkErrorReply

    sock = container_hub._clearance_socket

    with pytest.raises(VarlinkErrorReply) as excinfo:
        await set_container_mute(sock, OTHER_SHORT_ID, True)

    assert excinfo.value.name == UnknownContainer.name
    assert await container_mutes(sock) == frozenset({CONTAINER_SHORT_ID})


@pytest.mark.asyncio
async def test_host_side_events_reach_subscribers_under_the_short_id(
    container_hub: ClearanceHub,
) -> None:
    """A shield drop sent under the podman name arrives keyed like every reader event."""
    received = _Received()
    c = ClearanceClient(socket_path=container_hub._clearance_socket)
    await c.start(received.on_event)
    try:
        await _connected(container_hub)
        _emit_reader_event(
            container_hub._reader_socket,
            {"type": "shield_down", "container": CONTAINER_NAME},
            {"type": "shield_up", "container": CONTAINER_SHORT_ID},
        )
        await received.event("shield_up")

        assert [(e.type, e.container) for e in received.events] == [
            ("shield_down", CONTAINER_SHORT_ID),
            ("shield_up", CONTAINER_SHORT_ID),
        ]
    finally:
        await c.stop()


@pytest.mark.asyncio
async def test_event_subscriber_hands_mute_calls_to_its_client() -> None:
    """``EventSubscriber`` owns one hub connection, so both mute calls go straight through it."""
    client = SimpleNamespace(
        set_mute=AsyncMock(return_value=True),
        mutes=AsyncMock(return_value=frozenset({CONTAINER_SHORT_ID})),
    )
    subscriber = EventSubscriber(MagicMock(), client=client)  # type: ignore[arg-type]

    assert await subscriber.set_mute(CONTAINER_SHORT_ID, True) is True
    assert await subscriber.mutes() == frozenset({CONTAINER_SHORT_ID})
    client.set_mute.assert_awaited_once_with(CONTAINER_SHORT_ID, True)
