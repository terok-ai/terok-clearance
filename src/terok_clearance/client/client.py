# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The client side of ``org.terok.Clearance1``: follow one hub, and answer it.

[`ClearanceClient`][terok_clearance.client.client.ClearanceClient] hands the
hub's events and approvals to callbacks and knows nothing about how they are
shown; that is the job of [`EventSubscriber`][terok_clearance.EventSubscriber].
A caller that follows no hub mutes a container with
[`set_container_mute`][terok_clearance.client.client.set_container_mute] and
reads the mutes back with
[`container_mutes`][terok_clearance.client.client.container_mutes].
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from contextlib import aclosing
from pathlib import Path

from asyncvarlink import VarlinkInterfaceProxy
from asyncvarlink.serviceerrors import MethodNotFound

from terok_clearance.client import older_hub
from terok_clearance.domain.approvals import ApprovalRefused, DecisionOutcome
from terok_clearance.domain.events import ClearanceEvent, VerdictAction
from terok_clearance.wire.connections import Connections
from terok_clearance.wire.interface import Clearance1Interface, DecisionRefused, ShieldApproval
from terok_clearance.wire.socket import default_clearance_socket_path

_log = logging.getLogger(__name__)

#: How long a hub may take to answer a decision.  Its verdict helper gets less.
_DECISION_TIMEOUT_S = 30.0

#: How long a hub may take to answer a question about its mutes.
_MUTE_TIMEOUT_S = 5.0

#: The pause before a new connection to a lost hub: it doubles up to the maximum,
#: so that a hub that comes back is found soon and one that is gone costs little.
_FIRST_PAUSE_S = 1.0
_LONGEST_PAUSE_S = 10.0

EventCallback = Callable[[ClearanceEvent], Awaitable[None]]
ApprovalCallback = Callable[[list[ShieldApproval] | None], Awaitable[None]]


async def set_container_mute(socket_path: Path, container: str, muted: bool) -> bool:
    """Mute or unmute one container's prompts over a single short-lived connection.

    For callers with no live subscription — a CLI verb, a one-off action — that
    want the RPC without the streams `ClearanceClient.start` opens.

    *container* is the key the hub's events carry in ``ClearanceEvent.container``:
    under the terok supervisor, the 12-char short container id — never the
    podman name, and never a task name.  The supervisor's per-container hub
    sits at ``$XDG_RUNTIME_DIR/terok/clearance/<short id>/hub.sock``, so the
    same id addresses both the socket and the mute.

    Returns the state the hub now holds.  Raises when the hub cannot be
    reached or refuses the call (``UnknownContainer`` for a key it does not
    serve): a one-shot caller has nothing else to tell the operator, and a
    guess would put a mute on screen that the hub never applied.
    """
    return await _set_mute(Connections(socket_path), container, muted)


async def container_mutes(socket_path: Path) -> frozenset[str]:
    """Read back which containers one hub is not prompting about.

    The query half of [`set_container_mute`][terok_clearance.client.client.set_container_mute],
    over its own short-lived connection, in the keys events carry (the 12-char
    short id under the terok supervisor).  An empty set is the hub saying
    nothing is muted.

    Raises when the hub cannot be reached, and when it predates ``Mutes()``
    (a varlink ``org.varlink.service.MethodNotFound`` error).  Either way the
    state is unknown, which a caller must show as unknown — never as audible.
    """
    return await _mutes(Connections(socket_path))


class ClearanceClient:
    """Follow one hub, across its restarts, and send it decisions.

    [`start`][terok_clearance.client.client.ClearanceClient.start] opens two
    streams, the hub's events and its approvals.  Every other call has a
    connection of its own, so a slow verdict holds up neither a stream nor
    another verdict.
    """

    def __init__(self, *, socket_path: Path | None = None) -> None:
        """Remember the hub's socket; the default is [`default_clearance_socket_path`][terok_clearance.default_clearance_socket_path]."""
        self._socket_path = socket_path or default_clearance_socket_path()
        self._connections = Connections(self._socket_path)
        self._streams: list[asyncio.Task[None]] = []
        self._reconnect_now = asyncio.Event()

    # ── streams ────────────────────────────────────────────────────────

    async def start(
        self, on_event: EventCallback, *, on_approvals: ApprovalCallback | None = None
    ) -> None:
        """Follow the hub until [`stop`][terok_clearance.client.client.ClearanceClient.stop].

        Raises when no hub answers now.  Later the client reconnects by itself.

        Args:
            on_event: Gets each container and shield event.  Events from the
                time without a connection are lost.
            on_approvals: Gets every approval the hub holds, at once and after
                each change, and ``None`` while there is no hub.
        """
        async with self._connections.open(Clearance1Interface):
            pass

        async def events(hub: VarlinkInterfaceProxy) -> None:
            async with aclosing(hub.Subscribe()) as replies:
                async for reply in replies:
                    await _deliver(on_event, reply["event"])

        self._streams = [asyncio.create_task(self._follow(events))]
        if on_approvals is not None:
            stream = self._follow(lambda hub: _follow_approvals(hub, on_approvals))
            self._streams.append(asyncio.create_task(stream))

    async def stop(self) -> None:
        """End both streams and every call that still waits for an answer."""
        for stream in self._streams:
            stream.cancel()
        await asyncio.gather(*self._streams, return_exceptions=True)
        self._streams.clear()
        self._connections.close()

    def poke_reconnect(self) -> None:
        """Try a lost hub again now instead of at the end of the pause."""
        self._reconnect_now.set()

    async def _follow(self, stream: Callable[[VarlinkInterfaceProxy], Awaitable[None]]) -> None:
        """Run *stream* on a connection, and on a new one whenever it ends."""
        pause = _FIRST_PAUSE_S
        while True:
            try:
                async with self._connections.open(Clearance1Interface) as hub:
                    pause = _FIRST_PAUSE_S
                    await stream(hub)
            except OSError as exc:
                _log.info("no clearance hub (%s); trying again in %g s", exc, pause)
            except Exception:
                _log.exception("clearance stream failed; trying again in %g s", pause)
            try:
                async with asyncio.timeout(pause):
                    await self._reconnect_now.wait()
                self._reconnect_now.clear()
                pause = _FIRST_PAUSE_S
            except TimeoutError:
                pause = min(2 * pause, _LONGEST_PAUSE_S)

    # ── calls ──────────────────────────────────────────────────────────

    async def decide(self, approval: ShieldApproval, action: VerdictAction) -> DecisionOutcome:
        """Send one decision, once.

        Raises [`ApprovalRefused`][terok_clearance.ApprovalRefused] when it had
        no effect, with the reason.  An outcome that is not ``ok`` means that
        nobody knows whether shield applied the verdict.
        """
        if isinstance(approval, older_hub.OlderApproval):
            return await self._connections.decide(
                older_hub.OlderInterface,
                lambda hub: approval.verdict(hub, action),
                timeout_s=_DECISION_TIMEOUT_S,
            )

        async def ask(hub: VarlinkInterfaceProxy) -> DecisionOutcome:
            try:
                reply = await hub.Decide(revision=approval.revision, action=action)
            except DecisionRefused as exc:
                raise ApprovalRefused(str(exc)) from exc
            return DecisionOutcome(**reply)

        return await self._connections.decide(
            Clearance1Interface, ask, timeout_s=_DECISION_TIMEOUT_S
        )

    async def set_mute(self, container: str, muted: bool) -> bool | None:
        """Mute or unmute *container*'s prompts via the hub's ``SetMute`` RPC.

        *container* is the key the hub's events carry in
        ``ClearanceEvent.container`` — the 12-char short id under the terok
        supervisor, never a podman or task name.

        Returns the mute state the hub now holds, or ``None`` when the call
        did not land: no hub, a connection that dropped under the call, or a
        refusal such as ``UnknownContainer``.  ``None`` means the state is
        unknown — the reason is logged at WARNING — and a UI must say so
        rather than claim either state.
        """
        return await self._answer(_set_mute(self._connections, container, muted))

    async def mutes(self) -> frozenset[str] | None:
        """Read back which containers the hub is not prompting about, via ``Mutes()``.

        Returns the set in the keys events carry — empty when nothing is
        muted — or ``None`` when it cannot be known: no hub, a dropped
        connection, or a hub that predates ``Mutes()``.  ``None`` must read as
        "unknown", never as "not muted"; the reason is logged at WARNING.
        """
        return await self._answer(_mutes(self._connections))

    async def _answer[T](self, call: Awaitable[T]) -> T | None:
        """Return the hub's answer, or ``None`` and a log line when there is none."""
        try:
            async with asyncio.timeout(_MUTE_TIMEOUT_S):
                return await call
        except Exception as exc:  # noqa: BLE001 - whatever it is; there is no answer
            reason = str(exc) or type(exc).__name__
            _log.warning("clearance hub %s gave no answer: %s", self._socket_path, reason)
            return None


async def _set_mute(connections: Connections, container: str, muted: bool) -> bool:
    """Send one mute, and return the state the hub now holds."""
    async with connections.open(Clearance1Interface) as hub:
        reply = await hub.SetMute(container=container, muted=muted)
    return bool(reply["muted"])


async def _mutes(connections: Connections) -> frozenset[str]:
    """Ask the hub which containers are muted."""
    async with connections.open(Clearance1Interface) as hub:
        reply = await hub.Mutes()
    return frozenset(reply["containers"])


async def _follow_approvals(hub: VarlinkInterfaceProxy, deliver: ApprovalCallback) -> None:
    """Hand *hub*'s approvals to *deliver*, and ``None`` once the connection has ended."""
    try:
        async with aclosing(hub.WatchApprovals()) as replies:
            async for reply in replies:
                await _deliver(deliver, reply["approvals"])
    except MethodNotFound:
        await older_hub.follow(hub, lambda approvals: _deliver(deliver, approvals))
    finally:
        await _deliver(deliver, None)


async def _deliver[T](callback: Callable[[T], Awaitable[None]], value: T) -> None:
    """Call back; a callback that fails must not end the stream it is fed from."""
    try:
        await callback(value)
    except Exception:
        _log.exception("clearance callback failed for %r", value)
