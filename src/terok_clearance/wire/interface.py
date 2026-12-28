# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The ``org.terok.Clearance1`` varlink interface: what a hub offers its UIs.

``WatchApprovals`` streams the approvals the hub holds: every blocked
destination that waits for a verdict, and what became of the recent ones.
``Decide`` answers one of them.  ``Subscribe`` streams what happens to the
container and its shield.  ``SetMute`` and ``Mutes`` choose whose blocks are
put to an operator at all.

`asyncvarlink` derives the varlink IDL from the annotations in this module, and
``varlinkctl`` can read it from a running hub.  The annotations must stay real
objects, so this module does without ``from __future__ import annotations``.
"""

from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from contextlib import aclosing
from dataclasses import dataclass
from typing import TypedDict

from asyncvarlink import TypedVarlinkErrorReply, VarlinkInterface, varlinkmethod
from asyncvarlink.serviceerrors import MethodNotFound

from terok_clearance.domain.events import ClearanceEvent

#: Interface name used for varlink dispatch and ``varlinkctl`` introspection.
#: The transport is a plain unix socket (no D-Bus daemon in the loop); the
#: name lives purely as the introspection identifier.
CLEARANCE_INTERFACE_NAME = "org.terok.Clearance1"


@dataclass(frozen=True)
class ShieldApproval:
    """One blocked destination, and how far its verdict has come.

    ``event`` is the block as the shield reported it.  ``state`` is a value of
    [`ApprovalState`][terok_clearance.domain.approvals.ApprovalState],
    ``action`` the verdict that was given, and ``detail`` says why a verdict
    did not go through.  ``revision`` goes back to the hub with the decision,
    and changes when the hub asks again.  ``reports`` counts the blocks since
    the question was put.
    """

    event: ClearanceEvent
    revision: str
    state: str = "pending"
    action: str = ""
    detail: str = ""
    reports: int = 1


class DecisionReply(TypedDict):
    """The answer to ``Decide``: whether shield confirmed the verdict, and its words if not."""

    ok: bool
    detail: str


class DecisionRefused(TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""):
    """``Decide`` changed nothing, and ``reason`` says why."""

    class Parameters:
        """Typed payload for the varlink error reply."""

        reason: str

    def __str__(self) -> str:
        """Return the reason, ready for the operator."""
        return str(self.parameters["reason"])


class UnknownContainer(TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""):
    """``SetMute`` named a container this hub does not serve.

    A per-container hub knows its container by one canonical key — the
    12-char short id every event carries — plus the aliases its launcher
    registered (the full id, the podman name).  Any other key could never
    match an event, so accepting it would report a mute while every prompt
    kept coming.  ``expected`` is the canonical key the caller should have
    used.
    """

    class Parameters:
        """Typed payload for the varlink error reply."""

        container: str
        expected: str

    def __str__(self) -> str:
        """Name the container that this hub serves."""
        return f"this hub serves {self.parameters['expected']}, not {self.parameters['container']}"


class Clearance1Interface(VarlinkInterface, name=CLEARANCE_INTERFACE_NAME):
    """The methods a hub serves, bound to the functions that do the work.

    Containers are addressed by the key their events carry in
    ``ClearanceEvent.container``: under the terok supervisor, the 12-char
    short container id — never the podman name or a task name.
    """

    errors = (DecisionRefused, UnknownContainer, MethodNotFound)

    def __init__(
        self,
        *,
        approvals: Callable[[], AsyncGenerator[list[ShieldApproval]]],
        decide: Callable[[str, str], Awaitable[DecisionReply]],
        events: Callable[[], AsyncGenerator[ClearanceEvent]],
        set_mute: Callable[[str, bool], Awaitable[bool]],
        mutes: Callable[[], Awaitable[list[str]]],
    ) -> None:
        """Bind the methods; *approvals* and *events* start one stream for each caller."""
        self._approvals = approvals
        self._decide = decide
        self._events = events
        self._set_mute = set_mute
        self._mutes = mutes

    @varlinkmethod(return_parameter="approvals", delay_generator=False)
    async def WatchApprovals(self) -> AsyncIterator[list[ShieldApproval]]:  # noqa: N802
        """Send every approval the hub holds, at once and after each change.

        Each reply is complete, so a UI that connects late or reconnects has
        missed nothing that still matters.
        """
        async with aclosing(self._approvals()) as replies:
            async for approvals in replies:
                yield approvals

    @varlinkmethod()
    async def Decide(self, *, revision: str, action: str) -> DecisionReply:  # noqa: N802
        """Give the verdict *action* (``allow`` or ``deny``) for one pending approval.

        The approval names the destination, so a caller cannot choose another
        one.  Of several callers, the first one decides.  ``ok`` is false when
        nobody can say whether shield applied the verdict.

        Raises [`DecisionRefused`][terok_clearance.wire.interface.DecisionRefused]
        when nothing was applied: the approval is not pending, or shield
        refused the verdict.  In the second case it is pending again.
        """
        return await self._decide(revision, action)

    @varlinkmethod(return_parameter="event", delay_generator=False)
    async def Subscribe(self) -> AsyncIterator[ClearanceEvent]:  # noqa: N802
        """Stream container and shield events until the connection closes.

        Events before the call are not repeated.  Approvals are not among
        them: ``WatchApprovals`` has those.
        """
        async with aclosing(self._events()) as events:
            async for event in events:
                yield event

    @varlinkmethod(return_parameter="muted")
    async def SetMute(self, *, container: str, muted: bool) -> bool:  # noqa: N802
        """Stop (``muted``) or resume prompting for *container*'s refusals.

        *container* is the key the container's events carry — the 12-char
        short id under the terok supervisor.  A hub that knows which
        container it serves refuses any other key with
        [`UnknownContainer`][terok_clearance.wire.interface.UnknownContainer]
        rather than parking it where no event will ever match.

        Returns the mute state now in force.  Muting suppresses the question
        only: the connection was refused by the shield before the hub ever
        saw it.  Nothing is auto-allowed, and nothing is auto-denied either —
        a mute changes what an operator is asked, not what the firewall did.

        The mute does not decide whether the refusal is recorded either.
        The reader still writes it to the container's audit log while the
        task's shield audit is enabled.  With audit off, a muted refusal
        leaves no record at all: no prompt and no audit line.
        """
        return await self._set_mute(container, muted)

    @varlinkmethod(return_parameter="containers")
    async def Mutes(self) -> list[str]:  # noqa: N802
        """Return the containers whose prompts this hub is dropping, sorted.

        The read-back half of ``SetMute``, in the same keys events carry.  A
        hub restart returns to its launch default, so a UI that remembered
        its own last request would drift; asking the hub cannot.  Hubs that
        predate this method answer ``org.varlink.service.MethodNotFound`` —
        callers show that as "unknown", never as "not muted".
        """
        return await self._mutes()
