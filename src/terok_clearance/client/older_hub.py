# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Approvals of a hub that has no ``WatchApprovals``.

A container keeps the hub it was started with, so an upgraded UI also meets
hubs of release 0.8.4 and before.  Such a hub reports blocks and verdicts as
events, and takes a verdict for a request ID, a container and a destination.
"""

from collections.abc import Awaitable, Callable
from contextlib import aclosing
from dataclasses import dataclass, replace
from uuid import uuid4

from asyncvarlink import (
    TypedVarlinkErrorReply,
    VarlinkInterface,
    VarlinkInterfaceProxy,
    varlinkmethod,
)

from terok_clearance.domain.approvals import ApprovalRefused, ApprovalState, DecisionOutcome
from terok_clearance.domain.events import ClearanceEvent, VerdictAction
from terok_clearance.wire.interface import CLEARANCE_INTERFACE_NAME, ShieldApproval
from terok_clearance.wire.sanitize import sanitize

#: How much of shield's words goes on the screen; the hub's events carry as much.
_REASON_MAX_LEN = 512


class UnknownRequest(TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""):
    """The hub has no open request with this ID, so it ran no verdict."""

    class Parameters:
        """Typed payload for the varlink error reply."""

        request_id: str


class ShieldCliFailed(TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""):
    """Shield did not confirm the verdict; ``stderr`` holds its words."""

    class Parameters:
        """Typed payload for the varlink error reply."""

        action: str
        stderr: str


class OlderInterface(VarlinkInterface, name=CLEARANCE_INTERFACE_NAME):
    """The method that an older hub has instead of ``Decide``."""

    errors = (UnknownRequest, ShieldCliFailed)

    @varlinkmethod(return_parameter="ok")
    async def Verdict(  # noqa: N802
        self, *, container: str, request_id: str, dest: str, action: str
    ) -> bool:
        """Give the verdict *action* for *dest* of *container*."""
        raise NotImplementedError


@dataclass(frozen=True)
class OlderApproval(ShieldApproval):
    """An approval of an older hub, to be decided by its ``Verdict``.

    Such a hub has a request ID for every block.  ``request_ids`` are those of
    the blocks that ask this question; a verdict on any of them answers it.
    """

    request_ids: frozenset[str] = frozenset()

    async def verdict(self, hub: VarlinkInterfaceProxy, action: VerdictAction) -> DecisionOutcome:
        """Send the verdict to *hub* and say what is known about it.

        Such a hub passes on in its error reply what shield printed, as it is.
        """
        try:
            reply = await hub.Verdict(
                container=self.event.container,
                request_id=self.event.request_id,
                dest=self.event.target,
                action=action,
            )
        except UnknownRequest as exc:
            raise ApprovalRefused("The request is no longer open") from exc
        except ShieldCliFailed as exc:
            words = sanitize(exc.parameters["stderr"], max_len=_REASON_MAX_LEN)
            return DecisionOutcome(False, words)
        return DecisionOutcome(reply["ok"])


async def follow(
    hub: VarlinkInterfaceProxy, deliver: Callable[[list[ShieldApproval]], Awaitable[None]]
) -> None:
    """Rebuild the approvals of *hub* from its events, and *deliver* them after each one.

    The hub does not repeat old events, so what it asked before stays unknown here.
    """
    approvals: list[OlderApproval] = []
    await deliver([])
    async with aclosing(hub.Subscribe()) as replies:
        async for reply in replies:
            approvals = _after(reply["event"], approvals)
            await deliver([*approvals])


def _after(event: ClearanceEvent, approvals: list[OlderApproval]) -> list[OlderApproval]:
    """Return *approvals* as they are after *event*."""
    if event.type == "connection_blocked":
        return _asked(event, approvals)
    if event.type == "verdict_applied":
        state = ApprovalState.APPLIED if event.ok else ApprovalState.UNKNOWN
        return [
            replace(known, state=state, action=event.action, detail=event.reason)
            if event.request_id in known.request_ids
            else known
            for known in approvals
        ]
    if event.type in {"shield_down", "shield_disengaged", "container_exited"}:
        return [known for known in approvals if known.event.container != event.container]
    return approvals


def _asked(event: ClearanceEvent, approvals: list[OlderApproval]) -> list[OlderApproval]:
    """Return *approvals* with one more block: a pending question repeated, or a new one.

    A repeated question is answered under its newest request ID, which the hub
    keeps longest.  A new one takes the place of its predecessor, whose verdict
    did not open the destination.
    """
    asked = (event.container, event.target)
    same = [a for a in approvals if (a.event.container, a.event.target) == asked]
    others = [a for a in approvals if a not in same]
    ids = frozenset({event.request_id})
    if same and same[0].state == ApprovalState.PENDING:
        known = same[0]
        return [
            *others,
            replace(
                known,
                event=event,
                reports=known.reports + 1,
                request_ids=known.request_ids | ids,
            ),
        ]
    return [*others, OlderApproval(event, revision=uuid4().hex, request_ids=ids)]
