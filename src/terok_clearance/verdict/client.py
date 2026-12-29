# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The hub's side of the verdict helper."""

from __future__ import annotations

import asyncio
from pathlib import Path

from asyncvarlink import VarlinkInterfaceProxy

from terok_clearance.domain.approvals import ApprovalRefused, DecisionOutcome
from terok_clearance.domain.events import VerdictAction
from terok_clearance.verdict.interface import Verdict1Interface, VerdictRefused
from terok_clearance.verdict.socket import default_verdict_socket_path
from terok_clearance.wire.connections import Connections

#: How long the helper may take to answer: a little more than it gives shield.
_HELPER_TIMEOUT_S = 15.0


class VerdictClient:
    """Have the verdict helper run ``terok-shield``, one verdict after the other.

    Shield lets one change at a time through to a container's rules.  A verdict
    that only waited for that would use up its own time.
    """

    def __init__(self, *, socket_path: Path | None = None) -> None:
        """Remember the helper's socket; the default is [`default_verdict_socket_path`][terok_clearance.verdict.socket.default_verdict_socket_path]."""
        self._connections = Connections(socket_path or default_verdict_socket_path())
        self._turn = asyncio.Lock()

    async def apply(self, container: str, dest: str, action: VerdictAction) -> DecisionOutcome:
        """Run one verdict, once.

        Raises [`ApprovalRefused`][terok_clearance.ApprovalRefused] when it had
        no effect: shield refused it, or the helper cannot be reached.
        """

        async def ask(helper: VarlinkInterfaceProxy) -> DecisionOutcome:
            try:
                reply = await helper.Apply(container=container, dest=dest, action=action)
            except VerdictRefused as exc:
                raise ApprovalRefused(str(exc)) from exc
            return DecisionOutcome(reply["ok"], reply["stderr"])

        async with self._turn:
            return await self._connections.decide(
                Verdict1Interface, ask, timeout_s=_HELPER_TIMEOUT_S
            )

    async def stop(self) -> None:
        """Start no more verdicts; one that shield is running goes on."""
        self._connections.close()
