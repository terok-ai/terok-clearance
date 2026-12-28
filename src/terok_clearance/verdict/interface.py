# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The ``org.terok.ClearanceVerdict1`` varlink interface.

One method — ``Apply(container, dest, action)`` returning
``(ok, stderr)`` — bridging the hardened hub to the unhardened
verdict helper that actually execs ``terok-shield allow|deny``.

The interface is dumb on purpose: the hub already did the authz
check (the verdict answers an approval of its own); the helper just
forwards to shield and passes the outcome back.  Security-critical
invariants stay on the hub side where their caller-trust story is
easiest to audit.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import TypedDict

from asyncvarlink import TypedVarlinkErrorReply, VarlinkInterface, varlinkmethod

_log = logging.getLogger(__name__)

#: Interface name used for varlink dispatch and ``varlinkctl`` introspection.
VERDICT_INTERFACE_NAME = "org.terok.ClearanceVerdict1"


class VerdictReply(TypedDict):
    """Two-field reply from ``Apply``; also the varlink IDL shape."""

    ok: bool
    stderr: str


class VerdictRefused(TypedVarlinkErrorReply, interface=VERDICT_INTERFACE_NAME, paramprefix=""):
    """Shield did not run, or refused the verdict: nothing changed, and ``reason`` says why."""

    class Parameters:
        """Typed payload for the varlink error reply."""

        reason: str

    def __str__(self) -> str:
        """Return the reason, ready for the operator."""
        return str(self.parameters["reason"])


class Verdict1Interface(VarlinkInterface, name=VERDICT_INTERFACE_NAME):
    """Minimal varlink interface served by the verdict helper.

    ``apply_verdict`` is injected so the interface stays testable
    without a live shield subprocess.  Async because the hub client
    awaits on it; the helper's implementation is async anyway.
    """

    errors = (VerdictRefused,)

    def __init__(
        self, apply_verdict: Callable[[str, str, str], Awaitable[tuple[bool, str]]]
    ) -> None:
        """Bind the verdict-dispatch callable."""
        self._apply_verdict = apply_verdict

    @varlinkmethod()
    async def Apply(  # noqa: N802
        self, *, container: str, dest: str, action: str
    ) -> VerdictReply:
        """Run ``terok-shield <action> <container> <dest>`` and report the outcome.

        ``ok=False`` says that nobody knows whether the verdict holds: shield
        failed on the way, or did not end in time.  ``stderr`` has its words.
        Any unexpected exception from the injected helper is folded into the
        same reply, so it surfaces with its text instead of as a varlink
        transport error on the hub side; ``CancelledError`` is always
        re-raised so shutdown propagates cleanly.

        Raises [`VerdictRefused`][terok_clearance.verdict.interface.VerdictRefused]
        when shield changed nothing.
        """
        try:
            ok, stderr = await self._apply_verdict(container, dest, action)
        except (asyncio.CancelledError, VerdictRefused):
            raise
        except Exception as exc:  # noqa: BLE001 - contract: never leaks
            _log.exception("unexpected verdict helper failure")
            return VerdictReply(ok=False, stderr=f"internal verdict helper error: {exc}")
        return VerdictReply(ok=bool(ok), stderr=str(stderr))
