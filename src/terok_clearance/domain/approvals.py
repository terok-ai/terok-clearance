# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""An in-memory inbox of requests that wait for an operator's decision.

An application offers requests to an
[`ApprovalInbox`][terok_clearance.domain.approvals.ApprovalInbox], shows what
the inbox holds, and hands it each decision.  The inbox runs the effect of a
decision at most once.  When nobody can say whether the effect happened, the
request stays Unknown: running it again could apply it twice.

One event loop owns an inbox, and nothing in it outlives the process.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable
from dataclasses import dataclass, replace
from enum import StrEnum
from time import monotonic
from uuid import uuid4

from terok_clearance.domain.events import VERDICT_ACTIONS, VerdictAction

#: How long a confirmed request stays in the inbox, so that every observer sees it.
APPLIED_RETENTION_S = 60.0


class ApprovalState(StrEnum):
    """How far a request has come.  Only a pending one takes a decision."""

    PENDING = "pending"
    APPLYING = "applying"
    APPLIED = "applied"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ApprovalRequest[T]:
    """One offered request.  Its subject is immutable.

    ``revision`` names this one offer, which takes one decision at most.  A
    request that can be decided again has a new revision, so a decision never
    reaches an offer that came after it.  ``reports`` says how often the source
    has reported the request.
    """

    request_id: str
    subject: T
    revision: str
    deadline: float | None = None
    state: ApprovalState = ApprovalState.PENDING
    action: str = ""
    detail: str = ""
    reports: int = 1


@dataclass(frozen=True)
class DecisionOutcome:
    """What is known about an effect: that it happened, or only that it may have."""

    ok: bool
    detail: str = ""


@dataclass(frozen=True)
class ApprovalSnapshot[T]:
    """Everything an inbox holds, and whether its source can take decisions now."""

    requests: tuple[ApprovalRequest[T], ...]
    available: bool = True
    reason: str = ""


class ApprovalRefused(ValueError):
    """The decision had no effect, so the request can be decided again."""


class ApprovalConflict(ValueError):
    """The request ID is already taken by another subject."""


class InboxFull(ValueError):
    """The inbox holds as many requests as it can."""


class ApprovalInbox[T]:
    """Hold requests of one kind, and run the effect of each decision once."""

    def __init__(
        self,
        apply: Callable[[T, VerdictAction], Awaitable[DecisionOutcome]],
        *,
        clock: Callable[[], float] = monotonic,
        capacity: int = 1024,
    ) -> None:
        """Create an empty inbox.

        Args:
            apply: Runs the effect of a decision.  It raises
                [`ApprovalRefused`][terok_clearance.domain.approvals.ApprovalRefused]
                when it changed nothing.  Any other error means that nobody
                knows.
            clock: The time that deadlines are measured in.
            capacity: The number of requests the inbox holds at most.
        """
        if capacity < 1:
            raise ValueError("Inbox capacity must be positive")
        self._apply = apply
        self._clock = clock
        self._capacity = capacity
        self._requests: dict[str, ApprovalRequest[T]] = {}
        self._observers: set[asyncio.Event] = set()
        self._available = True
        self._reason = ""

    # ── requests ───────────────────────────────────────────────────────

    def offer(
        self, request_id: str, subject: T, deadline: float | None = None
    ) -> ApprovalRequest[T]:
        """Add a request, or return the one that already has this ID and subject."""
        self.expire()
        if known := self.get(request_id):
            if known.subject != subject:
                raise ApprovalConflict(f"Request {request_id!r} has a different subject")
            return known
        if len(self._requests) >= self._capacity:
            raise InboxFull("Approval inbox is full")
        return self._put(ApprovalRequest(request_id, subject, uuid4().hex, deadline))

    def repeat(self, request_id: str, subject: T, deadline: float | None = None) -> None:
        """Count one more report of an unsettled request, so that observers show it again.

        The report brings a new deadline, and a *subject* that asks the same
        with newer details.  During a decision they wait until the effect has
        refused, which opens the request again.
        """
        self.expire()
        request = self.get(request_id)
        if request and request.state in {ApprovalState.PENDING, ApprovalState.APPLYING}:
            self._put(
                replace(request, subject=subject, deadline=deadline, reports=request.reports + 1)
            )

    def get(self, request_id: str) -> ApprovalRequest[T] | None:
        """Return the request as it is now, or ``None`` when the inbox does not hold it."""
        return self._requests.get(request_id)

    def invalidate(self, request_ids: Iterable[str]) -> None:
        """Drop requests in any state.

        An effect that is running goes on, but its outcome is no longer recorded.
        """
        if [self._requests.pop(key) for key in request_ids if key in self._requests]:
            self._publish()

    def expire(self) -> list[ApprovalRequest[T]]:
        """Drop the requests whose deadline has passed, and return them."""
        expired = [request for request in self._requests.values() if self._expired(request)]
        self.invalidate(request.request_id for request in expired)
        return expired

    def set_available(self, available: bool, reason: str = "") -> None:
        """Say whether the source takes decisions; requests stay visible while it does not."""
        if (available, reason) != (self._available, self._reason):
            self._available, self._reason = available, reason
            self._publish()

    # ── decisions ──────────────────────────────────────────────────────

    async def decide(self, revision: str, action: str) -> DecisionOutcome:
        """Run the effect of *action* for the pending request with this *revision*.

        Raises [`ApprovalRefused`][terok_clearance.domain.approvals.ApprovalRefused]
        when nothing was done.  If the effect itself refused, the request is
        pending again, with the reason and a new revision.  An outcome that is
        not ``ok``, like a cancelled call, leaves the request Unknown.
        """
        if action not in VERDICT_ACTIONS:
            raise ApprovalRefused(f"There is no action {action!r}")
        request = self._decidable(revision)
        self._put(replace(request, state=ApprovalState.APPLYING, action=action, detail=""))
        try:
            outcome = await self._run(request.subject, action)
        except ApprovalRefused as exc:
            self._settle(revision, ApprovalState.PENDING, str(exc))
            raise
        except BaseException:
            self._settle(revision, ApprovalState.UNKNOWN, "The decision was interrupted")
            raise
        state = ApprovalState.APPLIED if outcome.ok else ApprovalState.UNKNOWN
        self._settle(revision, state, outcome.detail)
        return outcome

    def _decidable(self, revision: str) -> ApprovalRequest[T]:
        """Return the pending request with this *revision*, or refuse."""
        if not self._available:
            raise ApprovalRefused(self._reason or "Approval source unavailable")
        request = self._find(revision)
        if request is None or self._expired(request):
            raise ApprovalRefused("The request is no longer open")
        if request.state is not ApprovalState.PENDING:
            raise ApprovalRefused("The request is already decided")
        return request

    def _find(self, revision: str) -> ApprovalRequest[T] | None:
        """Return the request that has this *revision*, or ``None``."""
        return next((r for r in self._requests.values() if r.revision == revision), None)

    def _settle(self, revision: str, state: ApprovalState, detail: str) -> None:
        """Record how a decision ended, unless its request was dropped in the meantime.

        A request that is pending again is a new offer.  A confirmation stays
        long enough to be seen, and an open outcome has no deadline.
        """
        claim = self._find(revision)
        if claim is None:
            return
        match state:
            case ApprovalState.PENDING:
                claim = replace(claim, action="", revision=uuid4().hex)
            case ApprovalState.APPLIED:
                claim = replace(claim, deadline=self._clock() + APPLIED_RETENTION_S)
            case ApprovalState.UNKNOWN:
                claim = replace(claim, deadline=None)
        self._put(replace(claim, state=state, detail=detail))

    async def _run(self, subject: T, action: VerdictAction) -> DecisionOutcome:
        """Run the effect; an error other than a refusal says nothing about what it did."""
        try:
            return await self._apply(subject, action)
        except ApprovalRefused:
            raise
        except Exception as exc:  # noqa: BLE001 - the outcome carries it to the operator
            return DecisionOutcome(False, str(exc) or type(exc).__name__)

    def _expired(self, request: ApprovalRequest[T]) -> bool:
        """Whether the deadline of *request* has passed.  While an effect runs, it does not count."""
        return (
            request.state is not ApprovalState.APPLYING
            and request.deadline is not None
            and request.deadline <= self._clock()
        )

    # ── observers ──────────────────────────────────────────────────────

    def snapshot(self) -> ApprovalSnapshot[T]:
        """Return everything the inbox holds now."""
        return ApprovalSnapshot(tuple(self._requests.values()), self._available, self._reason)

    async def watch(self) -> AsyncGenerator[ApprovalSnapshot[T]]:
        """Yield what the inbox holds, at once and after changes.

        A slow observer skips intermediate states, but never the present one.
        Close the iterator to stop watching.
        """
        changed = asyncio.Event()
        self._observers.add(changed)
        try:
            while True:
                changed.clear()
                yield self.snapshot()
                await changed.wait()
        finally:
            self._observers.discard(changed)

    def _put(self, request: ApprovalRequest[T]) -> ApprovalRequest[T]:
        """Record the present state of one request."""
        self._requests[request.request_id] = request
        self._publish()
        return request

    def _publish(self) -> None:
        """Wake every observer."""
        for changed in self._observers:
            changed.set()
