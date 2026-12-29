# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Show approvals as notifications, and pass on what the operator chooses.

An [`ApprovalPresenter`][terok_clearance.notifications.approvals.ApprovalPresenter]
mirrors one source of approvals, an inbox in the same process or a hub behind a
socket, on any [`Notifier`][terok_clearance.notifications.protocol.Notifier].
The application says how one of its approvals reads, as an
[`ApprovalPrompt`][terok_clearance.notifications.approvals.ApprovalPrompt], and
how a decision is carried out.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any

from dbus_fast import Variant

from terok_clearance.domain.approvals import (
    ApprovalRefused,
    ApprovalRequest,
    ApprovalSnapshot,
    ApprovalState,
    DecisionOutcome,
)
from terok_clearance.domain.events import VERDICT_ACTIONS, VerdictAction
from terok_clearance.notifications.protocol import Notifier

_log = logging.getLogger(__name__)

#: The title of a decided approval: on its way, confirmed, and without a confirmation.
_HEADINGS = {
    ApprovalState.APPLYING: {"allow": "Allowing", "deny": "Denying"},
    ApprovalState.APPLIED: {"allow": "Allowed", "deny": "Denied"},
    ApprovalState.UNKNOWN: {"allow": "Allow not confirmed", "deny": "Deny not confirmed"},
}

_UNKNOWN_HINT = "It may or may not have taken effect. Check before you rely on it."

#: A question stays on the screen until it is settled.  Its confirmation is brief.
_ATTENTION = {"urgency": Variant("y", 2), "resident": Variant("b", True)}
_CONFIRMATION = {"urgency": Variant("y", 1), "transient": Variant("b", True)}

#: How long closing waits for the notifier to take its notifications off the screen.
_CLOSE_TIMEOUT_S = 1.0


@dataclass(frozen=True)
class ApprovalPrompt:
    """How one approval reads, and what the operator can answer.

    The texts must be safe to show.  ``heading`` goes before the title while
    the approval waits for an answer.  The identity fields go to the notifier
    as they are.
    """

    title: str
    body: str = ""
    heading: str = "Pending"
    actions: tuple[VerdictAction, ...] = VERDICT_ACTIONS
    container_id: str = ""
    container_name: str = ""
    project: str = ""
    task_id: str = ""
    task_name: str = ""


@dataclass(eq=False)
class _Row[T]:
    """One approval: what its source says, what was decided here, and what is on the screen.

    ``source`` is ``None`` once the source no longer lists the approval.
    ``own`` is a decision made here, for as long as the source has no later
    word on it.  ``shown`` is the revision on the screen with the arguments of
    its ``notify``; they are empty until that has succeeded.  It is ``None``
    while the approval has never been on the screen.  ``notification_id`` is 0
    while it is not there now, for example because the user dismissed it.
    """

    source: ApprovalRequest[T] | None
    own: ApprovalRequest[T] | None = None
    shown: tuple[str, dict[str, Any]] | None = None
    notification_id: int = 0

    @property
    def request(self) -> ApprovalRequest[T] | None:
        """The approval as it is to be shown, or ``None`` when it is over."""
        return self.own or self.source

    @property
    def asks(self) -> bool:
        """Whether the approval waits for an answer."""
        return self.request is not None and self.request.state is ApprovalState.PENDING

    def settle(self) -> None:
        """Forget the own decision once the source has a later word on it.

        The source says how the decision ended, or asks again: under a new
        revision, or with another report after the decision has ended.  When it
        has dropped the approval, only a confirmation ends the decision.
        """
        own, source = self.own, self.source
        if own is None:
            return
        if source is None:
            settled = own.state is ApprovalState.APPLIED
        else:
            settled = (
                source.state in {ApprovalState.APPLIED, ApprovalState.UNKNOWN}
                or source.revision != own.revision
                or (own.state is not ApprovalState.APPLYING and source.reports > own.reports)
            )
        if settled:
            self.own = None

    def conclude(self, claim: ApprovalRequest[T], state: ApprovalState, detail: str) -> None:
        """Keep how the own decision *claim* ended, unless the source was faster."""
        if self.own is claim:
            reports = self.source.reports if self.source else claim.reports
            self.own = replace(claim, state=state, detail=detail, reports=reports)
            self.settle()


class ApprovalPresenter[T]:
    """Keep one notification per approval, and send every choice of the operator once.

    The notifications follow in the background, so a slow desktop holds up
    neither the source nor a decision.
    """

    def __init__(
        self,
        notifier: Notifier,
        *,
        describe: Callable[[T], ApprovalPrompt],
        decide: Callable[[ApprovalRequest[T], VerdictAction], Awaitable[DecisionOutcome]],
        notify_applied: bool = True,
        max_questions: int | None = None,
        more_hint: str = "",
    ) -> None:
        """Bind the presenter to its notifier, which stays the caller's to disconnect.

        Args:
            notifier: Where the notifications go.
            describe: Words the approval of one subject.
            decide: Carries out one decision.  It raises
                [`ApprovalRefused`][terok_clearance.ApprovalRefused] when the
                decision had no effect.  After any other error the outcome is
                shown as not confirmed.
            notify_applied: Whether a confirmed decision is shown as well.
            max_questions: How many approvals ask for an answer at a time.  The
                others wait, the oldest first, and one notification says so.
                GNOME 46 keeps three notifications of an application and drops
                the oldest, so 2 is the most that works everywhere.
            more_hint: The text of that notification, like how to list them all.
        """
        self._notifier = notifier
        self._describe = describe
        self._decide = decide
        self._notify_applied = notify_applied
        self._max_questions = max_questions
        self._more_hint = more_hint
        self._more_id = 0
        self._rows: dict[str, _Row[T]] = {}
        self._available = True
        self._reason = ""
        self._closed = False
        self._leave_unknown = False
        self._changed = False
        self._rendering: asyncio.Task[None] | None = None
        self._decisions: set[asyncio.Task[None]] = set()

    def update(self, snapshot: ApprovalSnapshot[T]) -> None:
        """Take over everything the source lists now.

        An approval that is no longer listed is over, and its notification
        goes.  A decision made here without a confirmation stays until the
        source asks again.  While the source is not available, its approvals
        take no decision.
        """
        if self._closed:
            return
        self._available, self._reason = snapshot.available, snapshot.reason
        listed = {request.request_id: request for request in snapshot.requests}
        for request_id, row in tuple(self._rows.items()):
            row.source = listed.pop(request_id, None)
            row.settle()
            if row.shown is None and (
                row.request is None or row.request.state is ApprovalState.APPLIED
            ):
                del self._rows[request_id]
        for request_id, request in listed.items():
            if request.state is not ApprovalState.APPLIED:
                self._rows[request_id] = _Row(request)
        self._render_soon()

    async def close(self, *, leave_unknown: bool = False) -> None:
        """Take every notification off the screen, and drop the decisions that are on their way.

        With *leave_unknown*, a decision without a confirmation stays on the
        screen until the user closes it.  It has no buttons, so it needs no
        process behind it.  A dropped decision is one of these.
        """
        self._closed, self._leave_unknown = True, leave_unknown
        for decision in self._decisions:
            decision.cancel()
        self._render_soon()
        try:
            async with asyncio.timeout(_CLOSE_TIMEOUT_S):
                while busy := self._unfinished():
                    await asyncio.wait(busy)
        except TimeoutError:
            for task in self._unfinished():
                task.cancel()

    def _unfinished(self) -> set[asyncio.Task[None]]:
        """The background tasks that still run."""
        return {t for t in (self._rendering, *self._decisions) if t and not t.done()}

    # ── notifications ──────────────────────────────────────────────────

    def _render_soon(self) -> None:
        """Have one background task bring the notifications in line with the rows."""
        self._changed = True
        if self._rendering is None or self._rendering.done():
            self._rendering = asyncio.create_task(self._render())

    async def _render(self) -> None:
        """Update each notification that says something else than its row, until none does."""
        while self._changed:
            self._changed = False
            waiting = False
            for request_id, row in tuple(self._rows.items()):
                try:
                    if self._has_to_wait(row):
                        waiting = True
                    else:
                        await self._show(row)
                except Exception:
                    _log.exception("cannot show approval %s", request_id)
            try:
                await self._show_more(waiting)
            except Exception:
                _log.exception("cannot show that more approvals are waiting")

    def _has_to_wait(self, row: _Row[T]) -> bool:
        """Whether the question of *row* is to come on the screen, and there are enough."""
        request = row.request
        if self._max_questions is None or self._closed or request is None or not row.asks:
            return False
        if row.notification_id or row.shown == (request.revision, self._notification(request)):
            return False  # it is on the screen, or was dismissed and says nothing new
        asked = sum(r.asks and r.notification_id != 0 for r in self._rows.values())
        return asked >= self._max_questions

    async def _show_more(self, waiting: bool) -> None:
        """Say once that approvals are *waiting*, for as long as they do."""
        if waiting and not self._more_id:
            self._more_id = await self._notifier.notify(
                "More requests are waiting", self._more_hint, timeout_ms=0
            )
        elif self._more_id and not waiting:
            await self._notifier.close(self._more_id)
            self._more_id = 0

    async def _show(self, row: _Row[T]) -> None:
        """Send, replace or close the notification of one row.

        A new revision is sent even when it reads the same, because a button
        decides only the revision it was shown for.  A confirmation only follows
        a question that was on the screen.
        """
        request = self._left_behind(row.request) if self._closed else row.request
        if request is None or (
            request.state is ApprovalState.APPLIED
            and not (self._notify_applied and row.shown is not None)
        ):
            if row.shown is not None and row.notification_id:
                await self._notifier.close(row.notification_id)
            row.shown, row.notification_id = None, 0
            return
        revision, wanted = request.revision, self._notification(request)
        if row.shown == (revision, wanted):
            return
        row.shown = (revision, {})
        try:
            row.notification_id = await self._notifier.notify(
                **wanted, replaces_id=row.notification_id
            )
        except Exception:
            if not row.notification_id:
                row.shown = None
            raise
        row.shown = (revision, wanted)
        if wanted["actions"]:
            await self._notifier.on_action(
                row.notification_id, lambda action: self._choose(row, revision, action)
            )
        await self._notifier.on_dismiss(row.notification_id, lambda: self._dismissed(row))

    def _left_behind(self, request: ApprovalRequest[T] | None) -> ApprovalRequest[T] | None:
        """What stays on the screen after closing: a decision that nobody has confirmed."""
        if request is None or not self._leave_unknown:
            return None
        if request.state is ApprovalState.APPLYING:
            detail = "Interrupted before the answer came."
            request = replace(request, state=ApprovalState.UNKNOWN, detail=detail)
        return request if request.state is ApprovalState.UNKNOWN else None

    def _dismissed(self, row: _Row[T]) -> None:
        """Give the place of a notification that the user dismissed to the next question.

        One that the desktop dropped keeps its place.  Otherwise a desktop with
        little room would push out one question after the other.
        """
        row.notification_id = 0
        self._render_soon()

    def _notification(self, request: ApprovalRequest[T]) -> dict[str, Any]:
        """Word one approval as arguments of ``notify``."""
        pending = request.state is ApprovalState.PENDING
        applied = request.state is ApprovalState.APPLIED
        prompt = self._describe(request.subject)
        heading = prompt.heading if pending else _HEADINGS[request.state][request.action]
        paragraphs = (
            prompt.body,
            f"Reported {request.reports} times." if pending and request.reports > 1 else "",
            _UNKNOWN_HINT if request.state is ApprovalState.UNKNOWN else "",
            request.detail,
            "" if applied or self._available else self._reason,
        )
        buttons = tuple((action, action.capitalize()) for action in prompt.actions)
        return {
            "summary": f"{heading}: {prompt.title}",
            "body": "\n".join(filter(None, paragraphs)),
            "actions": buttons if pending and self._available else (),
            "timeout_ms": -1 if applied else 0,
            "hints": _CONFIRMATION if applied else _ATTENTION,
            "container_id": prompt.container_id,
            "container_name": prompt.container_name,
            "project": prompt.project,
            "task_id": prompt.task_id,
            "task_name": prompt.task_name,
            "state": heading.lower() if applied else request.state.value,
        }

    # ── decisions ──────────────────────────────────────────────────────

    def _choose(self, row: _Row[T], revision: str, action: str) -> None:
        """Take one click, unless what it was for was answered or withdrawn in the meantime."""
        request = row.request
        if self._closed or not self._available or request is None:
            return
        if request.revision != revision or request.state is not ApprovalState.PENDING:
            return
        if action not in self._describe(request.subject).actions:
            return
        row.own = claim = replace(request, state=ApprovalState.APPLYING, action=action, detail="")
        self._render_soon()
        decision = asyncio.create_task(self._send(row, claim, request, action))
        self._decisions.add(decision)
        decision.add_done_callback(self._decisions.discard)

    async def _send(
        self,
        row: _Row[T],
        claim: ApprovalRequest[T],
        request: ApprovalRequest[T],
        action: VerdictAction,
    ) -> None:
        """Have one decision carried out, once, and keep what is known about it in *row*."""
        try:
            outcome = await self._decide(request, action)
        except ApprovalRefused as exc:
            if row.own is claim:
                row.own = None
                if row.source and row.source.state is ApprovalState.PENDING:
                    row.source = replace(row.source, detail=str(exc))
        except Exception as exc:
            _log.exception("decision for request %s failed", request.request_id)
            row.conclude(claim, ApprovalState.UNKNOWN, str(exc) or type(exc).__name__)
        else:
            state = ApprovalState.APPLIED if outcome.ok else ApprovalState.UNKNOWN
            row.conclude(claim, state, outcome.detail)
        self._render_soon()
