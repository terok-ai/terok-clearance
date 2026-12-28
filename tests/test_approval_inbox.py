# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""An inbox runs each decision at most once, and every observer sees what became of it."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import aclosing, asynccontextmanager
from dataclasses import dataclass, replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from terok_clearance.domain.approvals import (
    APPLIED_RETENTION_S,
    ApprovalConflict,
    ApprovalInbox,
    ApprovalRefused,
    ApprovalRequest,
    ApprovalState,
    DecisionOutcome,
    InboxFull,
)

DEADLINE_S = 5.0
REQUEST_ID = "request-one"


@dataclass(frozen=True)
class Subject:
    """What an embedding application asks about; the inbox only hands it on."""

    target: str = "target-one"


@pytest.fixture
def clock() -> SimpleNamespace:
    """The inbox's time, which moves only when a test says so."""
    return SimpleNamespace(now=10.0)


@pytest.fixture
def effect() -> AsyncMock:
    """The effect of a decision, which succeeds unless a test says otherwise."""
    return AsyncMock(return_value=DecisionOutcome(True))


@pytest.fixture
def inbox(effect: AsyncMock, clock: SimpleNamespace) -> ApprovalInbox[Subject]:
    """An empty inbox on the test's clock, with room for two requests."""
    return ApprovalInbox(effect, clock=lambda: clock.now, capacity=2)


@asynccontextmanager
async def applying(
    inbox: ApprovalInbox[Subject], effect: AsyncMock, request: ApprovalRequest[Subject]
) -> AsyncIterator[tuple[asyncio.Task[DecisionOutcome], asyncio.Event]]:
    """Hold *effect* in the middle of a decision until the yielded event is set.

    A return value of *effect* that is an exception is raised instead.
    """
    entered, release = asyncio.Event(), asyncio.Event()

    async def apply(*_: object) -> DecisionOutcome:
        entered.set()
        await release.wait()
        if isinstance(effect.return_value, Exception):
            raise effect.return_value
        return effect.return_value

    effect.side_effect = apply
    decision = asyncio.create_task(inbox.decide(request.revision, "allow"))
    try:
        async with asyncio.timeout(DEADLINE_S):
            await entered.wait()
            yield decision, release
    finally:
        decision.cancel()
        await asyncio.gather(decision, return_exceptions=True)


# ── Requests ──────────────────────────────────────────────────────────


def test_an_offer_repeated_is_the_same_request(inbox: ApprovalInbox[Subject]) -> None:
    """Neither the deadline nor the subject of a request changes once it is offered."""
    request = inbox.offer(REQUEST_ID, Subject(), 20.0)

    assert inbox.offer(REQUEST_ID, Subject(), 50.0) is request
    with pytest.raises(ApprovalConflict):
        inbox.offer(REQUEST_ID, Subject("other"))
    assert inbox.snapshot().requests == (request,)


def test_an_offer_after_the_deadline_is_a_new_request(
    inbox: ApprovalInbox[Subject], clock: SimpleNamespace
) -> None:
    """What nobody answered in time neither comes back nor takes any room."""
    late, _ = inbox.offer(REQUEST_ID, Subject(), 20.0), inbox.offer("second", Subject(), 20.0)
    clock.now = 20.0

    again = inbox.offer(REQUEST_ID, Subject(), 30.0)

    assert (again.revision != late.revision, again.deadline) == (True, 30.0)
    assert inbox.snapshot().requests == (again,)


def test_a_full_inbox_refuses_until_a_request_is_dropped(inbox: ApprovalInbox[Subject]) -> None:
    """The inbox never chooses what to drop, and a dropped request returns as a new offer."""
    first, second = inbox.offer(REQUEST_ID, Subject()), inbox.offer("second", Subject())
    with pytest.raises(InboxFull):
        inbox.offer("third", Subject())
    assert inbox.snapshot().requests == (first, second)

    inbox.invalidate([REQUEST_ID, REQUEST_ID, "missing"])

    assert inbox.snapshot().requests == (second,)
    assert inbox.offer(REQUEST_ID, Subject()).revision != first.revision


def test_an_inbox_needs_room() -> None:
    """An inbox that can hold nothing is a mistake of its owner."""
    with pytest.raises(ValueError, match="positive"):
        ApprovalInbox(AsyncMock(), capacity=0)


def test_a_report_renews_a_pending_request(inbox: ApprovalInbox[Subject]) -> None:
    """It is the same offer, with the newest details and the time to answer them."""
    request = inbox.offer(REQUEST_ID, Subject(), 20.0)

    inbox.repeat(REQUEST_ID, Subject("renamed"), 30.0)
    inbox.repeat("missing", Subject())

    renewed = replace(request, subject=Subject("renamed"), deadline=30.0, reports=2)
    assert inbox.snapshot().requests == (renewed,)


def test_a_report_does_not_renew_an_expired_request(
    inbox: ApprovalInbox[Subject], clock: SimpleNamespace
) -> None:
    """Its revision was refused already, so it must not take a decision again."""
    inbox.offer(REQUEST_ID, Subject(), 20.0)
    clock.now = 20.0

    inbox.repeat(REQUEST_ID, Subject(), 30.0)

    assert inbox.snapshot().requests == ()


async def test_a_report_during_a_decision_is_for_the_next_one(
    inbox: ApprovalInbox[Subject], effect: AsyncMock, clock: SimpleNamespace
) -> None:
    """The effect keeps its subject; if it refuses, the request opens with the newest report."""
    request = inbox.offer(REQUEST_ID, Subject(), 20.0)
    effect.return_value = ApprovalRefused("not allowed")
    async with applying(inbox, effect, request) as (decision, release):
        inbox.repeat(REQUEST_ID, Subject("renamed"), 30.0)
        clock.now = 25.0
        release.set()
        with pytest.raises(ApprovalRefused):
            await decision

    again = inbox.get(REQUEST_ID)
    assert (again.state, again.detail, again.reports) == ("pending", "not allowed", 2)
    effect.side_effect = [DecisionOutcome(True)]
    await inbox.decide(again.revision, "allow")
    assert [call.args[0] for call in effect.await_args_list] == [Subject(), Subject("renamed")]


@pytest.mark.parametrize("confirmed", [True, False])
async def test_a_report_does_not_touch_a_settled_request(
    inbox: ApprovalInbox[Subject], effect: AsyncMock, confirmed: bool
) -> None:
    """It stays as the operator saw it; to ask again is up to the application."""
    effect.return_value = DecisionOutcome(confirmed)
    await inbox.decide(inbox.offer(REQUEST_ID, Subject()).revision, "allow")
    settled = inbox.snapshot()

    inbox.repeat(REQUEST_ID, Subject("renamed"))

    assert inbox.snapshot() == settled


async def test_expiry_drops_what_is_unanswered_or_confirmed(
    inbox: ApprovalInbox[Subject], clock: SimpleNamespace
) -> None:
    """A question lives until its deadline, and a confirmation long enough to be seen."""
    pending = inbox.offer("pending", Subject(), 20.0)
    await inbox.decide(inbox.offer("applied", Subject(), 20.0).revision, "allow")
    applied = inbox.get("applied")

    assert inbox.expire() == []
    clock.now = 20.0
    assert inbox.expire() == [pending]
    assert inbox.snapshot().requests == (applied,)
    clock.now = 10.0 + APPLIED_RETENTION_S
    assert inbox.expire() == [applied]
    assert inbox.snapshot().requests == ()


async def test_an_open_outcome_never_expires(
    inbox: ApprovalInbox[Subject], effect: AsyncMock, clock: SimpleNamespace
) -> None:
    """A deadline takes back neither an effect that runs nor one that nobody can confirm."""
    request = inbox.offer(REQUEST_ID, Subject(), 20.0)
    effect.return_value = DecisionOutcome(False)
    async with applying(inbox, effect, request) as (decision, release):
        clock.now = 1e9
        assert inbox.expire() == []
        assert inbox.get(REQUEST_ID).state is ApprovalState.APPLYING
        release.set()
        await decision

    assert inbox.expire() == []
    assert inbox.get(REQUEST_ID).state is ApprovalState.UNKNOWN


# ── Decisions ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("wrong", [{"action": "repeat"}, {"revision": "stale"}], ids=str)
async def test_a_wrong_decision_has_no_effect(
    inbox: ApprovalInbox[Subject], effect: AsyncMock, wrong: dict[str, str]
) -> None:
    """Both the revision and the action must fit."""
    request = inbox.offer(REQUEST_ID, Subject())
    right = {"revision": request.revision, "action": "allow"}

    with pytest.raises(ApprovalRefused):
        await inbox.decide(**right | wrong)

    effect.assert_not_awaited()
    assert inbox.get(REQUEST_ID) is request


async def test_an_expired_request_takes_no_decision(
    inbox: ApprovalInbox[Subject], effect: AsyncMock, clock: SimpleNamespace
) -> None:
    """The deadline holds even before anybody has dropped the request."""
    request = inbox.offer(REQUEST_ID, Subject(), 20.0)
    clock.now = 20.0

    with pytest.raises(ApprovalRefused):
        await inbox.decide(request.revision, "allow")

    effect.assert_not_awaited()


async def test_an_unavailable_source_takes_no_decision(
    inbox: ApprovalInbox[Subject], effect: AsyncMock
) -> None:
    """Its requests stay visible, and can be decided once it is back."""
    request = inbox.offer(REQUEST_ID, Subject())
    inbox.set_available(False, "fetch failed")
    with pytest.raises(ApprovalRefused, match="fetch failed"):
        await inbox.decide(request.revision, "allow")
    effect.assert_not_awaited()
    offline = inbox.snapshot()
    assert (offline.requests, offline.available, offline.reason) == (
        (request,),
        False,
        "fetch failed",
    )

    inbox.set_available(True)

    assert (await inbox.decide(request.revision, "allow")).ok


@pytest.mark.parametrize(
    ("result", "state", "detail"),
    [
        pytest.param(DecisionOutcome(True, "done"), "applied", "done", id="confirmed"),
        pytest.param(DecisionOutcome(False, "lost"), "unknown", "lost", id="unconfirmed"),
        pytest.param(BrokenPipeError("reply lost"), "unknown", "reply lost", id="error"),
        pytest.param(TimeoutError(), "unknown", "TimeoutError", id="error-without-words"),
    ],
)
async def test_an_effect_that_ran_is_never_repeated(
    inbox: ApprovalInbox[Subject],
    effect: AsyncMock,
    result: DecisionOutcome | Exception,
    state: str,
    detail: str,
) -> None:
    """Only a confirmed effect is Applied; after anything else the request is Unknown."""
    effect.side_effect = [result]
    request = inbox.offer(REQUEST_ID, Subject())

    outcome = await inbox.decide(request.revision, "deny")

    assert outcome == DecisionOutcome(state == "applied", detail)
    settled = inbox.get(REQUEST_ID)
    assert (settled.state, settled.action, settled.detail) == (state, "deny", detail)
    with pytest.raises(ApprovalRefused):
        await inbox.decide(request.revision, "allow")
    effect.assert_awaited_once_with(Subject(), "deny")


async def test_a_refused_effect_opens_the_request_again(
    inbox: ApprovalInbox[Subject], effect: AsyncMock
) -> None:
    """It changed nothing, so the request says why, and takes a decision made after that."""
    effect.side_effect = [ApprovalRefused("not allowed"), DecisionOutcome(True)]
    request = inbox.offer(REQUEST_ID, Subject(), 20.0)

    with pytest.raises(ApprovalRefused, match="not allowed"):
        await inbox.decide(request.revision, "allow")

    again = inbox.get(REQUEST_ID)
    assert (again.state, again.action, again.detail) == ("pending", "", "not allowed")
    assert again.deadline == 20.0
    with pytest.raises(ApprovalRefused, match="no longer open"):
        await inbox.decide(request.revision, "allow")
    assert (await inbox.decide(again.revision, "deny")).ok


async def test_a_running_effect_owns_its_request(
    inbox: ApprovalInbox[Subject], effect: AsyncMock
) -> None:
    """Meanwhile a second decision is refused, and a second offer finds the claim."""
    request = inbox.offer(REQUEST_ID, Subject())
    async with applying(inbox, effect, request) as (decision, release):
        claim = inbox.get(REQUEST_ID)
        assert (claim.state, claim.action) == ("applying", "allow")
        assert inbox.offer(REQUEST_ID, Subject()) is claim
        with pytest.raises(ApprovalRefused):
            await inbox.decide(request.revision, "deny")
        release.set()
        assert (await decision).ok

    effect.assert_awaited_once_with(Subject(), "allow")


async def test_a_cancelled_decision_is_unknown(
    inbox: ApprovalInbox[Subject], effect: AsyncMock
) -> None:
    """Who stops waiting has not undone the effect."""
    request = inbox.offer(REQUEST_ID, Subject())
    async with applying(inbox, effect, request) as (decision, _):
        decision.cancel()
        with pytest.raises(asyncio.CancelledError):
            await decision

    assert inbox.get(REQUEST_ID).state is ApprovalState.UNKNOWN


@pytest.mark.parametrize("ending", ["confirmed", "unconfirmed", "cancelled"])
async def test_a_late_outcome_does_not_touch_a_newer_request(
    inbox: ApprovalInbox[Subject], effect: AsyncMock, ending: str
) -> None:
    """The ID may be in use again before the effect of the dropped request ends."""
    request = inbox.offer(REQUEST_ID, Subject())
    async with applying(inbox, effect, request) as (decision, release):
        inbox.invalidate([REQUEST_ID])
        newer = inbox.offer(REQUEST_ID, Subject())
        effect.return_value = DecisionOutcome(ending == "confirmed")
        if ending == "cancelled":
            decision.cancel()
        release.set()
        await asyncio.wait([decision])

    assert inbox.get(REQUEST_ID) is newer


# ── Observers ─────────────────────────────────────────────────────────


async def test_a_watcher_sees_the_present_at_once_and_after_changes(
    inbox: ApprovalInbox[Subject],
) -> None:
    """One that is slow skips what is over by then; a snapshot it has does not change."""
    request = inbox.offer(REQUEST_ID, Subject())
    async with asyncio.timeout(DEADLINE_S), aclosing(inbox.watch()) as snapshots:
        first = await anext(snapshots)
        inbox.offer("second", Subject())
        inbox.invalidate([REQUEST_ID])
        inbox.set_available(False, "offline")

        assert await anext(snapshots) == inbox.snapshot()
        assert first.requests == (request,)

        waiting = asyncio.create_task(anext(snapshots))
        await asyncio.sleep(0)
        assert not waiting.done()
        inbox.invalidate(["second"])
        assert (await waiting).requests == ()


async def test_a_watcher_that_ends_is_forgotten(inbox: ApprovalInbox[Subject]) -> None:
    """An inbox outlives its observers, so it must not collect them."""
    closed, cancelled = inbox.watch(), inbox.watch()
    await anext(closed)
    await anext(cancelled)
    waiting = asyncio.create_task(anext(cancelled))
    await asyncio.sleep(0)

    await closed.aclose()
    waiting.cancel()
    await asyncio.wait([waiting])

    assert not inbox._observers


def test_the_inbox_needs_no_transport() -> None:
    """An application can embed it without varlink, D-Bus or another terok package."""
    script = """
import asyncio, sys

for name in ("asyncvarlink", "dbus_fast", "terok_shield", "terok_sandbox", "terok_util", "yaml"):
    sys.modules[name] = None

from terok_clearance.domain.approvals import ApprovalInbox, DecisionOutcome

async def apply(subject, action):
    return DecisionOutcome(True)

async def main():
    inbox = ApprovalInbox(apply)
    request = inbox.offer("id", ("immutable", "subject"))
    assert (await inbox.decide(request.revision, "allow")).ok

asyncio.run(main())
"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=DEADLINE_S
    )
    assert result.returncode == 0, result.stderr
