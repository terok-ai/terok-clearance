# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for [`ApprovalPresenter`][terok_clearance.ApprovalPresenter].

The presenter gets snapshots from the test, which plays the source, and
shows them on a `Screen`, which plays the desktop.
"""

import asyncio
import itertools
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field, replace
from typing import Any

import pytest

from terok_clearance.domain.approvals import (
    ApprovalRefused,
    ApprovalRequest,
    ApprovalSnapshot,
    ApprovalState,
    DecisionOutcome,
)
from terok_clearance.notifications.approvals import ApprovalPresenter, ApprovalPrompt

from .conftest import eventually, settled

PENDING = ApprovalRequest("request-1", "First", "revision-1")
PENDING_AGAIN = replace(PENDING, revision="revision-9")
OTHER = ApprovalRequest("request-2", "Second", "revision-2")
CONFIRMED = DecisionOutcome(True)
BUTTONS = (("allow", "Allow"), ("deny", "Deny"))


def _decided(state: ApprovalState, action: str = "allow", **fields: Any) -> ApprovalRequest[str]:
    """The first request, as its source reports it after a decision."""
    return replace(PENDING, state=state, action=action, **fields)


class Screen:
    """A desktop: it shows notifications, and its buttons can be clicked at any later time."""

    def __init__(self) -> None:
        self.shown: dict[int, dict[str, Any]] = {}
        self.clicks: dict[int, Callable[[str], None]] = {}
        self.dismissals: dict[int, Callable[[], None]] = {}
        self.responds = asyncio.Event()
        self.responds.set()
        self.fails_for = ""
        self.delay = 0.0
        self._ids = itertools.count(1)

    async def notify(
        self, summary: str, body: str = "", *, replaces_id: int = 0, **fields: Any
    ) -> int:
        await self._answer(summary)
        nid = replaces_id if replaces_id in self.shown else next(self._ids)
        self.shown[nid] = {"summary": summary, "body": body, **fields}
        return nid

    async def on_action(self, notification_id: int, callback: Callable[[str], None]) -> None:
        self.clicks[notification_id] = callback

    async def on_dismiss(self, notification_id: int, callback: Callable[[], None]) -> None:
        self.dismissals[notification_id] = callback

    def dismiss(self, summary: str) -> None:
        """Have the user close the notification with this *summary*."""
        (nid,) = (nid for nid, shown in self.shown.items() if shown["summary"] == summary)
        del self.shown[nid]
        self.dismissals.pop(nid)()

    async def close(self, notification_id: int) -> None:
        await self._answer(self.shown[notification_id]["summary"])
        del self.shown[notification_id]

    async def disconnect(self) -> None:
        raise AssertionError("the notifier belongs to the caller")

    async def _answer(self, summary: str) -> None:
        await self.responds.wait()
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fails_for and self.fails_for in summary:
            raise RuntimeError("the desktop refuses")

    @property
    def only(self) -> dict[str, Any]:
        """The one notification on the screen."""
        (notification,) = self.shown.values()
        return notification

    def click(self, action: str) -> None:
        """Press a button of the newest notification that had any."""
        self.clicks[max(self.clicks)](action)


@dataclass
class Decisions:
    """The other end of a decision: it records each one, and answers when it is told to."""

    outcome: DecisionOutcome | Exception = CONFIRMED
    received: list[tuple[ApprovalRequest[str], str]] = field(default_factory=list)
    answers: asyncio.Event = field(default_factory=asyncio.Event)
    cancelled: bool = False
    finishes: bool = False

    def __post_init__(self) -> None:
        self.answers.set()

    async def __call__(self, request: ApprovalRequest[str], action: str) -> DecisionOutcome:
        self.received.append((request, action))
        try:
            await self.answers.wait()
        except asyncio.CancelledError:
            self.cancelled = True
            await asyncio.sleep(0.01)  # like a client that closes its connection first
            if not self.finishes:
                raise
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


@dataclass
class Bench:
    """A presenter between a screen and a decision."""

    screen: Screen
    decisions: Decisions
    presenter: ApprovalPresenter[str]

    def offer(self, *requests: ApprovalRequest[str], **source: Any) -> None:
        """Have the source list exactly *requests*."""
        self.presenter.update(ApprovalSnapshot(requests, **source))

    async def show(self, *requests: ApprovalRequest[str], **source: Any) -> None:
        """Offer *requests*, and wait until the screen follows."""
        self.offer(*requests, **source)
        await settled()


def _presenter(screen: Any, decisions: Decisions, **options: Any) -> ApprovalPresenter[str]:
    """A presenter that uses the subject of an approval as its title."""
    options = {"describe": lambda subject: ApprovalPrompt(subject, "Details")} | options
    return ApprovalPresenter(screen, decide=decisions, **options)


@pytest.fixture
async def bench() -> AsyncIterator[Bench]:
    """A presenter that is closed after the test, whatever hangs."""
    screen, decisions = Screen(), Decisions()
    bench = Bench(screen, decisions, _presenter(screen, decisions))
    yield bench
    screen.responds.set()
    await bench.presenter.close()


# ── what a notification says ──────────────────────────────────────────


@pytest.mark.parametrize(
    ("request_", "summary", "state"),
    [
        (PENDING, "Pending: First", "pending"),
        (_decided(ApprovalState.APPLYING, "allow"), "Allowing: First", "applying"),
        (_decided(ApprovalState.APPLYING, "deny"), "Denying: First", "applying"),
        (_decided(ApprovalState.UNKNOWN, "allow"), "Allow not confirmed: First", "unknown"),
        (_decided(ApprovalState.UNKNOWN, "deny"), "Deny not confirmed: First", "unknown"),
        (_decided(ApprovalState.APPLIED, "allow"), "Allowed: First", "allowed"),
        (_decided(ApprovalState.APPLIED, "deny"), "Denied: First", "denied"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
async def test_each_state_has_its_notification(
    bench: Bench, request_: ApprovalRequest[str], summary: str, state: str
) -> None:
    """Only a question has buttons, and only a confirmation goes away by itself."""
    await bench.show(PENDING)
    await bench.show(request_)
    shown = bench.screen.only
    confirmation = state in {"allowed", "denied"}
    assert (shown["summary"], shown["state"]) == (summary, state)
    assert shown["actions"] == (BUTTONS if state == "pending" else ())
    assert shown["timeout_ms"] == (-1 if confirmation else 0)
    assert {name: hint.value for name, hint in shown["hints"].items()} == (
        {"urgency": 1, "transient": True} if confirmation else {"urgency": 2, "resident": True}
    )
    assert ("may or may not have taken effect" in shown["body"]) == (state == "unknown")


async def test_the_application_words_the_question(bench: Bench) -> None:
    """The heading, the body and the identity of the prompt reach the notifier."""
    identity = {
        "container_id": "id",
        "container_name": "name",
        "project": "project",
        "task_id": "task",
        "task_name": "build",
    }
    prompt = ApprovalPrompt("Title", "Details", heading="Blocked", **identity)
    bench.presenter = _presenter(bench.screen, bench.decisions, describe=lambda _: prompt)
    await bench.show(PENDING)
    assert bench.screen.only.items() >= identity.items()
    assert (bench.screen.only["summary"], bench.screen.only["body"]) == (
        "Blocked: Title",
        "Details",
    )


async def test_the_application_chooses_the_answers(bench: Bench) -> None:
    """A question that can only be denied has one button, and takes no other answer."""
    prompt = ApprovalPrompt("Title", actions=("deny",))
    bench.presenter = _presenter(bench.screen, bench.decisions, describe=lambda _: prompt)
    await bench.show(PENDING)
    assert bench.screen.only["actions"] == (("deny", "Deny"),)
    bench.screen.click("allow")
    bench.screen.click("deny")
    await settled()
    assert bench.decisions.received == [(PENDING, "deny")]


async def test_a_repeat_brings_a_dismissed_question_back(bench: Bench) -> None:
    """What the operator dismissed stays away until the source reports it again."""
    await bench.show(PENDING)
    bench.screen.shown.clear()
    await bench.show(PENDING)
    assert not bench.screen.shown
    await bench.show(replace(PENDING, reports=3))
    assert bench.screen.only["body"] == "Details\nReported 3 times."
    bench.screen.click("allow")
    await settled()
    assert bench.screen.only["summary"] == "Allowed: First"


async def test_confirmations_can_be_switched_off(bench: Bench) -> None:
    """Without confirmations a settled question just goes; a doubtful one still shows."""
    bench.presenter = _presenter(bench.screen, bench.decisions, notify_applied=False)
    await bench.show(PENDING, OTHER)
    await bench.show(
        _decided(ApprovalState.APPLIED), replace(OTHER, state=ApprovalState.UNKNOWN, action="deny")
    )
    assert bench.screen.only["summary"] == "Deny not confirmed: Second"


# ── what the source says ──────────────────────────────────────────────


async def test_a_decision_made_elsewhere_is_mirrored(bench: Bench) -> None:
    """One notification follows the source to the end, and goes with the approval."""
    await bench.show(PENDING)
    (nid,) = bench.screen.shown
    for state, summary in (
        (ApprovalState.APPLYING, "Denying: First"),
        (ApprovalState.APPLIED, "Denied: First"),
    ):
        await bench.show(_decided(state, "deny"))
        assert {key: shown["summary"] for key, shown in bench.screen.shown.items()} == {
            nid: summary
        }
    await bench.show()
    assert not bench.screen.shown
    assert not bench.decisions.received


@pytest.mark.parametrize(
    "request_", [PENDING, _decided(ApprovalState.APPLYING), _decided(ApprovalState.UNKNOWN)]
)
async def test_an_approval_that_is_no_longer_listed_goes(
    bench: Bench, request_: ApprovalRequest[str]
) -> None:
    """The source decides how long its approvals are shown."""
    await bench.show(request_, OTHER)
    await bench.show(OTHER)
    assert bench.screen.only["summary"] == "Pending: Second"


async def test_old_confirmations_are_not_shown(bench: Bench) -> None:
    """An approval that was settled before the presenter first saw it is no news."""
    await bench.show(_decided(ApprovalState.APPLIED), OTHER)
    assert bench.screen.only["summary"] == "Pending: Second"


@pytest.mark.parametrize(
    "before", [PENDING, _decided(ApprovalState.APPLIED), _decided(ApprovalState.UNKNOWN)]
)
async def test_a_question_asked_again_takes_the_place_of_the_first(
    bench: Bench, before: ApprovalRequest[str]
) -> None:
    """It reads the same and stays where it was, and its buttons answer the new question."""
    await bench.show(PENDING)
    (nid,) = bench.screen.shown
    await bench.show(before)
    await bench.show(PENDING_AGAIN)
    assert bench.screen.shown.keys() == {nid}
    assert bench.screen.only["summary"] == "Pending: First"
    bench.screen.click("allow")
    await settled()
    assert bench.decisions.received == [(PENDING_AGAIN, "allow")]


async def test_a_question_that_comes_back_gets_a_new_notification(bench: Bench) -> None:
    """The one that was taken off the screen is over."""
    await bench.show(PENDING)
    await bench.show()
    await bench.show(PENDING_AGAIN)
    assert bench.screen.shown.keys() == {2}


async def test_an_unavailable_source_takes_no_decision(bench: Bench) -> None:
    """The question stays with the reason, and its buttons come back with the source."""
    await bench.show(PENDING)
    await bench.show(PENDING, available=False, reason="No connection")
    assert bench.screen.only["body"] == "Details\nNo connection"
    assert not bench.screen.only["actions"]
    await bench.show(PENDING)
    assert bench.screen.only["actions"] == BUTTONS
    assert bench.screen.only["body"] == "Details"


# ── decisions made here ───────────────────────────────────────────────


async def test_a_refusal_leaves_the_question_open(bench: Bench) -> None:
    """The operator reads why nothing happened, and can decide again."""
    bench.decisions.outcome = ApprovalRefused("Not this one")
    await bench.show(PENDING)
    bench.screen.click("allow")
    await settled()
    assert bench.screen.only["state"] == "pending"
    assert bench.screen.only["actions"] == BUTTONS
    assert "Not this one" in bench.screen.only["body"]
    bench.decisions.outcome = CONFIRMED
    bench.screen.click("deny")
    await settled()
    assert bench.screen.only["summary"] == "Denied: First"
    assert [action for _, action in bench.decisions.received] == ["allow", "deny"]


@pytest.mark.parametrize("failure", [DecisionOutcome(False, "Reply lost"), OSError("Reply lost")])
@pytest.mark.parametrize("listed", [(PENDING,), ()], ids=["still pending", "no longer listed"])
async def test_a_doubtful_decision_stays_on_the_screen(
    bench: Bench,
    failure: DecisionOutcome | Exception,
    listed: tuple[ApprovalRequest[str], ...],
) -> None:
    """Without a confirmation the operator is warned, and cannot decide a second time."""
    bench.decisions.outcome = failure
    await bench.show(PENDING)
    bench.screen.click("deny")
    await settled()
    await bench.show(*listed)
    assert bench.screen.only["summary"] == "Deny not confirmed: First"
    assert "Reply lost" in bench.screen.only["body"]
    assert not bench.screen.only["actions"]
    bench.screen.click("deny")
    await settled()
    assert bench.decisions.received == [(PENDING, "deny")]


@pytest.mark.parametrize(
    "again",
    [replace(PENDING, revision="revision-9", detail="private"), replace(PENDING, reports=2)],
    ids=["refused in the meantime", "reported again"],
)
@pytest.mark.parametrize("answer", [DecisionOutcome(False, "Reply lost"), CONFIRMED])
async def test_a_source_that_asks_again_is_heard(
    bench: Bench, answer: DecisionOutcome, again: ApprovalRequest[str]
) -> None:
    """What came back for the decision is old by then, and the operator can answer anew."""
    bench.decisions.outcome = answer
    await bench.show(PENDING)
    bench.screen.click("allow")
    await settled()
    await bench.show(again)
    assert bench.screen.only["summary"] == "Pending: First"
    assert again.detail in bench.screen.only["body"]
    bench.screen.click("deny")
    await settled()
    assert bench.decisions.received == [(PENDING, "allow"), (again, "deny")]


async def test_a_report_during_the_decision_belongs_to_it(bench: Bench) -> None:
    """The source counted it before it knew of the decision, so it asks nothing new."""
    bench.decisions.outcome = DecisionOutcome(False, "Reply lost")
    bench.decisions.answers.clear()
    await bench.show(PENDING)
    bench.screen.click("allow")
    bench.offer(replace(PENDING, reports=2))
    await eventually(lambda: bench.screen.only["summary"] == "Allowing: First")
    bench.decisions.answers.set()
    await settled()
    await bench.show(replace(PENDING, reports=2), available=False, reason="No connection")
    assert bench.screen.only["summary"] == "Allow not confirmed: First"


async def test_a_late_answer_does_not_touch_a_newer_question(bench: Bench) -> None:
    """The source had dropped what was decided, and asks again before the answer comes."""
    bench.decisions.answers.clear()
    await bench.show(PENDING)
    bench.screen.click("allow")
    await eventually(lambda: bench.decisions.received)
    bench.offer(PENDING_AGAIN)
    await eventually(lambda: bench.screen.only["summary"] == "Pending: First")
    bench.decisions.answers.set()
    await settled()
    assert bench.screen.only["summary"] == "Pending: First"


@pytest.mark.parametrize(
    ("listed", "end"),
    [((PENDING,), ["Allowed: First"]), ((), [])],
    ids=["still pending", "no longer listed"],
)
async def test_a_decision_on_its_way_outlives_an_older_snapshot(
    bench: Bench, listed: tuple[ApprovalRequest[str], ...], end: list[str]
) -> None:
    """A source that is behind neither brings the buttons back nor hides the decision."""
    bench.decisions.answers.clear()
    await bench.show(PENDING)
    bench.screen.click("allow")
    bench.offer(*listed, OTHER)
    await eventually(lambda: len(bench.screen.shown) == 2)
    first, _ = bench.screen.shown.values()
    assert (first["summary"], first["actions"]) == ("Allowing: First", ())
    bench.decisions.answers.set()
    await settled()
    assert [shown["summary"] for shown in bench.screen.shown.values()] == [*end, "Pending: Second"]


@pytest.mark.parametrize("answer_first", [True, False])
@pytest.mark.parametrize(
    ("final", "summary"),
    [
        (_decided(ApprovalState.APPLIED), "Allowed: First"),
        (_decided(ApprovalState.UNKNOWN, detail="nft is busy"), "Allow not confirmed: First"),
    ],
    ids=["applied", "unknown"],
)
async def test_the_source_has_the_final_word(
    bench: Bench, final: ApprovalRequest[str], summary: str, answer_first: bool
) -> None:
    """Its outcome replaces a lost reply, whichever of the two comes first."""
    bench.decisions.outcome = DecisionOutcome(False, "Reply lost")
    bench.decisions.answers.clear()
    await bench.show(PENDING)
    bench.screen.click("allow")
    if answer_first:
        bench.decisions.answers.set()
        await settled()
        bench.offer(final)
    else:
        await eventually(lambda: bench.decisions.received)
        bench.offer(final)
        bench.decisions.answers.set()
    await settled()
    assert bench.screen.only["summary"] == summary
    assert final.detail in bench.screen.only["body"]
    assert "Reply lost" not in bench.screen.only["body"]


# ── clicks that must not count ────────────────────────────────────────


async def test_only_the_first_click_counts(bench: Bench) -> None:
    """A double click sends one decision, for the approval as it was shown."""
    await bench.show(PENDING)
    bench.screen.click("allow")
    bench.screen.click("deny")
    await settled()
    assert bench.decisions.received == [(PENDING, "allow")]


@pytest.mark.parametrize(
    ("action", "requests", "source"),
    [
        ("default", (PENDING,), {}),
        ("allow", (), {}),
        ("allow", (PENDING_AGAIN,), {}),
        ("allow", (PENDING,), {"available": False, "reason": "No connection"}),
        ("allow", (_decided(ApprovalState.APPLYING, "deny"),), {}),
    ],
    ids=["unknown action", "withdrawn", "offered anew", "source unavailable", "decided elsewhere"],
)
async def test_a_stale_click_sends_nothing(
    bench: Bench, action: str, requests: tuple[ApprovalRequest[str], ...], source: dict[str, Any]
) -> None:
    """A button decides only the question it was shown for, while that one is open."""
    await bench.show(PENDING)
    bench.offer(*requests, **source)
    bench.screen.click(action)
    await settled()
    assert not bench.decisions.received


# ── a desktop that is slow or broken ──────────────────────────────────


async def test_a_slow_desktop_holds_up_nothing_but_itself(bench: Bench) -> None:
    """Decisions go out while a notification is stuck, and the newest state is shown last."""
    await bench.show(PENDING)
    bench.screen.responds.clear()
    bench.offer(PENDING, OTHER)
    bench.screen.click("allow")
    await eventually(lambda: bench.decisions.received)
    for reports in range(2, 5):
        bench.offer(_decided(ApprovalState.APPLIED), replace(OTHER, reports=reports))
    bench.screen.responds.set()
    await settled()
    first, second = bench.screen.shown.values()
    assert first["summary"] == "Allowed: First"
    assert "Reported 4 times" in second["body"]


async def test_one_failing_notification_does_not_stop_the_others(bench: Bench) -> None:
    """The desktop may refuse one approval, to show it or to take it back."""
    bench.screen.fails_for = "First"
    await bench.show(PENDING, OTHER)
    assert bench.screen.only["summary"] == "Pending: Second"
    bench.screen.fails_for = ""
    await bench.show(replace(PENDING, reports=2), OTHER)
    assert len(bench.screen.shown) == 2
    bench.screen.fails_for = "First"
    await bench.presenter.close()
    assert bench.screen.only["summary"] == "Pending: First"


async def test_what_the_desktop_failed_to_do_is_tried_again(bench: Bench) -> None:
    """The screen catches up with the source once the desktop works again."""
    bench.screen.fails_for = "First"
    await bench.show(PENDING)
    bench.screen.fails_for = ""
    await bench.show(PENDING)
    assert bench.screen.only["summary"] == "Pending: First"
    bench.screen.fails_for = "First"
    await bench.show()
    bench.screen.fails_for = ""
    await bench.show()
    assert not bench.screen.shown


# ── closing ───────────────────────────────────────────────────────────


async def test_close_clears_the_screen_and_drops_decisions(bench: Bench) -> None:
    """Nothing is left: no notification, no decision under way, no task, no live button."""
    bench.decisions.answers.clear()
    await bench.show(PENDING, OTHER)
    bench.screen.clicks[1]("allow")
    await eventually(lambda: bench.decisions.received)
    await bench.presenter.close()
    assert not bench.screen.shown
    assert bench.decisions.cancelled
    assert asyncio.all_tasks() == {asyncio.current_task()}
    bench.screen.clicks[2]("allow")
    await bench.show(PENDING)
    assert not bench.screen.shown
    assert len(bench.decisions.received) == 1


async def test_a_click_right_before_close_sends_nothing(bench: Bench) -> None:
    """A decision that has not left yet does not leave any more."""
    await bench.show(PENDING)
    bench.screen.click("allow")
    await bench.presenter.close()
    await settled()
    assert not bench.decisions.received


async def test_close_does_not_wait_for_a_desktop_that_hangs(bench: Bench) -> None:
    """Closing gives up on the desktop after about a second."""
    await bench.show(PENDING)
    bench.screen.responds.clear()
    async with asyncio.timeout(1.5):
        await bench.presenter.close()
    await settled()


async def test_an_unconfirmed_decision_can_outlive_the_presenter(bench: Bench) -> None:
    """Only what the operator still has to know is left, and it has no buttons."""
    bench.decisions.outcome = DecisionOutcome(False, "no answer")
    await bench.show(PENDING, OTHER)
    bench.screen.clicks[1]("allow")
    await settled()
    await bench.presenter.close(leave_unknown=True)
    assert bench.screen.only["summary"] == "Allow not confirmed: First"
    assert not bench.screen.only["actions"]


async def test_a_decision_that_close_interrupts_is_not_confirmed(
    bench: Bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A notification that just goes after a click would look like success.

    It makes no difference how long the decision takes to stop.
    """
    monkeypatch.setattr("terok_clearance.notifications.approvals._CLOSE_TIMEOUT_S", 0.005)
    bench.decisions.answers.clear()
    await bench.show(PENDING, OTHER)
    bench.screen.clicks[1]("allow")
    await eventually(lambda: bench.decisions.received)
    bench.screen.clicks[2]("deny")
    await bench.presenter.close(leave_unknown=True)
    assert _summaries(bench) == ["Allow not confirmed: First", "Deny not confirmed: Second"]
    assert len(bench.decisions.received) == 1


@pytest.mark.parametrize("outcome", [CONFIRMED, ApprovalRefused("too late")])
async def test_an_answer_that_comes_during_close_counts(
    bench: Bench, outcome: DecisionOutcome | Exception
) -> None:
    """The decision is not in doubt then, so nothing has to stay."""
    bench.decisions.answers.clear()
    bench.decisions.outcome, bench.decisions.finishes = outcome, True
    await bench.show(PENDING)
    bench.screen.click("allow")
    await eventually(lambda: bench.decisions.received)
    bench.screen.delay = 0.002  # it has shown the doubt before the answer comes
    await bench.presenter.close(leave_unknown=True)
    assert not bench.screen.shown
    assert asyncio.all_tasks() == {asyncio.current_task()}


async def test_nothing_changes_on_the_screen_after_close(
    bench: Bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The caller disconnects the notifier then, and an answer must not connect it again."""
    monkeypatch.setattr("terok_clearance.notifications.approvals._CLOSE_TIMEOUT_S", 0.002)
    bench.decisions.answers.clear()
    bench.decisions.finishes = True
    await bench.show(PENDING)
    bench.screen.click("allow")
    await eventually(lambda: bench.decisions.received)
    await bench.presenter.close(leave_unknown=True)
    await settled()
    assert bench.screen.only["summary"] == "Allow not confirmed: First"


async def test_a_cancelled_close_still_says_what_is_not_confirmed(bench: Bench) -> None:
    """The application may be in more of a hurry than the desktop."""
    bench.decisions.answers.clear()
    await bench.show(PENDING)
    bench.screen.click("allow")
    await eventually(lambda: bench.decisions.received)
    bench.screen.responds.clear()
    closing = asyncio.create_task(bench.presenter.close(leave_unknown=True))
    await asyncio.sleep(0)
    closing.cancel()
    await asyncio.wait([closing])
    bench.screen.responds.set()
    await eventually(lambda: bench.screen.only["summary"] == "Allow not confirmed: First")


async def test_close_takes_an_unconfirmed_decision_away_by_default(bench: Bench) -> None:
    """A presenter whose source has ended leaves nothing behind."""
    await bench.show(_decided(ApprovalState.UNKNOWN))
    await bench.presenter.close()
    assert not bench.screen.shown


# ── many questions ────────────────────────────────────────────────────


MANY = [ApprovalRequest(f"request-{n}", f"No. {n}", f"revision-{n}") for n in range(1, 7)]


@pytest.fixture
async def crowd() -> AsyncIterator[Bench]:
    """A bench that asks two questions at a time."""
    screen, decisions = Screen(), Decisions()
    options = {"max_questions": 2, "more_hint": "To see them all: list"}
    bench = Bench(screen, decisions, _presenter(screen, decisions, **options))
    yield bench
    await bench.presenter.close()


def _summaries(bench: Bench) -> list[str]:
    """What is on the screen, the oldest first."""
    return [shown["summary"] for _, shown in sorted(bench.screen.shown.items())]


HINT = "More requests are waiting"


async def test_only_a_few_questions_are_asked_at_a_time(crowd: Bench) -> None:
    """The oldest come first, and one notification says that there are more."""
    await crowd.show(*MANY[:2])
    assert _summaries(crowd) == ["Pending: No. 1", "Pending: No. 2"]
    await crowd.show(*MANY)
    assert _summaries(crowd) == ["Pending: No. 1", "Pending: No. 2", HINT]
    assert crowd.screen.shown[3]["body"] == "To see them all: list"


async def test_an_answer_makes_room_for_the_next_question(crowd: Bench) -> None:
    """The next question does not wait for the outcome, and the hint goes with the last one."""
    crowd.decisions.answers.clear()
    await crowd.show(*MANY[:4])
    crowd.screen.clicks[1]("allow")
    await eventually(lambda: "Pending: No. 3" in _summaries(crowd))
    assert _summaries(crowd) == ["Allowing: No. 1", "Pending: No. 2", HINT, "Pending: No. 3"]
    crowd.screen.clicks[2]("deny")
    await eventually(lambda: HINT not in _summaries(crowd))
    assert _summaries(crowd)[-1] == "Pending: No. 4"


async def test_a_question_on_the_screen_stays_there(crowd: Bench) -> None:
    """A refused decision asks again, although its place was taken."""
    crowd.decisions.outcome = ApprovalRefused("busy")
    await crowd.show(*MANY[:3])
    crowd.screen.clicks[1]("allow")
    await settled()
    assert _summaries(crowd) == ["Pending: No. 1", "Pending: No. 2", "Pending: No. 3"]


async def test_a_question_that_was_never_asked_ends_silently(crowd: Bench) -> None:
    """Decisions made elsewhere on waiting questions do not fill the screen."""
    await crowd.show(*MANY)
    decided = [replace(r, state=ApprovalState.APPLIED, action="deny") for r in MANY[2:]]
    await crowd.show(*MANY[:2], *decided)
    assert _summaries(crowd) == ["Pending: No. 1", "Pending: No. 2"]


async def test_a_dismissed_question_makes_room_for_the_next(crowd: Bench) -> None:
    """It stays away, and a repeat waits for a place like every other question."""
    await crowd.show(*MANY[:3])
    crowd.screen.dismiss("Pending: No. 1")
    await settled()
    assert _summaries(crowd) == ["Pending: No. 2", "Pending: No. 3"]
    await crowd.show(*MANY[:3])
    assert _summaries(crowd) == ["Pending: No. 2", "Pending: No. 3"]
    repeated = replace(MANY[0], reports=2)
    await crowd.show(repeated, *MANY[1:3])
    assert _summaries(crowd) == ["Pending: No. 2", "Pending: No. 3", HINT]
    await crowd.show(repeated, MANY[2])
    assert _summaries(crowd) == ["Pending: No. 3", "Pending: No. 1"]


async def test_a_question_that_ends_during_a_slow_update_is_not_shown(crowd: Bench) -> None:
    """The desktop may still be busy with an older question when a waiting one is decided."""
    await crowd.show(*MANY[:3])
    crowd.screen.responds.clear()
    asked_again = replace(MANY[0], revision="revision-9")
    crowd.offer(asked_again, *MANY[1:3])
    await asyncio.sleep(0.01)
    decided = replace(MANY[2], state=ApprovalState.APPLIED, action="deny")
    crowd.offer(asked_again, MANY[1], decided)
    crowd.screen.responds.set()
    await settled()
    assert _summaries(crowd) == ["Pending: No. 1", "Pending: No. 2"]


async def test_a_question_that_cannot_be_shown_takes_no_place(crowd: Bench) -> None:
    """The others are asked instead, and it follows when there is a place again."""
    crowd.screen.fails_for = "No. 1"
    await crowd.show(*MANY[:3])
    assert _summaries(crowd) == ["Pending: No. 2", "Pending: No. 3"]
    crowd.screen.fails_for = ""
    await crowd.show(*MANY[:3])
    assert _summaries(crowd) == ["Pending: No. 2", "Pending: No. 3", HINT]
    await crowd.show(MANY[0], MANY[2])
    assert _summaries(crowd) == ["Pending: No. 3", "Pending: No. 1"]


@pytest.mark.parametrize("in_time", [True, False])
async def test_a_question_that_was_never_shown_brings_no_confirmation(
    crowd: Bench, in_time: bool
) -> None:
    """The decision was made elsewhere, before or after the desktop refused the question."""
    crowd.screen.fails_for = "Pending"
    crowd.screen.responds.clear()
    crowd.offer(MANY[0])
    await asyncio.sleep(0.01)
    if not in_time:
        crowd.screen.responds.set()
        await settled()
    crowd.offer(replace(MANY[0], state=ApprovalState.APPLIED, action="allow"))
    crowd.screen.responds.set()
    await settled()
    assert not crowd.screen.shown


async def test_a_question_whose_update_was_refused_still_goes(bench: Bench) -> None:
    """The old text is still on the screen, so the end of the approval must reach it."""
    await bench.show(PENDING)
    bench.screen.fails_for = "Pending"
    await bench.show(PENDING_AGAIN)
    assert bench.screen.only["summary"] == "Pending: First"
    await bench.show(replace(PENDING_AGAIN, state=ApprovalState.APPLIED, action="deny"))
    assert bench.screen.only["summary"] == "Denied: First"


async def test_a_request_without_words_holds_up_no_other(crowd: Bench) -> None:
    """The application words one request at a time, and may fail for one of them."""
    words = {request.subject: ApprovalPrompt(request.subject) for request in MANY[1:]}
    crowd.presenter = _presenter(
        crowd.screen, crowd.decisions, describe=words.__getitem__, max_questions=1
    )
    await crowd.show(*MANY[:2])
    assert _summaries(crowd) == ["Pending: No. 2"]


async def test_the_buttons_work_without_dismissals(
    bench: Bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A notifier that fails there must not leave buttons that do nothing."""
    monkeypatch.delattr(Screen, "on_dismiss")
    await bench.show(PENDING)
    bench.screen.click("allow")
    await eventually(lambda: bench.decisions.received)


async def test_a_hint_that_did_not_go_is_closed_again(crowd: Bench) -> None:
    """One failure of the desktop does not leave it on the screen for good."""
    await crowd.show(*MANY[:3])
    crowd.screen.fails_for = HINT
    await crowd.show(*MANY[:2])
    assert HINT in _summaries(crowd)
    crowd.screen.fails_for = ""
    await crowd.show(MANY[0])
    assert _summaries(crowd) == ["Pending: No. 1"]


async def test_close_takes_the_hint_away(crowd: Bench) -> None:
    """The hint does not outlive the questions."""
    await crowd.show(*MANY)
    await crowd.presenter.close()
    assert not crowd.screen.shown
