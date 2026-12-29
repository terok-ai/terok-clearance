# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""What a hub asks its operator, and what becomes of each verdict.

Blocks go in as the ingester delivers them.  Everything else happens the way
a client sees it: the lists of ``WatchApprovals`` and the answers of ``Decide``.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import aclosing, asynccontextmanager
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import terok_clearance.hub.server as hub_module
from terok_clearance.domain.approvals import (
    APPLIED_RETENTION_S,
    ApprovalInbox,
    ApprovalRefused,
    DecisionOutcome,
)
from terok_clearance.hub.server import ClearanceHub
from terok_clearance.verdict.client import VerdictClient
from terok_clearance.wire.connections import Connections
from terok_clearance.wire.interface import (
    Clearance1Interface,
    DecisionRefused,
    DecisionReply,
    ShieldApproval,
)

from .conftest import CONTAINER, DEST_IP, DEST_IP_ALT, DOMAIN, DOMAIN_ALT

OTHER_CONTAINER = f"{CONTAINER}-other"
VERDICT_TTL = 10.0
DEADLINE_S = 5.0

#: What the verdict helper reports, and the state that the approval takes from it.
SETTLED = [
    pytest.param(DecisionOutcome(True), "applied", id="applied"),
    pytest.param(DecisionOutcome(False, "nft lock"), "unknown", id="unknown"),
]


class Desk:
    """An unstarted hub with a scripted verdict helper, seen from both of its ends."""

    def __init__(self) -> None:
        """Build a hub that serves any container, and a helper that confirms each verdict."""
        self.helper = AsyncMock(spec=VerdictClient)
        self.helper.apply.return_value = DecisionOutcome(True)
        self.hub = ClearanceHub(verdict_client=self.helper, verdict_ttl=VERDICT_TTL)
        self._reported = 0

    async def block(
        self,
        domain: str = DOMAIN,
        *,
        container: str = CONTAINER,
        dest: str = DEST_IP,
        port: int = 443,
        request_id: str | None = None,
    ) -> None:
        """Report one blocked connection, under a new request ID unless one is given."""
        self._reported += 1
        await self.report(
            "pending",
            container,
            id=f"{container}:{self._reported}" if request_id is None else request_id,
            dest=dest,
            domain=domain,
            port=port,
            proto=6,
        )

    async def report(self, type_: str, container: str = CONTAINER, **fields: object) -> None:
        """Deliver one reader event."""
        await self.hub._relay_reader_event({"type": type_, "container": container, **fields})

    async def listed(self) -> list[ShieldApproval]:
        """Return what a client that connects now gets first."""
        async with aclosing(self.hub._watch_approvals()) as replies:
            return await anext(replies)

    async def states(self) -> dict[str, str]:
        """Return the state of each listed approval by the name it asks about."""
        return {approval.event.domain: approval.state for approval in await self.listed()}

    async def ask(self, domain: str = DOMAIN) -> ShieldApproval:
        """Report a block of *domain*, and return the approval that is listed last."""
        await self.block(domain)
        return (await self.listed())[-1]

    async def decide(self, approval: ShieldApproval, action: str = "allow") -> DecisionReply:
        """Answer *approval* the way a client does."""
        return await self.hub._decide(approval.revision, action)

    @asynccontextmanager
    async def applying(
        self, approval: ShieldApproval, result: DecisionOutcome | ApprovalRefused
    ) -> AsyncIterator[Callable[[], asyncio.Task[DecisionReply]]]:
        """Hold the helper in the middle of a verdict.

        Calling the yielded function lets the helper report *result*, and
        returns the task that waits for it.
        """
        entered, release = asyncio.Event(), asyncio.Event()

        async def apply(*_: str) -> DecisionOutcome:
            entered.set()
            await release.wait()
            if isinstance(result, ApprovalRefused):
                raise result
            return result

        self.helper.apply.side_effect = apply
        decision = asyncio.create_task(self.decide(approval))

        def finish() -> asyncio.Task[DecisionReply]:
            release.set()
            return decision

        try:
            async with asyncio.timeout(DEADLINE_S):
                await entered.wait()
                yield finish
        finally:
            decision.cancel()
            await asyncio.gather(decision, return_exceptions=True)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """The hub's time, which moves only when a test says so."""
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(hub_module, "time", SimpleNamespace(monotonic=lambda: clock.now))
    inbox = partial(ApprovalInbox, clock=lambda: clock.now)
    monkeypatch.setattr(hub_module, "ApprovalInbox", inbox)
    return clock


@pytest.fixture
def desk(clock: SimpleNamespace) -> Desk:
    """A hub on the test's clock."""
    return Desk()


@pytest.fixture
def small_desk(clock: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> Desk:
    """A hub that holds three approvals at most."""
    monkeypatch.setattr(hub_module, "_MAX_APPROVALS", 3)
    return Desk()


# ── Questions ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(("domain", "target"), [(DOMAIN, DOMAIN), ("", DEST_IP)])
async def test_the_verdict_goes_to_what_was_asked(desk: Desk, domain: str, target: str) -> None:
    """Shield gets the container of the question and its name, or its address without one."""
    approval = await desk.ask(domain)

    await desk.decide(approval, "deny")

    desk.helper.apply.assert_awaited_once_with(CONTAINER, target, "deny")


async def test_a_repeated_block_renews_the_open_question(
    desk: Desk, clock: SimpleNamespace
) -> None:
    """Another port or address of the same name asks nothing new; the newest one is shown."""
    first = await desk.ask()
    clock.now += VERDICT_TTL - 1
    await desk.block(dest=DEST_IP_ALT, port=80)

    [approval] = await desk.listed()
    assert (approval.event.dest, approval.event.port) == (DEST_IP_ALT, 80)
    assert (approval.state, approval.reports) == ("pending", 2)

    clock.now += VERDICT_TTL - 1
    assert (await desk.decide(first))["ok"]


async def test_every_container_and_destination_has_its_own_question(desk: Desk) -> None:
    """A verdict on one of them says nothing about the others, even at the same address."""
    first = await desk.ask()
    await desk.block(DOMAIN_ALT)
    await desk.block("")
    await desk.block(container=OTHER_CONTAINER)

    await desk.decide(first)

    listed = [(a.event.container, a.event.domain, a.state) for a in await desk.listed()]
    assert listed == [
        (CONTAINER, DOMAIN, "applied"),
        (CONTAINER, DOMAIN_ALT, "pending"),
        (CONTAINER, "", "pending"),
        (OTHER_CONTAINER, DOMAIN, "pending"),
    ]


async def test_a_reused_block_id_hides_no_question(desk: Desk) -> None:
    """A reader that starts again may count its blocks from the start."""
    first = await desk.ask()
    await desk.block(DOMAIN_ALT, request_id=first.event.request_id)

    _, second = await desk.listed()
    await desk.decide(second)

    assert await desk.states() == {DOMAIN: "pending", DOMAIN_ALT: "applied"}
    desk.helper.apply.assert_awaited_once_with(CONTAINER, DOMAIN_ALT, "allow")


async def test_a_block_without_a_destination_is_not_asked(desk: Desk) -> None:
    """There is nothing to decide about it."""
    await desk.block("", dest="")

    assert await desk.listed() == []


@pytest.mark.parametrize(("outcome", "state"), SETTLED)
async def test_a_block_during_a_verdict_asks_nothing_new(
    desk: Desk, outcome: DecisionOutcome, state: str
) -> None:
    """The connection was refused before the verdict could hold, so it belongs to it."""
    approval = await desk.ask()
    async with desk.applying(approval, outcome) as finish:
        await desk.block()
        assert await desk.states() == {DOMAIN: "applying"}
        await finish()

    assert await desk.states() == {DOMAIN: state}


async def test_a_question_that_opens_again_counts_from_its_last_block(
    desk: Desk, clock: SimpleNamespace
) -> None:
    """Shield refused the verdict, and the block that came meanwhile still needs an answer."""
    approval = await desk.ask()
    clock.now += VERDICT_TTL - 1
    async with desk.applying(approval, ApprovalRefused("not allowed")) as finish:
        await desk.block(dest=DEST_IP_ALT, port=80)
        clock.now += VERDICT_TTL - 1
        with pytest.raises(DecisionRefused):
            await finish()

    [again] = await desk.listed()
    assert (again.state, again.detail, again.reports) == ("pending", "not allowed", 2)
    assert (again.event.dest, again.event.port) == (DEST_IP_ALT, 80)
    desk.helper.apply.side_effect = None
    assert (await desk.decide(again))["ok"]


async def test_a_block_after_the_deadline_asks_anew(desk: Desk, clock: SimpleNamespace) -> None:
    """The expired question took no answer any more, and it takes none now."""
    expired = await desk.ask()
    clock.now += VERDICT_TTL

    again = await desk.ask()

    assert (again.revision != expired.revision, again.reports) == (True, 1)
    with pytest.raises(DecisionRefused):
        await desk.decide(expired)
    assert (await desk.decide(again))["ok"]


@pytest.mark.parametrize(("outcome", "state"), SETTLED)
async def test_a_block_after_the_verdict_asks_anew(
    desk: Desk, outcome: DecisionOutcome, state: str
) -> None:
    """The new question takes the place of the settled one, and takes its own answer."""
    desk.helper.apply.return_value = outcome
    settled = await desk.ask()
    await desk.decide(settled)
    assert await desk.states() == {DOMAIN: state}

    await desk.block()

    [again] = await desk.listed()
    assert (again.state, again.action, again.detail, again.reports) == ("pending", "", "", 1)
    assert again.revision != settled.revision
    with pytest.raises(DecisionRefused):
        await desk.decide(settled)
    await desk.decide(again)
    assert desk.helper.apply.await_count == 2


# ── Withdrawal ────────────────────────────────────────────────────────


@pytest.mark.parametrize("event", ["shield_down", "shield_disengaged", "container_exited"])
async def test_a_change_of_the_container_withdraws_its_approvals(desk: Desk, event: str) -> None:
    """Whatever their state, they are void; other containers keep theirs."""
    await desk.decide(await desk.ask("applied.example"))
    desk.helper.apply.return_value = DecisionOutcome(False)
    await desk.decide(await desk.ask("unknown.example"))
    await desk.block("other.example", container=OTHER_CONTAINER)
    await desk.block("pending.example")
    async with desk.applying(await desk.ask("applying.example"), DecisionOutcome(True)):
        assert await desk.states() == {
            "applied.example": "applied",
            "unknown.example": "unknown",
            "other.example": "pending",
            "pending.example": "pending",
            "applying.example": "applying",
        }

        await desk.report(event)

        assert await desk.states() == {"other.example": "pending"}


@pytest.mark.parametrize(
    "result",
    [DecisionOutcome(True), DecisionOutcome(False), ApprovalRefused("private")],
    ids=["applied", "unknown", "refused"],
)
@pytest.mark.parametrize("asked_again", [False, True])
async def test_a_late_outcome_does_not_bring_a_question_back(
    desk: Desk, result: DecisionOutcome | ApprovalRefused, asked_again: bool
) -> None:
    """What is withdrawn stays withdrawn, and a newer question about the same stays open."""
    approval = await desk.ask()
    async with desk.applying(approval, result) as finish:
        await desk.report("shield_down")
        if asked_again:
            await desk.block()
        before = await desk.listed()
        await asyncio.wait([finish()])

    assert await desk.listed() == before
    assert [a.state for a in before] == ["pending"] * asked_again


# ── Verdicts ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("outcome", "state"),
    [
        pytest.param(DecisionOutcome(True), "applied", id="applied"),
        pytest.param(DecisionOutcome(False, "nft lock"), "unknown", id="unknown"),
        pytest.param(BrokenPipeError("reply lost"), "unknown", id="error"),
    ],
)
async def test_a_verdict_settles_the_question(
    desk: Desk, outcome: DecisionOutcome | Exception, state: str
) -> None:
    """The caller and every client learn the same, and nothing repeats the verdict."""
    desk.helper.apply.side_effect = [outcome]
    detail = outcome.detail if isinstance(outcome, DecisionOutcome) else str(outcome)
    approval = await desk.ask()

    reply = await desk.decide(approval, "deny")

    assert reply == {"ok": state == "applied", "detail": detail}
    [settled] = await desk.listed()
    assert (settled.state, settled.action, settled.detail) == (state, "deny", detail)
    with pytest.raises(DecisionRefused):
        await desk.decide(approval, "allow")
    desk.helper.apply.assert_awaited_once()


async def test_a_refusal_of_shield_opens_the_question_again(desk: Desk) -> None:
    """The reason goes to the caller and onto the approval, which takes another answer."""
    desk.helper.apply.side_effect = [ApprovalRefused("private"), DecisionOutcome(True)]
    approval = await desk.ask()

    with pytest.raises(DecisionRefused, match="private"):
        await desk.decide(approval, "allow")

    [open_again] = await desk.listed()
    assert (open_again.state, open_again.action, open_again.detail) == ("pending", "", "private")
    with pytest.raises(DecisionRefused, match="no longer open"):
        await desk.decide(approval, "deny")
    assert (await desk.decide(open_again, "deny"))["ok"]


async def test_a_wrong_answer_reaches_nobody(desk: Desk) -> None:
    """The question stays as it was, and shield hears nothing."""
    approval = await desk.ask()

    with pytest.raises(DecisionRefused):
        await desk.decide(approval, "maybe")
    with pytest.raises(DecisionRefused):
        await desk.decide(replace(approval, revision="stale"))

    desk.helper.apply.assert_not_awaited()
    assert await desk.listed() == [approval]


async def test_the_first_of_two_answers_counts(desk: Desk) -> None:
    """Of two clients that answer at the same time, one decides and one is refused."""
    approval = await desk.ask()

    first, second = await asyncio.gather(
        desk.decide(approval, "allow"), desk.decide(approval, "deny"), return_exceptions=True
    )

    assert first["ok"]
    assert isinstance(second, DecisionRefused)
    desk.helper.apply.assert_awaited_once_with(CONTAINER, DOMAIN, "allow")


async def test_the_log_tells_who_asked_and_what_was_answered(
    desk: Desk, clock: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """Each question leaves one line, and so does its end."""
    caplog.set_level(logging.INFO, logger=hub_module.__name__)
    desk.helper.apply.side_effect = [
        DecisionOutcome(True),
        DecisionOutcome(False, "nft lock"),
        ApprovalRefused("private"),
    ]
    first = await desk.ask("first.example")
    await desk.block("first.example")
    await desk.decide(first)
    await desk.decide(await desk.ask("second.example"), "deny")
    with pytest.raises(DecisionRefused):
        await desk.decide(await desk.ask("third.example"))
    clock.now += VERDICT_TTL
    await desk.block("fourth.example")

    who = CONTAINER
    assert caplog.messages == [
        f"blocked: {who} → first.example, port 443 [{who}:1]",
        f"verdict: allow {who} → first.example, applied",
        f"blocked: {who} → second.example, port 443 [{who}:3]",
        f"verdict: deny {who} → second.example, not confirmed: nft lock",
        f"blocked: {who} → third.example, port 443 [{who}:4]",
        f"verdict: allow {who} → third.example, refused: private",
        f"no verdict in time: {who} → third.example",
        f"blocked: {who} → fourth.example, port 443 [{who}:5]",
    ]


async def test_a_watching_client_sees_every_step(desk: Desk) -> None:
    """A client that keeps its stream open gets a complete list after each change."""

    async def seen() -> list[tuple[str, str]]:
        async with asyncio.timeout(DEADLINE_S):
            return [(approval.state, approval.action) for approval in await anext(replies)]

    async with aclosing(desk.hub._watch_approvals()) as replies:
        assert await seen() == []
        approval = await desk.ask()
        assert await seen() == [("pending", "")]
        async with desk.applying(approval, DecisionOutcome(True)) as finish:
            assert await seen() == [("applying", "allow")]
            await finish()
        assert await seen() == [("applied", "allow")]
        await desk.report("container_exited")
        assert await seen() == []


# ── Expiry ────────────────────────────────────────────────────────────


async def test_only_an_open_verdict_outlives_its_deadline(
    desk: Desk, clock: SimpleNamespace
) -> None:
    """An unanswered question expires; one that shield works on or left open does not."""
    desk.helper.apply.return_value = DecisionOutcome(False)
    await desk.decide(await desk.ask("unknown.example"))
    await desk.block("pending.example")
    async with desk.applying(await desk.ask("applying.example"), DecisionOutcome(True)):
        clock.now += VERDICT_TTL
        await desk.block("new.example")

        assert await desk.states() == {
            "unknown.example": "unknown",
            "applying.example": "applying",
            "new.example": "pending",
        }


async def test_a_confirmed_verdict_stays_for_a_while(desk: Desk, clock: SimpleNamespace) -> None:
    """Every client has the time to show it, however old the question was."""
    approval = await desk.ask()
    clock.now += VERDICT_TTL - 1
    await desk.decide(approval)

    clock.now += APPLIED_RETENTION_S - 1
    await desk.block("first.example")
    assert (await desk.states())[DOMAIN] == "applied"

    clock.now += 1
    await desk.block("second.example")
    assert DOMAIN not in await desk.states()


async def test_a_started_hub_drops_expired_questions_by_itself(
    private_runtime_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A connected client sees the question go without any other event."""
    monkeypatch.setattr(hub_module, "_EXPIRY_INTERVAL_S", 0.01)
    hub = ClearanceHub(
        clearance_socket=private_runtime_dir / "hub.sock",
        reader_socket=private_runtime_dir / "reader.sock",
        verdict_client=AsyncMock(spec=VerdictClient),
        verdict_ttl=0.1,
    )
    await hub.start()
    try:
        connections = Connections(private_runtime_dir / "hub.sock")
        async with asyncio.timeout(DEADLINE_S), connections.open(Clearance1Interface) as client:
            async with aclosing(client.WatchApprovals()) as replies:
                assert (await anext(replies))["approvals"] == []
                await hub._relay_reader_event(
                    {
                        "type": "pending",
                        "container": CONTAINER,
                        "id": f"{CONTAINER}:1",
                        "dest": DEST_IP,
                        "port": 443,
                        "proto": 6,
                    }
                )
                [approval] = (await anext(replies))["approvals"]
                assert approval.event.dest == DEST_IP
                assert (await anext(replies))["approvals"] == []
    finally:
        await hub.stop()


# ── A full inbox ──────────────────────────────────────────────────────


async def test_a_full_inbox_drops_the_oldest_open_question(small_desk: Desk) -> None:
    """A container that asks more than anybody answers cannot hide its newest block."""
    small_desk.helper.apply.return_value = DecisionOutcome(False)
    await small_desk.decide(await small_desk.ask("unknown.example"))
    await small_desk.block("oldest.example")
    await small_desk.block("middle.example")

    await small_desk.block("newest.example")

    assert await small_desk.states() == {
        "unknown.example": "unknown",
        "middle.example": "pending",
        "newest.example": "pending",
    }


async def test_a_confirmed_verdict_makes_room_before_a_question(small_desk: Desk) -> None:
    """Nobody has to do anything about it any more."""
    await small_desk.block("oldest.example")
    await small_desk.decide(await small_desk.ask("applied.example"))
    await small_desk.block("middle.example")

    await small_desk.block("newest.example")

    assert await small_desk.states() == {
        "oldest.example": "pending",
        "middle.example": "pending",
        "newest.example": "pending",
    }


@pytest.mark.parametrize(("outcome", "state"), SETTLED)
async def test_a_full_inbox_without_open_questions_drops_the_oldest_verdict(
    small_desk: Desk, outcome: DecisionOutcome, state: str
) -> None:
    """No verdict, however it ended, shuts a new question out."""
    small_desk.helper.apply.return_value = outcome
    for domain in ("one.example", "two.example", "three.example"):
        await small_desk.decide(await small_desk.ask(domain))

    await small_desk.block("newest.example")

    assert await small_desk.states() == {
        "two.example": state,
        "three.example": state,
        "newest.example": "pending",
    }


async def test_a_question_asked_anew_costs_no_other_question(small_desk: Desk) -> None:
    """It takes the place of its settled predecessor, so a full inbox has room for it."""
    await small_desk.block("first.example")
    await small_desk.block("second.example")
    await small_desk.decide(await small_desk.ask("settled.example"), "deny")

    await small_desk.block("settled.example")

    assert await small_desk.states() == {
        "first.example": "pending",
        "second.example": "pending",
        "settled.example": "pending",
    }
