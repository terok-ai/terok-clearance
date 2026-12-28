# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""What the hub learns from the verdict helper: confirmed, refused, or not confirmed."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from terok_clearance.domain.approvals import ApprovalRefused, DecisionOutcome
from terok_clearance.verdict.client import VerdictClient
from terok_clearance.verdict.server import VerdictServer

from .conftest import CONTAINER, DOMAIN, TIER_REFUSAL_ADVICE, eventually

#: Exit statuses as ``terok-shield`` uses them, chosen by the destination.  For the hosts of
#: SLOW it takes a while, and fails when another one is still at work.
SHIELD = f"""#!/bin/sh
case "$3" in
  refused.example) echo "{TIER_REFUSAL_ADVICE}" >&2; exit 3;;
  broken.example) echo "nft lock" >&2; exit 1;;
  slow-*) mkdir "$0.busy" || exit 1; sleep 0.05; rmdir "$0.busy";;
esac
"""
SLOW = [f"slow-{n}.example" for n in range(3)]


@pytest.fixture
async def helper(private_runtime_dir: Path) -> AsyncIterator[VerdictClient]:
    """A client of a running verdict helper with a stand-in for ``terok-shield``."""
    shield = private_runtime_dir / "terok-shield"
    shield.write_text(SHIELD)
    shield.chmod(0o700)
    path = private_runtime_dir / "verdict.sock"
    server = VerdictServer(socket_path=path, shield_binary=str(shield))
    await server.start()
    try:
        yield VerdictClient(socket_path=path)
    finally:
        await server.stop()


@pytest.mark.parametrize(
    ("dest", "outcome"),
    [
        (DOMAIN, DecisionOutcome(True)),
        ("broken.example", DecisionOutcome(False, "nft lock")),
    ],
)
async def test_the_answer_of_shield_comes_back(
    helper: VerdictClient, dest: str, outcome: DecisionOutcome
) -> None:
    """A success is confirmed; a failure is not, and brings the words of shield."""
    assert await helper.apply(CONTAINER, dest, "allow") == outcome


async def test_a_refusal_of_shield_is_a_refusal(helper: VerdictClient) -> None:
    """A verdict that shield refused had no effect, and the reason is shield's."""
    with pytest.raises(ApprovalRefused) as refusal:
        await helper.apply(CONTAINER, "refused.example", "allow")
    assert str(refusal.value) == TIER_REFUSAL_ADVICE


async def test_verdicts_run_one_after_the_other(helper: VerdictClient) -> None:
    """Of several at once, none waits inside shield, where its time already runs."""
    outcomes = await asyncio.gather(*(helper.apply(CONTAINER, dest, "allow") for dest in SLOW))

    assert outcomes == [DecisionOutcome(True)] * len(SLOW)


async def test_after_stop_no_further_verdict_starts(
    helper: VerdictClient, private_runtime_dir: Path
) -> None:
    """The one that runs is not confirmed; those that wait for their turn are refused."""
    running, *waiting = (
        asyncio.create_task(helper.apply(CONTAINER, dest, "allow")) for dest in SLOW
    )
    await eventually((private_runtime_dir / "terok-shield.busy").exists)

    await helper.stop()

    assert not (await running).ok
    for verdict in waiting:
        with pytest.raises(ApprovalRefused, match="Nothing was sent"):
            await verdict


async def test_without_a_helper_the_verdict_is_refused(tmp_path: Path) -> None:
    """A helper that is not there has done nothing."""
    with pytest.raises(ApprovalRefused, match="Nothing was sent"):
        await VerdictClient(socket_path=tmp_path / "absent.sock").apply(CONTAINER, DOMAIN, "allow")
