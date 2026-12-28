# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Approvals from the shield reader to several clients and back to ``terok-shield``, over sockets."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from terok_clearance import (
    CallbackNotifier,
    ClearanceClient,
    ClearanceHub,
    MultiSocketSubscriber,
    VerdictClient,
    VerdictServer,
)
from terok_clearance.domain.approvals import ApprovalRefused
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.wire.interface import ShieldApproval

from .conftest import CONTAINER, DEST_IP, DOMAIN, DOMAIN_ALT, TIER_REFUSAL_ADVICE, eventually

BROKEN = "broken.example"

#: A shield that refuses DOMAIN_ALT, fails for BROKEN, and else works until a file ``go`` appears.
SHIELD = f"""#!/bin/sh
echo "$@" >> "$0.log"
case "$3" in
  {DOMAIN_ALT}) echo "{TIER_REFUSAL_ADVICE}" >&2; exit 3;;
  {BROKEN}) echo "nft lock" >&2; exit 1;;
esac
until [ -e "${{0%/*}}/go" ]; do sleep 0.01; done
"""


class _Ui:
    """One client, and the approvals it was given, by destination."""

    def __init__(self, path: Path) -> None:
        """Prepare a client for the hub at *path*."""
        self.client = ClearanceClient(socket_path=path)
        self.lists: list[dict[str, ShieldApproval]] = []

    async def start(self) -> None:
        """Follow the hub."""

        async def ignore(_event: ClearanceEvent) -> None:
            pass

        async def take(approvals: list[ShieldApproval] | None) -> None:
            self.lists.append({approval.event.domain: approval for approval in approvals or ()})

        await self.client.start(ignore, on_approvals=take)

    async def until(self, states: dict[str, str]) -> dict[str, ShieldApproval]:
        """Wait until the hub holds exactly the approvals in *states*, and return them."""
        await eventually(
            lambda: self.lists and {d: a.state for d, a in self.lists[-1].items()} == states
        )
        return self.lists[-1]


class _Chain:
    """Verdict helper, hub and two clients, of which the second one is not started."""

    def __init__(self, directory: Path) -> None:
        """Lay everything out in *directory*."""
        self.directory = directory
        shield = directory / "terok-shield"
        shield.write_text(SHIELD)
        shield.chmod(0o700)
        self.helper = VerdictServer(
            socket_path=directory / "verdict.sock", shield_binary=str(shield)
        )
        self.hub = ClearanceHub(
            clearance_socket=directory / "hub.sock",
            reader_socket=directory / "reader.sock",
            verdict_client=VerdictClient(socket_path=directory / "verdict.sock"),
            verdict_ttl=None,
        )
        self.first, self.second = (_Ui(directory / "hub.sock") for _ in range(2))

    async def block(self, *domains: str) -> None:
        """Report a blocked connection to each of *domains*, as the shield reader does."""
        _, reader = await asyncio.open_unix_connection(str(self.directory / "reader.sock"))
        for domain in domains:
            event = {"type": "pending", "container": CONTAINER, "id": f"reader:{domain}"}
            event |= {"dest": DEST_IP, "domain": domain, "port": 443, "proto": 6}
            reader.write(json.dumps(event).encode() + b"\n")
        await reader.drain()
        reader.close()

    def let_shield_finish(self) -> None:
        """End every shield that is running, now and later."""
        (self.directory / "go").touch()

    def verdicts(self) -> list[str]:
        """The command lines that shield was run with."""
        return (self.directory / "terok-shield.log").read_text().splitlines()


@pytest.fixture
async def chain(private_runtime_dir: Path) -> AsyncIterator[_Chain]:
    """The running chain."""
    chain = _Chain(private_runtime_dir)
    await chain.helper.start()
    await chain.hub.start()
    await chain.first.start()
    try:
        yield chain
    finally:
        chain.let_shield_finish()
        await chain.first.client.stop()
        await chain.second.client.stop()
        await chain.hub.stop()
        await chain.helper.stop()


async def test_a_late_client_gets_the_complete_present_state(chain: _Chain) -> None:
    """Refused, unconfirmed and pending approvals reach a client that saw none of it happen."""
    await chain.block(DOMAIN, DOMAIN_ALT, BROKEN)
    asked = await chain.first.until(dict.fromkeys((DOMAIN, DOMAIN_ALT, BROKEN), "pending"))
    with pytest.raises(ApprovalRefused, match="^break-glass only"):
        await chain.first.client.decide(asked[DOMAIN_ALT], "allow")
    assert not (await chain.first.client.decide(asked[BROKEN], "deny")).ok

    await chain.second.start()

    present = await chain.second.until(
        {DOMAIN: "pending", DOMAIN_ALT: "pending", BROKEN: "unknown"}
    )
    assert present == await chain.first.until({d: a.state for d, a in present.items()})
    assert present[DOMAIN_ALT].detail == TIER_REFUSAL_ADVICE
    assert (present[BROKEN].action, present[BROKEN].detail) == ("deny", "nft lock")
    assert chain.verdicts() == [f"allow {CONTAINER} {DOMAIN_ALT}", f"deny {CONTAINER} {BROKEN}"]


async def test_the_first_decision_wins_and_every_client_sees_it(chain: _Chain) -> None:
    """Shield runs once; the second client is refused, and both see the verdict through."""
    await chain.second.start()
    await chain.block(DOMAIN)
    asked = await chain.first.until({DOMAIN: "pending"})
    await chain.second.until({DOMAIN: "pending"})

    decision = asyncio.create_task(chain.first.client.decide(asked[DOMAIN], "allow"))
    for ui in (chain.first, chain.second):
        assert (await ui.until({DOMAIN: "applying"}))[DOMAIN].action == "allow"
    with pytest.raises(ApprovalRefused, match="already decided"):
        await chain.second.client.decide(asked[DOMAIN], "deny")
    chain.let_shield_finish()

    assert (await decision).ok
    for ui in (chain.first, chain.second):
        assert (await ui.until({DOMAIN: "applied"}))[DOMAIN].action == "allow"
    assert chain.verdicts() == [f"allow {CONTAINER} {DOMAIN}"]


async def test_a_hub_that_ends_takes_its_questions_off_the_screen(chain: _Chain) -> None:
    """The reader may end after the hub, so nobody else tells a UI that the container is gone."""
    shown: dict[int, str] = {}
    ui = MultiSocketSubscriber(
        CallbackNotifier(lambda n: shown.update({n.nid: n.summary}), on_close=shown.pop),
        socket_glob=str(chain.directory / "hub.sock"),
        rescan_interval_s=0.01,
    )
    await ui.start()
    try:
        await chain.block(DOMAIN)
        await eventually(lambda: list(shown.values()) == [f"Blocked: {DOMAIN}"])
        await chain.hub.stop()
        await eventually(lambda: not shown)
    finally:
        await ui.stop()
