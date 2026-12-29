# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for [`run_shield`][terok_clearance.verdict.server.run_shield] — the ``terok-shield`` subprocess wrapper."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from terok_clearance.verdict import server
from terok_clearance.verdict.interface import VerdictRefused
from terok_clearance.verdict.server import run_shield

from .conftest import CONTAINER, DOMAIN


@pytest.fixture
def shield(tmp_path: Path) -> Callable[[str], str]:
    """Write a stand-in for ``terok-shield`` that runs the given shell lines."""

    def write(script: str) -> str:
        binary = tmp_path / "terok-shield"
        binary.write_text(f"#!/bin/sh\n{script}\n")
        binary.chmod(0o700)
        return str(binary)

    return write


@pytest.mark.asyncio
async def test_missing_shield_binary() -> None:
    """Without a ``terok-shield`` nothing changes, and the reason names what is missing."""
    with pytest.raises(VerdictRefused, match="terok-shield not found"):
        await run_shield(None, CONTAINER, DOMAIN, "allow")


@pytest.mark.asyncio
async def test_spawn_oserror_is_a_refusal(tmp_path: Path) -> None:
    """A binary that cannot be started changes nothing."""
    with pytest.raises(VerdictRefused, match="spawn failed: .*No such file"):
        await run_shield(str(tmp_path / "gone"), CONTAINER, DOMAIN, "allow")


@pytest.mark.asyncio
async def test_success_returns_ok(shield: Callable[[str], str], tmp_path: Path) -> None:
    """Exit status 0 confirms the verdict, which shield gets as action, container, destination."""
    binary = shield('echo "$@" > "$0.args"')
    assert await run_shield(binary, CONTAINER, DOMAIN, "allow") == (True, "")
    assert (tmp_path / "terok-shield.args").read_text() == f"allow {CONTAINER} {DOMAIN}\n"


@pytest.mark.asyncio
async def test_exit_status_3_is_a_refusal(shield: Callable[[str], str]) -> None:
    """Shield says with status 3 that it changed nothing, and on stderr why."""
    with pytest.raises(VerdictRefused, match="^use a shield.override$"):
        await run_shield(
            shield("echo use a shield.override >&2; exit 3"), CONTAINER, DOMAIN, "allow"
        )


@pytest.mark.asyncio
async def test_the_reason_is_the_error_and_not_the_log_lines_before_it(
    shield: Callable[[str], str],
) -> None:
    """Shield logs to stderr too, and its warnings alone can fill the length that a popup takes."""
    log = "for _ in 1 2 3 4 5 6 7 8 9; do echo 2026-01-01 WARNING no resolver, no Error: here; done"
    error = "Error: nft failed: Error: not permitted\nError: the second line"
    with pytest.raises(VerdictRefused) as refused:
        await run_shield(
            shield(f"{{ {log}; printf '{error}'; }} >&2; exit 3"), CONTAINER, DOMAIN, "allow"
        )
    assert refused.value.reason == "nft failed: Error: not permitted\nError: the second line"


@pytest.mark.asyncio
@pytest.mark.parametrize("end", ["exit 1", "kill -9 $$"])
async def test_nonzero_exit_returns_stderr_snippet(shield: Callable[[str], str], end: str) -> None:
    """After any other failure, or a crash, nobody knows what shield did."""
    ok, msg = await run_shield(shield(f"echo boom >&2; {end}"), CONTAINER, DOMAIN, "allow")
    assert ok is False
    assert msg == "boom"


@pytest.mark.asyncio
async def test_timeout_kills_process(
    shield: Callable[[str], str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shield that does not end in time is stopped, and its verdict is not confirmed."""
    monkeypatch.setattr(server, "_SHIELD_CLI_TIMEOUT_S", 0.2)
    binary = shield('echo $$ > "$0.pid"; exec sleep 5')

    ok, msg = await run_shield(binary, CONTAINER, DOMAIN, "allow")

    assert ok is False
    assert "timed out" in msg
    with pytest.raises(ProcessLookupError):
        os.kill(int((tmp_path / "terok-shield.pid").read_text()), 0)


@pytest.mark.asyncio
@pytest.mark.parametrize("command", ["sleep 1; true", "setsid sleep 1 & sleep 1"])
async def test_timeout_does_not_wait_for_children_of_shield(
    shield: Callable[[str], str], monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    """The time limit holds although a command that shield started still has its stderr open."""
    monkeypatch.setattr(server, "_SHIELD_CLI_TIMEOUT_S", 0.1)
    async with asyncio.timeout(0.5):
        ok, _ = await run_shield(shield(command), CONTAINER, DOMAIN, "allow")
    assert ok is False


@pytest.mark.asyncio
async def test_the_end_of_shield_decides(shield: Callable[[str], str]) -> None:
    """What shield leaves behind neither holds up its answer nor turns it into a timeout."""
    leaves_a_child = "sleep 1 & echo words >&2; exit"
    async with asyncio.timeout(0.5):
        confirmed = await run_shield(shield(f"{leaves_a_child} 0"), CONTAINER, DOMAIN, "allow")
        with pytest.raises(VerdictRefused, match="^words$"):
            await run_shield(shield(f"{leaves_a_child} 3"), CONTAINER, DOMAIN, "allow")
    assert confirmed == (True, "words")
