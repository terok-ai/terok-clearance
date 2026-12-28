# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for [`ClearanceHub`][terok_clearance.ClearanceHub] — state machine in isolation.

Exercises the hub's internals (reader translation, fan-out queues, mutes,
launch defaults, shield's words on their way to the operator) without going
through the varlink transport.  The approvals themselves have
``test_hub_approvals.py``; end-to-end varlink round-trips live in
``test_client.py``.
"""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import AsyncMock, patch

import pytest

from terok_clearance.domain.approvals import ApprovalRefused, DecisionOutcome
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.hub.server import ClearanceHub, _translate_reader_event
from terok_clearance.verdict.client import VerdictClient
from terok_clearance.wire.interface import (
    DecisionRefused,
    DecisionReply,
    ShieldApproval,
    UnknownContainer,
)

from .conftest import (
    CONTAINER,
    CONTAINER_FULL_ID,
    CONTAINER_NAME,
    CONTAINER_SHORT_ID,
    DEST_IP,
    DOMAIN,
    OTHER_SHORT_ID,
    TIER_REFUSAL_ADVICE,
    TIER_REFUSAL_STDERR,
)

# ── Reader-event translation ──────────────────────────────────────────


class TestTranslateReaderEvent:
    """Ingester-dict → ClearanceEvent shape tests."""

    def test_connection_blocked_populates_all_fields(self) -> None:
        event = _translate_reader_event(
            "connection_blocked",
            {
                "type": "pending",
                "container": CONTAINER,
                "id": f"{CONTAINER}:1",
                "dest": DEST_IP,
                "port": 443,
                "proto": 6,
                "domain": DOMAIN,
            },
        )
        assert event.type == "connection_blocked"
        assert event.container == CONTAINER
        assert event.request_id == f"{CONTAINER}:1"
        assert event.dest == DEST_IP
        assert event.port == 443
        assert event.proto == 6
        assert event.domain == DOMAIN

    def test_connection_blocked_defaults_missing_domain(self) -> None:
        """Reader sometimes hasn't resolved a domain yet; fall through to empty."""
        event = _translate_reader_event(
            "connection_blocked",
            {
                "type": "pending",
                "container": CONTAINER,
                "id": f"{CONTAINER}:1",
                "dest": DEST_IP,
                "port": 443,
                "proto": 6,
            },
        )
        assert event.domain == ""

    def test_container_exited_carries_reason(self) -> None:
        event = _translate_reader_event(
            "container_exited",
            {"type": "container_exited", "container": CONTAINER, "reason": "poststop"},
        )
        assert event.reason == "poststop"

    def test_shield_state_event_has_only_container(self) -> None:
        event = _translate_reader_event(
            "shield_down", {"type": "shield_down", "container": CONTAINER}
        )
        assert event.type == "shield_down"
        assert event.container == CONTAINER
        assert event.request_id == ""

    def test_connection_blocked_carries_dossier(self) -> None:
        """Reader-supplied ``dossier`` survives the translation pass."""
        event = _translate_reader_event(
            "connection_blocked",
            {
                "type": "pending",
                "container": CONTAINER,
                "id": f"{CONTAINER}:1",
                "dest": DEST_IP,
                "port": 443,
                "proto": 6,
                "dossier": {"task": "abc", "project": "terok", "name": "alpine-7"},
            },
        )
        assert event.dossier == {"task": "abc", "project": "terok", "name": "alpine-7"}

    def test_missing_dossier_normalises_to_empty(self) -> None:
        """Shield-only readers (no orchestrator) ship no dossier — translator absorbs it."""
        event = _translate_reader_event(
            "connection_blocked",
            {
                "type": "pending",
                "container": CONTAINER,
                "id": f"{CONTAINER}:1",
                "dest": DEST_IP,
                "port": 443,
                "proto": 6,
            },
        )
        assert event.dossier == {}

    def test_non_object_dossier_is_dropped(self) -> None:
        """Misshaped dossier (list/scalar/null) doesn't break the translator."""
        event = _translate_reader_event(
            "connection_blocked",
            {
                "type": "pending",
                "container": CONTAINER,
                "id": f"{CONTAINER}:1",
                "dest": DEST_IP,
                "port": 443,
                "proto": 6,
                "dossier": [1, 2, 3],
            },
        )
        assert event.dossier == {}

    def test_dossier_values_are_string_coerced(self) -> None:
        """Numeric/boolean values from the reader are stringified."""
        event = _translate_reader_event(
            "shield_up",
            {"type": "shield_up", "container": CONTAINER, "dossier": {"port": 8080}},
        )
        assert event.dossier == {"port": "8080"}

    def test_attacker_controlled_domain_is_sanitised(self) -> None:
        """A crafted DNS name with control bytes loses them at the boundary."""
        event = _translate_reader_event(
            "connection_blocked",
            {
                "type": "pending",
                "container": CONTAINER,
                "id": f"{CONTAINER}:1",
                "dest": DEST_IP,
                "port": 443,
                "proto": 6,
                "domain": "evil\x1b[31mfake\x00.example.com",
            },
        )
        # No control bytes survive.
        assert "\x1b" not in event.domain
        assert "\x00" not in event.domain
        # Replacement positions stay aligned so the operator can still read it.
        assert event.domain == "evil [31mfake .example.com"

    def test_rtlo_in_domain_is_sanitised(self) -> None:
        """RTLO override (a homoglyph attack) drops to a space — non-ASCII."""
        event = _translate_reader_event(
            "connection_blocked",
            {
                "type": "pending",
                "container": CONTAINER,
                "id": f"{CONTAINER}:1",
                "dest": DEST_IP,
                "port": 443,
                "proto": 6,
                "domain": "evil\u202e.com",
            },
        )
        assert "\u202e" not in event.domain
        assert event.domain == "evil .com"

    def test_dossier_values_are_sanitised(self) -> None:
        """Container-controlled dossier strings get the same printable-ASCII rule."""
        event = _translate_reader_event(
            "shield_up",
            {
                "type": "shield_up",
                "container": CONTAINER,
                "dossier": {"name": "p1\nProtocol: spoof", "task": "café"},
            },
        )
        assert "\n" not in event.dossier["name"]
        assert event.dossier["name"] == "p1 Protocol: spoof"
        # Non-ASCII letters become spaces under the strict rule.
        assert event.dossier["task"] == "caf "

    def test_pango_markup_chars_pass_through(self) -> None:
        """``& < >`` are printable ASCII — wire layer leaves them; renderer escapes."""
        event = _translate_reader_event(
            "connection_blocked",
            {
                "type": "pending",
                "container": CONTAINER,
                "id": f"{CONTAINER}:1",
                "dest": DEST_IP,
                "port": 443,
                "proto": 6,
                "domain": "<script>alert(1)</script>",
            },
        )
        assert event.domain == "<script>alert(1)</script>"

    def test_attacker_controlled_container_id_is_sanitised(self) -> None:
        """``container`` field is also at the boundary — same rule applies."""
        event = _translate_reader_event(
            "shield_up",
            {"type": "shield_up", "container": "tainted\x00name"},
        )
        assert event.container == "tainted name"


# ── Shared helpers ────────────────────────────────────────────────────


def _hub(**kwargs) -> ClearanceHub:
    """Build an unstarted hub — its state is fine to test without sockets."""
    return ClearanceHub(**kwargs)


def _reader_pending(
    container: str = CONTAINER_SHORT_ID, request_id: str = f"{CONTAINER_SHORT_ID}:1"
) -> dict:
    """One reader ``pending`` dict, the shape the ingester delivers.

    Keyed by the short id by default, because that is what the shield reader
    stamps on everything it emits.
    """
    return {
        "type": "pending",
        "container": container,
        "id": request_id,
        "dest": DEST_IP,
        "port": 443,
        "proto": 6,
        "domain": DOMAIN,
    }


def _prompted(hub: ClearanceHub) -> list[ClearanceEvent]:
    """The blocks that the hub puts to the operator now."""
    return [approval.subject for approval in hub._inbox.snapshot().requests]


# ── Fan-out ───────────────────────────────────────────────────────────


def _shield_up(name: str = "") -> ClearanceEvent:
    return ClearanceEvent(type="shield_up", container=CONTAINER, dossier={"name": name})


class TestFanOut:
    """``_fan_out`` copies one event into every subscriber queue."""

    def test_single_subscriber_receives_event(self) -> None:
        hub = _hub()
        q: asyncio.Queue = asyncio.Queue(maxsize=4)
        hub._subscribers.add(q)
        event = _shield_up()
        hub._fan_out(event)
        assert q.get_nowait() is event

    def test_full_queue_drops_oldest(self) -> None:
        """Slow subscribers lose the oldest event rather than blocking fan-out."""
        hub = _hub()
        q: asyncio.Queue = asyncio.Queue(maxsize=2)
        hub._subscribers.add(q)
        for i in range(4):
            hub._fan_out(_shield_up(str(i)))
        assert q.qsize() == 2
        assert [q.get_nowait().dossier["name"] for _ in range(2)] == ["2", "3"]

    def test_fan_out_touches_every_subscriber(self) -> None:
        hub = _hub()
        queues = [asyncio.Queue(maxsize=4) for _ in range(3)]
        for q in queues:
            hub._subscribers.add(q)
        hub._fan_out(_shield_up())
        for q in queues:
            assert q.qsize() == 1


# ── Shield's words ────────────────────────────────────────────────────


class TestVerdictReason:
    """A verdict that did not go through tells every client why, not only the caller."""

    @staticmethod
    async def _decide(
        result: DecisionOutcome | ApprovalRefused,
    ) -> tuple[DecisionReply | DecisionRefused, ShieldApproval]:
        """Allow one block with *result* from the helper: the caller's answer, everyone's view."""
        helper = AsyncMock(spec=VerdictClient)
        helper.apply.side_effect = [result]
        hub = _hub(verdict_client=helper)
        await hub._relay_reader_event(_reader_pending())
        views = hub._watch_approvals()
        [asked] = await anext(views)
        try:
            answer = await hub._decide(asked.revision, "allow")
        except DecisionRefused as exc:
            answer = exc
        [shown] = await anext(views)
        await views.aclose()
        return answer, shown

    @classmethod
    async def _reason(cls, outcome: str, stderr: str) -> str:
        """Return shield's *stderr* as every client gets it after *outcome*."""
        refused = outcome == "refused"
        answer, shown = await cls._decide(
            ApprovalRefused(stderr) if refused else DecisionOutcome(False, stderr)
        )
        assert shown.state == ("pending" if refused else "unknown")
        assert (str(answer) if refused else answer["detail"]) == shown.detail
        return shown.detail

    @pytest.mark.parametrize("outcome", ["refused", "unconfirmed"])
    async def test_the_advice_reaches_caller_and_watchers(self, outcome: str) -> None:
        """The popups are drawn from the approval, so the way forward must ride on it."""
        assert TIER_REFUSAL_ADVICE in await self._reason(outcome, TIER_REFUSAL_STDERR)

    @pytest.mark.parametrize("outcome", ["refused", "unconfirmed"])
    async def test_the_reason_obeys_the_wire_rule(self, outcome: str) -> None:
        """Shield's stderr goes to every client, so it gets the printable-ASCII rule."""
        reason = await self._reason(outcome, TIER_REFUSAL_STDERR + "\nsecond\x1b[31m line")

        assert reason.isascii()
        assert reason.isprintable()

    @pytest.mark.parametrize("outcome", ["refused", "unconfirmed"])
    async def test_a_long_host_keeps_the_advice(self, outcome: str) -> None:
        """The advice ends shield's line; a cap tighter than the helper's would cut it."""
        long_host = ".".join(["deep-label"] * 20) + "." + DOMAIN

        reason = await self._reason(outcome, TIER_REFUSAL_STDERR.replace(DOMAIN, long_host))

        assert reason.endswith("to reach it directly")
        assert TIER_REFUSAL_ADVICE in reason

    async def test_a_verdict_that_landed_carries_no_reason(self) -> None:
        """Whatever shield printed on success, there is nothing to explain."""
        answer, shown = await self._decide(DecisionOutcome(True, TIER_REFUSAL_STDERR))

        assert shown.state == "applied"
        assert (answer["detail"], shown.detail) == ("", "")


# ── Reader-event relay (end-to-end internals) ─────────────────────────


class TestRelayReaderEvent:
    """Ingester-dict → typed event → approval or subscriber fan-out."""

    @pytest.mark.asyncio
    async def test_a_block_becomes_an_approval_and_no_event(self) -> None:
        """A block goes to the operator; ``Subscribe`` carries only what happened."""
        hub, q = _listening_hub()
        await hub._relay_reader_event(_reader_pending())
        [event] = _prompted(hub)
        assert event.type == "connection_blocked"
        assert event.request_id == f"{CONTAINER_SHORT_ID}:1"
        assert q.empty()

    @pytest.mark.asyncio
    async def test_unknown_type_is_silently_dropped(self) -> None:
        hub = _hub()
        q: asyncio.Queue = asyncio.Queue(maxsize=4)
        hub._subscribers.add(q)
        await hub._relay_reader_event({"type": "unheard-of", "container": CONTAINER})
        assert q.empty()
        assert not _prompted(hub)

    @pytest.mark.asyncio
    async def test_malformed_event_is_swallowed(self) -> None:
        """A missing required field (e.g. container) doesn't kill the ingester."""
        hub = _hub()
        q: asyncio.Queue = asyncio.Queue(maxsize=4)
        hub._subscribers.add(q)
        await hub._relay_reader_event({"type": "pending"})  # no container, no id
        assert q.empty()
        assert not _prompted(hub)


# ── start() rollback ──────────────────────────────────────────────────


class TestStartRollback:
    """``start()`` must not leak a live ingester when the varlink bind fails."""

    @pytest.mark.asyncio
    async def test_bind_failure_stops_ingester(self) -> None:
        """If bind_hardened raises, the already-started ingester is stopped + cleared."""
        hub = _hub()
        ingester = AsyncMock()
        with (
            patch("terok_clearance.hub.server.EventIngester", return_value=ingester),
            patch(
                "terok_clearance.wire.socket.bind_hardened",
                side_effect=OSError("simulated bind failure"),
            ),
        ):
            with pytest.raises(OSError, match="simulated bind failure"):
                await hub.start()
        ingester.start.assert_awaited_once()
        ingester.stop.assert_awaited_once()
        assert hub._ingester is None
        assert hub._varlink_server is None


# ── Verdict TTL / expiry ──────────────────────────────────────────────


class TestParseVerdictTtl:
    """TTL string parsing."""

    def test_none_uses_default(self) -> None:
        """Unset env / None falls back to the 24h default."""
        from terok_clearance.domain.verdict_ttl import DEFAULT_VERDICT_TTL, parse_verdict_ttl

        assert parse_verdict_ttl(None) == DEFAULT_VERDICT_TTL

    def test_plain_seconds(self) -> None:
        from terok_clearance.domain.verdict_ttl import parse_verdict_ttl

        assert parse_verdict_ttl("3600") == 3600.0

    def test_unit_suffixes(self) -> None:
        from terok_clearance.domain.verdict_ttl import parse_verdict_ttl

        assert parse_verdict_ttl("30m") == 1800.0
        assert parse_verdict_ttl("24h") == 86400.0
        assert parse_verdict_ttl("7d") == 604800.0
        assert parse_verdict_ttl("60s") == 60.0

    def test_fractional(self) -> None:
        from terok_clearance.domain.verdict_ttl import parse_verdict_ttl

        assert parse_verdict_ttl("1.5h") == 5400.0

    def test_never_disables_expiry(self) -> None:
        from terok_clearance.domain.verdict_ttl import parse_verdict_ttl

        for v in ("never", "none", "0", "off", "disabled"):
            assert parse_verdict_ttl(v) is None, f"{v!r} should disable expiry"

    def test_invalid_raises(self) -> None:
        from terok_clearance.domain.verdict_ttl import parse_verdict_ttl

        with pytest.raises(ValueError):
            parse_verdict_ttl("abc")

    def test_yaml_number_counts_as_seconds(self) -> None:
        """A schema validates parsed YAML, where an unquoted ``3600`` is a number."""
        from terok_clearance.domain.verdict_ttl import parse_verdict_ttl

        assert parse_verdict_ttl(3600) == 3600.0
        assert parse_verdict_ttl(1.5) == 1.5

    @pytest.mark.parametrize("zero", [0, 0.0, "0", "0.0", "0s", "0h"])
    def test_zero_duration_disables_expiry(self, zero: object) -> None:
        """Every spelling of zero means "no expiry", never "expire at once"."""
        from terok_clearance.domain.verdict_ttl import parse_verdict_ttl

        assert parse_verdict_ttl(zero) is None

    @pytest.mark.parametrize("value", [True, False, [3600], {"hours": 24}, ""])
    def test_what_is_no_duration_raises(self, value: object) -> None:
        """YAML reads ``on`` and ``off`` as booleans; neither they nor a collection is a TTL."""
        from terok_clearance.domain.verdict_ttl import parse_verdict_ttl

        with pytest.raises(ValueError):
            parse_verdict_ttl(value)


class TestVerdictTtlExpiry:
    """Where the lifetime of an unanswered approval comes from."""

    def test_ttl_disabled_via_config_never(self, monkeypatch) -> None:
        """clearance.verdict_ttl: never in config.yml disables expiry."""
        monkeypatch.setattr(
            "terok_clearance.hub.server._read_verdict_ttl_from_config",
            lambda: None,
        )
        hub = _hub()
        assert hub.verdict_ttl is None

    def test_ttl_from_config(self, monkeypatch) -> None:
        """TTL is read from the clearance.verdict_ttl config key."""
        monkeypatch.setattr(
            "terok_clearance.hub.server._read_verdict_ttl_from_config",
            lambda: 3600.0,
        )
        hub = _hub()
        assert hub.verdict_ttl == 3600.0

    def test_explicit_ttl_overrides_config(self, monkeypatch) -> None:
        """Constructor parameter takes precedence over config file."""
        monkeypatch.setattr(
            "terok_clearance.hub.server._read_verdict_ttl_from_config",
            lambda: 3600.0,
        )
        from terok_clearance.hub.server import ClearanceHub

        hub = ClearanceHub(verdict_ttl=60.0)
        assert hub.verdict_ttl == 60.0

    def test_config_read_failure_falls_back_to_default(self, monkeypatch) -> None:
        """Config read failure falls back to the 24h default."""
        from terok_clearance.domain.verdict_ttl import DEFAULT_VERDICT_TTL
        from terok_clearance.hub.server import ClearanceHub

        monkeypatch.setattr(
            "terok_clearance.hub.server._read_verdict_ttl_from_config",
            lambda: DEFAULT_VERDICT_TTL,
        )
        hub = ClearanceHub()
        assert hub.verdict_ttl == DEFAULT_VERDICT_TTL


class TestReadVerdictTtlFromConfig:
    """Config-file reading for the pending-verdict TTL."""

    def test_absent_key_returns_default(self, monkeypatch) -> None:
        """No clearance.verdict_ttl key → 24h default."""
        from terok_clearance.domain.verdict_ttl import DEFAULT_VERDICT_TTL
        from terok_clearance.hub.server import _read_verdict_ttl_from_config

        monkeypatch.setattr(
            "terok_util.paths.read_config_section",
            lambda section: {},
        )
        assert _read_verdict_ttl_from_config() == DEFAULT_VERDICT_TTL

    def test_parses_duration_string(self, monkeypatch) -> None:
        """Config value '1h' → 3600 seconds."""
        from terok_clearance.hub.server import _read_verdict_ttl_from_config

        monkeypatch.setattr(
            "terok_util.paths.read_config_section",
            lambda section: {"verdict_ttl": "1h"} if section == "clearance" else {},
        )
        assert _read_verdict_ttl_from_config() == 3600.0

    def test_never_disables_expiry(self, monkeypatch) -> None:
        """Config value 'never' → None (no expiry)."""
        from terok_clearance.hub.server import _read_verdict_ttl_from_config

        monkeypatch.setattr(
            "terok_util.paths.read_config_section",
            lambda section: {"verdict_ttl": "never"} if section == "clearance" else {},
        )
        assert _read_verdict_ttl_from_config() is None

    def test_invalid_value_falls_back_to_default(self, monkeypatch) -> None:
        """Invalid config value → 24h default (fail-silent)."""
        from terok_clearance.domain.verdict_ttl import DEFAULT_VERDICT_TTL
        from terok_clearance.hub.server import _read_verdict_ttl_from_config

        monkeypatch.setattr(
            "terok_util.paths.read_config_section",
            lambda section: {"verdict_ttl": "garbage"} if section == "clearance" else {},
        )
        assert _read_verdict_ttl_from_config() == DEFAULT_VERDICT_TTL

    def test_read_failure_falls_back_to_default(self, monkeypatch) -> None:
        """Config read exception → 24h default (fail-silent)."""
        from terok_clearance.domain.verdict_ttl import DEFAULT_VERDICT_TTL
        from terok_clearance.hub.server import _read_verdict_ttl_from_config

        def _boom(section: str) -> dict:
            raise RuntimeError("config unreadable")

        monkeypatch.setattr("terok_util.paths.read_config_section", _boom)
        assert _read_verdict_ttl_from_config() == DEFAULT_VERDICT_TTL


# ── Mute: who is asked, not what the shield did ───────────────────────


def _listening_hub(**kwargs) -> tuple[ClearanceHub, asyncio.Queue]:
    """An unstarted hub with one subscriber queue attached, for fan-out checks."""
    hub = _hub(**kwargs)
    queue: asyncio.Queue = asyncio.Queue(maxsize=8)
    hub._subscribers.add(queue)
    return hub, queue


def _per_container_hub(**kwargs) -> tuple[ClearanceHub, asyncio.Queue]:
    """A listening hub built for one container, the way the supervisor builds it."""
    return _listening_hub(
        container=CONTAINER_SHORT_ID, aliases=(CONTAINER_FULL_ID, CONTAINER_NAME), **kwargs
    )


class TestMute:
    """A muted container's refusals stop reaching the operator, and nothing else changes."""

    @pytest.mark.asyncio
    async def test_muted_container_raises_no_prompt(self) -> None:
        """Nobody is asked, and nothing waits for an answer that cannot come."""
        hub, q = _listening_hub()

        assert await hub._set_mute(CONTAINER_SHORT_ID, True) is True
        await hub._relay_reader_event(_reader_pending())

        assert not _prompted(hub)
        assert q.empty()

    @pytest.mark.asyncio
    async def test_mute_leaves_an_open_question_open(self) -> None:
        """Mute gates future prompts, not the one that is already on the screen."""
        hub, _ = _per_container_hub(verdict_client=AsyncMock(spec=VerdictClient))
        hub._verdict_client.apply.return_value = DecisionOutcome(True)
        await hub._relay_reader_event(_reader_pending())
        [asked] = hub._inbox.snapshot().requests

        await hub._set_mute(CONTAINER_NAME, True)

        reply = await hub._decide(asked.revision, "allow")
        assert reply["ok"]

    @pytest.mark.asyncio
    async def test_unmuting_brings_the_prompts_back(self) -> None:
        """Mute is reversible, and the next refusal prompts again."""
        hub, _ = _listening_hub()

        await hub._set_mute(CONTAINER_SHORT_ID, True)
        await hub._relay_reader_event(_reader_pending())
        assert await hub._set_mute(CONTAINER_SHORT_ID, False) is False
        await hub._relay_reader_event(_reader_pending(request_id=f"{CONTAINER_SHORT_ID}:2"))

        assert [event.request_id for event in _prompted(hub)] == [f"{CONTAINER_SHORT_ID}:2"]

    @pytest.mark.asyncio
    async def test_mute_is_per_container(self) -> None:
        """Muting one task says nothing about another's refusals."""
        hub, _ = _listening_hub()

        await hub._set_mute(CONTAINER_SHORT_ID, True)
        await hub._relay_reader_event(
            _reader_pending(container=OTHER_SHORT_ID, request_id=f"{OTHER_SHORT_ID}:1")
        )

        assert [event.container for event in _prompted(hub)] == [OTHER_SHORT_ID]

    @pytest.mark.asyncio
    async def test_lifecycle_events_are_never_muted(self) -> None:
        """Mute covers the Allow/Deny question; it does not blind the operator."""
        hub, q = _listening_hub()

        await hub._set_mute(CONTAINER_SHORT_ID, True)
        await hub._relay_reader_event({"type": "shield_down", "container": CONTAINER_SHORT_ID})

        assert q.get_nowait().type == "shield_down"

    @pytest.mark.asyncio
    async def test_a_container_that_exits_keeps_no_mute(self) -> None:
        """Mute is per running container — a recreated task starts audible."""
        hub, _ = _listening_hub()

        await hub._set_mute(CONTAINER_SHORT_ID, True)
        await hub._relay_reader_event({"type": "container_exited", "container": CONTAINER_SHORT_ID})

        assert await hub._mutes() == []

    @pytest.mark.asyncio
    async def test_a_name_never_mutes_the_short_id(self) -> None:
        """The prompts carry the short id, so a mute filed under the name silences nothing.

        This is the mix-up a hub without an identity cannot catch — it takes
        keys as given — and why the supervisor builds one that can.
        """
        hub, _ = _listening_hub()

        await hub._set_mute(CONTAINER_NAME, True)
        await hub._relay_reader_event(_reader_pending())

        assert [event.container for event in _prompted(hub)] == [CONTAINER_SHORT_ID]


class TestMutesReadBack:
    """``Mutes()`` reports what the hub holds, not what anyone last asked for."""

    @pytest.mark.asyncio
    async def test_reports_every_muted_container_sorted(self) -> None:
        """A stable, sorted reply — equal states give equal answers."""
        hub = _hub()

        await hub._set_mute(OTHER_SHORT_ID, True)
        await hub._set_mute(CONTAINER_SHORT_ID, True)

        assert await hub._mutes() == sorted([CONTAINER_SHORT_ID, OTHER_SHORT_ID])

    @pytest.mark.asyncio
    async def test_unmute_drops_the_container(self) -> None:
        """An unmuted container is no longer reported."""
        hub = _hub()

        await hub._set_mute(CONTAINER_SHORT_ID, True)
        await hub._set_mute(CONTAINER_SHORT_ID, False)

        assert await hub._mutes() == []


class TestPerContainerIdentity:
    """A hub built for one container keys everything by that container's short id."""

    @pytest.mark.asyncio
    async def test_host_side_events_are_stamped_with_the_short_id(self) -> None:
        """Shield CLI events arrive under the podman name; subscribers see the short id."""
        hub, q = _per_container_hub()

        await hub._relay_reader_event({"type": "shield_down", "container": CONTAINER_NAME})

        assert q.get_nowait().container == CONTAINER_SHORT_ID

    @pytest.mark.asyncio
    async def test_any_key_on_the_ingester_is_this_container(self) -> None:
        """The ingester socket is per-container, so even an unregistered key is stamped."""
        hub, _ = _per_container_hub()

        await hub._relay_reader_event(_reader_pending(container=OTHER_SHORT_ID))

        assert [event.container for event in _prompted(hub)] == [CONTAINER_SHORT_ID]

    @pytest.mark.asyncio
    async def test_one_destination_is_one_question_under_any_key(self) -> None:
        """Two producers that name the container differently still ask one question."""
        hub, _ = _per_container_hub()

        await hub._relay_reader_event(_reader_pending(container=CONTAINER_NAME))
        await hub._relay_reader_event(
            _reader_pending(container=CONTAINER_FULL_ID, request_id=f"{CONTAINER_SHORT_ID}:2")
        )

        assert [event.container for event in _prompted(hub)] == [CONTAINER_SHORT_ID]

    @pytest.mark.asyncio
    async def test_shield_down_by_name_withdraws_the_prompts(self) -> None:
        """A shield drop under the name releases the prompts the reader raised by short id."""
        hub, _ = _per_container_hub()
        await hub._relay_reader_event(_reader_pending())
        assert _prompted(hub)

        await hub._relay_reader_event({"type": "shield_down", "container": CONTAINER_NAME})

        assert not _prompted(hub)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("alias", [CONTAINER_FULL_ID, CONTAINER_NAME])
    async def test_mute_by_alias_lands_on_the_short_id(self, alias: str) -> None:
        """Registered aliases resolve to the short id, so the prompt is really gone."""
        hub, _ = _per_container_hub()

        assert await hub._set_mute(alias, True) is True
        await hub._relay_reader_event(_reader_pending())

        assert not _prompted(hub)
        assert await hub._mutes() == [CONTAINER_SHORT_ID]

    @pytest.mark.asyncio
    async def test_mute_under_a_foreign_key_is_refused(self) -> None:
        """A key no event will ever carry fails loudly instead of muting nothing."""
        hub, _ = _per_container_hub()

        with pytest.raises(UnknownContainer) as excinfo:
            await hub._set_mute(OTHER_SHORT_ID, True)

        assert excinfo.value.container == OTHER_SHORT_ID
        assert excinfo.value.expected == CONTAINER_SHORT_ID
        assert await hub._mutes() == []

    def test_aliases_need_a_container(self) -> None:
        """Aliases with nothing to stand for are a launcher bug, not a no-op."""
        with pytest.raises(ValueError, match="aliases"):
            ClearanceHub(aliases=(CONTAINER_NAME,))

    def test_an_empty_container_is_rejected(self) -> None:
        """An empty key names no container."""
        with pytest.raises(ValueError, match="container"):
            ClearanceHub(container="")

    @pytest.mark.parametrize("key", [CONTAINER_NAME, CONTAINER_FULL_ID])
    def test_only_the_short_id_can_be_the_container(self, key: str) -> None:
        """A name or the full id would re-key every event to something no caller uses.

        Accepted, either would make the hub stamp its events with a key the
        short-id callers never send: their mutes refused, their read-backs
        showing a muted task as audible.  Refused here, the launcher's mistake
        surfaces at construction.
        """
        with pytest.raises(ValueError, match="short id"):
            ClearanceHub(container=key)

    @pytest.mark.parametrize("parameter", ["aliases", "muted"])
    def test_a_bare_string_is_not_a_collection_of_keys(self, parameter: str) -> None:
        """A string iterates by character — twelve one-letter keys, and the default lost."""
        with pytest.raises(TypeError, match=parameter):
            ClearanceHub(container=CONTAINER_SHORT_ID, **{parameter: CONTAINER_SHORT_ID})

    def test_a_bare_string_of_mutes_is_refused_without_a_container_too(self) -> None:
        """A multi-container hub takes keys as given, so it would mute single letters."""
        with pytest.raises(TypeError, match="muted"):
            ClearanceHub(muted=CONTAINER_SHORT_ID)


class TestLaunchDefault:
    """``muted=`` seeds the mute set before the hub listens, as the launch default."""

    @pytest.mark.asyncio
    async def test_seeded_container_is_muted_from_the_first_event(self) -> None:
        """No unmuted prompt can slip out between construction and the first event."""
        hub, _ = _listening_hub(muted=[CONTAINER_SHORT_ID])

        await hub._relay_reader_event(_reader_pending())

        assert not _prompted(hub)
        assert await hub._mutes() == [CONTAINER_SHORT_ID]

    def test_seed_is_logged_as_a_launch_default(self, caplog: pytest.LogCaptureFixture) -> None:
        """The journal says why a container is quiet, without anyone having asked."""
        with caplog.at_level(logging.INFO, logger="terok_clearance.hub.server"):
            ClearanceHub(container=CONTAINER_SHORT_ID, muted=[CONTAINER_SHORT_ID])

        assert f"muted for {CONTAINER_SHORT_ID} (launch default)" in caplog.text

    @pytest.mark.asyncio
    async def test_seed_by_alias_lands_on_the_short_id(self) -> None:
        """A launcher holding the full id still mutes the key the events carry."""
        hub, _ = _per_container_hub(muted=[CONTAINER_FULL_ID])

        assert await hub._mutes() == [CONTAINER_SHORT_ID]

    @pytest.mark.asyncio
    async def test_seed_for_a_foreign_key_stays_audible(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A default that cannot be honoured is logged and leaves the prompts on."""
        with caplog.at_level(logging.WARNING, logger="terok_clearance.hub.server"):
            hub, _ = _per_container_hub(muted=[OTHER_SHORT_ID])
        await hub._relay_reader_event(_reader_pending())

        assert await hub._mutes() == []
        assert _prompted(hub)
        assert OTHER_SHORT_ID in caplog.text

    @pytest.mark.asyncio
    async def test_runtime_unmute_overrides_the_seed(self) -> None:
        """The launch default is where the hub starts, not a lock."""
        hub, _ = _listening_hub(muted=[CONTAINER_SHORT_ID])

        await hub._set_mute(CONTAINER_SHORT_ID, False)
        await hub._relay_reader_event(_reader_pending())

        assert _prompted(hub)
