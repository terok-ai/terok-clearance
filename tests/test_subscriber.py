# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for [`EventSubscriber`][terok_clearance.EventSubscriber] — the notification-rendering layer.

Exercises the dispatch in isolation by mocking the
[`ClearanceClient`][terok_clearance.ClearanceClient] transport.  Real varlink round-trips live in
``test_client.py``; here we feed events and approvals straight into the
callbacks that the client gets, and inspect the notifier they drive.  What
becomes of an approval after it is shown is tested in
``test_approval_presenter.py``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from terok_clearance.client.subscriber import (
    _HINT_CONFIRMATION,
    _HINT_LIFECYCLE,
    _HINT_SECURITY_ALERT,
    ALL_NOTIFY_CATEGORIES,
    NOTIFY_BLOCKED,
    NOTIFY_CONTAINER_STARTED,
    NOTIFY_SHIELD_DOWN,
    NOTIFY_VERDICT,
    EventSubscriber,
)
from terok_clearance.domain.approvals import DecisionOutcome
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.notifications.callback import CallbackNotifier, Notification
from terok_clearance.wire.interface import ShieldApproval
from terok_clearance.wire.sanitize import sanitize

from .conftest import (
    CONTAINER,
    DEST_IP,
    DOMAIN,
    TIER_REFUSAL_ADVICE,
    TIER_REFUSAL_STDERR,
    settled,
)

# ── Fixtures ──────────────────────────────────────────────────────────


@pytest.fixture
def mock_notifier() -> AsyncMock:
    """Notifier stub — notify() returns a monotonic id, close() is a no-op."""
    notifier = AsyncMock()
    notifier.notify = AsyncMock(return_value=42)
    notifier.on_action = AsyncMock()
    notifier.close = AsyncMock()
    return notifier


@pytest.fixture
def subscriber(mock_notifier: AsyncMock) -> EventSubscriber:
    """A subscriber with a mocked client — no actual varlink traffic."""
    client = MagicMock()
    client.start = AsyncMock()
    client.stop = AsyncMock()
    return EventSubscriber(mock_notifier, client=client)


def _blocked(
    request_id: str = f"{CONTAINER}:1",
    *,
    container: str = CONTAINER,
    dest: str = DEST_IP,
    domain: str = DOMAIN,
    port: int = 443,
    proto: int = 6,
    dossier: dict[str, str] | None = None,
) -> ClearanceEvent:
    """Build a ``connection_blocked`` event with sensible defaults."""
    return ClearanceEvent(
        type="connection_blocked",
        container=container,
        request_id=request_id,
        dest=dest,
        port=port,
        proto=proto,
        domain=domain,
        dossier=dossier or {},
    )


async def _present(subscriber: EventSubscriber, *events: ClearanceEvent, **state: str) -> None:
    """Have the hub list an approval for each of *events*, and wait for the notifications."""
    await subscriber._on_approvals(
        [ShieldApproval(event, revision=f"for {event.request_id}", **state) for event in events]
    )
    await settled()


# ── approvals ─────────────────────────────────────────────────────────


@pytest.fixture
def popups() -> dict[int, Notification]:
    """What the operator sees now, by notification ID."""
    return {}


@pytest.fixture
def clickable(popups: dict[int, Notification]) -> CallbackNotifier:
    """A notifier that keeps *popups* up to date and lets a test press the buttons."""
    return CallbackNotifier(
        lambda popup: popups.update({popup.nid: popup}), on_close=lambda nid: popups.pop(nid, None)
    )


@pytest.fixture
def hub() -> MagicMock:
    """The client side of a hub that confirms every verdict."""
    return MagicMock(
        start=AsyncMock(),
        stop=AsyncMock(),
        decide=AsyncMock(return_value=DecisionOutcome(True)),
    )


class TestApprovals:
    """The approvals of a hub become prompts, and the answers go back to it."""

    async def test_block_fires_a_prompt(
        self, hub: MagicMock, clickable: CallbackNotifier, popups: dict[int, Notification]
    ) -> None:
        """The prompt names the destination, the task, the protocol, the port and the scope."""
        subscriber = EventSubscriber(clickable, client=hub)
        dossier = {"project": "p", "task": "t", "name": "build", "container_name": "worker"}
        await _present(subscriber, _blocked(dossier=dossier), _blocked("2", domain="", proto=17))
        named, bare = popups.values()
        assert named.summary == f"Blocked: {DOMAIN}"
        assert named.body == ("Task: p/t · build\nTried TCP port 443; a verdict covers every port.")
        assert (named.container_id, named.container_name) == (CONTAINER, "worker")
        assert bare.summary == f"Blocked: {DEST_IP}"
        assert "UDP" in bare.body

    async def test_the_verdict_goes_to_the_hub_with_the_approval_that_was_shown(
        self, hub: MagicMock, clickable: CallbackNotifier, popups: dict[int, Notification]
    ) -> None:
        """Each prompt answers for its own approval, and shows that the hub confirmed it."""
        subscriber = EventSubscriber(clickable, client=hub)
        shown = [ShieldApproval(_blocked(domain=name), revision=name) for name in (DOMAIN, "")]
        await subscriber._on_approvals(shown)
        await settled()
        clickable.invoke_action(max(popups), "allow")
        await settled()
        hub.decide.assert_awaited_once_with(shown[1], "allow")
        assert [popup.state for popup in popups.values()] == ["pending", "allowed"]

    async def test_refusal_says_why(
        self, hub: MagicMock, clickable: CallbackNotifier, popups: dict[int, Notification]
    ) -> None:
        """Shield's words stand in the prompt that is open again: the operator's next step."""
        subscriber = EventSubscriber(clickable, client=hub)
        await _present(subscriber, _blocked(), detail=sanitize(TIER_REFUSAL_STDERR))
        (popup,) = popups.values()
        assert TIER_REFUSAL_ADVICE in popup.body
        assert popup.actions

    async def test_losing_the_hub_keeps_the_prompts_without_buttons(
        self, hub: MagicMock, clickable: CallbackNotifier, popups: dict[int, Notification]
    ) -> None:
        """The operator still sees what was asked, and that nobody takes an answer now."""
        subscriber = EventSubscriber(clickable, client=hub)
        await _present(subscriber, _blocked())
        await subscriber._on_approvals(None)
        await settled()
        (popup,) = popups.values()
        assert popup.summary == f"Blocked: {DOMAIN}"
        assert "No connection to the clearance hub" in popup.body
        assert not popup.actions
        await _present(subscriber, _blocked())
        (popup,) = popups.values()
        assert popup.actions

    async def test_stop_clears_the_screen(
        self, hub: MagicMock, clickable: CallbackNotifier, popups: dict[int, Notification]
    ) -> None:
        """The prompts are gone when the transport closes, and no task is left after it."""
        subscriber = EventSubscriber(clickable, client=hub)
        await _present(subscriber, _blocked(), _blocked("2", domain=""))
        assert len(popups) == 2
        left_for_the_transport: list[int] = []
        hub.stop.side_effect = lambda: left_for_the_transport.extend(popups)
        await subscriber.stop()
        hub.stop.assert_awaited_once()
        assert not left_for_the_transport
        assert asyncio.all_tasks() == {asyncio.current_task()}


# ── shield_down / shield_up ───────────────────────────────────────────


class TestShieldState:
    """Persistent ShieldDown alerts get retired on ShieldUp."""

    @pytest.mark.parametrize(
        ("member", "expected_title", "body_hint"),
        [
            ("shield_down", "Shield down: ", "bypassed"),
            ("shield_disengaged", "Shield disengaged: ", "disengaged"),
        ],
    )
    @pytest.mark.asyncio
    async def test_shield_down_posts_security_alert(
        self,
        subscriber: EventSubscriber,
        mock_notifier: AsyncMock,
        member: str,
        expected_title: str,
        body_hint: str,
    ) -> None:
        await subscriber._on_event(ClearanceEvent(type=member, container=CONTAINER))
        # The _notify_shield_down dispatch is scheduled as a background task;
        # yield the loop so it gets a chance to run.
        for _ in range(3):
            await asyncio.sleep(0)
        alert_calls = [
            c for c in mock_notifier.notify.await_args_list if c.args[0].startswith(expected_title)
        ]
        assert len(alert_calls) == 1
        assert body_hint in alert_calls[0].args[1]
        assert alert_calls[0].kwargs["hints"] is _HINT_SECURITY_ALERT
        assert alert_calls[0].kwargs["timeout_ms"] == -1
        # Tracked so a later ShieldUp can close it.
        assert subscriber._shield_down_notifs[CONTAINER] == 42

    @pytest.mark.asyncio
    async def test_shield_up_closes_tracked_down_popup(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        subscriber._shield_down_notifs[CONTAINER] = 77
        await subscriber._on_event(ClearanceEvent(type="shield_up", container=CONTAINER))
        for _ in range(3):
            await asyncio.sleep(0)
        mock_notifier.close.assert_awaited_once_with(77)
        assert CONTAINER not in subscriber._shield_down_notifs
        # Followed by a brief confirmation.
        confirmation = [
            c for c in mock_notifier.notify.await_args_list if c.args[0].startswith("Shield up:")
        ]
        assert len(confirmation) == 1
        assert confirmation[0].kwargs["hints"] is _HINT_CONFIRMATION

    async def test_shield_up_retires_a_down_popup_that_is_still_being_shown(self) -> None:
        """No "Shield down" alert is left once the shield is up, also on a slow desktop."""
        alerts: dict[int, str] = {}
        shows = asyncio.Event()

        class Slow(CallbackNotifier):
            """A desktop that shows nothing until *shows* is set."""

            async def notify(self, summary: str, body: str = "", **fields: Any) -> int:
                await shows.wait()
                return await super().notify(summary, body, **fields)

        notifier = Slow(
            lambda popup: alerts.update({popup.nid: popup.summary}),
            on_close=lambda nid: alerts.pop(nid, None),
        )
        subscriber = EventSubscriber(notifier, client=MagicMock())
        await subscriber._on_event(ClearanceEvent(type="shield_down", container=CONTAINER))
        await subscriber._on_event(ClearanceEvent(type="shield_up", container=CONTAINER))
        await asyncio.sleep(0)
        shows.set()
        await settled()
        assert list(alerts.values()) == [f"Shield up: {CONTAINER}"]


# ── container lifecycle ───────────────────────────────────────────────


class TestContainerLifecycle:
    """ContainerStarted/Exited fire low-urgency transient popups."""

    @pytest.mark.asyncio
    async def test_container_started_renders_lifecycle_popup(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        await subscriber._on_event(ClearanceEvent(type="container_started", container=CONTAINER))
        for _ in range(3):
            await asyncio.sleep(0)
        started = [
            c
            for c in mock_notifier.notify.await_args_list
            if c.args[0].startswith("Container started:")
        ]
        assert len(started) == 1
        assert started[0].kwargs["hints"] is _HINT_LIFECYCLE
        assert started[0].kwargs["timeout_ms"] == -1

    @pytest.mark.asyncio
    async def test_container_exited_renders_with_reason(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        await subscriber._on_event(
            ClearanceEvent(type="container_exited", container=CONTAINER, reason="poststop")
        )
        for _ in range(3):
            await asyncio.sleep(0)
        stopped = [
            c
            for c in mock_notifier.notify.await_args_list
            if c.args[0].startswith("Container stopped:")
        ]
        assert len(stopped) == 1
        assert "poststop" in stopped[0].args[1]

    @pytest.mark.asyncio
    async def test_container_exited_closes_tracked_shield_down_popup(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """A dying container drops its ShieldDown popup too — no ghost alerts."""
        subscriber._shield_down_notifs[CONTAINER] = 77
        await subscriber._on_event(
            ClearanceEvent(type="container_exited", container=CONTAINER, reason="poststop")
        )
        for _ in range(3):
            await asyncio.sleep(0)
        close_ids = {c.args[0] for c in mock_notifier.close.await_args_list}
        assert 77 in close_ids
        assert CONTAINER not in subscriber._shield_down_notifs


# ── dossier rendering ────────────────────────────────────────────────


class TestDossierRendering:
    """Per-event dossier shapes the notification body without any resolver."""

    @pytest.mark.asyncio
    async def test_task_dossier_surfaces_in_body(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """A ``project + task + name`` dossier renders the task-aware body line."""
        await _present(
            subscriber, _blocked(dossier={"project": "warp-core", "task": "t42", "name": "build"})
        )
        call = mock_notifier.notify.await_args
        assert "warp-core/t42" in call.kwargs["body"]
        assert "build" in call.kwargs["body"]
        # The notifier kwargs reflect the same identity for downstream consumers.
        assert call.kwargs["project"] == "warp-core"
        assert call.kwargs["task_id"] == "t42"
        assert call.kwargs["task_name"] == "build"

    @pytest.mark.asyncio
    async def test_empty_dossier_falls_back_to_container_id(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """No orchestrator dossier → body labels the bare container ID."""
        await _present(subscriber, _blocked(dossier={}))
        call = mock_notifier.notify.await_args
        assert CONTAINER in call.kwargs["body"]
        # Body line is "Container: <id>" (no Task: prefix).
        assert "Task:" not in call.kwargs["body"]

    @pytest.mark.asyncio
    async def test_container_name_only_dossier_renders_container_line(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """A standalone container with only a ``name`` gets the Container: line."""
        await _present(subscriber, _blocked(dossier={"name": "alpine-7"}))
        call = mock_notifier.notify.await_args
        assert "Container: alpine-7" in call.kwargs["body"]

    @pytest.mark.asyncio
    async def test_subscriber_trusts_pre_sanitised_dossier(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """Subscriber forwards dossier verbatim — sanitisation happens upstream.

        The wire-format invariant is enforced once at
        ``hub.server._translate_reader_event``; subscribers see only
        printable-ASCII dossier values by the time events fan out.  See
        ``test_hub.py`` for the boundary tests that exercise the
        producer-side transformation directly.
        """
        await _present(
            subscriber, _blocked(dossier={"name": "alpine-7", "project": "p", "task": "t"})
        )
        call = mock_notifier.notify.await_args
        assert "alpine-7" in call.kwargs["body"]
        assert call.kwargs["task_name"] == "alpine-7"


# ── category gating ──────────────────────────────────────────────────


@pytest.fixture
def filtered_subscriber_factory(
    mock_notifier: AsyncMock,
) -> Callable[[set[str]], EventSubscriber]:
    """Build a subscriber with a custom ``enabled_categories`` allowlist."""

    def _make(categories: set[str]) -> EventSubscriber:
        client = MagicMock()
        client.start = AsyncMock()
        client.stop = AsyncMock()
        return EventSubscriber(mock_notifier, client=client, enabled_categories=categories)

    return _make


class TestEnabledCategories:
    """``enabled_categories`` gates which events render desktop popups."""

    @pytest.mark.asyncio
    async def test_default_none_keeps_every_category(self, mock_notifier: AsyncMock) -> None:
        """``enabled_categories=None`` matches the historical render-everything default."""
        client = MagicMock()
        client.start = AsyncMock()
        client.stop = AsyncMock()
        sub = EventSubscriber(mock_notifier, client=client)
        assert sub._enabled_categories == ALL_NOTIFY_CATEGORIES

    @pytest.mark.asyncio
    async def test_unknown_category_is_silently_dropped(self, mock_notifier: AsyncMock) -> None:
        """Caller noise (typos in category names) shouldn't poison the set."""
        client = MagicMock()
        client.start = AsyncMock()
        sub = EventSubscriber(
            mock_notifier,
            client=client,
            enabled_categories={NOTIFY_BLOCKED, "totally-not-a-category"},
        )
        assert sub._enabled_categories == frozenset({NOTIFY_BLOCKED})

    @pytest.mark.asyncio
    async def test_empty_set_silences_every_popup(
        self,
        filtered_subscriber_factory: Callable[[set[str]], EventSubscriber],
        mock_notifier: AsyncMock,
    ) -> None:
        """An operator who passes an empty set gets a fully muted notifier."""
        sub = filtered_subscriber_factory(set())
        for event in (
            ClearanceEvent(type="container_started", container=CONTAINER),
            ClearanceEvent(type="container_exited", container=CONTAINER, reason="poststop"),
            ClearanceEvent(type="shield_up", container=CONTAINER),
            ClearanceEvent(type="shield_down", container=CONTAINER),
        ):
            await sub._on_event(event)
        for _ in range(3):
            await asyncio.sleep(0)
        mock_notifier.notify.assert_not_called()

    @pytest.mark.parametrize(
        ("categories", "asked"), [({NOTIFY_BLOCKED}, True), ({NOTIFY_VERDICT}, False)]
    )
    async def test_only_the_blocked_category_asks_for_approvals(
        self,
        filtered_subscriber_factory: Callable[[set[str]], EventSubscriber],
        categories: set[str],
        asked: bool,
    ) -> None:
        """Without ``blocked`` the client opens no stream of approvals at all."""
        sub = filtered_subscriber_factory(categories)
        await sub.start()
        on_approvals = sub._client.start.await_args.kwargs["on_approvals"]
        assert (on_approvals is not None) == asked

    @pytest.mark.parametrize(
        ("state", "left"), [("applied", []), ("unknown", [f"Allow not confirmed: {DOMAIN}"])]
    )
    async def test_verdict_disabled_hides_only_confirmations(
        self,
        hub: MagicMock,
        clickable: CallbackNotifier,
        popups: dict[int, Notification],
        state: str,
        left: list[str],
    ) -> None:
        """A confirmed verdict just takes the prompt away; a doubtful one belongs to ``blocked``."""
        sub = EventSubscriber(clickable, client=hub, enabled_categories={NOTIFY_BLOCKED})
        await _present(sub, _blocked())
        await _present(sub, _blocked(), state=state, action="allow")
        assert [popup.summary for popup in popups.values()] == left

    @pytest.mark.parametrize(
        ("event_type", "hook", "arguments"),
        [
            ("container_started", "on_container_started", (CONTAINER,)),
            ("container_exited", "on_container_exited", (CONTAINER, "poststop")),
            ("shield_up", "on_shield_up", (CONTAINER,)),
            ("shield_down", "on_shield_down", (CONTAINER,)),
            ("shield_disengaged", "on_shield_disengaged", (CONTAINER,)),
        ],
    )
    async def test_lifecycle_hooks_fire_for_silenced_categories(
        self, hub: MagicMock, event_type: str, hook: str, arguments: tuple[str, ...]
    ) -> None:
        """A frontend follows its containers whatever popups it has switched off."""
        called = MagicMock()
        sub = EventSubscriber(
            CallbackNotifier(**{hook: called}), client=hub, enabled_categories=set()
        )
        await sub._on_event(ClearanceEvent(type=event_type, container=CONTAINER, reason="poststop"))
        called.assert_called_once_with(*arguments)
        await settled()

    @pytest.mark.asyncio
    async def test_lifecycle_categories_silence_passive_popups_individually(
        self,
        filtered_subscriber_factory: Callable[[set[str]], EventSubscriber],
        mock_notifier: AsyncMock,
    ) -> None:
        """Each lifecycle category toggles independently of the others."""
        sub = filtered_subscriber_factory({NOTIFY_CONTAINER_STARTED})
        for event in (
            ClearanceEvent(type="container_started", container=CONTAINER),
            ClearanceEvent(type="container_exited", container=CONTAINER, reason="poststop"),
            ClearanceEvent(type="shield_up", container=CONTAINER),
            ClearanceEvent(type="shield_down", container=CONTAINER),
        ):
            await sub._on_event(event)
        for _ in range(3):
            await asyncio.sleep(0)
        titles = [c.args[0] for c in mock_notifier.notify.await_args_list]
        assert any(t.startswith("Container started:") for t in titles)
        assert not any(t.startswith("Container stopped:") for t in titles)
        assert not any(t.startswith("Shield up:") for t in titles)
        assert not any(t.startswith("Shield down:") for t in titles)

    @pytest.mark.asyncio
    async def test_shield_up_closes_stale_down_popup_even_when_disabled(
        self,
        filtered_subscriber_factory: Callable[[set[str]], EventSubscriber],
        mock_notifier: AsyncMock,
    ) -> None:
        """Stale ShieldDown cleanup is a security concern — never gated."""
        sub = filtered_subscriber_factory({NOTIFY_SHIELD_DOWN})
        sub._shield_down_notifs[CONTAINER] = 77
        await sub._on_event(ClearanceEvent(type="shield_up", container=CONTAINER))
        for _ in range(3):
            await asyncio.sleep(0)
        mock_notifier.close.assert_awaited_once_with(77)
        assert CONTAINER not in sub._shield_down_notifs
        # No "Shield up: …" confirmation rendered.
        assert not any(
            c.args[0].startswith("Shield up:") for c in mock_notifier.notify.await_args_list
        )
