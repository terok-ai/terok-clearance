# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Render what a clearance hub reports as desktop notifications.

[`EventSubscriber`][terok_clearance.EventSubscriber] follows one hub through
its [`ClearanceClient`][terok_clearance.ClearanceClient].  The hub's approvals
become popups with Allow/Deny actions, which an
[`ApprovalPresenter`][terok_clearance.ApprovalPresenter] keeps in line with the
hub; container and shield events become popups of their own.  Identity
resolution does not live here — the shield reader resolves the
orchestrator-supplied dossier at emit time and ships it on every event, so the
renderer just reads it.

[`MultiSocketSubscriber`][terok_clearance.MultiSocketSubscriber] fans
several per-container hubs into one notifier: it owns an
[`EventSubscriber`][terok_clearance.EventSubscriber] per hub socket and
reconciles the set as containers come and go.
"""

from __future__ import annotations

import asyncio
import contextlib
import glob
import logging
import os
from collections.abc import Coroutine, Set as AbstractSet
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict

from dbus_fast import Variant

from terok_clearance.client.client import ClearanceClient
from terok_clearance.domain.approvals import ApprovalRequest, ApprovalSnapshot, ApprovalState
from terok_clearance.domain.events import (
    DOSSIER_CONTAINER_NAME,
    DOSSIER_NAME,
    DOSSIER_PROJECT,
    DOSSIER_TASK,
    ClearanceEvent,
    Dossier,
)
from terok_clearance.notifications.approvals import ApprovalPresenter, ApprovalPrompt
from terok_clearance.wire.interface import ShieldApproval

if TYPE_CHECKING:
    from terok_clearance.notifications.protocol import Notifier

_log = logging.getLogger(__name__)

# ── Notification categories ───────────────────────────────────────────
#
# Public, stable string IDs callers use to opt in and out of specific
# popup classes via ``EventSubscriber(enabled_categories=...)``.  The
# desktop notifier daemon parses the ``TEROK_CLEARANCE_NOTIFY_EVENTS``
# environment variable into a subset of these names; the in-TUI
# subscriber leaves the parameter unset and gets every category, which
# preserves the historical "render everything" behaviour for any
# embedded consumer that has its own filtering layer.

NOTIFY_BLOCKED = "blocked"
"""Category for the Allow/Deny prompts of blocked connections (interactive)."""

NOTIFY_VERDICT = "verdict"
"""Category for the confirmation popup of a verdict that shield applied."""

NOTIFY_SHIELD_UP = "shield_up"
"""Category for ``ShieldUp`` confirmation popups."""

NOTIFY_SHIELD_DOWN = "shield_down"
"""Category for ``ShieldDown`` / ``ShieldDisengaged`` security-alert popups."""

NOTIFY_CONTAINER_STARTED = "container_started"
"""Category for ``ContainerStarted`` lifecycle popups."""

NOTIFY_CONTAINER_EXITED = "container_exited"
"""Category for ``ContainerExited`` lifecycle popups."""

ALL_NOTIFY_CATEGORIES: frozenset[str] = frozenset(
    {
        NOTIFY_BLOCKED,
        NOTIFY_VERDICT,
        NOTIFY_SHIELD_UP,
        NOTIFY_SHIELD_DOWN,
        NOTIFY_CONTAINER_STARTED,
        NOTIFY_CONTAINER_EXITED,
    }
)
"""Every category the subscriber recognises — the default opt-in set."""

# ── Notification urgency buckets ──────────────────────────────────────
#
# We lean on server-default timeouts (``timeout_ms=-1``) wherever
# possible and let the urgency hint drive the lifecycle: GNOME never
# auto-expires ``urgency=2`` (critical), fires normal/low through short
# default timeouts, and respects the ``transient`` hint to keep
# low-value confirmations out of the message tray.  ``resident`` keeps
# an actionable notification visible after the user clicks Allow/Deny
# so the resolved state can overwrite it in place.

_HINT_SECURITY_ALERT: dict[str, Any] = {
    "urgency": Variant("y", 2),
}
"""Shield-down — critical, no resident."""

_HINT_CONFIRMATION: dict[str, Any] = {
    "urgency": Variant("y", 1),
    "transient": Variant("b", True),
}
"""Verdict-ok / ShieldUp confirmations — normal + transient (brief, skip tray)."""

_HINT_LIFECYCLE: dict[str, Any] = {
    "urgency": Variant("y", 0),
    "transient": Variant("b", True),
}
"""ContainerStarted / ContainerExited — low + transient."""

_PROTO_NAMES: dict[int, str] = {6: "TCP", 17: "UDP"}


def _identity_label(dossier: Dossier, fallback_id: str) -> str:
    """Compact identity string — task triple when known, else container name.

    Keys consumed from the dossier:

    * ``DOSSIER_PROJECT`` + ``DOSSIER_TASK`` — present together promotes
      the popup to the task-aware shape ``project/task[ · name]``.
    * ``DOSSIER_NAME`` — the human-readable label (task name or
      container name, depending on what the orchestrator publishes).
      Used as the suffix after the task triple, or as the standalone
      label when no task is bound.
    """
    project = dossier.get(DOSSIER_PROJECT, "")
    task = dossier.get(DOSSIER_TASK, "")
    name = dossier.get(DOSSIER_NAME, "")
    if project and task:
        core = f"{project}/{task}"
        return f"{core} · {name}" if name else core
    return name or fallback_id


def _identity_line(dossier: Dossier, fallback_id: str) -> str:
    """First line of a notification body — a prefixed `_identity_label`."""
    prefix = "Task" if dossier.get(DOSSIER_PROJECT) and dossier.get(DOSSIER_TASK) else "Container"
    return f"{prefix}: {_identity_label(dossier, fallback_id)}"


class _NotifyIdentityKwargs(TypedDict):
    """Identity kwargs for [`notify`][terok_clearance.notifications.protocol.Notifier.notify].

    A ``TypedDict`` (vs a plain ``dict[str, str]``) so ``**_notify_kwargs(...)``
    type-checks cleanly against ``Notifier.notify``'s typed keyword arguments
    instead of being treated as a wildcard that could collide with the
    ``actions``/``timeout_ms`` slots.
    """

    container_name: str
    project: str
    task_id: str
    task_name: str


def _notify_kwargs(dossier: Dossier) -> _NotifyIdentityKwargs:
    """Map the dossier dict to the notifier's typed identity kwargs.

    The notifier API still wants per-key arguments (``container_name``,
    ``project``, ``task_id``, ``task_name``) so action-router code paths
    that key on identity stay typed.  This is the one place the new
    flat dossier translates back to that legacy shape; one helper, one
    seam.
    """
    return {
        "container_name": dossier.get(DOSSIER_CONTAINER_NAME, "") or dossier.get(DOSSIER_NAME, ""),
        "project": dossier.get(DOSSIER_PROJECT, ""),
        "task_id": dossier.get(DOSSIER_TASK, ""),
        "task_name": dossier.get(DOSSIER_NAME, ""),
    }


def _approval_request(approval: ShieldApproval) -> ApprovalRequest[ShieldApproval]:
    """Put an approval that came over the wire into the presenter's terms."""
    return ApprovalRequest(
        request_id=f"{approval.event.container} {approval.event.target}",
        subject=approval,
        revision=approval.revision,
        state=ApprovalState(approval.state),
        action=approval.action,
        detail=approval.detail,
        reports=approval.reports,
    )


def _approval_prompt(approval: ShieldApproval) -> ApprovalPrompt:
    """Word an approval: who tried to connect where, and what a verdict covers."""
    event = approval.event
    protocol = _PROTO_NAMES.get(event.proto, str(event.proto))
    return ApprovalPrompt(
        title=event.target,
        body=f"{_identity_line(event.dossier, event.container)}\n"
        f"Tried {protocol} port {event.port}; a verdict covers every port.",
        heading="Blocked",
        container_id=event.container,
        **_notify_kwargs(event.dossier),
    )


class EventSubscriber:
    """Bridge one clearance hub into desktop notifications.

    Owns the presentation-layer state a rendering client needs: the
    [`ApprovalPresenter`][terok_clearance.ApprovalPresenter] with one popup per
    approval, and the tracked ``ShieldDown`` popup per container so
    ``ShieldUp`` can retire it.  A subscriber is started and stopped once.

    Args:
        notifier: Desktop notification backend (any ``Notifier`` works).
        client: Pre-configured [`ClearanceClient`][terok_clearance.ClearanceClient].  When omitted,
            one is created on [`start`][terok_clearance.client.subscriber.EventSubscriber.start] pointing at *socket_path*
            (defaulting to [`default_clearance_socket_path`][terok_clearance.default_clearance_socket_path]).
        socket_path: Clearance-socket override when *client* isn't
            supplied (tests).
        enabled_categories: Subset of [`ALL_NOTIFY_CATEGORIES`][terok_clearance.client.subscriber.ALL_NOTIFY_CATEGORIES]
            whose popups should reach the notifier.  ``None`` (the
            default) enables every category and matches the historical
            "render everything" behaviour — appropriate for the in-TUI
            subscriber that builds its own UI on top of the full event
            stream.  The desktop notifier daemon narrows this to the
            interactive subset ``{blocked, verdict}`` so passive
            shield/container popups don't overrun the operator's
            tray.  Lifecycle hook dispatch
            (``_dispatch_lifecycle``) remains unconditional — the gate
            fires only on the ``notify()`` call itself, so an embedded
            consumer's lifecycle callbacks keep firing regardless of
            which categories are silenced.  A verdict without a
            confirmation belongs to ``blocked`` and shows even when
            ``verdict`` is off.
    """

    def __init__(
        self,
        notifier: Notifier,
        client: ClearanceClient | None = None,
        *,
        socket_path: Path | None = None,
        enabled_categories: AbstractSet[str] | None = None,
    ) -> None:
        """Initialise the subscriber with a notifier and transport."""
        self._notifier = notifier
        self._client = client or ClearanceClient(socket_path=socket_path)
        self._enabled_categories: frozenset[str] = (
            ALL_NOTIFY_CATEGORIES
            if enabled_categories is None
            else frozenset(enabled_categories) & ALL_NOTIFY_CATEGORIES
        )
        self._approvals: ApprovalSnapshot[ShieldApproval] = ApprovalSnapshot(())
        self._presenter = ApprovalPresenter(
            notifier,
            describe=_approval_prompt,
            decide=lambda request, action: self._client.decide(request.subject, action),
            notify_applied=NOTIFY_VERDICT in self._enabled_categories,
        )
        # container → notification_id of the active ShieldDown popup, so
        # ShieldUp can close the matching one before firing its brief
        # confirmation.  A stale "Shield DOWN" popup after shield is back
        # is a security hazard, not a benign leftover.  The lock keeps the
        # order of the events when the desktop is slow to return the ID.
        self._shield_down_notifs: dict[str, int] = {}
        self._shield_down_lock = asyncio.Lock()
        # Background action / lifecycle tasks we spawn.
        self._tasks: set[asyncio.Task[None]] = set()

    # ── Lifecycle ─────────────────────────────────────────────────────

    async def start(self) -> None:
        """Connect to the clearance hub and begin rendering its event stream."""
        show_approvals = NOTIFY_BLOCKED in self._enabled_categories
        await self._client.start(
            self._on_event, on_approvals=self._on_approvals if show_approvals else None
        )
        _log.info("clearance subscriber online")

    async def stop(self) -> None:
        """Take the prompts off the screen, close the transport and drain pending tasks.

        The prompts go first, so that nobody answers one that can no longer
        send the verdict.  The client goes before the tasks, so that no new
        ones are scheduled while they are awaited.
        """
        await self._presenter.close()
        await self._client.stop()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        self._shield_down_notifs.clear()

    def poke_reconnect(self) -> None:
        """Cut short any in-flight reconnect back-off — forwards to the client."""
        self._client.poke_reconnect()

    # ── Mute ──────────────────────────────────────────────────────────

    async def set_mute(self, container: str, muted: bool) -> bool | None:
        """Mute or unmute *container*'s prompts on this subscriber's hub.

        *container* is the key the events carry (``ClearanceEvent.container``,
        the 12-char short id under the terok supervisor).  Returns the state
        in force, or ``None`` when the call did not land and the state is
        unknown.  Muting drops the prompt only: the connection was already
        refused.  The reader writes it to the audit log only while the
        task's shield audit is enabled.  With audit off, a muted refusal
        leaves no record at all.
        """
        return await self._client.set_mute(container, muted)

    async def mutes(self) -> frozenset[str] | None:
        """Read back which containers this subscriber's hub is not prompting about.

        ``None`` when the hub could not answer — unknown, not "nothing muted".
        """
        return await self._client.mutes()

    # ── Event dispatch ────────────────────────────────────────────────

    async def _on_event(self, event: ClearanceEvent) -> None:
        """Route one event to the right handler by its ``type`` discriminator.

        Every string field on the event — dossier values, ``domain``,
        ``dest``, ``container`` — already arrived sanitised: the hub
        applies the wire-format invariant in
        ``_translate_reader_event``.  The renderer can interpolate
        freely without re-running the boundary check.
        """
        dossier = event.dossier
        enabled = self._enabled_categories
        if event.type == "container_started":
            _log.info("Container started: %s", event.container)
            if NOTIFY_CONTAINER_STARTED in enabled:
                self._dispatch(self._notify_container_started(event.container, dossier))
            self._dispatch_lifecycle("on_container_started", event.container)
        elif event.type == "container_exited":
            _log.info("Container exited: %s (reason=%s)", event.container, event.reason)
            self._dispatch(self._close_stale_shield_down(event.container))
            if NOTIFY_CONTAINER_EXITED in enabled:
                self._dispatch(
                    self._notify_container_exited(event.container, event.reason, dossier)
                )
            self._dispatch_lifecycle("on_container_exited", event.container, event.reason)
        elif event.type == "shield_up":
            _log.info("Shield up: %s", event.container)
            # Closing the stale ShieldDown popup is a security cleanup,
            # not a confirmation — leaving "Shield DOWN" on screen after
            # shield is back is the hazard called out in
            # ``_notify_shield_up``'s docstring.  Always run it; gate
            # only the "Shield up: …" confirmation popup.
            self._dispatch(self._close_stale_shield_down(event.container))
            if NOTIFY_SHIELD_UP in enabled:
                self._dispatch(self._notify_shield_up(event.container, dossier))
            self._dispatch_lifecycle("on_shield_up", event.container)
        elif event.type in {"shield_down", "shield_disengaged"}:
            allow_all = event.type == "shield_disengaged"
            _log.info("Shield down: %s (allow_all=%s)", event.container, allow_all)
            if NOTIFY_SHIELD_DOWN in enabled:
                self._dispatch(
                    self._notify_shield_down(event.container, dossier, allow_all=allow_all)
                )
            self._dispatch_lifecycle(
                "on_shield_disengaged" if allow_all else "on_shield_down",
                event.container,
            )

    # ── approvals ─────────────────────────────────────────────────────

    async def _on_approvals(self, approvals: list[ShieldApproval] | None) -> None:
        """Show what the hub asks now; without a hub, keep its last approvals without buttons."""
        if approvals is None:
            self._approvals = replace(
                self._approvals, available=False, reason="No connection to the clearance hub"
            )
        else:
            self._approvals = ApprovalSnapshot(tuple(map(_approval_request, approvals)))
        self._presenter.update(self._approvals)

    # ── shield state / lifecycle popups ───────────────────────────────

    async def _notify_shield_down(
        self, container: str, dossier: Dossier, *, allow_all: bool
    ) -> None:
        """Post a persistent security-alert notification for a manual shield drop."""
        label = _identity_label(dossier, container)
        if allow_all:
            title = f"Shield disengaged: {label}"
            body = "Outbound firewall disengaged — every destination is reachable."
        else:
            title = f"Shield down: {label}"
            body = "Outbound firewall bypassed — allowlist is not enforced."
        async with self._shield_down_lock:
            self._shield_down_notifs[container] = await self._notifier.notify(
                title,
                body,
                hints=_HINT_SECURITY_ALERT,
                timeout_ms=-1,
                replaces_id=self._shield_down_notifs.get(container, 0),
                container_id=container,
                **_notify_kwargs(dossier),
            )

    async def _close_stale_shield_down(self, container: str) -> None:
        """Close any tracked ShieldDown popup for *container* — security cleanup.

        Runs unconditionally on every ``shield_up`` event, even when the
        operator has the ``NOTIFY_SHIELD_UP`` confirmation popup
        disabled: a "Shield DOWN" alert that lingers after shield is
        back up is a security hazard the user must not see.  A container
        that has exited leaves no alert behind either.
        """
        async with self._shield_down_lock:
            if (down_nid := self._shield_down_notifs.pop(container, None)) is not None:
                try:
                    await self._notifier.close(down_nid)
                except Exception:
                    _log.exception("Failed to close stale ShieldDown notification %d", down_nid)

    async def _notify_shield_up(self, container: str, dossier: Dossier) -> None:
        """Post a brief ``Shield up`` confirmation popup."""
        label = _identity_label(dossier, container)
        await self._notifier.notify(
            f"Shield up: {label}",
            "Outbound firewall restored.",
            hints=_HINT_CONFIRMATION,
            timeout_ms=-1,
            container_id=container,
            **_notify_kwargs(dossier),
        )

    async def _notify_container_started(self, container: str, dossier: Dossier) -> None:
        """Low-urgency, transient confirmation that a shielded container came online."""
        label = _identity_label(dossier, container)
        await self._notifier.notify(
            f"Container started: {label}",
            "",
            hints=_HINT_LIFECYCLE,
            timeout_ms=-1,
            container_id=container,
            **_notify_kwargs(dossier),
        )

    async def _notify_container_exited(self, container: str, reason: str, dossier: Dossier) -> None:
        """Low-urgency, transient confirmation that a shielded container stopped."""
        label = _identity_label(dossier, container)
        await self._notifier.notify(
            f"Container stopped: {label}",
            f"Reason: {reason}" if reason else "",
            hints=_HINT_LIFECYCLE,
            timeout_ms=-1,
            container_id=container,
            **_notify_kwargs(dossier),
        )

    # ── Internal helpers ──────────────────────────────────────────────

    def _dispatch(self, coro: Coroutine[Any, Any, None]) -> None:
        """Schedule an async coroutine as a tracked background task."""
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _dispatch_lifecycle(self, method: str, *args: str) -> None:
        """Invoke a lifecycle hook on the notifier if it implements one.

        Notifiers that don't care (stock [`DbusNotifier`][terok_clearance.DbusNotifier],
        [`NullNotifier`][terok_clearance.NullNotifier]) don't expose the method; we no-op rather
        than error.  Consumers that do care (``CallbackNotifier`` for
        the TUI) get the event.
        """
        hook = getattr(self._notifier, method, None)
        if hook is None:
            return
        try:
            hook(*args)
        except Exception:
            _log.exception("Notifier %s raised for args=%s", method, args)


# ── Multi-socket fan-in subscriber ────────────────────────────────────


def _default_socket_glob() -> str:
    """Return the canonical per-container hub-socket glob.

    Resolves ``$XDG_RUNTIME_DIR`` (falling back to ``/run/user/<uid>``)
    and appends the per-container supervisor layout
    ``terok/clearance/*/hub.sock``.
    Kept module-local because every call site that needs the default
    today is in this file; promoting it to `terok_clearance.wire.socket`
    would force a wire-layer dependency on the subscriber's runtime
    discovery shape.
    """
    xdg = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return str(Path(xdg) / "terok" / "clearance" / "*" / "hub.sock")


class MultiSocketSubscriber:
    """Subscribe to every per-container clearance hub socket under a glob.

    The per-container-supervisor model gives every container its own
    hub socket at
    ``$XDG_RUNTIME_DIR/terok/clearance/<short_id>/hub.sock``,
    so an operator UI that wants the union of every supervisor's
    event stream must multiplex across the set.  This class watches
    *socket_glob* (default
    ``$XDG_RUNTIME_DIR/terok/clearance/*/hub.sock``), opens an
    [`EventSubscriber`][terok_clearance.EventSubscriber] against each
    matching path on [`start`][terok_clearance.client.subscriber.MultiSocketSubscriber.start],
    re-scans every *rescan_interval_s* seconds to pick up sockets that
    appeared after start, and tears down child subscribers whose
    sockets vanish.  All events fan into the same *notifier*.

    A simple poll loop drives the rescan — no inotify dependency.  The
    overhead is one ``glob.glob`` call per interval, which is cheap
    compared to the cost of carrying a fanotify watch fd for what is
    effectively a directory that mutates only at container start /
    stop.

    Args:
        notifier: Desktop notification backend (any ``Notifier`` works).
            All child subscribers fan their events into this single
            notifier so the operator sees one merged stream.
        socket_glob: Filesystem glob of clearance hub sockets to track.
            ``None`` (the default) derives
            ``$XDG_RUNTIME_DIR/terok/clearance/*/hub.sock`` from the
            current runtime dir.
        enabled_categories: Subset of
            [`ALL_NOTIFY_CATEGORIES`][terok_clearance.client.subscriber.ALL_NOTIFY_CATEGORIES]
            propagated to every child [`EventSubscriber`][terok_clearance.EventSubscriber].
            ``None`` enables every category.
        rescan_interval_s: Seconds between glob rescans.  Must be
            strictly positive.  The default (2.0) balances startup
            latency for a freshly-spawned supervisor against background
            polling cost when the host is idle.
    """

    def __init__(
        self,
        notifier: Notifier,
        *,
        socket_glob: str | None = None,
        enabled_categories: AbstractSet[str] | None = None,
        rescan_interval_s: float = 2.0,
    ) -> None:
        """Capture *notifier* + scan parameters; sockets are discovered in `start`.

        Raises:
            ValueError: If *rescan_interval_s* is not strictly positive.
                ``0`` would spin the rescan loop with no delay; a negative
                value would make ``asyncio.sleep`` raise.
        """
        if rescan_interval_s <= 0:
            raise ValueError(f"rescan_interval_s must be > 0, got {rescan_interval_s!r}")
        self._notifier = notifier
        self._socket_glob = socket_glob or _default_socket_glob()
        self._enabled_categories: frozenset[str] | None = (
            None if enabled_categories is None else frozenset(enabled_categories)
        )
        self._rescan_interval_s = rescan_interval_s
        self._subscribers: dict[str, EventSubscriber] = {}
        self._rescan_task: asyncio.Task[None] | None = None
        self._stopping = False

    # ── Lifecycle ─────────────────────────────────────────────────────

    async def start(self) -> None:
        """Connect to every currently-matching socket and start the rescan loop.

        Sockets that fail to connect at start are logged and skipped —
        a flaky supervisor doesn't stop the rest from coming online.
        The rescan loop runs as a background task so newly-spawned
        supervisors join the merged stream without a manual restart.

        Idempotent: a second ``start()`` while the rescan loop is still
        live is a no-op (the alternative would orphan the existing task
        and leak a loop that keeps reconciling).
        """
        if self._rescan_task is not None and not self._rescan_task.done():
            return
        self._stopping = False
        await self._reconcile()
        self._rescan_task = asyncio.create_task(self._rescan_loop())
        _log.info(
            "multi-socket subscriber online (glob=%s, %d socket(s))",
            self._socket_glob,
            len(self._subscribers),
        )

    async def stop(self) -> None:
        """Cancel the rescan loop and stop every child subscriber.

        Stops are awaited in parallel because each child holds its own
        transports — serialising would extend shutdown latency by the
        sum of every disconnect timeout instead of the worst-case one.
        """
        self._stopping = True
        if self._rescan_task is not None:
            self._rescan_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._rescan_task
            self._rescan_task = None
        children = list(self._subscribers.values())
        self._subscribers.clear()
        if children:
            await asyncio.gather(*(child.stop() for child in children), return_exceptions=True)

    # ── Mute ──────────────────────────────────────────────────────────

    async def set_mute(self, container_id: str, muted: bool) -> bool | None:
        """Mute or unmute one container's prompts.

        *container_id* is the 12-char short id, and it does both jobs: the
        supervisor names each hub's socket directory after it, and the hub's
        events carry it in ``ClearanceEvent.container`` — so a UI already
        holds it for every prompt it shows (``Notification.container_id``).
        A display name, such as the dossier's task name, addresses nothing.

        Returns the state in force, or ``None`` when it is unknown: no live
        hub for this container (its supervisor may simply have exited), or a
        call that did not land.  The reason is logged at WARNING.
        """
        subscriber = self._subscriber_for(container_id)
        if subscriber is None:
            _log.warning("no clearance hub for %s — mute not applied", container_id)
            return None
        return await subscriber.set_mute(container_id, muted)

    async def is_muted(self, container_id: str) -> bool | None:
        """Ask *container_id*'s hub whether its prompts are muted.

        Same addressing as [`set_mute`][terok_clearance.client.subscriber.MultiSocketSubscriber.set_mute].
        ``None`` when the hub is gone or cannot answer (one that predates
        ``Mutes()`` included): unknown, which a UI must not show as audible.
        """
        subscriber = self._subscriber_for(container_id)
        if subscriber is None:
            return None
        mutes = await subscriber.mutes()
        return None if mutes is None else container_id in mutes

    def _subscriber_for(self, container_id: str) -> EventSubscriber | None:
        """The child subscriber whose hub socket sits in *container_id*'s directory."""
        for path, subscriber in self._subscribers.items():
            if Path(path).parent.name == container_id:
                return subscriber
        return None

    # ── Reconciliation ────────────────────────────────────────────────

    async def _rescan_loop(self) -> None:
        """Re-glob and reconcile until `stop` flips the stop flag.

        Cancellation is the normal teardown path: `stop` cancels this
        task, so the ``CancelledError`` from ``asyncio.sleep`` is meant
        to propagate out unhandled — `stop` awaits and suppresses it.
        """
        while not self._stopping:
            await asyncio.sleep(self._rescan_interval_s)
            # _stopping is flipped by stop() from another task, so this
            # guard is reachable even though mypy can't see the mutation.
            if self._stopping:
                return  # type: ignore[unreachable]
            await self._reconcile()

    async def _reconcile(self) -> None:
        """Bring the live subscriber set in line with the current glob.

        New paths get a fresh [`EventSubscriber`][terok_clearance.EventSubscriber]
        started in parallel; disappeared paths get their child
        subscribers stopped in parallel.  Failures on either side are
        logged and skipped so one broken socket doesn't stall the
        reconcile cycle.
        """
        current = set(glob.glob(self._socket_glob))
        existing = set(self._subscribers.keys())
        to_add = current - existing
        to_remove = existing - current

        if to_add:
            await asyncio.gather(
                *(self._add_socket(path) for path in to_add), return_exceptions=True
            )
        if to_remove:
            await asyncio.gather(
                *(self._remove_socket(path) for path in to_remove),
                return_exceptions=True,
            )

    async def _add_socket(self, path: str) -> None:
        """Open and start an `EventSubscriber` for *path*; log and skip on failure."""
        if path in self._subscribers:
            return
        subscriber = EventSubscriber(
            self._notifier,
            socket_path=Path(path),
            enabled_categories=self._enabled_categories,
        )
        try:
            await subscriber.start()
        except Exception:
            _log.exception("Failed to subscribe to %s; skipping", path)
            with contextlib.suppress(Exception):
                await subscriber.stop()
            return
        self._subscribers[path] = subscriber
        _log.info("subscribed to clearance hub %s", path)

    async def _remove_socket(self, path: str) -> None:
        """Stop the child subscriber for *path* and forget it; log and skip on failure."""
        subscriber = self._subscribers.pop(path, None)
        if subscriber is None:
            return
        try:
            await subscriber.stop()
        except Exception:
            _log.exception("Failed to stop subscriber for %s", path)
        _log.info("unsubscribed from clearance hub %s", path)
