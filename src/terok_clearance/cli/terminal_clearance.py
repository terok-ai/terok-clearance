# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Plain-terminal interactive clearance tool.

Subscribes to every per-container clearance hub socket via
[`MultiSocketSubscriber`][terok_clearance.MultiSocketSubscriber] and
presents blocked connections in a simple numbered-prompt format.  The
operator types ``a <N>`` (allow) or ``d <N>`` (deny) to send verdicts.

No Textual or curses dependency — works over any terminal, SSH, or
serial console.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import sys

from terok_util import configure

from terok_clearance.domain.events import VerdictAction
from terok_clearance.notifications.callback import CallbackNotifier, Notification

_log = logging.getLogger(__name__)


class _TerminalClearance:
    """Interactive terminal loop for shield clearance verdicts."""

    def __init__(self) -> None:
        """Initialise pending state."""
        self._pending: dict[int, Notification] = {}
        self._notifier = CallbackNotifier(on_notify=self._on_notify, on_close=self._on_close)
        self._stop: asyncio.Event | None = None

    def _on_notify(self, notification: Notification) -> None:
        """Handle a notification from the EventSubscriber."""
        if notification.state in {"pending", "applying", "unknown"}:
            self._pending[notification.nid] = notification
            color = "\033[31m" if notification.state == "unknown" else "\033[33m"
            print(  # noqa: T201
                f"{color}[{notification.nid}] {notification.summary}  {notification.body}\033[0m"
            )
        elif notification.state in {"allowed", "denied"}:
            self._pending.pop(notification.nid, None)
            color = "\033[32m" if notification.state == "allowed" else "\033[31m"
            print(f"{color}{notification.summary}  {notification.body}\033[0m")  # noqa: T201
        else:
            print(f"{notification.summary}  {notification.body}")  # noqa: T201

    def _on_close(self, notification_id: int) -> None:
        """Forget a request that the subscriber has taken back."""
        self._pending.pop(notification_id, None)

    def _show_pending(self) -> None:
        """Print the current pending requests."""
        if not self._pending:
            print("  (no pending requests)")  # noqa: T201
            return
        for nid, n in self._pending.items():
            print(f"  [{nid}] {n.summary}  {n.body}")  # noqa: T201

    def _handle_input(self, line: str) -> None:
        """Parse and dispatch a user command."""
        parts = line.strip().split(None, 1)
        if not parts:
            return
        cmd = parts[0].lower()

        if cmd in ("q", "quit", "exit"):
            if self._stop:
                self._stop.set()
            return

        if cmd in ("l", "list"):
            self._show_pending()
            return

        if cmd in ("h", "help", "?"):
            print(  # noqa: T201
                "Commands:\n"
                "  a <N>   allow request N\n"
                "  d <N>   deny request N\n"
                "  l       list pending\n"
                "  q       quit"
            )
            return

        if cmd not in ("a", "allow", "d", "deny"):
            print(f"Unknown command: {cmd!r} (try 'h' for help)")  # noqa: T201
            return

        if len(parts) < 2:
            print(f"Usage: {cmd} <N>")  # noqa: T201
            return

        try:
            nid = int(parts[1])
        except ValueError:
            print(f"Invalid request number: {parts[1]!r}")  # noqa: T201
            return

        if nid not in self._pending:
            print(f"No pending request [{nid}]")  # noqa: T201
            return

        action: VerdictAction = "allow" if cmd in ("a", "allow") else "deny"
        if action not in dict(self._pending[nid].actions):
            print(f"Request [{nid}] does not take {action!r} now")  # noqa: T201
            return
        self._notifier.invoke_action(nid, action)

    async def run(self) -> None:
        """Connect to every per-container clearance hub and run the interactive loop."""
        from terok_clearance.client.subscriber import MultiSocketSubscriber

        subscriber = MultiSocketSubscriber(self._notifier)
        try:
            await subscriber.start()
        except Exception as exc:
            print(f"clearance hub unavailable: {exc}", file=sys.stderr)  # noqa: T201
            sys.exit(1)

        print("Shield clearance — listening on per-container sockets")  # noqa: T201
        print("Commands: a <N> allow, d <N> deny, l list, q quit\n")  # noqa: T201

        self._stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, self._stop.set)

        # Read stdin in a thread so we don't block the event loop
        reader = asyncio.create_task(self._read_stdin(loop))
        await self._stop.wait()
        reader.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await reader
        await subscriber.stop()
        await self._notifier.disconnect()

    async def _read_stdin(self, loop: asyncio.AbstractEventLoop) -> None:
        """Read lines from stdin in a thread executor."""
        # ``_stop`` is created in ``run()`` before this coroutine is scheduled,
        # so it's always set by the time we get here — narrow it for mypy.
        if self._stop is None:
            raise RuntimeError("_read_stdin called before run() initialised _stop")
        stop = self._stop
        while not stop.is_set():
            try:
                line = await loop.run_in_executor(None, sys.stdin.readline)
            except (EOFError, OSError):
                stop.set()
                break
            if not line:  # EOF
                stop.set()
                break
            self._handle_input(line)


async def run_clearance() -> None:
    """Entry point coroutine for the terminal clearance tool."""
    configure(identifier="terok-clearance")
    app = _TerminalClearance()
    await app.run()
