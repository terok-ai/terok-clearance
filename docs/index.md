# terok-clearance

Live allow/deny prompts for [terok-shield](https://github.com/terok-ai/terok-shield),
[terok](https://terok-ai.github.io/terok/)'s egress firewall — a per-container
varlink hub and verdict helper, fanned into desktop notifications.

When a hardened terok container hits a blocked outbound destination,
the operator sees a desktop notification with **Allow** and **Deny**
buttons; the chosen verdict is written into the running nftables
ruleset.  No restart, no shell into the container, no editing config
files.

![terok ecosystem — terok-clearance turns blocked-traffic events into operator decisions](img/architecture.svg)

## What is the clearance system

The clearance system is the operator-in-the-loop decision path for
terok's egress firewall.  Each hardened container runs its own
**supervisor** (provided by terok-sandbox) that composes two
varlink components in-process — the **hub** (event bus) and the
**verdict helper** (the `terok-shield allow|deny` exec path) — on a
per-container Unix socket.  Operator UIs fan every supervisor's
event stream into one place and surface decisions through the
freedesktop Notifications D-Bus interface:

```mermaid
sequenceDiagram
    participant C as Container
    participant S as terok-shield<br/>(nftables)
    participant Sup as per-container supervisor<br/>(hub + verdict helper)
    participant Sub as MultiSocketSubscriber<br/>(fan-in)
    participant U as Operator (desktop)

    C->>S: outbound packet to api.example.com
    S-->>C: REJECT (default-deny)
    S->>Sup: blocked-connection event<br/>(NFLOG → hub)
    Sup->>Sub: approval for api.example.com: pending
    Sub->>U: desktop notification<br/>"Blocked: api.example.com"
    U->>Sub: clicks "Allow"
    Sub->>Sup: Decide(approval, allow)
    Sup->>S: verdict helper execs<br/>terok-shield allow api.example.com
    S-->>S: nft add element …
    S-->>Sup: exit status 0
    Sup->>Sub: approval for api.example.com: applied
    Sub->>U: "Allowed: api.example.com"
    S-->>C: subsequent packets pass
```

The per-container layout is deliberate.  Each supervisor owns one
container's hub and verdict helper, so a container's lifecycle,
sockets, and privileged exec surface stay isolated from every other
container.  Within a supervisor the **hub** is the event bus and the
only stateful component; its socket is bound same-UID-only (mode
0600) and a verdict can only answer a question the hub itself asked.  The
**verdict helper** is the only piece that execs into the container's
shield, so it is held to one stateless method and isolated from the
receive path.  On the operator side, a single **notifier** is a thin
desktop bridge that fails gracefully on headless hosts, and
[`MultiSocketSubscriber`][terok_clearance.MultiSocketSubscriber]
multiplexes across every per-container hub socket so the operator
sees one merged stream.

## Key properties

- **Async-first** — built on `dbus-fast` with native asyncio
- **Action buttons** — notifications carry interactive actions
  (Allow / Deny)
- **Signal handling** — listen for `ActionInvoked` and
  `NotificationClosed`
- **Graceful fallback** — `create_notifier()` returns a silent
  `NullNotifier` when D-Bus is unavailable (headless, container, CI)
- **Protocol-based** — consumers type-hint against `Notifier`
  (PEP 544 Protocol)
- **Mute without fail-open** — `SetMute(container, muted)` stops the
  Allow/Deny prompts for one container and `Mutes()` reads the state
  back.  The refusal already happened in the kernel; muting changes who
  is asked, never what the shield did.  Nothing is auto-allowed.  The
  refusal is still recorded in the container's audit log while the
  task's shield audit is enabled — see below for audit off

## Muting a container's prompts

A container is addressed by the key its events carry in
`ClearanceEvent.container`: under the terok supervisor, the **12-char
short container id** the shield reader stamps on everything it emits.
The same id names the hub's socket directory
(`$XDG_RUNTIME_DIR/terok/clearance/<short_id>/hub.sock`).  The podman
name and the task name are display labels; muting by them would
silence nothing, so a hub launched for one container
(`ClearanceHub(container=<short id>, aliases=…)`) refuses any key it
cannot match with an `UnknownContainer` error.  That hub also stamps every
event it ingests with the short id, so host-side shield events sent under
the podman name land on the same identity as the reader's.  The short id
is also the only value `container=` accepts.  A podman name or the full
id raises `ValueError` when the hub is constructed.  A single string
passed as `aliases=` or `muted=` raises `TypeError`, because it would be
split into one key per character.

| Call | Use it when | On failure |
|------|-------------|------------|
| `set_container_mute(socket, short_id, muted)` | one-off action, no live subscription | raises |
| `container_mutes(socket)` | read the mute set back, no subscription | raises |
| `ClearanceClient.set_mute` / `.mutes()` | inside a live subscriber | returns `None` = unknown |
| `MultiSocketSubscriber.set_mute(short_id, muted)` / `.is_muted(short_id)` | across every per-container hub | returns `None` = unknown |

`None` and a raised error both mean *the state is unknown* — show that,
never "audible".  Hubs that predate `Mutes()` answer
`org.varlink.service.MethodNotFound`, which lands in the same bucket.

The mute set lives in the hub's memory.  `ClearanceHub(muted=[short_id])`
seeds it before the hub starts listening, so a container can start muted
with no first prompt slipping out; the per-container supervisor rebuilds
the hub on every container start, so a restart returns to that launch
default and a runtime mute ends with the hub that held it.

A mute does not affect whether a refusal is recorded; that depends only
on the task's shield audit setting.  The shield reader writes each
refusal to the container's audit log only while that audit is enabled.
**A muted container with audit disabled keeps no record of its refusals.**
Nobody is asked and nothing is logged, though the connections are still
refused.  If the refusals matter later, for example to harvest them into
an allowlist, leave audit on.  terok-shield's harvest reports a task
with audit disabled as such, not as "nothing harvested", so the gap is
visible.

## What becomes of a verdict

One popup follows each blocked destination, in the desktop notifier, the
terminal UI and any `EventSubscriber`-based screen alike:

| Title | Meaning |
|-------|---------|
| **Blocked** | The shield refused a connection.  Allow and Deny answer for the whole destination, not only for the port that was tried. |
| **Allowing**, **Denying** | The verdict is on its way.  The first one counts, whichever screen it came from. |
| **Allowed**, **Denied** | Shield confirmed that the running ruleset holds the verdict. |
| **Blocked**, with a reason | Shield refused the verdict and changed nothing, so the question is open again. |
| **Allow not confirmed**, **Deny not confirmed** | Shield failed on the way, or its answer was lost.  The verdict may have taken effect, and nothing sends it a second time. |

The reason is shield's own message.  It matters most when the security tier
refuses an Allow, for example for a vault-relayed provider host: shield then
says that the only way through is a `shield.override` with a reason and an
expiry.

When a destination is blocked again after a verdict, the hub asks again.  Until
then a verdict without a confirmation stays on the screen.  The questions live
in the hub's memory.  One that nobody answers expires `clearance.verdict_ttl`
(24 hours by default) after its last block, and `shield down` or the end of the
container withdraws them all.

## Quick start

### Install

```bash
pip install terok-clearance
```

### Send a notification

```python
import asyncio
from terok_clearance import create_notifier


async def main():
    notifier = await create_notifier(app_name="terok")
    action_received = asyncio.Event()

    def on_action(action_key):
        print(action_key)
        action_received.set()

    nid = await notifier.notify(
        "Clearance request",
        "Task alpha wants access to api.github.com:443",
        actions=[("allow", "Allow"), ("deny", "Deny")],
    )
    await notifier.on_action(nid, on_action)

    await action_received.wait()
    await notifier.disconnect()


asyncio.run(main())
```

### CLI tool (development / testing)

```bash
terok-clearance-hub notify "Title" "Body"   # one-shot desktop notification
terok-clearance-hub serve                   # run a clearance hub
terok-clearance-hub serve-verdict           # run the verdict helper
terok-clearance-hub clearance               # interactive terminal UI
```

## API preview

| Symbol | Description |
|--------|-------------|
| `ApprovalInbox` | Requests that wait for a decision, for any application; each effect runs at most once |
| `ApprovalPresenter` | One notification with Allow / Deny for each request of an inbox or a hub |
| `create_notifier()` | Async factory — returns `DbusNotifier` or `NullNotifier` |
| `DbusNotifier` | Real D-Bus client via `dbus-fast` |
| `NullNotifier` | No-op fallback (all methods return immediately) |
| `Notifier` | PEP 544 Protocol for consumer type hints |
| `ClearanceHub`, `ClearanceClient`, `EventSubscriber` | Varlink hub + subscriber API |
| `MultiSocketSubscriber` | Fan-in subscriber across every per-container hub socket |
| `set_container_mute()`, `container_mutes()` | One-shot mute and mute read-back against one hub socket |
| `VerdictServer` | Embeddable verdict-helper varlink server (composed by the supervisor) |

## Next steps

- [Reusable approval inbox](developer.md#reusable-approval-inbox) — approvals in another application
- [Contributing](developer.md) — development setup and conventions
- [API Reference](reference/) — full module documentation
