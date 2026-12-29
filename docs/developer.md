# Contributing

## Development setup

```bash
git clone git@github.com:terok-ai/terok-clearance.git
cd terok-clearance
make install-dev
```

### System dependencies

uv pulls in `dbus-python` (used by `python-dbusmock` in the test
suite for a private session bus).  It has no wheel and builds from
source against the system D-Bus and GLib development headers, so
those need to be installed before `make install-dev` — otherwise the
build fails with `dbus/dbus.h: No such file or directory`.

```bash
# Fedora / RHEL
sudo dnf install dbus-devel glib2-devel python-devel gcc

# Debian / Ubuntu (adjust the python3.X-dev version to match your interpreter)
sudo apt install libdbus-1-dev libglib2.0-dev python3.12-dev gcc
```

The test matrix containers install these automatically — see
``tests/containers/Containerfile.*``.

## Commands

```bash
# Before every commit
make lint             # ruff check + format check
make format           # auto-fix lint issues

# Before pushing
make test-unit        # unit tests with coverage
make check            # core local suite (lint + test-unit + tach + typecheck + security + docstrings + deadcode + reuse)

# Other
make tach             # check module boundary rules
make typecheck        # mypy static type check
make security         # bandit SAST scan
make docstrings       # docstring coverage (95% minimum)
make reuse            # SPDX license compliance
make docs             # serve documentation locally
```

## Conventions

- **Python 3.12+** with modern type hints (`X | None`, not `Optional[X]`)
- **ruff** for linting and formatting (100 char line length)
- **SPDX headers** on all `.py` files — use `make spdx NAME="Real Human Name" FILES="path"`
- **Docstrings** on all public functions (95% coverage enforced in CI)
- **Module boundaries** enforced by tach (`tach.toml`) — run `make tach` after changing imports
- **Documentation filenames** under `docs/` use `lowercase.md` (e.g. `developer.md`) to match MkDocs convention; root-level files (`README.md`, `AGENTS.md`) stay UPPERCASE

## Testing

### Unit tests

```bash
make test-unit    # runs tests/ with coverage
```

The current test suite does not require a desktop session or notification
daemon. Generated reports go under `reports/`.

## Architecture

### Module structure

```text
domain/             — ClearanceEvent, VerdictAction, Dossier (pure types) and the ApprovalInbox
wire/               — varlink interface with its typed errors, client connections, socket helpers
hub/                — ClearanceHub varlink server + event ingester
verdict/            — VerdictServer / VerdictClient (applies verdicts via `terok-shield allow|deny`)
client/             — ClearanceClient (varlink RPC), EventSubscriber, MultiSocketSubscriber
notifications/      — Notifier protocol, ApprovalPresenter, D-Bus notifier, null fallback, create_notifier()
runtime/            — shared serve() helpers for the standalone entry points
cli/ + commands.py  — the `terok-clearance-hub` CLI registry
__init__            — public API re-exports
```

### Reusable approval inbox

`ApprovalInbox` and `ApprovalPresenter` know nothing about shield.  An
application that has to ask its operator something creates a pair of its own:

```python
async def apply(subject, action) -> DecisionOutcome: ...  # the effect of "allow" or "deny"


inbox = ApprovalInbox(apply)
presenter = ApprovalPresenter(
    await create_notifier("my-app", app_icon="my-app"),  # an icon name or a file:// URI
    describe=lambda subject: ApprovalPrompt(title=subject.name),
    decide=lambda request, action: inbox.decide(request.revision, action),
)
inbox.offer("request-1", subject)
async for snapshot in inbox.watch():
    presenter.update(snapshot)
```

An application that is of no use without a desktop passes `required=True` to
`create_notifier()`, which then raises `DesktopUnavailable`.  With
`max_questions`, the presenter asks only a few questions at a time, and
`more_hint` says how to see the others.  A question that the user dismisses
makes room for the next one.  An application that ends on its own
calls `close(leave_unknown=True)`: the notification of an unconfirmed decision
then stays until the user closes it.

The inbox runs `apply` at most once for each request, so `apply` has to say
what it knows:

- It returns `DecisionOutcome(True)` when the effect is confirmed.
- It raises `ApprovalRefused` when it changed nothing.  The request is then
  pending again, under a new revision, and shows the reason.
- Everything else leaves the request Unknown: any other exception, a
  cancelled call, `DecisionOutcome(False, detail)`.  Nothing repeats the
  effect.  The application ends such a request with `invalidate()` once it
  knows better.

A decision names the revision that the operator saw, and a revision takes one
decision.  So a late or repeated click cannot answer what was asked after it.
`repeat()` counts a request that its source has reported again; the operator
sees how often.  `set_available(False, reason)` keeps the requests on the
screen without buttons, for as long as the application cannot reach what it
decides about.  An inbox belongs to one event loop and does not outlive the
process.

The hub keeps its questions in such an inbox and offers them to its UIs as
`WatchApprovals` and `Decide`.  A container keeps the hub it was started with,
so `client/older_hub.py` translates for hubs of release 0.8.4 and before.

### Dependency rules

Module boundaries are enforced by tach — see the layer assignments in
`tach.toml`.  The public API surface is the `__init__` re-export list.
