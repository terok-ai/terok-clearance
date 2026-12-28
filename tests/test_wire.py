# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for the varlink interface + event/error types in ``wire.interface``."""

from __future__ import annotations

import pytest

from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.wire.interface import (
    CLEARANCE_INTERFACE_NAME,
    Clearance1Interface,
    DecisionRefused,
    UnknownContainer,
)

from .conftest import CONTAINER_NAME, CONTAINER_SHORT_ID


class TestClearanceEvent:
    """The flat-with-optionals event shape all varlink subscribers see."""

    def test_default_fields_are_empty(self) -> None:
        """Only ``type`` + ``container`` are required; the rest default to empty."""
        event = ClearanceEvent(type="connection_blocked", container="c1")
        assert event.request_id == ""
        assert event.dest == ""
        assert event.port == 0
        assert event.proto == 0
        assert event.domain == ""
        assert event.action == ""
        assert event.ok is False
        assert event.reason == ""
        assert event.dossier == {}

    def test_fields_preserve_values(self) -> None:
        """Constructor assignment round-trips through public fields."""
        event = ClearanceEvent(
            type="connection_blocked",
            container="c1",
            request_id="c1:1",
            dest="1.1.1.1",
            port=443,
            proto=6,
            domain="example.test",
        )
        assert event.type == "connection_blocked"
        assert event.request_id == "c1:1"
        assert event.domain == "example.test"


class TestVarlinkSchema:
    """The IDL asyncvarlink derives from the typed-Python interface.

    Regression guard for the ``from __future__ import annotations`` trap:
    PEP 563 stringifies the [`ClearanceEvent`][terok_clearance.domain.events.ClearanceEvent]
    field annotations, asyncvarlink can't resolve the strings, and every
    field silently collapses to a foreign ``object`` — which asyncvarlink
    ``>=0.3.2`` then rejects at import time.
    """

    def test_event_fields_keep_their_concrete_types(self) -> None:
        """Every ``ClearanceEvent`` field renders as its real varlink type."""
        idl = Clearance1Interface.render_interface_description(comments=False)
        assert "port: int" in idl
        assert "ok: bool" in idl
        assert "dossier: [string]string" in idl
        assert ": object" not in idl, "field degraded to foreign type"


class TestTypedErrors:
    """Varlink error replies carry a full ``org.terok.Clearance1.*`` name."""

    @pytest.mark.parametrize(
        ("cls", "kwargs", "expected_name"),
        [
            (
                DecisionRefused,
                {"reason": "The request is no longer open"},
                f"{CLEARANCE_INTERFACE_NAME}.DecisionRefused",
            ),
            (
                UnknownContainer,
                {"container": CONTAINER_NAME, "expected": CONTAINER_SHORT_ID},
                f"{CLEARANCE_INTERFACE_NAME}.UnknownContainer",
            ),
        ],
    )
    def test_error_name_and_parameters(self, cls: type, kwargs: dict, expected_name: str) -> None:
        """Each error exposes its parameters + a fully-qualified varlink name."""
        err = cls(**kwargs)
        assert err.name == expected_name
        assert err.parameters == kwargs
        # Parameter descriptors (paramprefix="") expose the fields by their
        # bare names; handy for client-side inspection without .parameters.
        for key, value in kwargs.items():
            assert getattr(err, key) == value


class TestInterfaceShape:
    """Ensure the interface keeps the methods and types varlinkctl expects."""

    def test_interface_name(self) -> None:
        """The class attaches the well-known ``org.terok.Clearance1`` name."""
        assert Clearance1Interface.name == CLEARANCE_INTERFACE_NAME

    @pytest.mark.parametrize(
        "line",
        [
            "method WatchApprovals() -> (approvals: []ShieldApproval)",
            "method Decide(revision: string, action: string) -> (ok: bool, detail: string)",
            "method Subscribe() -> (event: ClearanceEvent)",
            "method SetMute(container: string, muted: bool) -> (muted: bool)",
            "method Mutes() -> (containers: []string)",
            "type ShieldApproval (event: ClearanceEvent, revision: string, state: string,"
            " action: string, detail: string, reports: int)",
        ],
    )
    def test_the_idl_describes_the_interface(self, line: str) -> None:
        """``varlinkctl`` introspection shows every method and type with its real fields."""
        idl = Clearance1Interface.render_interface_description(comments=False)
        assert line in idl.splitlines()
