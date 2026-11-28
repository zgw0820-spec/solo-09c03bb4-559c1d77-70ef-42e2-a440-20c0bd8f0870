"""Unit tests for the persistent single-use session-ticket registry."""

from __future__ import annotations

import datetime
import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aioquic.tls import CipherSuite, SessionTicket  # noqa: E402

from app.tickets import TicketStore, ticket_from_dict, ticket_to_dict  # noqa: E402


def _make_ticket(lifetime_seconds: int = 3600) -> SessionTicket:
    now = datetime.datetime.now(datetime.timezone.utc)
    return SessionTicket(
        age_add=12345,
        cipher_suite=CipherSuite.AES_256_GCM_SHA384,
        not_valid_after=now + datetime.timedelta(seconds=lifetime_seconds),
        not_valid_before=now,
        resumption_secret=secrets.token_bytes(32),
        server_name="quic-nat-drill",
        ticket=secrets.token_bytes(64),
        max_early_data_size=None,
        other_extensions=[],
    )


def test_ticket_serialization_roundtrip():
    ticket = _make_ticket()
    restored = ticket_from_dict(ticket_to_dict(ticket))
    assert restored.ticket == ticket.ticket
    assert restored.resumption_secret == ticket.resumption_secret
    assert restored.cipher_suite == ticket.cipher_suite
    assert restored.server_name == ticket.server_name
    assert restored.age_add == ticket.age_add
    assert restored.not_valid_after == ticket.not_valid_after
    assert restored.max_early_data_size is None


def test_first_presentation_consumes_ticket_and_later_ones_fail(tmp_path):
    store = TicketStore(tmp_path / "tickets.json")
    ticket = _make_ticket()
    store.issue(ticket)

    first = store.fetch(ticket.ticket)
    assert first is ticket
    assert store.get(ticket.ticket.hex()).status == "used"

    # Second presentation, including an identical parallel-looking one, fails.
    assert store.fetch(ticket.ticket) is None
    assert store.fetch(ticket.ticket) is None

    record = store.get(ticket.ticket.hex())
    assert record.presentation_count == 3
    assert record.used_at is not None
    assert {item["reason"] for item in record.rejections} == {"already_used"}


def test_used_state_survives_reload(tmp_path):
    path = tmp_path / "tickets.json"
    store = TicketStore(path)
    ticket = _make_ticket()
    store.issue(ticket)
    assert store.fetch(ticket.ticket) is ticket

    # Simulate receiver restart: a brand-new store reads the fsynced file.
    reloaded = TicketStore(path)
    assert reloaded.restart_count == 1
    record = reloaded.get(ticket.ticket.hex())
    assert record is not None and record.status == "used"
    assert reloaded.fetch(ticket.ticket) is None


def test_unknown_identity_returns_none(tmp_path):
    store = TicketStore(tmp_path / "tickets.json")
    assert store.fetch(b"never-issued-identity") is None


def test_expired_ticket_is_rejected_and_marked(tmp_path):
    store = TicketStore(tmp_path / "tickets.json")
    ticket = _make_ticket()
    store.issue(ticket)
    record = store.expire_ticket(ticket.ticket.hex())

    assert record.status == "expired"
    assert not record.ticket.is_valid
    assert store.fetch(ticket.ticket) is None
    assert store.get(ticket.ticket.hex()).status == "expired"


def test_revoke_all_makes_tickets_unknown(tmp_path):
    store = TicketStore(tmp_path / "tickets.json")
    ticket = _make_ticket()
    store.issue(ticket)
    assert store.revoke_all() == 1
    assert store.fetch(ticket.ticket) is None
    assert store.list_tickets() == []


def test_handshake_log_links_ticket_status(tmp_path):
    store = TicketStore(tmp_path / "tickets.json")
    ticket = _make_ticket()
    store.issue(ticket)
    store.fetch(ticket.ticket)  # consume

    hs_used = store.record_handshake(
        kind="resumption",
        session_resumed=True,
        ticket_id=ticket.ticket.hex(),
        connection_id="cid-1",
        peer="127.0.0.1:9000",
        alpn="quic-nat-drill-v1",
        early_data_accepted=False,
    )
    assert hs_used.ticket_status == "used"

    hs_unknown = store.record_handshake(
        kind="full",
        session_resumed=False,
        ticket_id="deadbeef",
        connection_id="cid-2",
        peer=None,
        alpn="quic-nat-drill-v1",
        early_data_accepted=False,
    )
    assert hs_unknown.ticket_status == "unknown"
    kinds = [item["kind"] for item in store.list_handshakes()]
    assert kinds[0] == "full"  # newest first
    assert "resumption" in kinds


def test_corrupt_store_file_does_not_crash(tmp_path):
    path = tmp_path / "tickets.json"
    path.write_text("{not valid json", encoding="utf-8")
    store = TicketStore(path)
    assert store.list_tickets() == []
    ticket = _make_ticket()
    store.issue(ticket)
    assert store.get(ticket.ticket.hex()) is not None


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
