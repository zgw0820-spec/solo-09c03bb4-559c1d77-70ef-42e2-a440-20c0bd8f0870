"""Persistent server-side registry for QUIC/TLS session tickets.

The registry is the authoritative source of truth for the "single use" ticket
drill:

* a ticket is stored when the QUIC server issues it after a full handshake
  (aioquic ``session_ticket_handler``);
* when a client presents a ticket (aioquic ``session_ticket_fetcher``), the
  registry returns the ticket only when it exists, is still valid and has not
  been consumed;
* the first successful presentation flips the ticket to ``used`` and the
  state is immediately fsynced to disk, so that restarting the receiver keeps
  treating the ticket as consumed;
* an expired ticket, an unknown ticket or an already-used ticket results in
  ``None``, which makes aioquic fall back to a full TLS 1.3 handshake inside
  the same connection attempt (verified against aioquic 1.2.0).

The aioquic callbacks are synchronous and run inside the single asyncio
thread, so plain synchronous JSON file I/O with an atomic replace is enough;
no cross-process locking is required because only one server process owns the
file at a time.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from aioquic.tls import CipherSuite, SessionTicket


TICKET_LIFETIME_SECONDS = int(os.getenv("TICKET_LIFETIME_SECONDS", "86400"))


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def parse_utc(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    return datetime.fromisoformat(value)


def ticket_to_dict(ticket: SessionTicket) -> Dict[str, Any]:
    return {
        "age_add": int(ticket.age_add),
        "cipher_suite": int(ticket.cipher_suite),
        "not_valid_after": utc_iso(ticket.not_valid_after),
        "not_valid_before": utc_iso(ticket.not_valid_before),
        "resumption_secret": ticket.resumption_secret.hex(),
        "server_name": ticket.server_name,
        "ticket": ticket.ticket.hex(),
        "max_early_data_size": ticket.max_early_data_size,
        "other_extensions": [
            [int(ext_type), ext_data.hex()]
            for ext_type, ext_data in (ticket.other_extensions or [])
        ],
    }


def ticket_from_dict(data: Dict[str, Any]) -> SessionTicket:
    return SessionTicket(
        age_add=int(data["age_add"]),
        cipher_suite=CipherSuite(int(data["cipher_suite"])),
        not_valid_after=parse_utc(data["not_valid_after"]),
        not_valid_before=parse_utc(data["not_valid_before"]),
        resumption_secret=bytes.fromhex(data["resumption_secret"]),
        server_name=str(data["server_name"]),
        ticket=bytes.fromhex(data["ticket"]),
        max_early_data_size=data.get("max_early_data_size"),
        other_extensions=[
            (int(ext_type), bytes.fromhex(ext_data))
            for ext_type, ext_data in data.get("other_extensions", [])
        ],
    )


@dataclass
class TicketRecord:
    ticket_id: str
    ticket: SessionTicket
    status: str = "issued"  # issued | used | expired | revoked
    issued_at: float = field(default_factory=time.time)
    used_at: Optional[float] = None
    expires_at: Optional[float] = None
    last_presented_at: Optional[float] = None
    presentation_count: int = 0
    rejections: List[Dict[str, Any]] = field(default_factory=list)

    def snapshot(self) -> Dict[str, Any]:
        valid = self.ticket.is_valid
        return {
            "ticket_id": self.ticket_id,
            "status": self.status,
            "issued_at": self.issued_at,
            "used_at": self.used_at,
            "expires_at": self.expires_at,
            "last_presented_at": self.last_presented_at,
            "presentation_count": self.presentation_count,
            "rejection_count": len(self.rejections),
            "rejections": self.rejections[-10:],
            "ticket_valid_now": valid,
            "not_valid_before": utc_iso(self.ticket.not_valid_before),
            "not_valid_after": utc_iso(self.ticket.not_valid_after),
            "server_name": self.ticket.server_name,
            "cipher_suite": int(self.ticket.cipher_suite),
        }

    def to_json(self) -> Dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "status": self.status,
            "issued_at": self.issued_at,
            "used_at": self.used_at,
            "expires_at": self.expires_at,
            "last_presented_at": self.last_presented_at,
            "presentation_count": self.presentation_count,
            "rejections": self.rejections,
            "ticket": ticket_to_dict(self.ticket),
        }

    @classmethod
    def from_json(cls, data: Dict[str, Any]) -> "TicketRecord":
        record = cls(
            ticket_id=str(data["ticket_id"]),
            ticket=ticket_from_dict(data["ticket"]),
            status=str(data.get("status", "issued")),
            issued_at=float(data.get("issued_at", time.time())),
            used_at=data.get("used_at"),
            expires_at=data.get("expires_at"),
            last_presented_at=data.get("last_presented_at"),
            presentation_count=int(data.get("presentation_count", 0)),
            rejections=list(data.get("rejections", [])),
        )
        return record


@dataclass
class HandshakeRecord:
    handshake_id: str
    ts: float
    kind: str  # resumption | full
    session_resumed: bool
    ticket_id: Optional[str]
    ticket_status: Optional[str]
    connection_id: Optional[str]
    peer: Optional[str]
    alpn: Optional[str]
    early_data_accepted: bool

    def snapshot(self) -> Dict[str, Any]:
        return {
            "handshake_id": self.handshake_id,
            "ts": self.ts,
            "kind": self.kind,
            "session_resumed": self.session_resumed,
            "ticket_id": self.ticket_id,
            "ticket_status": self.ticket_status,
            "connection_id": self.connection_id,
            "peer": self.peer,
            "alpn": self.alpn,
            "early_data_accepted": self.early_data_accepted,
        }


class TicketStore:
    """File-backed registry of issued tickets plus in-memory handshake log."""

    def __init__(self, path: Path, lifetime_seconds: int = TICKET_LIFETIME_SECONDS) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lifetime_seconds = int(lifetime_seconds)
        self._lock = threading.Lock()
        self.records: Dict[str, TicketRecord] = {}
        self.handshakes: List[HandshakeRecord] = []
        self.restart_count = 0
        self.started_at = time.time()
        self._load()

    # ------------------------------------------------------------------ load
    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            # A corrupt file must not prevent the receiver from starting.
            self.records = {}
            return
        for item in raw.get("records", []):
            try:
                record = TicketRecord.from_json(item)
            except (KeyError, ValueError, TypeError):
                continue
            self.records[record.ticket_id] = record
        self.restart_count = int(raw.get("restart_count", 0)) + 1

    def _persist_locked(self) -> None:
        payload = {
            "version": 1,
            "updated_at": time.time(),
            "restart_count": self.restart_count,
            "records": [record.to_json() for record in self.records.values()],
        }
        # Atomic replace + fsync so a crash/restart never leaves a half file.
        fd, tmp_name = tempfile.mkstemp(
            prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    # ------------------------------------------------------------- ticket API
    def issue(self, ticket: SessionTicket) -> TicketRecord:
        """Persist a freshly issued ticket (aioquic session_ticket_handler)."""
        ticket_id = ticket.ticket.hex()
        now = time.time()
        with self._lock:
            record = TicketRecord(
                ticket_id=ticket_id,
                ticket=ticket,
                issued_at=now,
                expires_at=now + self.lifetime_seconds,
            )
            self.records[ticket_id] = record
            self._persist_locked()
        return record

    def fetch(self, identity: bytes) -> Optional[SessionTicket]:
        """Resolve a client-presented ticket identity (aioquic fetcher).

        Returns the ticket only for the first presentation of a valid,
        unknown-to-the-registry-usage ticket. Every other case returns
        ``None`` so the TLS stack performs a full handshake instead.
        """
        ticket_id = identity.hex()
        now = time.time()
        with self._lock:
            record = self.records.get(ticket_id)
            if record is None:
                return None
            record.last_presented_at = now
            record.presentation_count += 1

            if record.status == "used":
                record.rejections.append(
                    {"ts": now, "reason": "already_used"}
                )
                self._persist_locked()
                return None
            if not record.ticket.is_valid:
                record.status = "expired"
                record.rejections.append(
                    {"ts": now, "reason": "expired"}
                )
                self._persist_locked()
                return None

            # First valid presentation: consume the ticket straight away and
            # fsync before the TLS stack resumes, so a later restart still
            # sees it as used.
            record.status = "used"
            record.used_at = now
            self._persist_locked()
            return record.ticket

    def expire_ticket(self, ticket_id: str) -> TicketRecord:
        """Administratively move a ticket's validity window into the past."""
        with self._lock:
            record = self.records.get(ticket_id)
            if record is None:
                raise KeyError(ticket_id)
            past = utc_now()
            record.ticket.not_valid_before = past
            record.ticket.not_valid_after = past
            record.status = "expired"
            self._persist_locked()
            return record

    def revoke_all(self) -> int:
        """Drop every ticket record: later presentations look unknown."""
        with self._lock:
            count = len(self.records)
            self.records.clear()
            self._persist_locked()
            return count

    def get(self, ticket_id: str) -> Optional[TicketRecord]:
        with self._lock:
            return self.records.get(ticket_id)

    def list_tickets(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [record.snapshot() for record in self.records.values()]

    # ---------------------------------------------------------- handshake log
    def record_handshake(
        self,
        *,
        kind: str,
        session_resumed: bool,
        ticket_id: Optional[str],
        connection_id: Optional[str],
        peer: Optional[str],
        alpn: Optional[str],
        early_data_accepted: bool,
    ) -> HandshakeRecord:
        ticket_status = None
        if ticket_id is not None:
            record = self.records.get(ticket_id)
            ticket_status = record.status if record is not None else "unknown"
        handshake = HandshakeRecord(
            handshake_id="hs_" + os.urandom(6).hex(),
            ts=time.time(),
            kind=kind,
            session_resumed=bool(session_resumed),
            ticket_id=ticket_id,
            ticket_status=ticket_status,
            connection_id=connection_id,
            peer=peer,
            alpn=alpn,
            early_data_accepted=bool(early_data_accepted),
        )
        self.handshakes.append(handshake)
        del self.handshakes[:-200]
        return handshake

    def list_handshakes(self, limit: int = 50) -> List[Dict[str, Any]]:
        return [item.snapshot() for item in self.handshakes[-limit:][::-1]]

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            tickets = [record.snapshot() for record in self.records.values()]
        counts = {"issued": 0, "used": 0, "expired": 0, "revoked": 0}
        for item in tickets:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        return {
            "restart_count": self.restart_count,
            "started_at": self.started_at,
            "ticket_lifetime_seconds": self.lifetime_seconds,
            "ticket_count": len(tickets),
            "counts": counts,
            "handshake_count": len(self.handshakes),
            "tickets": tickets,
        }
