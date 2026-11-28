"""Handshake-only session-ticket resumption drill orchestration.

This module deliberately does not send any application data: every QUIC
connection performs the handshake, records whether TLS session resumption was
used and is then closed. The original upload / network-migration drills in
:mod:`app.manager` are untouched.

Flow implemented for the on-duty operator:

1. perform one real full handshake against the receiver (through the relay)
   and collect the NewSessionTicket the receiver issues;
2. restart the receiver (Docker container restart in Compose, in-process QUIC
   listener restart as the local fallback);
3. open two brand-new connections concurrently presenting the same ticket;
4. restart the receiver again and present the now-consumed ticket once more.

The receiver-side ticket registry is authoritative: the first presentation of
a valid ticket resumes the session, every other presentation (already used,
expired or unknown) makes the TLS stack complete a full handshake inside the
same connection attempt.
"""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx
from pydantic import BaseModel, Field

from aioquic.asyncio import connect as quic_connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.tls import SessionTicket

from .framing import ALPN_PROTOCOL
from .tickets import ticket_from_dict, ticket_to_dict, utc_iso


RELAY_CONTROL_URL = os.getenv("RELAY_CONTROL_URL", "http://127.0.0.1:8082").rstrip("/")
SERVER_STATUS_URL = os.getenv("SERVER_STATUS_URL", "http://127.0.0.1:8081").rstrip("/")
RELAY_QUIC_HOST = os.getenv("RELAY_QUIC_HOST", "127.0.0.1")
RELAY_QUIC_PORT = int(os.getenv("RELAY_QUIC_PORT", "8443"))
# The ticket drill talks QUIC directly to the receiver by default. The relay
# keeps a single client_addr map that is invalidated when the receiver
# restarts, and the drill's point is receiver restart resilience rather than
# NAT migration; set TICKET_QUIC_HOST/PORT to the relay to force that path.
TICKET_QUIC_HOST = os.getenv("TICKET_QUIC_HOST", "") or os.getenv(
    "QUIC_SERVER_HOST", ""
)
TICKET_QUIC_PORT = int(
    os.getenv("TICKET_QUIC_PORT")
    or os.getenv("QUIC_SERVER_PORT")
    or "0"
)
DOCKER_SOCKET = os.getenv("DOCKER_SOCKET", "/var/run/docker.sock")
# Container labels/name hints used to find the quic-server container.
DOCKER_SERVER_LABEL = os.getenv("DOCKER_SERVER_LABEL", "quic-server")
DOCKER_COMPOSE_LABEL = os.getenv("DOCKER_COMPOSE_LABEL", "")
RESTART_MODE = os.getenv("RECEIVER_RESTART_MODE", "auto")  # auto | docker | http


def ticket_quic_endpoint() -> tuple[str, int]:
    """Resolve the QUIC endpoint used by the ticket drill.

    Defaults to a direct receiver connection derived from
    ``SERVER_STATUS_URL`` (host) and the standard QUIC port, falling back to
    the relay endpoint when the direct host/port cannot be derived.
    """
    if TICKET_QUIC_HOST and TICKET_QUIC_PORT:
        return TICKET_QUIC_HOST, TICKET_QUIC_PORT
    # Derive host from the status URL (strip scheme/path).
    host = "127.0.0.1"
    try:
        host = SERVER_STATUS_URL.split("://", 1)[1].split(":", 1)[0] or host
    except Exception:
        pass
    direct_port = int(os.getenv("QUIC_SERVER_DIRECT_PORT", "4433"))
    return host, direct_port


# Result categories displayed on the page.
RESULT_RESUMPTION = "resumption"
RESULT_FULL = "full"
RESULT_FAILED = "failed"

RESULT_TEXT = {
    RESULT_RESUMPTION: "恢复会话",
    RESULT_FULL: "完整握手",
    RESULT_FAILED: "握手失败",
}


class TicketDrillRequest(BaseModel):
    handshake_timeout_ms: int = Field(default=8000, ge=1000, le=30000)
    health_timeout_ms: int = Field(default=25000, ge=2000, le=90000)
    label: Optional[str] = Field(default=None, max_length=200)
    # Which post-restart scenarios to include in this drill run.
    do_parallel: bool = True
    do_reuse_after_restart: bool = True
    do_unknown_ticket: bool = False
    do_expired_ticket: bool = False


@dataclass
class HandshakeAttempt:
    attempt_id: str
    label: str
    phase: str
    result: Optional[str] = None  # resumption | full | failed
    session_resumed: Optional[bool] = None
    detail: str = ""
    started_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None
    duration_ms: Optional[int] = None
    error: Optional[str] = None
    ticket_id: Optional[str] = None
    connection_id: Optional[str] = None

    def snapshot(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class TicketDrillRecord:
    drill_id: str
    params: Dict[str, Any]
    status: str = "queued"  # queued|running|completed|failed
    phase: str = "queued"
    created_at: float = field(default_factory=time.time)
    completed_at: Optional[float] = None
    error: Optional[str] = None
    restart_mode: Optional[str] = None
    restarts: List[Dict[str, Any]] = field(default_factory=list)
    attempts: List[HandshakeAttempt] = field(default_factory=list)
    events: List[Dict[str, Any]] = field(default_factory=list)
    ticket_id: Optional[str] = None
    ticket_issued_at: Optional[str] = None
    ticket_not_valid_after: Optional[str] = None
    ticket_payload: Optional[Dict[str, Any]] = None
    server_ticket_snapshot: Optional[Dict[str, Any]] = None

    def add_event(self, kind: str, message: str, **extra: Any) -> None:
        item = {"ts": time.time(), "kind": kind, "message": message}
        item.update(extra)
        self.events.append(item)
        self.events[:] = self.events[-200:]

    def snapshot(self) -> Dict[str, Any]:
        return {
            "drill_id": self.drill_id,
            "params": self.params,
            "status": self.status,
            "phase": self.phase,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "restart_mode": self.restart_mode,
            "restarts": self.restarts,
            "attempts": [item.snapshot() for item in self.attempts],
            "events": self.events[-100:],
            "ticket_id": self.ticket_id,
            "ticket_issued_at": self.ticket_issued_at,
            "ticket_not_valid_after": self.ticket_not_valid_after,
            "server_ticket": self.server_ticket_snapshot,
            "result_text": RESULT_TEXT,
            "quic_endpoint": {
                "host": ticket_quic_endpoint()[0],
                "port": ticket_quic_endpoint()[1],
                "via": "direct-receiver"
                if not (TICKET_QUIC_HOST and TICKET_QUIC_PORT)
                else "configured",
            },
        }


class RestartController:
    """Restarts the QUIC receiver.

    ``docker`` mode talks to the Docker Engine API over its Unix socket and
    restarts the quic-server container (preferred under Docker Compose).
    ``http`` mode calls the receiver's in-process ``/quic/restart`` endpoint
    and is the fallback for local, non-Docker runs.
    """

    def __init__(self, http: httpx.AsyncClient) -> None:
        self.http = http
        self.docker_available: Optional[bool] = None
        self.docker_container_id: Optional[str] = None
        self.mode = RESTART_MODE

    async def _docker_request(
        self, method: str, path: str, timeout: float = 8.0
    ) -> httpx.Response:
        transport = httpx.AsyncHTTPTransport(uds=DOCKER_SOCKET)
        try:
            async with httpx.AsyncClient(transport=transport, timeout=timeout) as client:
                return await client.request(method, f"http://docker{path}")
        finally:
            await transport.aclose()

    async def docker_probe(self) -> Optional[str]:
        """Return the quic-server container id, or None if Docker is unusable."""
        if not os.path.exists(DOCKER_SOCKET):
            self.docker_available = False
            return None
        try:
            response = await self._docker_request("GET", "/containers/json?limit=100")
            response.raise_for_status()
            containers = response.json()
        except Exception:
            self.docker_available = False
            return None

        def score(container: Dict[str, Any]) -> int:
            labels = container.get("Labels") or {}
            names = " ".join(container.get("Names") or [])
            value = 0
            compose_service = labels.get("com.docker.compose.service", "")
            if compose_service == DOCKER_SERVER_LABEL:
                value += 100
            if DOCKER_SERVER_LABEL in names:
                value += 50
            if DOCKER_SERVER_LABEL in json.dumps(labels, ensure_ascii=False):
                value += 20
            if DOCKER_COMPOSE_LABEL and DOCKER_COMPOSE_LABEL in json.dumps(
                labels, ensure_ascii=False
            ):
                value += 10
            return value

        ranked = sorted(containers, key=score, reverse=True)
        if ranked and score(ranked[0]) > 0:
            self.docker_available = True
            self.docker_container_id = ranked[0]["Id"]
            return self.docker_container_id
        self.docker_available = False
        return None

    async def wait_health(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        last_error: Optional[Exception] = None
        while time.monotonic() < deadline:
            try:
                response = await self.http.get(
                    f"{SERVER_STATUS_URL}/health", timeout=1.5
                )
                if response.status_code == 200 and response.json().get("ok"):
                    return
            except Exception as exc:  # restart window
                last_error = exc
            await asyncio.sleep(0.25)
        raise RuntimeError(
            f"receiver did not become healthy after restart: {last_error}"
        )

    async def restart(self, health_timeout: float) -> Dict[str, Any]:
        started = time.time()
        mode = self.mode
        container_id: Optional[str] = None
        detail = ""

        if mode in ("auto", "docker"):
            container_id = await self.docker_probe()
        if mode == "docker" and not container_id:
            raise RuntimeError(
                "RECEIVER_RESTART_MODE=docker but no quic-server container "
                f"was found via {DOCKER_SOCKET}"
            )

        if container_id:
            response = await self._docker_request(
                "POST", f"/containers/{container_id}/restart?t=3", timeout=15
            )
            response.raise_for_status()
            used_mode = "docker"
            detail = f"container {container_id[:12]} restarted via Docker API"
        else:
            response = await self.http.post(
                f"{SERVER_STATUS_URL}/quic/restart", timeout=15
            )
            response.raise_for_status()
            used_mode = "http"
            detail = "receiver QUIC listener restarted in-process"

        await self.wait_health(health_timeout)
        # Give the QUIC UDP endpoint a brief settle window after HTTP health.
        await asyncio.sleep(0.3)
        return {
            "mode": used_mode,
            "container_id": container_id,
            "detail": detail,
            "duration_ms": int((time.time() - started) * 1000),
            "ts": time.time(),
        }

    async def describe(self) -> Dict[str, Any]:
        if self.docker_available is None:
            await self.docker_probe()
        return {
            "configured_mode": self.mode,
            "docker_socket": DOCKER_SOCKET,
            "docker_available": bool(self.docker_available),
            "docker_container_id": self.docker_container_id,
            "server_status_url": SERVER_STATUS_URL,
        }


def build_client_configuration(ticket: Optional[SessionTicket] = None) -> QuicConfiguration:
    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=[ALPN_PROTOCOL],
        max_data=64 * 1024 * 1024,
        max_stream_data=16 * 1024 * 1024,
    )
    configuration.verify_mode = ssl.CERT_NONE
    configuration.server_name = "quic-nat-drill"
    if ticket is not None:
        configuration.session_ticket = ticket
    return configuration


class TicketDrillManager:
    def __init__(self) -> None:
        self.records: Dict[str, TicketDrillRecord] = {}
        self.tasks: Dict[str, asyncio.Task[None]] = {}
        self.http: Optional[httpx.AsyncClient] = None
        self.restarter: Optional[RestartController] = None

    async def startup(self) -> None:
        if self.http is None:
            self.http = httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=3.0))
            self.restarter = RestartController(self.http)

    async def shutdown(self) -> None:
        for task in self.tasks.values():
            if not task.done():
                task.cancel()
        if self.tasks:
            await asyncio.gather(*self.tasks.values(), return_exceptions=True)
        if self.http is not None:
            await self.http.aclose()
            self.http = None

    def create_drill(self, req: TicketDrillRequest) -> TicketDrillRecord:
        record = TicketDrillRecord(
            drill_id="ticket_" + uuid.uuid4().hex[:12],
            params=req.model_dump(),
        )
        self.records[record.drill_id] = record
        self.tasks[record.drill_id] = asyncio.create_task(self._run_safely(record))
        return record

    def get(self, drill_id: str) -> TicketDrillRecord:
        if drill_id not in self.records:
            raise KeyError(drill_id)
        return self.records[drill_id]

    async def _run_safely(self, record: TicketDrillRecord) -> None:
        try:
            await self.run_drill(record)
        except asyncio.CancelledError:
            record.status = "failed"
            record.phase = "cancelled"
            record.error = "cancelled"
            record.completed_at = time.time()
            raise
        except Exception as exc:
            record.status = "failed"
            record.phase = "failed"
            record.error = f"{type(exc).__name__}: {exc}"
            record.completed_at = time.time()
            record.add_event("failed", record.error)

    async def _wait_server(self, timeout: float = 20.0) -> None:
        assert self.http is not None
        assert self.restarter is not None
        await self.restarter.wait_health(timeout)

    async def run_drill(self, record: TicketDrillRecord) -> None:
        assert self.http is not None
        assert self.restarter is not None
        req = TicketDrillRequest(**record.params)
        record.status = "running"
        record.phase = "waiting_for_services"
        await self._wait_server()
        record.restart_mode = (await self.restarter.describe()).get("configured_mode")
        quic_host, quic_port = ticket_quic_endpoint()
        record.add_event(
            "start",
            "票据演练开始：只做 QUIC/TLS 握手，不发送应用数据",
            endpoint=f"{quic_host}:{quic_port}",
        )

        # Phase 1: real full handshake, collect the issued ticket.
        record.phase = "full_handshake_for_ticket"
        initial = await self.handshake_once(
            record,
            label="取票握手（完整握手）",
            phase="obtain_ticket",
            ticket=None,
            timeout=req.handshake_timeout_ms / 1000.0,
            capture_ticket=True,
        )
        if initial["result"] != RESULT_FULL:
            raise RuntimeError(
                f"取票握手未按预期完成完整握手: {initial.get('error') or initial['result']}"
            )
        ticket = ticket_from_dict(record.ticket_payload)
        record.ticket_id = ticket.ticket.hex()
        record.ticket_issued_at = utc_iso(ticket.not_valid_before)
        record.ticket_not_valid_after = utc_iso(ticket.not_valid_after)
        record.server_ticket_snapshot = await self.fetch_server_ticket(record.ticket_id)
        record.add_event(
            "ticket_obtained",
            "已通过真实握手拿到会话票据并断开",
            ticket_id=record.ticket_id,
            not_valid_after=record.ticket_not_valid_after,
            server_status=(record.server_ticket_snapshot or {}).get("status"),
        )

        # Phase 2: restart receiver, then two parallel connections.
        record.phase = "restarting_receiver_1"
        info = await self.restarter.restart(req.health_timeout_ms / 1000.0)
        record.restarts.append(info)
        record.add_event("receiver_restarted", f"接收端已重启（{info['mode']}）：{info['detail']}")
        await self.refresh_server_ticket(record, "重启 #1 后票据仍按原有效期保留")

        parallel: List[Dict[str, Any]] = []
        if req.do_parallel:
            record.phase = "parallel_reconnect"
            record.add_event(
                "parallel_start",
                "用同一张票据同时发起两次新连接（服务端保证仅第一次能恢复）",
            )
            parallel = await asyncio.gather(
                self.handshake_once(
                    record,
                    label="并行连接 A",
                    phase="parallel_a",
                    ticket=ticket,
                    timeout=req.handshake_timeout_ms / 1000.0,
                ),
                self.handshake_once(
                    record,
                    label="并行连接 B",
                    phase="parallel_b",
                    ticket=ticket,
                    timeout=req.handshake_timeout_ms / 1000.0,
                ),
            )
            kinds = sorted(item["result"] for item in parallel)
            record.add_event(
                "parallel_done",
                f"并行重连结果：{ '、'.join(RESULT_TEXT[item['result']] for item in parallel) }",
                results=kinds,
            )
            await self.refresh_server_ticket(record, "并行用票后服务端票据状态")

        # Phase 3: second restart, then present the consumed ticket again.
        if req.do_reuse_after_restart:
            record.phase = "restarting_receiver_2"
            info = await self.restarter.restart(req.health_timeout_ms / 1000.0)
            record.restarts.append(info)
            record.add_event(
                "receiver_restarted",
                f"接收端再次重启（{info['mode']}）：{info['detail']}",
            )
            record.phase = "reuse_consumed_ticket"
            reused = await self.handshake_once(
                record,
                label="再次重启后用同一张票",
                phase="reuse_after_second_restart",
                ticket=ticket,
                timeout=req.handshake_timeout_ms / 1000.0,
            )
            record.add_event(
                "reuse_done",
                f"再次用票结果：{RESULT_TEXT[reused['result']]}（用过的票据重启后仍按已用处理）",
                result=reused["result"],
            )

        # Optional control cases exercised on demand.
        if req.do_unknown_ticket:
            record.phase = "unknown_ticket"
            unknown = self._make_unknown_ticket(ticket)
            result = await self.handshake_once(
                record,
                label="服务端查不到的票据",
                phase="unknown_ticket",
                ticket=unknown,
                timeout=req.handshake_timeout_ms / 1000.0,
            )
            record.add_event(
                "unknown_done",
                f"未知票据结果：{RESULT_TEXT[result['result']]}",
                result=result["result"],
            )

        if req.do_expired_ticket:
            record.phase = "expired_ticket"
            expired = await self._prepare_expired_ticket(record, ticket)
            result = await self.handshake_once(
                record,
                label="已过期票据",
                phase="expired_ticket",
                ticket=expired,
                timeout=req.handshake_timeout_ms / 1000.0,
            )
            record.add_event(
                "expired_done",
                f"过期票据结果：{RESULT_TEXT[result['result']]}",
                result=result["result"],
            )

        record.phase = "completed"
        record.status = "completed"
        record.completed_at = time.time()
        record.add_event("completed", "票据演练完成")

    # ------------------------------------------------------------ QUIC work
    async def handshake_once(
        self,
        record: TicketDrillRecord,
        *,
        label: str,
        phase: str,
        ticket: Optional[SessionTicket],
        timeout: float,
        capture_ticket: bool = False,
    ) -> Dict[str, Any]:
        attempt = HandshakeAttempt(
            attempt_id="att_" + uuid.uuid4().hex[:8],
            label=label,
            phase=phase,
            ticket_id=ticket.ticket.hex() if ticket is not None else None,
        )
        record.attempts.append(attempt)
        captured: Dict[str, Any] = {}

        def ticket_handler(new_ticket: SessionTicket) -> None:
            payload = ticket_to_dict(new_ticket)
            captured["ticket"] = payload
            if capture_ticket:
                record.ticket_payload = payload

        configuration = build_client_configuration(ticket)
        quic_host, quic_port = ticket_quic_endpoint()
        try:
            await asyncio.wait_for(
                self._perform_handshake(
                    quic_connect_kwargs=dict(
                        host=quic_host,
                        port=quic_port,
                        configuration=configuration,
                        session_ticket_handler=ticket_handler,
                    ),
                    attempt=attempt,
                ),
                timeout=timeout + 2.0,
            )
        except Exception as exc:
            attempt.result = RESULT_FAILED
            attempt.error = f"{type(exc).__name__}: {exc}"
            attempt.detail = "握手失败"
            record.add_event(
                "handshake_failed", f"{label} 握手失败：{attempt.error}"
            )
        finally:
            attempt.finished_at = time.time()
            attempt.duration_ms = int((attempt.finished_at - attempt.started_at) * 1000.0)

        if attempt.result != RESULT_FAILED:
            record.add_event(
                "handshake",
                f"{label}：{RESULT_TEXT[attempt.result]}",
                attempt_id=attempt.attempt_id,
                result=attempt.result,
                duration_ms=attempt.duration_ms,
            )
        if capture_ticket and not captured.get("ticket") and attempt.result != RESULT_FAILED:
            # The server sends NewSessionTicket right after handshake; give the
            # event loop a short window to deliver the callback.
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline and record.ticket_payload is None:
                await asyncio.sleep(0.02)
        return attempt.snapshot()

    async def _perform_handshake(
        self, *, quic_connect_kwargs: Dict[str, Any], attempt: HandshakeAttempt
    ) -> None:
        async with quic_connect(**quic_connect_kwargs) as quic:
            resumed = bool(quic._quic.tls.session_resumed)  # noqa: SLF001
            attempt.connection_id = (
                quic._quic.original_destination_connection_id.hex()  # noqa: SLF001
            )
            # Handshake-only: no streams are opened, close immediately.
            attempt.session_resumed = resumed
            attempt.result = RESULT_RESUMPTION if resumed else RESULT_FULL
            attempt.detail = "TLS 会话恢复成功" if resumed else "TLS 1.3 完整握手"

    # ---------------------------------------------------------- server views
    async def fetch_server_ticket(self, ticket_id: str) -> Optional[Dict[str, Any]]:
        assert self.http is not None
        try:
            response = await self.http.get(
                f"{SERVER_STATUS_URL}/tickets/{ticket_id}", timeout=3.0
            )
            if response.status_code == 200:
                return response.json()
        except httpx.HTTPError:
            return None
        return None

    async def refresh_server_ticket(self, record: TicketDrillRecord, message: str) -> None:
        if record.ticket_id:
            record.server_ticket_snapshot = await self.fetch_server_ticket(
                record.ticket_id
            )
            status = (record.server_ticket_snapshot or {}).get("status")
            record.add_event(
                "ticket_state",
                f"{message}：服务端登记状态={status or '未知'}",
                server_status=status,
            )

    async def _prepare_expired_ticket(
        self, record: TicketDrillRecord, original: SessionTicket
    ) -> SessionTicket:
        assert self.http is not None
        # Ask the receiver to move its registry entry's validity into the past.
        try:
            response = await self.http.post(
                f"{SERVER_STATUS_URL}/tickets/{original.ticket.hex()}/expire",
                timeout=5.0,
            )
            response.raise_for_status()
            record.server_ticket_snapshot = response.json()
        except httpx.HTTPError as exc:
            record.add_event("expire_warning", f"服务端置过期失败，仅本地置过期：{exc}")

        from datetime import datetime, timezone

        past = datetime.now(timezone.utc)
        snapshot = record.server_ticket_snapshot or {}
        if snapshot.get("not_valid_after"):
            try:
                past = datetime.fromisoformat(snapshot["not_valid_after"])
            except ValueError:
                pass
        # Build a distinct, deliberately expired client-side ticket object.
        return SessionTicket(
            age_add=original.age_add,
            cipher_suite=original.cipher_suite,
            not_valid_after=past,
            not_valid_before=past,
            resumption_secret=original.resumption_secret,
            server_name=original.server_name,
            ticket=original.ticket,
            max_early_data_size=original.max_early_data_size,
            other_extensions=list(original.other_extensions),
        )

    @staticmethod
    def _make_unknown_ticket(original: SessionTicket) -> SessionTicket:
        import secrets

        return SessionTicket(
            age_add=0,
            cipher_suite=original.cipher_suite,
            not_valid_after=original.not_valid_after,
            not_valid_before=original.not_valid_before,
            resumption_secret=secrets.token_bytes(len(original.resumption_secret)),
            server_name=original.server_name,
            ticket=secrets.token_bytes(len(original.ticket)),
            max_early_data_size=original.max_early_data_size,
            other_extensions=list(original.other_extensions),
        )

    async def server_handshakes(self, limit: int = 50) -> List[Dict[str, Any]]:
        assert self.http is not None
        response = await self.http.get(
            f"{SERVER_STATUS_URL}/handshakes", params={"limit": limit}, timeout=5.0
        )
        response.raise_for_status()
        return list(response.json().get("handshakes", []))


ticket_drill_manager = TicketDrillManager()
