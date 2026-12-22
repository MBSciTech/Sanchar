"""WebSocket signaling hub for Sanchar WebRTC peer discovery and handshake."""

from __future__ import annotations

import json
import threading
from typing import Any

from .security import (
    ALLOWED_SIGNALING_TYPES,
    MAX_WS_MESSAGE_BYTES,
    ReplayGuard,
    constant_time_equals,
    is_valid_session_id,
)
from .sessions import InMemorySessionStore


MAX_PENDING_SIGNALING = 64
BUFFERABLE_TYPES = frozenset({"offer", "answer", "ice", "sas_confirm", "approval_result", "join_request"})


class SignalingHub:
    """Routes authenticated WebRTC signaling messages between paired peers."""

    def __init__(self, store: InMemorySessionStore) -> None:
        self.store = store
        self.replay_guard = ReplayGuard()
        self._connections: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, dict[str, list[dict[str, Any]]]] = {}
        self._lock = threading.RLock()

    def register(self, session_id: str, role: str, ws: Any) -> list[dict[str, Any]]:
        with self._lock:
            peers = self._connections.setdefault(session_id, {})
            peers[role] = ws
            queued = self._pending.get(session_id, {}).pop(role, [])
            if session_id in self._pending and not self._pending[session_id]:
                del self._pending[session_id]
            return queued

    def unregister(self, session_id: str, role: str, ws: Any) -> None:
        other_ws = None
        with self._lock:
            peers = self._connections.get(session_id)
            if not peers:
                return
            if peers.get(role) is ws:
                del peers[role]
            other_role = "receiver" if role == "sender" else "sender"
            other_ws = peers.get(other_role)
            if not peers:
                del self._connections[session_id]
                self.replay_guard.clear_scope(f"{session_id}:sender")
                self.replay_guard.clear_scope(f"{session_id}:receiver")

        if other_ws is not None:
            self._safe_send(other_ws, {"type": "peer_disconnected", "role": role})

    def send_to_peer(self, session_id: str, target_role: str, payload: dict[str, Any]) -> bool:
        with self._lock:
            ws = self._connections.get(session_id, {}).get(target_role)
            if ws is None:
                if payload.get("type") in BUFFERABLE_TYPES:
                    q = self._pending.setdefault(session_id, {}).setdefault(target_role, [])
                    if len(q) < MAX_PENDING_SIGNALING:
                        q.append(payload)
                return False
        return self._safe_send(ws, payload)

    def close_session_sockets(self, session_id: str) -> None:
        with self._lock:
            peers = self._connections.pop(session_id, {})
            self._pending.pop(session_id, None)
        for ws in peers.values():
            try:
                ws.close()
            except Exception:
                pass

    @staticmethod
    def _safe_send(ws: Any, payload: dict[str, Any]) -> bool:
        try:
            ws.send(json.dumps(payload, separators=(",", ":")))
            return True
        except Exception:
            return False

    def handle_websocket(self, ws: Any) -> None:
        """Main WebSocket receive loop for a single connected peer."""
        session_id: str | None = None
        role: str | None = None

        try:
            while True:
                raw = ws.receive()
                if raw is None:
                    break

                if isinstance(raw, bytes):
                    if len(raw) > MAX_WS_MESSAGE_BYTES:
                        self._safe_send(ws, {"type": "error", "error": "Message exceeds size limit."})
                        break
                    try:
                        raw = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        self._safe_send(ws, {"type": "error", "error": "Invalid UTF-8 payload."})
                        break
                elif isinstance(raw, str):
                    if len(raw.encode("utf-8")) > MAX_WS_MESSAGE_BYTES:
                        self._safe_send(ws, {"type": "error", "error": "Message exceeds size limit."})
                        break
                else:
                    continue

                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    self._safe_send(ws, {"type": "error", "error": "Malformed JSON."})
                    continue

                if not isinstance(msg, dict):
                    self._safe_send(ws, {"type": "error", "error": "Message must be a JSON object."})
                    continue

                msg_type = msg.get("type")
                if msg_type not in ALLOWED_SIGNALING_TYPES:
                    self._safe_send(ws, {"type": "error", "error": "Unsupported message type."})
                    continue

                if msg_type == "ping":
                    self._safe_send(ws, {"type": "pong", "ts": msg.get("ts")})
                    continue
                if msg_type == "pong":
                    continue

                # First message must authenticate the socket
                if session_id is None or role is None:
                    if msg_type != "auth":
                        self._safe_send(ws, {"type": "error", "error": "Authentication required."})
                        break

                    req_sid = msg.get("session_id")
                    req_role = msg.get("role")
                    req_token = msg.get("token")

                    if not is_valid_session_id(req_sid) or req_role not in ("sender", "receiver") or not isinstance(req_token, str):
                        self._safe_send(ws, {"type": "error", "error": "Invalid authentication parameters."})
                        break

                    session = self.store.get_session(req_sid)
                    if session is None:
                        self._safe_send(ws, {"type": "error", "error": "Session not found or expired."})
                        break

                    expected_token = session.sender_token if req_role == "sender" else session.receiver_token
                    if not expected_token or not constant_time_equals(req_token, expected_token):
                        self._safe_send(ws, {"type": "error", "error": "Unauthorized signaling token."})
                        break

                    session_id = req_sid
                    role = req_role
                    queued = self.register(session_id, role, ws)
                    self._safe_send(ws, {
                        "type": "auth_ok",
                        "session_id": session_id,
                        "role": role,
                        "status": session.status,
                    })

                    for item in queued:
                        self._safe_send(ws, item)

                    # Notify peer if the other side is already waiting
                    other_role = "receiver" if role == "sender" else "sender"
                    self.send_to_peer(session_id, other_role, {"type": "peer_ready", "role": role})
                    continue

                # Authenticated peer: verify session is still active and approved for WebRTC signaling
                session = self.store.get_session(session_id)
                if session is None:
                    self._safe_send(ws, {"type": "error", "error": "Session expired."})
                    break

                if session.status != "approved":
                    self._safe_send(ws, {"type": "error", "error": "Signaling blocked until sender approves peer."})
                    continue

                # Replay protection for signaling messages
                msg_id = msg.get("msg_id")
                if not self.replay_guard.check_and_record(f"{session_id}:{role}", msg_id):
                    self._safe_send(ws, {"type": "error", "error": "Invalid or replayed msg_id."})
                    continue

                session.touch()
                target_role = "receiver" if role == "sender" else "sender"
                forwarded: dict[str, Any] = {
                    "type": msg_type,
                    "from": role,
                    "msg_id": msg_id,
                }
                if msg_type in ("offer", "answer") and isinstance(msg.get("sdp"), dict):
                    forwarded["sdp"] = msg["sdp"]
                elif msg_type == "ice" and isinstance(msg.get("candidate"), dict):
                    forwarded["candidate"] = msg["candidate"]
                elif msg_type == "sas_confirm":
                    forwarded["verified"] = bool(msg.get("verified"))
                else:
                    self._safe_send(ws, {"type": "error", "error": "Invalid signaling payload."})
                    continue

                self.send_to_peer(session_id, target_role, forwarded)
        finally:
            if session_id is not None and role is not None:
                self.unregister(session_id, role, ws)
