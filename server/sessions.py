"""Temporary session management with an abstract SessionStore interface for future Redis support."""

from __future__ import annotations

import os
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from .pairing import get_current_code_info, verify_four_digit_code, verify_invite_proof
from .security import generate_session_id, generate_token, sanitize_label

DEFAULT_SESSION_TTL_SECONDS = 15 * 60  # 15 minutes
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60


@dataclass
class TransferSession:
    """Represents a single ephemeral peer-to-peer transfer session."""

    session_id: str
    session_secret: bytes
    sender_token: str
    sender_label: str = "Sender"
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + DEFAULT_SESSION_TTL_SECONDS)
    status: str = "waiting"  # waiting | pending_approval | approved | rejected | closed
    invite_commitment: str | None = None
    sender_public_key: str | None = None  # Base64url SPKI/raw public key for QR / session info
    receiver_token: str | None = None
    receiver_label: str | None = None
    receiver_public_key: str | None = None
    join_method: str | None = None  # "code" | "qr"
    failed_attempts: int = 0
    locked_until: float = 0.0
    file_summary: list[dict[str, Any]] = field(default_factory=list)

    def is_expired(self, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        return ts >= self.expires_at

    def is_locked(self, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        return ts < self.locked_until

    def touch(self, ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS) -> None:
        self.expires_at = max(self.expires_at, time.time() + ttl_seconds)


class SessionStore(ABC):
    """Abstract session store interface (implementable with Redis or another shared store)."""

    @abstractmethod
    def create_session(
        self,
        sender_label: str = "Sender",
        ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
        invite_commitment: str | None = None,
        sender_public_key: str | None = None,
        file_summary: list[dict[str, Any]] | None = None,
    ) -> TransferSession:
        ...

    @abstractmethod
    def get_session(self, session_id: str) -> TransferSession | None:
        ...

    @abstractmethod
    def save_session(self, session: TransferSession) -> None:
        ...

    @abstractmethod
    def delete_session(self, session_id: str) -> bool:
        ...

    @abstractmethod
    def find_by_code(self, code: str, now: float | None = None) -> TransferSession | None:
        ...

    @abstractmethod
    def purge_expired(self, now: float | None = None) -> int:
        ...


class InMemorySessionStore(SessionStore):
    """Thread-safe in-memory session store for single-instance deployment."""

    def __init__(self, ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS) -> None:
        self.ttl_seconds = ttl_seconds
        self._sessions: dict[str, TransferSession] = {}
        self._lock = threading.RLock()

    def create_session(
        self,
        sender_label: str = "Sender",
        ttl_seconds: int | None = None,
        invite_commitment: str | None = None,
        sender_public_key: str | None = None,
        file_summary: list[dict[str, Any]] | None = None,
    ) -> TransferSession:
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        now = time.time()
        with self._lock:
            self.purge_expired(now)
            # Ensure initial 4-digit code does not collide with another waiting session
            active_codes = {
                get_current_code_info(s.session_secret, now)["code"]
                for s in self._sessions.values()
                if s.status == "waiting" and not s.is_expired(now)
            }
            secret = os.urandom(32)
            for _ in range(16):
                code = get_current_code_info(secret, now)["code"]
                if code not in active_codes:
                    break
                secret = os.urandom(32)

            session = TransferSession(
                session_id=generate_session_id(),
                session_secret=secret,
                sender_token=generate_token(32),
                sender_label=sanitize_label(sender_label, "Sender"),
                created_at=now,
                expires_at=now + ttl,
                invite_commitment=invite_commitment,
                sender_public_key=sender_public_key,
                file_summary=list(file_summary or [])[:50],
            )
            self._sessions[session.session_id] = session
            return session

    def get_session(self, session_id: str) -> TransferSession | None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None
            if session.is_expired():
                del self._sessions[session_id]
                return None
            return session

    def save_session(self, session: TransferSession) -> None:
        with self._lock:
            self._sessions[session.session_id] = session

    def delete_session(self, session_id: str) -> bool:
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def find_by_code(self, code: str, now: float | None = None) -> TransferSession | None:
        ts = time.time() if now is None else now
        with self._lock:
            self.purge_expired(ts)
            for session in self._sessions.values():
                if session.status != "waiting" or session.is_locked(ts):
                    continue
                if verify_four_digit_code(session.session_secret, code, now=ts):
                    return session
            return None

    def join_by_code(
        self,
        code: str,
        receiver_label: str = "Receiver",
        receiver_public_key: str | None = None,
        now: float | None = None,
    ) -> tuple[TransferSession | None, str | None]:
        """Attempt to join a waiting session using a 4-digit code."""
        ts = time.time() if now is None else now
        with self._lock:
            session = self.find_by_code(code, now=ts)
            if session is None:
                return None, "Invalid or expired pairing code."
            session.status = "pending_approval"
            session.receiver_token = generate_token(32)
            session.receiver_label = sanitize_label(receiver_label, "Receiver")
            session.receiver_public_key = receiver_public_key
            session.join_method = "code"
            session.touch(self.ttl_seconds)
            return session, None

    def join_by_qr(
        self,
        session_id: str,
        invite_proof: str,
        receiver_label: str = "Receiver",
        receiver_public_key: str | None = None,
        now: float | None = None,
    ) -> tuple[TransferSession | None, str | None]:
        """Attempt to join a waiting session using a QR invitation proof."""
        ts = time.time() if now is None else now
        with self._lock:
            session = self.get_session(session_id)
            if session is None:
                return None, "Session not found or expired."
            if session.is_locked(ts):
                return None, "Session temporarily locked due to failed attempts."
            if session.status != "waiting":
                return None, "Session is no longer accepting new peers."
            if not verify_invite_proof(session.invite_commitment, invite_proof):
                session.failed_attempts += 1
                if session.failed_attempts >= MAX_FAILED_ATTEMPTS:
                    session.locked_until = ts + LOCKOUT_SECONDS
                return None, "Invalid QR invitation."
            session.status = "pending_approval"
            session.receiver_token = generate_token(32)
            session.receiver_label = sanitize_label(receiver_label, "Receiver")
            session.receiver_public_key = receiver_public_key
            session.join_method = "qr"
            session.touch(self.ttl_seconds)
            return session, None

    def approve_receiver(self, session_id: str, approve: bool) -> TransferSession | None:
        """Sender approves or rejects a pending receiver."""
        with self._lock:
            session = self.get_session(session_id)
            if session is None or session.status != "pending_approval":
                return None
            if approve:
                session.status = "approved"
                session.touch(self.ttl_seconds)
            else:
                session.status = "rejected"
                session.receiver_token = None
            return session

    def reset_for_new_pairing(self, session_id: str, invite_commitment: str | None = None) -> TransferSession | None:
        """Regenerate pairing secret and invitation commitment for an existing session."""
        with self._lock:
            session = self.get_session(session_id)
            if session is None:
                return None
            session.session_secret = os.urandom(32)
            if invite_commitment is not None:
                session.invite_commitment = invite_commitment
            session.status = "waiting"
            session.receiver_token = None
            session.receiver_label = None
            session.receiver_public_key = None
            session.join_method = None
            session.failed_attempts = 0
            session.locked_until = 0.0
            session.touch(self.ttl_seconds)
            return session

    def purge_expired(self, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        with self._lock:
            expired_ids = [sid for sid, s in self._sessions.items() if s.is_expired(ts)]
            for sid in expired_ids:
                del self._sessions[sid]
            return len(expired_ids)

    def active_count(self) -> int:
        with self._lock:
            self.purge_expired()
            return len(self._sessions)
