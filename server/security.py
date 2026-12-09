"""Security utilities: rate limiting, input validation, replay protection, and HTTP headers."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any

# Validation patterns
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{12,64}$")
CODE_RE = re.compile(r"^\d{4}$")
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
LABEL_RE = re.compile(r"^[\w\s.\-()]{1,48}$", re.UNICODE)

MAX_WS_MESSAGE_BYTES = 64 * 1024  # 64 KiB max signaling payload
ALLOWED_SIGNALING_TYPES = frozenset({
    "auth",
    "offer",
    "answer",
    "ice",
    "sas_confirm",
    "ping",
    "pong",
})


def generate_token(nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe token."""
    return secrets.token_urlsafe(nbytes)


def generate_session_id() -> str:
    """Generate a cryptographically random 128-bit URL-safe session identifier."""
    return secrets.token_urlsafe(16)


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def sha256_hex(value: str) -> str:
    """Return lowercase hex SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def is_valid_session_id(session_id: Any) -> bool:
    return isinstance(session_id, str) and bool(SESSION_ID_RE.match(session_id))


def is_valid_four_digit_code(code: Any) -> bool:
    return isinstance(code, str) and bool(CODE_RE.match(code))


def is_valid_hex_digest(digest: Any) -> bool:
    return isinstance(digest, str) and bool(HEX_64_RE.match(digest))


def sanitize_label(label: Any, default: str = "Peer Device") -> str:
    """Sanitize a user-supplied device label for safe display."""
    if not isinstance(label, str):
        return default
    cleaned = " ".join(label.strip().split())
    if not cleaned or not LABEL_RE.match(cleaned):
        return default
    return cleaned[:48]


class RateLimiter:
    """Thread-safe sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, float]:
        """Check and record a request for `key`.

        Returns (allowed, retry_after_seconds).
        """
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = max(0.1, dq[0] + self.window_seconds - now)
                return False, retry_after
            dq.append(now)
            return True, 0.0

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


class ReplayGuard:
    """Tracks seen nonces / sequence numbers per session peer to prevent replay attacks."""

    def __init__(self, max_nonces: int = 512) -> None:
        self.max_nonces = max_nonces
        self._seen: dict[str, deque[str]] = defaultdict(deque)
        self._seen_sets: dict[str, set[str]] = defaultdict(set)
        self._lock = threading.Lock()

    def check_and_record(self, scope: str, msg_id: str) -> bool:
        """Return True if msg_id is fresh for scope, False if replayed or invalid."""
        if not isinstance(msg_id, str) or not (8 <= len(msg_id) <= 128):
            return False
        with self._lock:
            s = self._seen_sets[scope]
            if msg_id in s:
                return False
            dq = self._seen[scope]
            if len(dq) >= self.max_nonces:
                oldest = dq.popleft()
                s.discard(oldest)
            dq.append(msg_id)
            s.add(msg_id)
            return True

    def clear_scope(self, scope: str) -> None:
        with self._lock:
            self._seen.pop(scope, None)
            self._seen_sets.pop(scope, None)


def apply_security_headers(response, *, is_https: bool = False):
    """Attach strict CSP and security headers to Flask responses."""
    csp = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' ws: wss:; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    response.headers["Content-Security-Policy"] = csp
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    if is_https:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response
