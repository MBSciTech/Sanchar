"""Pairing logic: 30-second rotating 4-digit TOTP-style codes and QR invite verification."""

from __future__ import annotations

import hmac
import hashlib
import time
from typing import Iterable

from .security import constant_time_equals, is_valid_four_digit_code, is_valid_hex_digest

ROTATION_INTERVAL_SECONDS = 30
ALLOWED_WINDOW_OFFSETS: tuple[int, ...] = (-1, 0, 1)


def time_counter(now: float | None = None, interval: int = ROTATION_INTERVAL_SECONDS) -> int:
    """Return the integer time counter for the given unix timestamp."""
    ts = time.time() if now is None else now
    return int(ts // interval)


def seconds_remaining_in_window(now: float | None = None, interval: int = ROTATION_INTERVAL_SECONDS) -> int:
    """Return whole seconds remaining until the current 30s pairing code rotates."""
    ts = time.time() if now is None else now
    rem = interval - (ts % interval)
    return max(1, int(rem) if rem == int(rem) else int(rem) + 1)


def derive_four_digit_code(session_secret: bytes, counter: int) -> str:
    """Derive a zero-padded 4-digit code using HMAC-SHA-256 and RFC-4226 dynamic truncation."""
    if not isinstance(session_secret, (bytes, bytearray)) or len(session_secret) < 16:
        raise ValueError("session_secret must be at least 16 bytes")
    msg = counter.to_bytes(8, "big", signed=False)
    digest = hmac.new(session_secret, msg, hashlib.sha256).digest()
    offset = digest[-1] & 0x0F
    truncated = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{truncated % 10000:04d}"


def get_current_code_info(session_secret: bytes, now: float | None = None) -> dict[str, int | str]:
    """Return the active 4-digit code, current window counter, and seconds remaining."""
    ts = time.time() if now is None else now
    counter = time_counter(ts)
    return {
        "code": derive_four_digit_code(session_secret, counter),
        "window": counter,
        "expires_in": seconds_remaining_in_window(ts),
        "interval": ROTATION_INTERVAL_SECONDS,
    }


def verify_four_digit_code(
    session_secret: bytes,
    candidate: str,
    now: float | None = None,
    offsets: Iterable[int] = ALLOWED_WINDOW_OFFSETS,
) -> bool:
    """Verify a 4-digit candidate against the current and adjacent time windows."""
    if not is_valid_four_digit_code(candidate):
        return False
    counter = time_counter(now)
    matched = False
    for offset in offsets:
        expected = derive_four_digit_code(session_secret, counter + offset)
        if constant_time_equals(candidate, expected):
            matched = True
    return matched


def verify_invite_proof(expected_commitment: str | None, proof_hex: str | None) -> bool:
    """Verify a QR invitation proof against the stored SHA-256 commitment."""
    if not is_valid_hex_digest(expected_commitment) or not is_valid_hex_digest(proof_hex):
        return False
    return constant_time_equals(expected_commitment, proof_hex)
