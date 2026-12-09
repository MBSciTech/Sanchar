"""Backend tests for 30s rotating 4-digit pairing codes and QR invitation proofs."""

import os
import time

from server.pairing import (
    ROTATION_INTERVAL_SECONDS,
    derive_four_digit_code,
    get_current_code_info,
    verify_four_digit_code,
    verify_invite_proof,
)
from server.security import sha256_hex
from server.sessions import InMemorySessionStore, MAX_FAILED_ATTEMPTS


def test_rotating_four_digit_code_windows():
    secret = os.urandom(32)
    t0 = 1_700_000_010.0  # Fixed timestamp inside a 30s window

    info = get_current_code_info(secret, now=t0)
    code = info["code"]
    assert len(code) == 4 and code.isdigit()
    assert verify_four_digit_code(secret, code, now=t0) is True
    # Adjacent window (+30s) should still validate
    assert verify_four_digit_code(secret, code, now=t0 + ROTATION_INTERVAL_SECONDS) is True
    # Far window (+90s) must fail
    assert verify_four_digit_code(secret, code, now=t0 + 3 * ROTATION_INTERVAL_SECONDS) is False


def test_incorrect_code_rejection():
    secret = os.urandom(32)
    t0 = 1_700_000_010.0
    actual = derive_four_digit_code(secret, int(t0 // ROTATION_INTERVAL_SECONDS))
    wrong = f"{(int(actual) + 1234) % 10000:04d}"

    assert verify_four_digit_code(secret, wrong, now=t0) is False
    assert verify_four_digit_code(secret, "abcd", now=t0) is False
    assert verify_four_digit_code(secret, "123", now=t0) is False


def test_qr_invite_proof_and_lockout():
    inv_secret = "super-secret-client-invite-token"
    commitment = sha256_hex(inv_secret)

    assert verify_invite_proof(commitment, sha256_hex(inv_secret)) is True
    assert verify_invite_proof(commitment, sha256_hex("wrong-secret")) is False

    store = InMemorySessionStore()
    s = store.create_session(invite_commitment=commitment)

    for _ in range(MAX_FAILED_ATTEMPTS):
        res, err = store.join_by_qr(s.session_id, sha256_hex("bad-proof"))
        assert res is None
        assert err is not None

    # Even with the right proof, session is now locked
    res, err = store.join_by_qr(s.session_id, sha256_hex(inv_secret))
    assert res is None
    assert "locked" in err.lower()
