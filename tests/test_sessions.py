"""Backend tests for session creation, expiration, cleanup, and approval."""

import time

from server.pairing import get_current_code_info
from server.sessions import InMemorySessionStore


def test_session_creation_and_lookup():
    store = InMemorySessionStore(ttl_seconds=60)
    session = store.create_session(sender_label="Laptop", file_summary=[{"name": "a.bin", "size": 1024}])

    assert session.session_id
    assert session.sender_token
    assert session.status == "waiting"
    fetched = store.get_session(session.session_id)
    assert fetched is session
    assert store.active_count() == 1


def test_session_expiration_and_cleanup():
    store = InMemorySessionStore(ttl_seconds=1)
    s1 = store.create_session()
    s1.expires_at = time.time() - 5  # Force expired

    assert store.get_session(s1.session_id) is None
    assert store.active_count() == 0


def test_session_delete():
    store = InMemorySessionStore()
    s1 = store.create_session()
    assert store.delete_session(s1.session_id) is True
    assert store.delete_session(s1.session_id) is False
    assert store.get_session(s1.session_id) is None


def test_sender_approval_flow():
    store = InMemorySessionStore()
    s = store.create_session()
    code = get_current_code_info(s.session_secret)["code"]

    joined, err = store.join_by_code(code, receiver_label="Phone")
    assert err is None
    assert joined is not None
    assert joined.status == "pending_approval"
    assert joined.receiver_token is not None

    approved = store.approve_receiver(s.session_id, approve=True)
    assert approved is not None
    assert approved.status == "approved"
