"""Backend security tests: rate limiting, replay protection, and unauthorized signaling rejection."""

import json

from app import create_app
from server.security import MAX_WS_MESSAGE_BYTES, RateLimiter, ReplayGuard, sha256_hex


def test_rate_limiter_enforces_limit():
    limiter = RateLimiter(max_requests=3, window_seconds=60.0)
    assert limiter.allow("1.2.3.4")[0] is True
    assert limiter.allow("1.2.3.4")[0] is True
    assert limiter.allow("1.2.3.4")[0] is True
    allowed, retry = limiter.allow("1.2.3.4")
    assert allowed is False
    assert retry > 0


def test_replay_guard_rejects_duplicates():
    guard = ReplayGuard(max_nonces=10)
    assert guard.check_and_record("sess:sender", "msg-12345678") is True
    assert guard.check_and_record("sess:sender", "msg-12345678") is False
    assert guard.check_and_record("sess:receiver", "msg-12345678") is True


def test_rest_rate_limiting_and_auth():
    app = create_app({"TESTING": True, "JOIN_RATE_LIMIT": 3})
    client = app.test_client()

    # Create session
    resp = client.post("/api/sessions", json={"sender_label": "Alice"})
    assert resp.status_code == 201
    data = resp.get_json()
    sid = data["session_id"]
    sender_token = data["sender_token"]

    # Unauthorized code fetch
    assert client.get(f"/api/sessions/{sid}/code").status_code == 401
    assert client.get(
        f"/api/sessions/{sid}/code",
        headers={"Authorization": f"Bearer {sender_token}"},
    ).status_code == 200

    # Wrong code attempts hit rate limit
    for _ in range(3):
        r = client.post("/api/sessions/join", json={"method": "code", "code": "9999"})
        assert r.status_code in (403, 429)
    r4 = client.post("/api/sessions/join", json={"method": "code", "code": "9999"})
    assert r4.status_code == 429


class _FakeWebSocket:
    def __init__(self, incoming):
        self._incoming = list(incoming)
        self.sent = []
        self.closed = False

    def receive(self):
        if not self._incoming:
            return None
        return self._incoming.pop(0)

    def send(self, data):
        self.sent.append(json.loads(data))

    def close(self):
        self.closed = True


def test_signaling_rejects_unauthorized_and_unapproved():
    app = create_app({"TESTING": True})
    store = app.extensions["sanchar_store"]
    hub = app.extensions["sanchar_hub"]

    s = store.create_session(invite_commitment=sha256_hex("inv123"))

    # 1. Wrong token rejected
    ws_bad = _FakeWebSocket([
        json.dumps({"type": "auth", "session_id": s.session_id, "role": "sender", "token": "wrong"})
    ])
    hub.handle_websocket(ws_bad)
    assert ws_bad.sent[0]["type"] == "error"

    # 2. Valid sender cannot send WebRTC offer before receiver is approved
    ws_sender = _FakeWebSocket([
        json.dumps({"type": "auth", "session_id": s.session_id, "role": "sender", "token": s.sender_token}),
        json.dumps({"type": "offer", "msg_id": "offer-0001", "sdp": {"type": "offer", "sdp": "v=0"}}),
    ])
    hub.handle_websocket(ws_sender)
    assert ws_sender.sent[0]["type"] == "auth_ok"
    assert ws_sender.sent[1]["type"] == "error"
    assert "approves" in ws_sender.sent[1]["error"].lower()

    # 3. Oversized message rejected
    ws_big = _FakeWebSocket(["x" * (MAX_WS_MESSAGE_BYTES + 10)])
    hub.handle_websocket(ws_big)
    assert ws_big.sent[0]["type"] == "error"
    assert "size limit" in ws_big.sent[0]["error"].lower()


def test_signaling_buffers_messages_for_reconnecting_peer():
    app = create_app({"TESTING": True})
    store = app.extensions["sanchar_store"]
    hub = app.extensions["sanchar_hub"]

    s = store.create_session()
    s.status = "approved"
    s.receiver_token = "recv_tok_123456"

    # Sender sends offer while receiver WebSocket is temporarily offline
    ws_sender = _FakeWebSocket([
        json.dumps({"type": "auth", "session_id": s.session_id, "role": "sender", "token": s.sender_token}),
        json.dumps({"type": "offer", "msg_id": "offer-buf-01", "sdp": {"type": "offer", "sdp": "v=0"}}),
    ])
    hub.handle_websocket(ws_sender)

    # Receiver connects afterwards and receives the buffered offer
    ws_recv = _FakeWebSocket([
        json.dumps({"type": "auth", "session_id": s.session_id, "role": "receiver", "token": s.receiver_token}),
    ])
    hub.handle_websocket(ws_recv)
    assert ws_recv.sent[0]["type"] == "auth_ok"
    assert ws_recv.sent[1]["type"] == "offer"
    assert ws_recv.sent[1]["msg_id"] == "offer-buf-01"
