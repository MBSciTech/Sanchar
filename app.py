"""Sanchar (संचार) — Lightweight Secure P2P File Transfer Server."""

from __future__ import annotations

import logging
import os
from typing import Any

from flask import Flask, jsonify, render_template, request
from flask_sock import Sock

from server.pairing import get_current_code_info
from server.security import (
    RateLimiter,
    apply_security_headers,
    constant_time_equals,
    is_valid_four_digit_code,
    is_valid_hex_digest,
    is_valid_session_id,
    sanitize_label,
)
from server.sessions import InMemorySessionStore
from server.signaling import SignalingHub

logging.basicConfig(
    level=os.environ.get("SANCHAR_LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("sanchar")


def _parse_ice_servers() -> dict[str, Any]:
    """Build WebRTC iceServers configuration from environment variables."""
    stun_raw = os.environ.get(
        "SANCHAR_STUN_URLS",
        "stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302,stun:stun.cloudflare.com:3478",
    )
    stun_urls = [u.strip() for u in stun_raw.split(",") if u.strip()]
    ice_servers: list[dict[str, Any]] = []
    if stun_urls:
        ice_servers.append({"urls": stun_urls})

    turn_raw = os.environ.get("SANCHAR_TURN_URLS", "").strip()
    turn_user = os.environ.get("SANCHAR_TURN_USERNAME", "").strip()
    turn_cred = os.environ.get("SANCHAR_TURN_CREDENTIAL", "").strip()
    turn_configured = False

    if turn_raw:
        turn_urls = [u.strip() for u in turn_raw.split(",") if u.strip()]
        if turn_urls:
            entry: dict[str, Any] = {"urls": turn_urls}
            if turn_user:
                entry["username"] = turn_user
            if turn_cred:
                entry["credential"] = turn_cred
            ice_servers.append(entry)
            turn_configured = True

    return {"iceServers": ice_servers, "turnConfigured": turn_configured}


def _extract_bearer_token() -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    header_token = request.headers.get("X-Session-Token", "").strip()
    return header_token or None


def _sanitize_file_summary(raw_files: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_files, list):
        return []
    cleaned: list[dict[str, Any]] = []
    for item in raw_files[:50]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "unnamed"))[:255]
        try:
            size = max(0, int(item.get("size", 0)))
        except (TypeError, ValueError):
            size = 0
        ftype = str(item.get("type", "application/octet-stream"))[:128]
        cleaned.append({"name": name, "size": size, "type": ftype})
    return cleaned


def _validate_public_key(pk: Any) -> str | None:
    if pk is None:
        return None
    if isinstance(pk, str) and 16 <= len(pk) <= 512:
        return pk
    return None


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 KiB max REST JSON body
    if test_config:
        app.config.update(test_config)

    store = InMemorySessionStore()
    hub = SignalingHub(store)
    sock = Sock(app)

    create_limiter = RateLimiter(
        max_requests=int(app.config.get("CREATE_RATE_LIMIT", 30)),
        window_seconds=60.0,
    )
    join_limiter = RateLimiter(
        max_requests=int(app.config.get("JOIN_RATE_LIMIT", 10)),
        window_seconds=60.0,
    )

    allowed_origins_raw = os.environ.get("SANCHAR_ALLOWED_ORIGINS", "").strip()
    allowed_origins = {o.strip() for o in allowed_origins_raw.split(",") if o.strip()}

    app.extensions["sanchar_store"] = store
    app.extensions["sanchar_hub"] = hub

    @app.after_request
    def _security_after_request(response):
        is_https = request.is_secure or request.headers.get("X-Forwarded-Proto") == "https"
        apply_security_headers(response, is_https=is_https)

        origin = request.headers.get("Origin")
        if origin and allowed_origins and origin in allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Session-Token"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
            response.headers["Vary"] = "Origin"
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/health")
    def health():
        return jsonify({
            "status": "ok",
            "version": "1.0",
            "active_sessions": store.active_count(),
        })

    @app.get("/api/ice-config")
    def ice_config():
        return jsonify(_parse_ice_servers())

    @app.post("/api/sessions")
    def create_session():
        client_ip = request.remote_addr or "unknown"
        allowed, retry_after = create_limiter.allow(client_ip)
        if not allowed:
            return jsonify({"error": "Rate limit exceeded.", "retry_after": round(retry_after, 1)}), 429

        data = request.get_json(silent=True) or {}
        invite_commitment = data.get("invite_commitment")
        if invite_commitment is not None and not is_valid_hex_digest(invite_commitment):
            return jsonify({"error": "Invalid invite_commitment format."}), 400

        sender_label = sanitize_label(data.get("sender_label"), "Sender")
        sender_pk = _validate_public_key(data.get("sender_public_key"))
        files = _sanitize_file_summary(data.get("files"))

        session = store.create_session(
            sender_label=sender_label,
            invite_commitment=invite_commitment,
            sender_public_key=sender_pk,
            file_summary=files,
        )
        code_info = get_current_code_info(session.session_secret)
        logger.info("Created session %s", session.session_id)

        return jsonify({
            "session_id": session.session_id,
            "sender_token": session.sender_token,
            "code": code_info["code"],
            "expires_in": code_info["expires_in"],
            "interval": code_info["interval"],
            "expires_at": session.expires_at,
        }), 201

    @app.get("/api/sessions/<session_id>/code")
    def get_session_code(session_id: str):
        if not is_valid_session_id(session_id):
            return jsonify({"error": "Invalid session ID."}), 400
        token = _extract_bearer_token()
        session = store.get_session(session_id)
        if session is None:
            return jsonify({"error": "Session not found or expired."}), 404
        if not token or not constant_time_equals(token, session.sender_token):
            return jsonify({"error": "Unauthorized."}), 401

        code_info = get_current_code_info(session.session_secret)
        return jsonify({
            "code": code_info["code"],
            "expires_in": code_info["expires_in"],
            "interval": code_info["interval"],
            "status": session.status,
            "expires_at": session.expires_at,
        })

    @app.post("/api/sessions/<session_id>/regenerate")
    def regenerate_session(session_id: str):
        if not is_valid_session_id(session_id):
            return jsonify({"error": "Invalid session ID."}), 400
        token = _extract_bearer_token()
        session = store.get_session(session_id)
        if session is None:
            return jsonify({"error": "Session not found or expired."}), 404
        if not token or not constant_time_equals(token, session.sender_token):
            return jsonify({"error": "Unauthorized."}), 401

        data = request.get_json(silent=True) or {}
        invite_commitment = data.get("invite_commitment")
        if invite_commitment is not None and not is_valid_hex_digest(invite_commitment):
            return jsonify({"error": "Invalid invite_commitment format."}), 400

        sender_pk = _validate_public_key(data.get("sender_public_key"))
        if sender_pk is not None:
            session.sender_public_key = sender_pk
        if "files" in data:
            session.file_summary = _sanitize_file_summary(data.get("files"))

        updated = store.reset_for_new_pairing(session_id, invite_commitment=invite_commitment)
        if updated is None:
            return jsonify({"error": "Session expired."}), 404

        code_info = get_current_code_info(updated.session_secret)
        return jsonify({
            "code": code_info["code"],
            "expires_in": code_info["expires_in"],
            "interval": code_info["interval"],
            "status": updated.status,
            "expires_at": updated.expires_at,
        })

    @app.post("/api/sessions/join")
    def join_session():
        client_ip = request.remote_addr or "unknown"
        allowed, retry_after = join_limiter.allow(client_ip)
        if not allowed:
            return jsonify({"error": "Too many pairing attempts. Please wait.", "retry_after": round(retry_after, 1)}), 429

        data = request.get_json(silent=True) or {}
        method = data.get("method", "code")
        receiver_label = sanitize_label(data.get("receiver_label"), "Receiver")
        receiver_pk = _validate_public_key(data.get("receiver_public_key"))

        if method == "code":
            code = data.get("code")
            if not is_valid_four_digit_code(code):
                return jsonify({"error": "Pairing code must be 4 digits."}), 400
            session, err = store.join_by_code(
                code=code,
                receiver_label=receiver_label,
                receiver_public_key=receiver_pk,
            )
        elif method == "qr":
            sid = data.get("session_id")
            proof = data.get("invite_proof")
            if not is_valid_session_id(sid) or not is_valid_hex_digest(proof):
                return jsonify({"error": "Invalid QR invitation parameters."}), 400
            session, err = store.join_by_qr(
                session_id=sid,
                invite_proof=proof,
                receiver_label=receiver_label,
                receiver_public_key=receiver_pk,
            )
        else:
            return jsonify({"error": "Unsupported pairing method."}), 400

        if session is None:
            return jsonify({"error": err or "Pairing failed."}), 403

        hub.send_to_peer(session.session_id, "sender", {
            "type": "join_request",
            "receiver_label": session.receiver_label,
            "receiver_public_key": session.receiver_public_key,
            "join_method": session.join_method,
        })

        return jsonify({
            "session_id": session.session_id,
            "receiver_token": session.receiver_token,
            "sender_label": session.sender_label,
            "sender_public_key": session.sender_public_key,
            "files": session.file_summary,
            "status": session.status,
        })

    @app.post("/api/sessions/<session_id>/approve")
    def approve_session(session_id: str):
        if not is_valid_session_id(session_id):
            return jsonify({"error": "Invalid session ID."}), 400
        token = _extract_bearer_token()
        session = store.get_session(session_id)
        if session is None:
            return jsonify({"error": "Session not found or expired."}), 404
        if not token or not constant_time_equals(token, session.sender_token):
            return jsonify({"error": "Unauthorized."}), 401

        data = request.get_json(silent=True) or {}
        approve = bool(data.get("approve", False))
        sender_pk = _validate_public_key(data.get("sender_public_key"))
        if sender_pk is not None:
            session.sender_public_key = sender_pk

        updated = store.approve_receiver(session_id, approve=approve)
        if updated is None:
            return jsonify({"error": "No pending receiver request."}), 409

        hub.send_to_peer(session_id, "receiver", {
            "type": "approval_result",
            "approved": approve,
            "sender_public_key": updated.sender_public_key,
            "sender_label": updated.sender_label,
        })

        return jsonify({
            "session_id": updated.session_id,
            "status": updated.status,
        })

    @app.get("/api/sessions/<session_id>/status")
    def session_status(session_id: str):
        if not is_valid_session_id(session_id):
            return jsonify({"error": "Invalid session ID."}), 400
        token = _extract_bearer_token()
        session = store.get_session(session_id)
        if session is None:
            return jsonify({"error": "Session not found or expired."}), 404

        is_sender = bool(token and constant_time_equals(token, session.sender_token))
        is_receiver = bool(token and session.receiver_token and constant_time_equals(token, session.receiver_token))
        if not (is_sender or is_receiver):
            return jsonify({"error": "Unauthorized."}), 401

        return jsonify({
            "session_id": session.session_id,
            "status": session.status,
            "sender_label": session.sender_label,
            "receiver_label": session.receiver_label,
            "sender_public_key": session.sender_public_key,
            "receiver_public_key": session.receiver_public_key,
            "join_method": session.join_method,
            "files": session.file_summary,
            "expires_at": session.expires_at,
        })

    @app.delete("/api/sessions/<session_id>")
    def delete_session(session_id: str):
        if not is_valid_session_id(session_id):
            return jsonify({"error": "Invalid session ID."}), 400
        token = _extract_bearer_token()
        session = store.get_session(session_id)
        if session is None:
            return jsonify({"error": "Session not found or expired."}), 404
        if not token or not constant_time_equals(token, session.sender_token):
            return jsonify({"error": "Unauthorized."}), 401

        hub.close_session_sockets(session_id)
        store.delete_session(session_id)
        return jsonify({"deleted": True})

    @sock.route("/ws/signaling")
    def ws_signaling(ws):
        hub.handle_websocket(ws)

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("SANCHAR_HOST", "0.0.0.0")
    port = int(os.environ.get("SANCHAR_PORT", "5000"))
    ssl_cert = os.environ.get("SANCHAR_SSL_CERT")
    ssl_key = os.environ.get("SANCHAR_SSL_KEY")
    ssl_context = (ssl_cert, ssl_key) if ssl_cert and ssl_key else None
    app.run(host=host, port=port, debug=False, ssl_context=ssl_context)
