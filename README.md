# SANCHAR (संचार) — *"Files in motion."*

**Version 1.0 | Lightweight Secure P2P File Transfer**

Sanchar is a lightweight, end-to-end encrypted, peer-to-peer file transfer web application built with **Flask + WebSocket signaling** on the backend and **framework-free HTML5, Vanilla CSS, and Vanilla ES Modules** on the frontend. Files stream directly between browsers over **WebRTC DataChannels** without ever being uploaded to or stored on a central server.

---

## Features

- **Zero-Server File Storage**: Files stream directly peer-to-peer over an ordered, reliable `RTCDataChannel`.
- **Two Pairing Methods**:
  - **4-Digit Rotating Access Code**: HMAC-SHA-256 time-based code rotating every 30 seconds (with adjacent window tolerance, rate limiting, and lockout).
  - **QR Invitation**: Zero-dependency client-side SVG QR code using URL fragments (`#v=1&sid=...&pk=...&inv=...`) so invitation secrets never appear in server logs.
- **Explicit Sender Approval**: Receivers must be explicitly approved by the sender before WebRTC SDP/ICE signaling is permitted.
- **End-to-End Encryption & Peer Authentication**:
  - Ephemeral **X25519** key agreement (with **P-256 ECDH** fallback).
  - **HKDF-SHA-256** key derivation bound to session ID, protocol version, and handshake transcript.
  - **AES-256-GCM** per-chunk encryption with unique directional 96-bit nonces and authenticated metadata (`transferId:chunkIndex`).
  - **Short Authentication String (SAS)**: 6-digit verification code displayed on both devices before transfer starts.
- **Large File Engine (1 GB+)**:
  - Incremental `file.slice()` reading (64 KiB default, configurable 16–256 KiB).
  - Backpressure via `RTCDataChannel.bufferedAmount` & `bufferedAmountLowThreshold`.
  - Streaming **Incremental SHA-256** (FIPS 180-4) integrity verification with $O(1)$ memory.
  - Direct-to-disk streaming via the **File System Access API** (`showSaveFilePicker`) with Blob fallback.
  - Resumable `TransferManifest` foundation (`transferId`, `fileSize`, `fileHash`, `chunkSize`, `chunkCount`, `completedRanges`).

---

## Project Structure

```text
sanchar/
├── app.py                     # Flask app factory, REST endpoints, security headers, WebSocket route
├── requirements.txt           # Python dependencies
├── README.md
├── server/
│   ├── __init__.py
│   ├── pairing.py             # 30s rotating 4-digit HMAC-SHA-256 codes & QR proof verification
│   ├── security.py            # RateLimiter, ReplayGuard, input validation, CSP/HSTS headers
│   ├── sessions.py            # Abstract SessionStore + thread-safe InMemorySessionStore
│   └── signaling.py           # WebSocket SignalingHub with auth, approval gating & replay checks
├── templates/
│   └── index.html             # Minimalist dark-first UI
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       ├── app.js             # Main UI & workflow controller
│       ├── connection.js      # WebRTC RTCPeerConnection + WebSocket signaling + STUN/TURN path detection
│       ├── pairing.js         # Session creation, code polling, QR URL fragment parsing, approval
│       ├── qr.js              # Zero-dependency pure-JS QR SVG generator
│       ├── security.js        # X25519/P-256 ECDH, HKDF-SHA-256, AES-256-GCM SessionCipher, SAS
│       ├── transfer.js        # 64 KiB chunking, backpressure, disk streaming, TransferManifest
│       └── utils.js           # Formatting helpers & streaming IncrementalSHA256
└── tests/
    ├── test_crypto.mjs        # Node.js WebCrypto & IncrementalSHA256 verification
    ├── test_e2e_browser.py    # Two-browser Chrome WebRTC E2E tests (Playwright)
    ├── test_pairing.py        # Pairing code rotation & QR lockout tests
    ├── test_security.py       # Rate limiting, replay guard, and signaling auth tests
    └── test_sessions.py       # Session lifecycle & cleanup tests
```

---

## Setup & Running Locally

1. **Create a virtual environment and install dependencies**:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux/macOS:
   # source .venv/bin/activate

   pip install -r requirements.txt
   ```

2. **Run the server**:
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

3. **Deploying to Render / Production (Single-Worker Threaded Gunicorn)**:
   Because `InMemorySessionStore` holds ephemeral sessions in memory, run with **1 worker** and multiple threads for WebSockets:
   ```bash
   gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 100
   ```

4. **Running with HTTPS / WSS (Required for non-localhost LAN/Internet)**:
   Browsers require a secure context (`https://` and `wss://`) for Web Crypto (`crypto.subtle`) and `BarcodeDetector` on non-localhost origins.
   ```bash
   export SANCHAR_SSL_CERT=/path/to/cert.pem
   export SANCHAR_SSL_KEY=/path/to/key.pem
   python app.py
   ```
   Or place Sanchar behind a TLS-terminating reverse proxy (Nginx/Caddy) that forwards WebSocket upgrades for `/ws/signaling` and sets `X-Forwarded-Proto: https`.

---

## Configuring STUN / TURN

Sanchar attempts **Direct P2P** via STUN first and falls back to **TURN Relay** when symmetric NATs or strict firewalls block direct UDP/TCP hole-punching.

Configure via environment variables before starting `app.py`:

| Variable | Description | Default |
|---|---|---|
| `SANCHAR_STUN_URLS` | Comma-separated STUN URLs | `stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302` |
| `SANCHAR_TURN_URLS` | Comma-separated `coturn` TURN/TURNS URLs (e.g. `turn:turn.example.com:3478,turns:turn.example.com:5349`) | *(unset)* |
| `SANCHAR_TURN_USERNAME` | TURN username | *(unset)* |
| `SANCHAR_TURN_CREDENTIAL` | TURN password/credential | *(unset)* |
| `SANCHAR_ALLOWED_ORIGINS` | Comma-separated CORS origins (if cross-origin needed) | *(same-origin)* |

Example `coturn` configuration:
```bash
export SANCHAR_TURN_URLS="turn:turn.example.com:3478?transport=udp,turns:turn.example.com:5349?transport=tcp"
export SANCHAR_TURN_USERNAME="sanchar"
export SANCHAR_TURN_CREDENTIAL="your-strong-turn-secret"
```

---

## Running Tests

```bash
# Backend + Two-Browser Chrome WebRTC E2E tests
pytest -v

# WebCrypto & IncrementalSHA256 verification (requires Node.js 20+)
node tests/test_crypto.mjs
```
