"""Two-browser end-to-end WebRTC P2P file transfer tests using Playwright + Chrome."""

from __future__ import annotations

import hashlib
import os
import tempfile
import threading
import time
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from app import create_app

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


@pytest.fixture(scope="module")
def live_server():
    app = create_app({"TESTING": True, "JOIN_RATE_LIMIT": 100})
    server = make_server("127.0.0.1", 0, app, threaded=True)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest.mark.skipif(not os.path.exists(CHROME_PATH), reason="Chrome executable not found")
def test_two_browser_code_pairing_and_transfer(live_server):
    from playwright.sync_api import sync_playwright

    with tempfile.TemporaryDirectory() as tmpdir:
        src_file = Path(tmpdir) / "sanchar_test_5mb.bin"
        payload = os.urandom(5 * 1024 * 1024 + 123)  # ~5 MiB
        src_file.write_bytes(payload)
        expected_sha_prefix = hashlib.sha256(payload).hexdigest()[:16]

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME_PATH, headless=True)
            sender_ctx = browser.new_context()
            receiver_ctx = browser.new_context(accept_downloads=True)

            sender = sender_ctx.new_page()
            receiver = receiver_ctx.new_page()

            sender_errors = []
            receiver_errors = []
            sender.on("pageerror", lambda e: sender_errors.append(str(e)))
            receiver.on("pageerror", lambda e: receiver_errors.append(str(e)))

            sender.goto(live_server, wait_until="networkidle")
            receiver.goto(live_server, wait_until="networkidle")

            # 1. Sender selects 5 MiB file & creates session
            sender.set_input_files("#file-input", str(src_file))
            sender.click("#btn-create-session")
            sender.wait_for_selector("#pairing-active:not(.hidden)", timeout=10000)

            code = sender.text_content("#pairing-code").strip()
            assert len(code) == 4 and code.isdigit()
            # Verify QR SVG was rendered
            assert sender.locator("#qr-container svg").count() == 1

            # 2. Receiver enters 4-digit code & requests connection
            receiver.click("#tab-receive")
            receiver.fill("#input-code", code)
            receiver.click("#btn-join-code")

            # 3. Sender sees approval banner and approves
            sender.wait_for_selector("#approval-banner:not(.hidden)", timeout=10000)
            sender.click("#btn-approve")

            # 4. Both peers derive E2EE keys and show matching SAS
            sender.wait_for_selector("#sender-sas-box:not(.hidden)", timeout=10000)
            receiver.wait_for_selector("#receiver-sas-box:not(.hidden)", timeout=10000)

            sender_sas = sender.text_content("#sender-sas-code").strip()
            receiver_sas = receiver.text_content("#receiver-sas-code").strip()
            assert sender_sas == receiver_sas
            assert "-" in sender_sas

            # 5. Both confirm SAS and file transfers over real WebRTC DataChannel
            receiver.click("#btn-receiver-confirm-sas")
            sender.click("#btn-sender-confirm-sas")

            # Wait for receiver to complete and verify SHA-256
            receiver.wait_for_selector("#completed-files-list .file-item", timeout=30000)
            completed_text = receiver.text_content("#completed-files-list")
            assert "sanchar_test_5mb.bin" in completed_text
            assert expected_sha_prefix in completed_text
            assert "Verified" in completed_text

            # Verify connection path badge updated (Direct P2P on localhost)
            path_text = sender.text_content("#connection-path-badge").strip()
            assert path_text in ("Direct P2P", "TURN Relay")

            assert sender_errors == [], f"Sender page errors: {sender_errors}"
            assert receiver_errors == [], f"Receiver page errors: {receiver_errors}"

            browser.close()


@pytest.mark.skipif(not os.path.exists(CHROME_PATH), reason="Chrome executable not found")
def test_two_browser_qr_fragment_pairing(live_server):
    from playwright.sync_api import sync_playwright

    with tempfile.TemporaryDirectory() as tmpdir:
        src_file = Path(tmpdir) / "hello_qr.txt"
        content = b"Sanchar QR E2EE P2P transfer payload!"
        src_file.write_bytes(content)
        expected_sha_prefix = hashlib.sha256(content).hexdigest()[:16]

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME_PATH, headless=True)
            sender_ctx = browser.new_context()
            receiver_ctx = browser.new_context(accept_downloads=True)

            sender = sender_ctx.new_page()
            receiver = receiver_ctx.new_page()

            sender.goto(live_server, wait_until="networkidle")
            sender.set_input_files("#file-input", str(src_file))
            sender.click("#btn-create-session")
            sender.wait_for_selector("#pairing-active:not(.hidden)", timeout=10000)

            # Read invitation URL from sender JS state via clipboard or evaluate
            invite_url = sender.evaluate("""() => {
                // Click copy link isn't needed if we read the QR link or use input
                return document.querySelector('#qr-container svg') ? window.location.origin : '';
            }""")
            assert invite_url == live_server

            # Use the Copy Invite Link button by intercepting clipboard writeText
            sender.evaluate("""() => {
                window.__copiedUrl = '';
                Object.defineProperty(navigator, 'clipboard', {
                    value: { writeText: async (t) => { window.__copiedUrl = t; } },
                    configurable: true
                });
            }""")
            sender.click("#btn-copy-link")
            sender.wait_for_function("() => window.__copiedUrl.length > 0", timeout=5000)
            qr_url = sender.evaluate("() => window.__copiedUrl")
            assert "#v=1" in qr_url and "inv=" in qr_url

            # Receiver opens the QR invitation URL directly
            receiver.goto(qr_url, wait_until="networkidle")

            # Sender approves
            sender.wait_for_selector("#approval-banner:not(.hidden)", timeout=10000)
            sender.click("#btn-approve")

            # SAS verification
            sender.wait_for_selector("#sender-sas-box:not(.hidden)", timeout=10000)
            receiver.wait_for_selector("#receiver-sas-box:not(.hidden)", timeout=10000)
            assert sender.text_content("#sender-sas-code").strip() == receiver.text_content("#receiver-sas-code").strip()

            receiver.click("#btn-receiver-confirm-sas")
            sender.click("#btn-sender-confirm-sas")

            receiver.wait_for_selector("#completed-files-list .file-item", timeout=20000)
            completed_text = receiver.text_content("#completed-files-list")
            assert "hello_qr.txt" in completed_text
            assert expected_sha_prefix in completed_text

            browser.close()


@pytest.mark.skipif(not os.path.exists(CHROME_PATH), reason="Chrome executable not found")
def test_two_browser_chat_and_concurrent_file_transfer(live_server):
    from playwright.sync_api import sync_playwright

    with tempfile.TemporaryDirectory() as tmpdir:
        # 15 MiB file to ensure chat runs concurrently while file chunks are streaming
        src_file = Path(tmpdir) / "concurrent_15mb.bin"
        payload = os.urandom(15 * 1024 * 1024 + 77)
        src_file.write_bytes(payload)
        expected_sha_prefix = hashlib.sha256(payload).hexdigest()[:16]

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME_PATH, headless=True)
            sender_ctx = browser.new_context()
            receiver_ctx = browser.new_context(accept_downloads=True)

            sender = sender_ctx.new_page()
            receiver = receiver_ctx.new_page()

            sender_errors = []
            receiver_errors = []
            sender.on("pageerror", lambda e: sender_errors.append(str(e)))
            receiver.on("pageerror", lambda e: receiver_errors.append(str(e)))

            # Stub clipboard on both pages to test Copy Message & Copy Code
            for page in (sender, receiver):
                page.add_init_script("""
                    window.__copiedText = '';
                    Object.defineProperty(navigator, 'clipboard', {
                        value: { writeText: async (t) => { window.__copiedText = t; } },
                        configurable: true
                    });
                """)

            sender.goto(live_server, wait_until="networkidle")
            receiver.goto(live_server, wait_until="networkidle")

            # Pair via 4-digit code
            sender.set_input_files("#file-input", str(src_file))
            sender.click("#btn-create-session")
            sender.wait_for_selector("#pairing-active:not(.hidden)", timeout=10000)
            code = sender.text_content("#pairing-code").strip()

            receiver.click("#tab-receive")
            receiver.fill("#input-code", code)
            receiver.click("#btn-join-code")

            sender.wait_for_selector("#approval-banner:not(.hidden)", timeout=10000)
            sender.click("#btn-approve")

            sender.wait_for_selector("#sender-sas-box:not(.hidden)", timeout=10000)
            receiver.wait_for_selector("#receiver-sas-box:not(.hidden)", timeout=10000)

            # Wait for chat panel to become ready on both browsers
            sender.wait_for_selector("#chat-panel:not(.hidden)", timeout=10000)
            receiver.wait_for_selector("#chat-panel:not(.hidden)", timeout=10000)

            # 1. Text message + URL + XSS payload from Sender -> Receiver
            msg1 = "Hello from Sender!\nVisit https://example.org/docs <script>window.__xss=1</script>"
            sender.fill("#chat-input", msg1)
            sender.press("#chat-input", "Enter")

            receiver.wait_for_selector("#chat-messages .msg-in .msg-text", timeout=10000)
            recv_text = receiver.text_content("#chat-messages .msg-in .msg-text")
            assert "Hello from Sender!" in recv_text
            assert "https://example.org/docs" in recv_text
            assert receiver.evaluate("() => window.__xss") is None

            # Verify clickable link attributes
            link = receiver.locator("#chat-messages .msg-in a.msg-link")
            assert link.get_attribute("href") == "https://example.org/docs"
            assert link.get_attribute("target") == "_blank"
            assert "noopener" in (link.get_attribute("rel") or "")

            # Verify delivery ACK on sender
            sender.wait_for_selector("#chat-messages .msg-out .msg-status.status-delivered", timeout=10000)

            # 2. Reply from Receiver -> Sender using Code mode (Python)
            receiver.click("#btn-chat-mode-code")
            receiver.select_option("#chat-lang-select", "python")
            py_code = "def greet(name):\n    return f'Hi {name}'"
            receiver.fill("#chat-input", py_code)
            receiver.click("#btn-chat-send")

            sender.wait_for_selector("#chat-messages .msg-in .code-pre", timeout=10000)
            assert sender.text_content("#chat-messages .msg-in .code-lang").strip().lower() == "python"
            assert sender.locator("#chat-messages .msg-in .tok-keyword").count() >= 2

            # 3. Copy Code button works
            sender.locator("#chat-messages .msg-in .msg-copy-btn").click()
            sender.wait_for_function("() => window.__copiedText.includes('def greet')", timeout=5000)

            # 4. Start 15 MiB file transfer AND send chat message concurrently!
            receiver.click("#btn-receiver-confirm-sas")
            sender.click("#btn-sender-confirm-sas")

            sender.click("#btn-chat-mode-text")
            sender.fill("#chat-input", "Chatting while 15 MiB file transfers!")
            sender.click("#btn-chat-send")

            # Verify concurrent chat message arrived AND 15 MiB file completed & verified
            receiver.wait_for_function(
                "() => document.querySelector('#chat-messages').textContent.includes('Chatting while 15 MiB file transfers!')",
                timeout=20000,
            )
            receiver.wait_for_selector("#completed-files-list .file-item", timeout=45000)
            completed_text = receiver.text_content("#completed-files-list")
            assert "concurrent_15mb.bin" in completed_text
            assert expected_sha_prefix in completed_text

            # Verify inline file-transfer event appeared in chat
            assert receiver.locator("#chat-messages .chat-file-event").count() >= 1

            # 4b. Collapse and expand right-side chat drawer
            sender.click("#btn-collapse-chat")
            sender.wait_for_selector("#chat-panel.collapsed", state="attached", timeout=5000)
            sender.click("#btn-toggle-chat")
            sender.wait_for_selector("#chat-panel:not(.collapsed)", timeout=5000)

            # 5. Session termination clears chat history
            sender.click("#btn-close-session")
            sender.wait_for_selector("#chat-panel.hidden", state="hidden", timeout=10000)
            assert sender.locator("#chat-messages .chat-msg").count() == 0

            # Receiver sees disconnected state
            receiver.wait_for_function(
                "() => document.querySelector('#chat-status-pill').textContent.includes('Offline')",
                timeout=10000,
            )

            assert sender_errors == [], f"Sender page errors: {sender_errors}"
            assert receiver_errors == [], f"Receiver page errors: {receiver_errors}"

            browser.close()


@pytest.mark.skipif(not os.path.exists(CHROME_PATH), reason="Chrome executable not found")
def test_regenerate_resets_sas_and_transfers_cleanly(live_server):
    from playwright.sync_api import sync_playwright

    with tempfile.TemporaryDirectory() as tmpdir:
        src_file = Path(tmpdir) / "regen_test.bin"
        payload = os.urandom(512 * 1024)
        src_file.write_bytes(payload)
        expected_sha_prefix = hashlib.sha256(payload).hexdigest()[:16]

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME_PATH, headless=True)
            sender = browser.new_context().new_page()
            receiver = browser.new_context(accept_downloads=True).new_page()

            sender.goto(live_server, wait_until="networkidle")
            receiver.goto(live_server, wait_until="networkidle")

            # Initial session + pairing + SAS
            sender.set_input_files("#file-input", str(src_file))
            sender.click("#btn-create-session")
            sender.wait_for_selector("#pairing-active:not(.hidden)", timeout=10000)
            code1 = sender.text_content("#pairing-code").strip()

            receiver.click("#tab-receive")
            receiver.fill("#input-code", code1)
            receiver.click("#btn-join-code")

            sender.wait_for_selector("#approval-banner:not(.hidden)", timeout=10000)
            sender.click("#btn-approve")
            sender.wait_for_selector("#sender-sas-box:not(.hidden)", timeout=10000)
            sas1 = sender.text_content("#sender-sas-code").strip()
            sender.click("#btn-sender-confirm-sas")

            # Now click Regenerate!
            sender.click("#btn-regenerate")
            sender.wait_for_selector("#sender-sas-box.hidden", state="hidden", timeout=5000)
            code2 = sender.text_content("#pairing-code").strip()

            # Receiver joins with the regenerated code
            receiver.fill("#input-code", code2)
            receiver.click("#btn-join-code")

            sender.wait_for_selector("#approval-banner:not(.hidden)", timeout=10000)
            sender.click("#btn-approve")

            sender.wait_for_selector("#sender-sas-box:not(.hidden)", timeout=10000)
            receiver.wait_for_selector("#receiver-sas-box:not(.hidden)", timeout=10000)
            sas2_sender = sender.text_content("#sender-sas-code").strip()
            sas2_receiver = receiver.text_content("#receiver-sas-code").strip()

            assert sas2_sender == sas2_receiver
            assert sas2_sender != sas1
            assert sender.is_enabled("#btn-sender-confirm-sas")

            receiver.click("#btn-receiver-confirm-sas")
            sender.click("#btn-sender-confirm-sas")

            receiver.wait_for_selector("#completed-files-list .file-item", timeout=20000)
            assert expected_sha_prefix in receiver.text_content("#completed-files-list")
            browser.close()
