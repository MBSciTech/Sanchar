/**
 * Sanchar P2P Chat UI Renderer & Composer Controller.
 * Uses safe DOM construction (textContent / createElement) — never innerHTML for user content.
 */

import { CHAT_TYPES, SUPPORTED_LANGUAGES, tokenizeUrls } from "./chat-protocol.js";
import { highlightCode } from "./highlighter.js";
import { formatBytes } from "./utils.js";

function formatTime(ts) {
  try {
    return new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "";
  }
}

export class ChatUI {
  constructor({
    elements,
    chatManager,
    onToast = () => {},
  }) {
    this.el = elements;
    this.chat = chatManager;
    this.onToast = onToast;
    this._nodeById = new Map();
    this._composerMode = "text"; // "text" | "code"

    this._populateLanguages();
    this._bindComposer();
  }

  _populateLanguages() {
    const sel = this.el.langSelect;
    sel.innerHTML = "";
    for (const lang of SUPPORTED_LANGUAGES) {
      const opt = document.createElement("option");
      opt.value = lang.id;
      opt.textContent = lang.label;
      sel.appendChild(opt);
    }
    sel.value = "javascript";
  }

  _bindComposer() {
    this.el.modeTextBtn.addEventListener("click", () => this.setComposerMode("text"));
    this.el.modeCodeBtn.addEventListener("click", () => this.setComposerMode("code"));

    this.el.input.addEventListener("input", () => {
      if (this.chat.isConnected()) {
        this.chat.notifyTyping(this.el.input.value.trim().length > 0);
      }
    });

    this.el.input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        this._submit();
      }
    });

    this.el.sendBtn.addEventListener("click", () => this._submit());

    this.el.scrollBtn?.addEventListener("click", () => {
      this._scrollToBottom(true);
    });

    this.el.list.addEventListener("scroll", () => {
      if (this._isNearBottom()) {
        this.el.scrollBtn?.classList.add("hidden");
      }
    });
  }

  setComposerMode(mode) {
    this._composerMode = mode === "code" ? "code" : "text";
    this.el.modeTextBtn.classList.toggle("active", this._composerMode === "text");
    this.el.modeCodeBtn.classList.toggle("active", this._composerMode === "code");
    this.el.langSelect.classList.toggle("hidden", this._composerMode !== "code");
    this.el.input.classList.toggle("code-input-mode", this._composerMode === "code");
    this.el.input.placeholder =
      this._composerMode === "code"
        ? "Paste or type source code... (Enter to send, Shift+Enter for newline)"
        : "Type a message... (Enter to send, Shift+Enter for newline)";
  }

  setConnectionState(connected) {
    this.el.input.disabled = !connected;
    this.el.sendBtn.disabled = !connected;
    this.el.statusPill.textContent = connected ? "Online" : "Offline";
    this.el.statusPill.className = `chat-status-pill ${connected ? "online" : "offline"}`;
    if (connected) {
      this.el.panel.classList.remove("hidden");
      this.el.panel.classList.remove("collapsed");
      this.el.toggleBtn?.classList.remove("hidden");
      this.el.toggleBtn?.setAttribute("aria-expanded", "true");
    }
  }

  setTypingIndicator(isTyping, peerLabel) {
    if (!isTyping) {
      this.el.typingIndicator.textContent = "";
      this.el.typingIndicator.classList.add("hidden");
      return;
    }
    this.el.typingIndicator.textContent = `${peerLabel || "Peer"} is typing...`;
    this.el.typingIndicator.classList.remove("hidden");
  }

  async _submit() {
    const raw = this.el.input.value;
    if (!raw || raw.trim().length === 0) return;

    if (!this.chat.isConnected()) {
      this.onToast("Cannot send: peer is disconnected.", "error");
      return;
    }

    const kind = this._composerMode;
    const language = this.el.langSelect.value || "plaintext";

    try {
      await this.chat.sendMessage({ kind, text: raw, language });
      this.el.input.value = "";
      this.chat.notifyTyping(false);
    } catch (err) {
      this.onToast(err.message, "error");
    }
  }

  _isNearBottom() {
    const el = this.el.list;
    return el.scrollHeight - el.scrollTop - el.clientHeight < 64;
  }

  _scrollToBottom(force = false) {
    const el = this.el.list;
    if (force || this._isNearBottom()) {
      el.scrollTop = el.scrollHeight;
      this.el.scrollBtn?.classList.add("hidden");
    } else {
      this.el.scrollBtn?.classList.remove("hidden");
    }
  }

  clear() {
    this._nodeById.clear();
    this.el.list.innerHTML = "";
    this.setTypingIndicator(false);
    this.el.scrollBtn?.classList.add("hidden");
  }

  appendMessage(entry) {
    const wasNearBottom = this._isNearBottom();
    const node = this._buildMessageNode(entry);
    this._nodeById.set(entry.id, node);
    this.el.list.appendChild(node);
    this._scrollToBottom(wasNearBottom || entry.direction === "out");
  }

  updateMessage(entry) {
    const oldNode = this._nodeById.get(entry.id);
    if (!oldNode) return;

    if (
      entry.type === CHAT_TYPES.FILE_TRANSFER_STARTED ||
      entry.type === CHAT_TYPES.FILE_TRANSFER_COMPLETED ||
      entry.type === CHAT_TYPES.FILE_TRANSFER_FAILED
    ) {
      const updated = this._buildMessageNode(entry);
      oldNode.replaceWith(updated);
      this._nodeById.set(entry.id, updated);
      return;
    }

    const statusEl = oldNode.querySelector(".msg-status");
    if (statusEl) {
      statusEl.textContent = this._formatStatus(entry.status);
      statusEl.className = `msg-status status-${entry.status}`;
    }
  }

  _formatStatus(status) {
    switch (status) {
      case "sending":
        return "Sending";
      case "sent":
        return "Sent";
      case "delivered":
        return "Delivered";
      case "failed":
        return "Failed";
      default:
        return "";
    }
  }

  _copyText(text, label = "Copied") {
    navigator.clipboard?.writeText(text).then(
      () => this.onToast(`${label} to clipboard.`, "success"),
      () => this.onToast("Clipboard copy failed.", "error")
    );
  }

  _buildMessageNode(entry) {
    if (entry.type === CHAT_TYPES.SYSTEM_EVENT) {
      const div = document.createElement("div");
      div.className = "chat-system-msg";
      div.dataset.msgId = entry.id;
      div.textContent = `${entry.payload.text} · ${formatTime(entry.ts)}`;
      return div;
    }

    if (
      entry.type === CHAT_TYPES.FILE_TRANSFER_STARTED ||
      entry.type === CHAT_TYPES.FILE_TRANSFER_COMPLETED ||
      entry.type === CHAT_TYPES.FILE_TRANSFER_FAILED
    ) {
      const card = document.createElement("div");
      card.className = `chat-file-event ${entry.direction === "out" ? "out" : "in"}`;
      card.dataset.msgId = entry.id;

      const title = document.createElement("div");
      title.className = "file-event-title";
      const iconLabel =
        entry.transferState === "completed"
          ? "Completed"
          : entry.transferState === "failed"
          ? "Failed"
          : "Transferring";
      title.textContent = `${iconLabel}: ${entry.payload.fileName}`;

      const sub = document.createElement("div");
      sub.className = "file-event-sub";
      const sizeStr = formatBytes(entry.payload.fileSize || 0);
      const pct = Math.round(entry.progress || 0);
      sub.textContent =
        entry.transferState === "failed"
          ? `${sizeStr} · ${entry.payload.reason || "Transfer failed"}`
          : entry.transferState === "completed"
          ? `${sizeStr} · SHA-256 Verified`
          : `${sizeStr} · ${pct}%${entry.speedText ? ` (${entry.speedText})` : ""}`;

      const bar = document.createElement("div");
      bar.className = "file-event-bar";
      const fill = document.createElement("div");
      fill.className = `file-event-fill state-${entry.transferState || "active"}`;
      fill.style.width = `${Math.min(100, Math.max(0, entry.progress || 0))}%`;
      bar.appendChild(fill);

      card.append(title, sub, bar);
      return card;
    }

    // CHAT_MESSAGE (text or code)
    const wrapper = document.createElement("div");
    wrapper.className = `chat-msg ${entry.direction === "out" ? "msg-out" : "msg-in"}`;
    wrapper.dataset.msgId = entry.id;

    const bubble = document.createElement("div");
    bubble.className = "msg-bubble";

    if (entry.payload.kind === "code") {
      const codeHeader = document.createElement("div");
      codeHeader.className = "code-header";

      const langBadge = document.createElement("span");
      langBadge.className = "code-lang";
      langBadge.textContent = entry.payload.language || "plaintext";

      const copyCodeBtn = document.createElement("button");
      copyCodeBtn.type = "button";
      copyCodeBtn.className = "msg-copy-btn";
      copyCodeBtn.textContent = "Copy code";
      copyCodeBtn.addEventListener("click", () => this._copyText(entry.payload.text, "Code copied"));

      codeHeader.append(langBadge, copyCodeBtn);

      const pre = document.createElement("pre");
      pre.className = "code-pre";
      const codeEl = document.createElement("code");
      codeEl.appendChild(highlightCode(entry.payload.text, entry.payload.language));
      pre.appendChild(codeEl);

      bubble.append(codeHeader, pre);
    } else {
      const body = document.createElement("div");
      body.className = "msg-text";
      const tokens = tokenizeUrls(entry.payload.text);
      for (const tok of tokens) {
        if (tok.type === "url") {
          const a = document.createElement("a");
          a.href = tok.value;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.className = "msg-link";
          a.textContent = tok.value;
          body.appendChild(a);
        } else {
          body.appendChild(document.createTextNode(tok.value));
        }
      }
      bubble.appendChild(body);
    }

    const meta = document.createElement("div");
    meta.className = "msg-meta";

    const timeEl = document.createElement("span");
    timeEl.className = "msg-time";
    timeEl.textContent = formatTime(entry.ts);
    meta.appendChild(timeEl);

    if (entry.direction === "out") {
      const statusEl = document.createElement("span");
      statusEl.className = `msg-status status-${entry.status}`;
      statusEl.textContent = this._formatStatus(entry.status);
      meta.appendChild(statusEl);
    }

    const copyMsgBtn = document.createElement("button");
    copyMsgBtn.type = "button";
    copyMsgBtn.className = "msg-action-btn";
    copyMsgBtn.title = "Copy message";
    copyMsgBtn.textContent = "Copy";
    copyMsgBtn.addEventListener("click", () => this._copyText(entry.payload.text, "Message copied"));
    meta.appendChild(copyMsgBtn);

    bubble.appendChild(meta);
    wrapper.appendChild(bubble);
    return wrapper;
  }
}
