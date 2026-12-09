/**
 * Sanchar P2P Chat Manager
 * - Session-only in-memory history (never uploaded to server, cleared on session end)
 * - Uses existing RTCDataChannel + SessionCipher (AES-256-GCM)
 * - Replay protection by message ID + AAD binding
 * - Throttled typing indicators & bounded DataChannel buffer check
 */

import {
  CHAT_TYPES,
  createChatEnvelope,
  parseChatEnvelope,
  serializeChatEnvelope,
} from "./chat-protocol.js";
import { FRAME_CHAT } from "./security.js";

const MAX_CHAT_BUFFERED_AMOUNT = 2 * 1024 * 1024; // 2 MiB
const TYPING_THROTTLE_MS = 1500;
const textEncoder = new TextEncoder();

export class ChatManager {
  constructor({
    localSenderId = "local",
    onMessageAdded = () => {},
    onMessageUpdated = () => {},
    onTypingChanged = () => {},
    onConnectionChanged = () => {},
    onCleared = () => {},
    onError = () => {},
  } = {}) {
    this.localSenderId = localSenderId;
    this.onMessageAdded = onMessageAdded;
    this.onMessageUpdated = onMessageUpdated;
    this.onTypingChanged = onTypingChanged;
    this.onConnectionChanged = onConnectionChanged;
    this.onCleared = onCleared;
    this.onError = onError;

    this.dc = null;
    this.cipher = null;
    this.peerLabel = "Peer";
    this.authorized = false;

    this.messages = [];
    this._byId = new Map();
    this._transferById = new Map();
    this._seenInboundIds = new Set();
    this._lastTypingSentAt = 0;
    this._remoteTypingTimer = null;
  }

  attachChannel({ dc, cipher, localSenderId, peerLabel = "Peer", authorized = true }) {
    this.dc = dc;
    this.cipher = cipher;
    if (localSenderId) this.localSenderId = localSenderId;
    this.peerLabel = peerLabel;
    this.authorized = authorized;
    this.onConnectionChanged(this.isConnected());

    this.addSystemEvent("Encrypted peer-to-peer chat ready.");
  }

  isConnected() {
    return Boolean(
      this.authorized &&
        this.cipher &&
        this.dc &&
        this.dc.readyState === "open"
    );
  }

  handleDisconnected(reason = "Peer disconnected.") {
    this.authorized = false;
    this.dc = null;
    this.onTypingChanged(false, this.peerLabel);
    for (const msg of this.messages) {
      if (msg.direction === "out" && msg.status === "sending") {
        msg.status = "failed";
        this.onMessageUpdated(msg);
      }
    }
    this.addSystemEvent(reason);
    this.onConnectionChanged(false);
  }

  clearSession() {
    this.dc = null;
    this.cipher = null;
    this.authorized = false;
    this.messages = [];
    this._byId.clear();
    this._transferById.clear();
    this._seenInboundIds.clear();
    if (this._remoteTypingTimer) {
      clearTimeout(this._remoteTypingTimer);
      this._remoteTypingTimer = null;
    }
    this.onCleared();
    this.onConnectionChanged(false);
  }

  addSystemEvent(text) {
    const env = createChatEnvelope({
      type: CHAT_TYPES.SYSTEM_EVENT,
      senderId: "system",
      payload: { text },
    });
    const entry = { ...env, direction: "system", status: "delivered" };
    this.messages.push(entry);
    this._byId.set(entry.id, entry);
    this.onMessageAdded(entry);
    return entry;
  }

  async sendMessage({ kind = "text", text, language = "plaintext" }) {
    if (!this.isConnected()) {
      const err = new Error("Cannot send message: peer is not connected.");
      this.onError(err);
      throw err;
    }

    const payload = kind === "code" ? { kind: "code", text, language } : { kind: "text", text };
    const env = createChatEnvelope({
      type: CHAT_TYPES.CHAT_MESSAGE,
      senderId: this.localSenderId,
      payload,
    });

    const bytes = serializeChatEnvelope(env);

    const entry = {
      ...env,
      direction: "out",
      senderLabel: "You",
      status: "sending",
    };
    this.messages.push(entry);
    this._byId.set(entry.id, entry);
    this.onMessageAdded(entry);

    try {
      if (this.dc.bufferedAmount > MAX_CHAT_BUFFERED_AMOUNT) {
        throw new Error("Channel buffer is busy; please retry in a moment.");
      }
      const aad = textEncoder.encode(`chat:${env.type}:${env.id}`);
      await this.cipher.sendEncryptedFrame(this.dc, FRAME_CHAT, aad, bytes);
      entry.status = "sent";
      this.onMessageUpdated(entry);
      return entry;
    } catch (err) {
      entry.status = "failed";
      this.onMessageUpdated(entry);
      this.onError(err);
      throw err;
    }
  }

  async notifyTyping(isTyping) {
    if (!this.isConnected()) return;
    const now = Date.now();
    if (isTyping && now - this._lastTypingSentAt < TYPING_THROTTLE_MS) {
      return;
    }
    this._lastTypingSentAt = now;
    try {
      const env = createChatEnvelope({
        type: CHAT_TYPES.TYPING_STATUS,
        senderId: this.localSenderId,
        payload: { isTyping: Boolean(isTyping) },
      });
      const bytes = serializeChatEnvelope(env);
      const aad = textEncoder.encode(`chat:${env.type}:${env.id}`);
      await this.cipher.sendEncryptedFrame(this.dc, FRAME_CHAT, aad, bytes);
    } catch {
      // Typing indicator is best-effort
    }
  }

  async recordFileTransferEvent(type, { transferId, fileName, fileSize = 0, sha256 = null, reason = null }, broadcast = true) {
    const payload = { transferId, fileName, fileSize };
    if (sha256) payload.sha256 = sha256;
    if (reason) payload.reason = reason;

    const env = createChatEnvelope({
      type,
      senderId: this.localSenderId,
      payload,
    });

    this._upsertFileEvent(env, "out");

    if (broadcast && this.isConnected()) {
      try {
        const bytes = serializeChatEnvelope(env);
        const aad = textEncoder.encode(`chat:${env.type}:${env.id}`);
        await this.cipher.sendEncryptedFrame(this.dc, FRAME_CHAT, aad, bytes);
      } catch {
        // File transfer itself should not fail if chat notification fails
      }
    }
  }

  updateFileTransferProgress(transferId, percentage, speedText = "") {
    const entry = this._transferById.get(transferId);
    if (!entry) return;
    entry.progress = percentage;
    entry.speedText = speedText;
    this.onMessageUpdated(entry);
  }

  _upsertFileEvent(env, direction) {
    const { transferId, fileName, fileSize, sha256, reason } = env.payload;
    let entry = this._transferById.get(transferId);
    if (!entry) {
      entry = {
        ...env,
        direction,
        progress: env.type === CHAT_TYPES.FILE_TRANSFER_COMPLETED ? 100 : 0,
        speedText: "",
        transferState:
          env.type === CHAT_TYPES.FILE_TRANSFER_COMPLETED
            ? "completed"
            : env.type === CHAT_TYPES.FILE_TRANSFER_FAILED
            ? "failed"
            : "active",
      };
      this._transferById.set(transferId, entry);
      this.messages.push(entry);
      this._byId.set(entry.id, entry);
      this.onMessageAdded(entry);
    } else {
      entry.type = env.type;
      entry.ts = env.ts;
      entry.payload = { ...entry.payload, fileName, fileSize, sha256, reason };
      if (env.type === CHAT_TYPES.FILE_TRANSFER_COMPLETED) {
        entry.progress = 100;
        entry.transferState = "completed";
      } else if (env.type === CHAT_TYPES.FILE_TRANSFER_FAILED) {
        entry.transferState = "failed";
      }
      this.onMessageUpdated(entry);
    }
  }

  async handleIncomingFrame(plaintextBytes, aadBytes = null) {
    if (!this.authorized || !this.cipher) {
      throw new Error("Unauthorized peer chat frame rejected.");
    }

    const res = parseChatEnvelope(plaintextBytes);
    if (!res.valid) {
      throw new Error(`Rejected invalid chat message: ${res.error}`);
    }

    const msg = res.message;

    if (aadBytes) {
      const expectedAad = `chat:${msg.type}:${msg.id}`;
      const actualAad = new TextDecoder().decode(aadBytes);
      if (actualAad !== expectedAad) {
        throw new Error("Chat AAD mismatch: message authentication failed.");
      }
    }

    if (this._seenInboundIds.has(msg.id)) {
      throw new Error(`Replayed chat message id rejected: ${msg.id}`);
    }
    this._seenInboundIds.add(msg.id);

    switch (msg.type) {
      case CHAT_TYPES.CHAT_MESSAGE: {
        const entry = {
          ...msg,
          direction: "in",
          senderLabel: this.peerLabel,
          status: "delivered",
        };
        this.messages.push(entry);
        this._byId.set(entry.id, entry);
        this.onMessageAdded(entry);
        this.onTypingChanged(false, this.peerLabel);

        // Send delivery ACK
        if (this.isConnected()) {
          const ack = createChatEnvelope({
            type: CHAT_TYPES.CHAT_ACK,
            senderId: this.localSenderId,
            payload: { ackMessageId: msg.id },
          });
          const bytes = serializeChatEnvelope(ack);
          const aad = textEncoder.encode(`chat:${ack.type}:${ack.id}`);
          await this.cipher.sendEncryptedFrame(this.dc, FRAME_CHAT, aad, bytes).catch(() => {});
        }
        break;
      }

      case CHAT_TYPES.CHAT_ACK: {
        const target = this._byId.get(msg.payload.ackMessageId);
        if (target && target.direction === "out") {
          target.status = "delivered";
          this.onMessageUpdated(target);
        }
        break;
      }

      case CHAT_TYPES.TYPING_STATUS: {
        const isTyping = msg.payload.isTyping;
        this.onTypingChanged(isTyping, this.peerLabel);
        if (this._remoteTypingTimer) clearTimeout(this._remoteTypingTimer);
        if (isTyping) {
          this._remoteTypingTimer = setTimeout(() => {
            this.onTypingChanged(false, this.peerLabel);
          }, 3500);
        }
        break;
      }

      case CHAT_TYPES.FILE_TRANSFER_STARTED:
      case CHAT_TYPES.FILE_TRANSFER_COMPLETED:
      case CHAT_TYPES.FILE_TRANSFER_FAILED: {
        this._upsertFileEvent(msg, "in");
        break;
      }

      case CHAT_TYPES.SYSTEM_EVENT: {
        this.addSystemEvent(msg.payload.text);
        break;
      }
    }
  }
}
