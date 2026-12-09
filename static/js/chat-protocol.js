/**
 * Sanchar P2P Chat Protocol: envelope creation, serialization, size limits, and strict validation.
 */

import { randomId } from "./utils.js";

export const CHAT_PROTOCOL_VERSION = 1;
export const MAX_CHAT_TEXT_LENGTH = 16384;
export const MAX_CHAT_FRAME_BYTES = 48 * 1024; // 48 KiB max serialized chat frame

export const CHAT_TYPES = Object.freeze({
  CHAT_MESSAGE: "CHAT_MESSAGE",
  CHAT_ACK: "CHAT_ACK",
  FILE_TRANSFER_STARTED: "FILE_TRANSFER_STARTED",
  FILE_TRANSFER_COMPLETED: "FILE_TRANSFER_COMPLETED",
  FILE_TRANSFER_FAILED: "FILE_TRANSFER_FAILED",
  SYSTEM_EVENT: "SYSTEM_EVENT",
  TYPING_STATUS: "TYPING_STATUS",
});

export const SUPPORTED_LANGUAGES = Object.freeze([
  { id: "plaintext", label: "Plain Text" },
  { id: "python", label: "Python" },
  { id: "javascript", label: "JavaScript" },
  { id: "typescript", label: "TypeScript" },
  { id: "java", label: "Java" },
  { id: "c", label: "C" },
  { id: "cpp", label: "C++" },
  { id: "csharp", label: "C#" },
  { id: "rust", label: "Rust" },
  { id: "html", label: "HTML" },
  { id: "css", label: "CSS" },
  { id: "json", label: "JSON" },
  { id: "sql", label: "SQL" },
  { id: "bash", label: "Bash" },
  { id: "powershell", label: "PowerShell" },
]);

const VALID_LANG_IDS = new Set(SUPPORTED_LANGUAGES.map((l) => l.id));
const VALID_TYPES_SET = new Set(Object.values(CHAT_TYPES));
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function createChatEnvelope({ type, senderId, payload, id = null, ts = null }) {
  return {
    v: CHAT_PROTOCOL_VERSION,
    id: id || randomId(12),
    type,
    senderId,
    ts: typeof ts === "number" ? ts : Date.now(),
    payload,
  };
}

export function validateChatEnvelope(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { valid: false, error: "Envelope must be a JSON object." };
  }
  if (obj.v !== CHAT_PROTOCOL_VERSION) {
    return { valid: false, error: `Unsupported chat protocol version: ${obj.v}` };
  }
  if (typeof obj.id !== "string" || !ID_RE.test(obj.id)) {
    return { valid: false, error: "Invalid message id." };
  }
  if (typeof obj.type !== "string" || !VALID_TYPES_SET.has(obj.type)) {
    return { valid: false, error: `Unsupported chat message type: ${obj.type}` };
  }
  if (typeof obj.senderId !== "string" || obj.senderId.length === 0 || obj.senderId.length > 64) {
    return { valid: false, error: "Invalid senderId." };
  }
  if (typeof obj.ts !== "number" || !Number.isFinite(obj.ts) || obj.ts <= 0) {
    return { valid: false, error: "Invalid timestamp." };
  }
  if (!obj.payload || typeof obj.payload !== "object" || Array.isArray(obj.payload)) {
    return { valid: false, error: "Payload must be an object." };
  }

  const p = obj.payload;

  switch (obj.type) {
    case CHAT_TYPES.CHAT_MESSAGE: {
      const kind = p.kind === "code" ? "code" : p.kind === "text" ? "text" : null;
      if (!kind) return { valid: false, error: "Invalid CHAT_MESSAGE kind." };
      if (typeof p.text !== "string") return { valid: false, error: "Message text must be a string." };
      if (p.text.trim().length === 0) return { valid: false, error: "Empty message rejected." };
      if (p.text.length > MAX_CHAT_TEXT_LENGTH) {
        return { valid: false, error: "Message exceeds maximum length." };
      }
      if (kind === "code") {
        if (typeof p.language !== "string" || !VALID_LANG_IDS.has(p.language)) {
          return { valid: false, error: "Unsupported code language." };
        }
      }
      break;
    }
    case CHAT_TYPES.CHAT_ACK: {
      if (typeof p.ackMessageId !== "string" || !ID_RE.test(p.ackMessageId)) {
        return { valid: false, error: "Invalid ackMessageId." };
      }
      break;
    }
    case CHAT_TYPES.FILE_TRANSFER_STARTED:
    case CHAT_TYPES.FILE_TRANSFER_COMPLETED:
    case CHAT_TYPES.FILE_TRANSFER_FAILED: {
      if (typeof p.transferId !== "string" || !ID_RE.test(p.transferId)) {
        return { valid: false, error: "Invalid transferId." };
      }
      if (typeof p.fileName !== "string" || p.fileName.length === 0 || p.fileName.length > 255) {
        return { valid: false, error: "Invalid fileName." };
      }
      break;
    }
    case CHAT_TYPES.SYSTEM_EVENT: {
      if (typeof p.text !== "string" || p.text.length === 0 || p.text.length > 512) {
        return { valid: false, error: "Invalid system event text." };
      }
      break;
    }
    case CHAT_TYPES.TYPING_STATUS: {
      if (typeof p.isTyping !== "boolean") {
        return { valid: false, error: "TYPING_STATUS.isTyping must be boolean." };
      }
      break;
    }
  }

  return { valid: true, message: obj };
}

export function serializeChatEnvelope(envelope) {
  const check = validateChatEnvelope(envelope);
  if (!check.valid) {
    throw new Error(check.error);
  }
  const bytes = textEncoder.encode(JSON.stringify(envelope));
  if (bytes.byteLength > MAX_CHAT_FRAME_BYTES) {
    throw new Error(`Chat message exceeds ${MAX_CHAT_FRAME_BYTES} byte limit.`);
  }
  return bytes;
}

export function parseChatEnvelope(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (bytes.byteLength > MAX_CHAT_FRAME_BYTES) {
    return { valid: false, error: "Oversized chat frame rejected." };
  }
  let parsed;
  try {
    parsed = JSON.parse(textDecoder.decode(bytes));
  } catch {
    return { valid: false, error: "Malformed UTF-8 or JSON in chat frame." };
  }
  return validateChatEnvelope(parsed);
}

/**
 * Split text into safe text segments and validated http(s) URLs.
 */
export function tokenizeUrls(text) {
  const urlRe = /https?:\/\/[^\s<>"'`]+/gi;
  const parts = [];
  let lastIdx = 0;
  let match;

  while ((match = urlRe.exec(text)) !== null) {
    let rawUrl = match[0];
    let trailing = "";
    while (rawUrl.length > 0 && /[.,;:!?)]$/.test(rawUrl)) {
      // Preserve balanced ')' if URL has '('
      if (rawUrl.endsWith(")") && rawUrl.includes("(")) break;
      trailing = rawUrl.slice(-1) + trailing;
      rawUrl = rawUrl.slice(0, -1);
    }

    if (match.index > lastIdx) {
      parts.push({ type: "text", value: text.slice(lastIdx, match.index) });
    }

    let isSafeUrl = false;
    try {
      const parsed = new URL(rawUrl);
      isSafeUrl = parsed.protocol === "http:" || parsed.protocol === "https:";
    } catch {
      isSafeUrl = false;
    }

    if (isSafeUrl) {
      parts.push({ type: "url", value: rawUrl });
    } else {
      parts.push({ type: "text", value: rawUrl });
    }

    if (trailing) {
      parts.push({ type: "text", value: trailing });
    }
    lastIdx = match.index + match[0].length;
  }

  if (lastIdx < text.length) {
    parts.push({ type: "text", value: text.slice(lastIdx) });
  }
  return parts;
}
