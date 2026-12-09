import assert from "node:assert/strict";
import {
  CHAT_TYPES,
  createChatEnvelope,
  MAX_CHAT_FRAME_BYTES,
  MAX_CHAT_TEXT_LENGTH,
  parseChatEnvelope,
  serializeChatEnvelope,
  tokenizeUrls,
} from "../static/js/chat-protocol.js";
import { ChatManager } from "../static/js/chat.js";
import { deriveSessionSecurity, FRAME_CHAT, generateEphemeralKeyPair } from "../static/js/security.js";

function testProtocolValidation() {
  // Valid text message
  const validEnv = createChatEnvelope({
    type: CHAT_TYPES.CHAT_MESSAGE,
    senderId: "Alice",
    payload: { kind: "text", text: "Hello Sanchar!" },
  });
  const bytes = serializeChatEnvelope(validEnv);
  const parsed = parseChatEnvelope(bytes);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.message.payload.text, "Hello Sanchar!");

  // Empty message rejected
  assert.throws(() =>
    serializeChatEnvelope(
      createChatEnvelope({
        type: CHAT_TYPES.CHAT_MESSAGE,
        senderId: "Alice",
        payload: { kind: "text", text: "   \n  " },
      })
    )
  );

  // Oversized message rejected
  const hugeText = "a".repeat(MAX_CHAT_TEXT_LENGTH + 10);
  assert.throws(() =>
    serializeChatEnvelope(
      createChatEnvelope({
        type: CHAT_TYPES.CHAT_MESSAGE,
        senderId: "Alice",
        payload: { kind: "text", text: hugeText },
      })
    )
  );

  // Oversized raw frame rejected
  const oversizedBytes = new Uint8Array(MAX_CHAT_FRAME_BYTES + 10);
  assert.equal(parseChatEnvelope(oversizedBytes).valid, false);

  // Unsupported language rejected
  assert.throws(() =>
    serializeChatEnvelope(
      createChatEnvelope({
        type: CHAT_TYPES.CHAT_MESSAGE,
        senderId: "Alice",
        payload: { kind: "code", text: "x = 1", language: "brainfuck" },
      })
    )
  );

  // URL tokenizer blocks javascript: and extracts https:// safely
  const tokens = tokenizeUrls("Check https://example.com/test?a=1. Also javascript:alert(1)");
  const urls = tokens.filter((t) => t.type === "url").map((t) => t.value);
  assert.deepEqual(urls, ["https://example.com/test?a=1"]);
  console.log("PASS: Chat protocol validation, size limits, and URL tokenization");
}

async function testChatManagerReplayAndAuth() {
  const senderKp = await generateEphemeralKeyPair("P-256");
  const receiverKp = await generateEphemeralKeyPair("P-256");
  const sid = "sess_chat_unit_test";

  const senderCipher = await deriveSessionSecurity({
    localKeyObj: senderKp,
    peerPublicKeyString: receiverKp.publicKeyString,
    sessionId: sid,
    role: "sender",
  });
  const receiverCipher = await deriveSessionSecurity({
    localKeyObj: receiverKp,
    peerPublicKeyString: senderKp.publicKeyString,
    sessionId: sid,
    role: "receiver",
  });

  // Unauthorized ChatManager rejects incoming frame
  const unauthChat = new ChatManager();
  await assert.rejects(
    () => unauthChat.handleIncomingFrame(new TextEncoder().encode("{}")),
    /Unauthorized/
  );

  // Disconnected ChatManager rejects sending
  await assert.rejects(
    () => unauthChat.sendMessage({ kind: "text", text: "hello" }),
    /not connected/
  );

  // Replay protection on ChatManager message IDs
  const recvChat = new ChatManager();
  const fakeDc = { readyState: "open", bufferedAmount: 0, send: () => {} };
  recvChat.attachChannel({ dc: fakeDc, cipher: receiverCipher, localSenderId: "Bob", authorized: true });

  const env = createChatEnvelope({
    type: CHAT_TYPES.CHAT_MESSAGE,
    senderId: "Alice",
    payload: { kind: "text", text: "Encrypted chat!" },
  });
  const pt = serializeChatEnvelope(env);
  const aad = new TextEncoder().encode(`chat:${env.type}:${env.id}`);

  // Encrypt & decrypt once -> succeeds
  const frame1 = await senderCipher.encryptFrame(FRAME_CHAT, aad, pt);
  const dec1 = await receiverCipher.decryptFrame(frame1);
  await recvChat.handleIncomingFrame(dec1.plaintext, dec1.aad);
  assert.equal(recvChat.messages.filter((m) => m.type === CHAT_TYPES.CHAT_MESSAGE).length, 1);

  // Re-delivering same message ID with new cipher seq must still be rejected by ChatManager replay check
  const frame2 = await senderCipher.encryptFrame(FRAME_CHAT, aad, pt);
  const dec2 = await receiverCipher.decryptFrame(frame2);
  await assert.rejects(() => recvChat.handleIncomingFrame(dec2.plaintext, dec2.aad), /Replayed/);

  // Session cleanup wipes messages
  recvChat.clearSession();
  assert.equal(recvChat.messages.length, 0);
  console.log("PASS: ChatManager auth, disconnected guard, replay protection & session cleanup");
}

testProtocolValidation();
await testChatManagerReplayAndAuth();
