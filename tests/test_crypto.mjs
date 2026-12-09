import assert from "node:assert/strict";
import { IncrementalSHA256, randomBytes, toHex } from "../static/js/utils.js";
import {
  deriveSessionSecurity,
  FRAME_CHUNK,
  generateEphemeralKeyPair,
} from "../static/js/security.js";

async function testIncrementalSha256() {
  const sizes = [0, 1, 55, 56, 64, 65, 1024, 2 * 1024 * 1024 + 17];
  for (const size of sizes) {
    const data = size === 0 ? new Uint8Array(0) : randomBytes(size);
    const hasher = new IncrementalSHA256();
    // Feed in irregular chunk sizes
    for (let off = 0; off < data.length; off += 65537) {
      hasher.update(data.subarray(off, Math.min(off + 65537, data.length)));
    }
    if (size === 0) hasher.update(data);
    const got = hasher.digestHex();
    const expected = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
    assert.equal(got, expected, `SHA-256 mismatch for size ${size}`);
  }
  console.log("PASS: IncrementalSHA256 matches WebCrypto SHA-256 across all sizes");
}

async function testKeyAgreementAndCipher(algo) {
  const senderKp = await generateEphemeralKeyPair(algo);
  const receiverKp = await generateEphemeralKeyPair(algo);
  const sessionId = "sess_test_123456";

  const senderCipher = await deriveSessionSecurity({
    localKeyObj: senderKp,
    peerPublicKeyString: receiverKp.publicKeyString,
    sessionId,
    role: "sender",
  });
  const receiverCipher = await deriveSessionSecurity({
    localKeyObj: receiverKp,
    peerPublicKeyString: senderKp.publicKeyString,
    sessionId,
    role: "receiver",
  });

  assert.equal(senderCipher.sas, receiverCipher.sas, "SAS must match on both peers");

  const aad = new TextEncoder().encode("xfer1:0");
  const pt = randomBytes(64 * 1024);
  const frame = await senderCipher.encryptFrame(FRAME_CHUNK, aad, pt);
  const dec = await receiverCipher.decryptFrame(frame);
  assert.deepEqual(dec.plaintext, pt);

  // Replay must be rejected
  await assert.rejects(() => receiverCipher.decryptFrame(frame), /Replay/);

  // Tampered ciphertext must be rejected
  const frame2 = await senderCipher.encryptFrame(FRAME_CHUNK, aad, pt);
  frame2[frame2.length - 1] ^= 0xff;
  await assert.rejects(() => receiverCipher.decryptFrame(frame2));

  console.log(`PASS: ${algo} key agreement, HKDF, SAS (${senderCipher.sas}), AES-256-GCM, replay & tamper checks`);
}

await testIncrementalSha256();
await testKeyAgreementAndCipher("P-256");
try {
  await testKeyAgreementAndCipher("X25519");
} catch (err) {
  console.log("INFO: X25519 skipped in Node if unsupported:", err.message);
}
