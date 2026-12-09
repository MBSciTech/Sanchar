/**
 * Sanchar End-to-End Cryptographic Layer (Web Crypto API)
 * - Key Agreement: X25519 (preferred) with P-256 ECDH fallback
 * - Key Derivation: HKDF-SHA-256 bound to session ID, version, and handshake transcript
 * - Encryption: AES-256-GCM with unique directional 96-bit nonces and AAD
 * - Peer Authentication: Transcript-bound Short Authentication String (SAS)
 */

import { fromBase64Url, toBase64Url } from "./utils.js";

export const PROTOCOL_VERSION = "SANCHAR-v1";
export const FRAME_CONTROL = 0x01;
export const FRAME_CHUNK = 0x02;
export const FRAME_CHAT = 0x03;

async function supportsX25519() {
  try {
    const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    return Boolean(kp && kp.publicKey && kp.privateKey);
  } catch {
    return false;
  }
}

/**
 * Generate an ephemeral ECDH key pair (X25519 preferred, P-256 fallback).
 * Private key is never exported or transmitted.
 */
export async function generateEphemeralKeyPair(forceAlgo = null) {
  const useX25519 = forceAlgo ? forceAlgo === "X25519" : await supportsX25519();

  if (useX25519) {
    const keyPair = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
    return {
      algo: "X25519",
      keyPair,
      publicKeyString: `X25519:${toBase64Url(rawPub)}`,
    };
  }

  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  return {
    algo: "P-256",
    keyPair,
    publicKeyString: `P-256:${toBase64Url(rawPub)}`,
  };
}

export function parsePublicKeyString(pkStr) {
  if (typeof pkStr !== "string" || !pkStr.includes(":")) {
    throw new Error("Invalid peer public key format.");
  }
  const idx = pkStr.indexOf(":");
  const algo = pkStr.slice(0, idx);
  const raw = fromBase64Url(pkStr.slice(idx + 1));
  if (algo !== "X25519" && algo !== "P-256") {
    throw new Error(`Unsupported key agreement algorithm: ${algo}`);
  }
  return { algo, raw };
}

async function importPeerPublicKey(algo, rawBytes) {
  if (algo === "X25519") {
    return crypto.subtle.importKey("raw", rawBytes, { name: "X25519" }, false, []);
  }
  return crypto.subtle.importKey(
    "raw",
    rawBytes,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
}

/**
 * Derive directional AES-256-GCM keys, nonce prefixes, and SAS from ECDH + HKDF-SHA-256.
 */
export async function deriveSessionSecurity({
  localKeyObj,
  peerPublicKeyString,
  sessionId,
  role,
}) {
  const { algo: peerAlgo, raw: peerRaw } = parsePublicKeyString(peerPublicKeyString);
  if (peerAlgo !== localKeyObj.algo) {
    throw new Error(`Key algorithm mismatch: local=${localKeyObj.algo}, peer=${peerAlgo}`);
  }

  const peerPublicKey = await importPeerPublicKey(peerAlgo, peerRaw);
  const deriveParams =
    peerAlgo === "X25519"
      ? { name: "X25519", public: peerPublicKey }
      : { name: "ECDH", public: peerPublicKey };

  const sharedBits = await crypto.subtle.deriveBits(deriveParams, localKeyObj.keyPair.privateKey, 256);

  // Transcript binding: protocol version + session ID + canonicalized peer public keys
  const senderPk = role === "sender" ? localKeyObj.publicKeyString : peerPublicKeyString;
  const receiverPk = role === "receiver" ? localKeyObj.publicKeyString : peerPublicKeyString;
  const transcriptStr = `${PROTOCOL_VERSION}|${sessionId}|${peerAlgo}|${senderPk}|${receiverPk}`;
  const transcriptHash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(transcriptStr)
  );

  const hkdfBase = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, [
    "deriveKey",
    "deriveBits",
  ]);

  const enc = new TextEncoder();

  const s2rKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: transcriptHash, info: enc.encode("sanchar-v1-s2r-key") },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  const r2sKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: transcriptHash, info: enc.encode("sanchar-v1-r2s-key") },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  const nonceBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: transcriptHash, info: enc.encode("sanchar-v1-nonces") },
      hkdfBase,
      64
    )
  );
  const s2rNoncePrefix = nonceBits.slice(0, 4);
  const r2sNoncePrefix = nonceBits.slice(4, 8);

  const sasBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: transcriptHash, info: enc.encode("sanchar-v1-sas") },
      hkdfBase,
      32
    )
  );
  const sasNum =
    (((sasBits[0] << 24) | (sasBits[1] << 16) | (sasBits[2] << 8) | sasBits[3]) >>> 0) % 1000000;
  const sasStr = sasNum.toString().padStart(6, "0");
  const sasFormatted = `${sasStr.slice(0, 3)}-${sasStr.slice(3)}`;

  const sendKey = role === "sender" ? s2rKey : r2sKey;
  const recvKey = role === "sender" ? r2sKey : s2rKey;
  const sendPrefix = role === "sender" ? s2rNoncePrefix : r2sNoncePrefix;
  const recvPrefix = role === "sender" ? r2sNoncePrefix : s2rNoncePrefix;

  return new SessionCipher({
    algo: peerAlgo,
    sendKey,
    recvKey,
    sendPrefix,
    recvPrefix,
    sasFormatted,
  });
}

function buildNonce(prefix4, seq) {
  const nonce = new Uint8Array(12);
  nonce.set(prefix4, 0);
  const view = new DataView(nonce.buffer);
  view.setBigUint64(4, BigInt(seq), false);
  return nonce;
}

/**
 * Stateful AES-256-GCM session cipher with monotonic sequence numbers and replay protection.
 */
export class SessionCipher {
  constructor({ algo, sendKey, recvKey, sendPrefix, recvPrefix, sasFormatted }) {
    this.algo = algo;
    this.sendKey = sendKey;
    this.recvKey = recvKey;
    this.sendPrefix = sendPrefix;
    this.recvPrefix = recvPrefix;
    this.sas = sasFormatted;
    this._sendSeq = 0;
    this._lastRecvSeq = -1;
    this._encryptChain = Promise.resolve();
  }

  encryptFrame(frameType, aadBytes, plaintextBytes) {
    const task = this._encryptChain.then(() =>
      this._encryptFrameInner(frameType, aadBytes, plaintextBytes)
    );
    this._encryptChain = task.catch(() => {});
    return task;
  }

  sendEncryptedFrame(dc, frameType, aadBytes, plaintextBytes) {
    const task = this._encryptChain.then(async () => {
      const frame = await this._encryptFrameInner(frameType, aadBytes, plaintextBytes);
      if (!dc || dc.readyState !== "open") {
        throw new Error("DataChannel is not open.");
      }
      dc.send(frame);
      return frame;
    });
    this._encryptChain = task.catch(() => {});
    return task;
  }

  async _encryptFrameInner(frameType, aadBytes, plaintextBytes) {
    const seq = this._sendSeq++;
    const nonce = buildNonce(this.sendPrefix, seq);
    const aad = aadBytes instanceof Uint8Array ? aadBytes : new Uint8Array(aadBytes);
    const pt = plaintextBytes instanceof Uint8Array ? plaintextBytes : new Uint8Array(plaintextBytes);

    // Bind frameType and seq into AAD alongside caller's metadata AAD
    const fullAad = new Uint8Array(9 + aad.length);
    fullAad[0] = frameType;
    new DataView(fullAad.buffer).setBigUint64(1, BigInt(seq), false);
    fullAad.set(aad, 9);

    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: fullAad, tagLength: 128 },
        this.sendKey,
        pt
      )
    );

    // Wire format: [1B type][8B seq][4B aadLen][aad][ciphertext]
    const out = new Uint8Array(1 + 8 + 4 + aad.length + ciphertext.length);
    const view = new DataView(out.buffer);
    out[0] = frameType;
    view.setBigUint64(1, BigInt(seq), false);
    view.setUint32(9, aad.length, false);
    out.set(aad, 13);
    out.set(ciphertext, 13 + aad.length);
    return out;
  }

  async decryptFrame(frameBuffer) {
    const frame = frameBuffer instanceof Uint8Array ? frameBuffer : new Uint8Array(frameBuffer);
    if (frame.length < 13 + 16) {
      throw new Error("Encrypted frame too short.");
    }

    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const frameType = frame[0];
    const seqNum = Number(view.getBigUint64(1, false));
    if (seqNum <= this._lastRecvSeq) {
      throw new Error(`Replay or out-of-order frame detected (seq=${seqNum}, last=${this._lastRecvSeq}).`);
    }

    const aadLen = view.getUint32(9, false);
    if (13 + aadLen + 16 > frame.length) {
      throw new Error("Malformed encrypted frame header.");
    }

    const aad = frame.subarray(13, 13 + aadLen);
    const ciphertext = frame.subarray(13 + aadLen);

    const fullAad = new Uint8Array(9 + aad.length);
    fullAad[0] = frameType;
    new DataView(fullAad.buffer).setBigUint64(1, BigInt(seqNum), false);
    fullAad.set(aad, 9);

    const nonce = buildNonce(this.recvPrefix, seqNum);
    const plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: fullAad, tagLength: 128 },
        this.recvKey,
        ciphertext
      )
    );

    this._lastRecvSeq = seqNum;
    return { frameType, seq: seqNum, aad, plaintext };
  }
}
