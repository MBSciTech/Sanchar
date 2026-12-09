/**
 * Large File Transfer Engine (1 GB+ streaming over WebRTC DataChannel)
 * - 64 KiB default incremental slicing (configurable)
 * - Backpressure via RTCDataChannel.bufferedAmount & bufferedAmountLowThreshold
 * - AES-256-GCM per-chunk encryption with transferId + chunkIndex AAD
 * - Streaming IncrementalSHA256 verification
 * - File System Access API disk streaming with Blob fallback
 * - Resumable TransferManifest foundation
 */

import { FRAME_CHAT, FRAME_CHUNK, FRAME_CONTROL } from "./security.js";
import { IncrementalSHA256, randomId } from "./utils.js";

export const DEFAULT_CHUNK_SIZE = 64 * 1024; // 64 KiB
const HIGH_WATER_MARK = 1024 * 1024; // 1 MiB
const LOW_WATER_THRESHOLD = 256 * 1024; // 256 KiB

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function createTransferManifest({ transferId, fileName, fileSize, chunkSize, fileHash = null }) {
  const chunkCount = Math.max(1, Math.ceil(fileSize / chunkSize));
  return {
    transferId,
    fileName,
    fileSize,
    fileHash,
    chunkSize,
    chunkCount,
    completedRanges: [], // Array of [startChunk, endChunk] inclusive
  };
}

function recordCompletedChunk(manifest, chunkIndex) {
  const ranges = manifest.completedRanges;
  if (ranges.length === 0) {
    ranges.push([chunkIndex, chunkIndex]);
    return;
  }
  const last = ranges[ranges.length - 1];
  if (chunkIndex === last[1] + 1) {
    last[1] = chunkIndex;
  } else if (chunkIndex > last[1] + 1) {
    ranges.push([chunkIndex, chunkIndex]);
  }
}

function waitForBufferDrain(dc, signal) {
  if (dc.bufferedAmount <= LOW_WATER_THRESHOLD) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const onLow = () => {
      cleanup();
      resolve();
    };
    const onClose = () => {
      cleanup();
      reject(new Error("DataChannel closed during transfer."));
    };
    const onAbort = () => {
      cleanup();
      reject(new Error("Transfer cancelled."));
    };
    const cleanup = () => {
      dc.removeEventListener("bufferedamountlow", onLow);
      dc.removeEventListener("close", onClose);
      signal?.removeEventListener("abort", onAbort);
    };
    dc.addEventListener("bufferedamountlow", onLow);
    dc.addEventListener("close", onClose);
    signal?.addEventListener("abort", onAbort);
  });
}

export class FileTransferEngine {
  constructor({
    dc,
    cipher,
    chunkSize = DEFAULT_CHUNK_SIZE,
    onProgress = () => {},
    onFileReceived = () => {},
    onFileComplete = () => {},
    onTransferError = () => {},
    onCancelled = () => {},
    onChatFrame = null,
    requestSaveHandle = null, // async (fileMeta) => FileSystemFileHandle | null
  }) {
    this.dc = dc;
    this.cipher = cipher;
    this.chunkSize = chunkSize;
    this.onProgress = onProgress;
    this.onFileReceived = onFileReceived;
    this.onFileComplete = onFileComplete;
    this.onTransferError = onTransferError;
    this.onCancelled = onCancelled;
    this.onChatFrame = onChatFrame;
    this.requestSaveHandle = requestSaveHandle;

    this.dc.bufferedAmountLowThreshold = LOW_WATER_THRESHOLD;

    this._abortController = null;
    this._recvState = null;
    this._recvQueue = Promise.resolve();
    this.manifests = new Map();

    this.dc.onmessage = (event) => {
      // Serialize async decryption & disk writes to preserve strict chunk order
      this._recvQueue = this._recvQueue
        .then(() => this._handleIncomingFrame(event.data))
        .catch((err) => {
          this.onTransferError(err);
        });
    };
  }

  setChunkSize(bytes) {
    this.chunkSize = Math.max(16 * 1024, Math.min(256 * 1024, bytes));
  }

  async _sendControl(obj) {
    const payload = textEncoder.encode(JSON.stringify(obj));
    const aad = textEncoder.encode(`ctrl:${obj.kind}:${obj.transferId || ""}`);
    await this.cipher.sendEncryptedFrame(this.dc, FRAME_CONTROL, aad, payload);
  }

  async cancel() {
    if (this._abortController) {
      this._abortController.abort();
    }
    try {
      if (this.dc.readyState === "open") {
        await this._sendControl({
          kind: "TRANSFER_CANCEL",
          transferId: this._recvState?.transferId || "",
        });
      }
    } catch {}
    await this._cleanupRecvState(true);
    this.onCancelled("local");
  }

  async sendFiles(files) {
    this._abortController = new AbortController();
    const signal = this._abortController.signal;

    for (let idx = 0; idx < files.length; idx++) {
      if (signal.aborted) break;
      await this._sendSingleFile(files[idx], idx, files.length, signal);
    }
  }

  async _sendSingleFile(file, fileIndex, totalFiles, signal) {
    const transferId = randomId(12);
    const chunkSize = this.chunkSize;
    const chunkCount = Math.max(1, Math.ceil(file.size / chunkSize));
    const manifest = createTransferManifest({
      transferId,
      fileName: file.name,
      fileSize: file.size,
      chunkSize,
    });
    this.manifests.set(transferId, manifest);

    await this._sendControl({
      kind: "FILE_START",
      transferId,
      name: file.name,
      size: file.size,
      type: file.type || "application/octet-stream",
      lastModified: file.lastModified || Date.now(),
      chunkSize,
      chunkCount,
      fileIndex,
      totalFiles,
    });

    const hasher = new IncrementalSHA256();
    const startTime = performance.now();
    let lastReportTime = startTime;
    let lastReportBytes = 0;
    let emaSpeed = 0;
    let offset = 0;
    let chunkIndex = 0;

    while (offset < file.size || (file.size === 0 && chunkIndex === 0)) {
      if (signal.aborted) throw new Error("Transfer cancelled.");
      if (this.dc.readyState !== "open") throw new Error("DataChannel is not open.");

      if (this.dc.bufferedAmount >= HIGH_WATER_MARK) {
        await waitForBufferDrain(this.dc, signal);
      }

      const end = Math.min(offset + chunkSize, file.size);
      const sliceBuf = file.size === 0 ? new ArrayBuffer(0) : await file.slice(offset, end).arrayBuffer();
      const plainBytes = new Uint8Array(sliceBuf);

      hasher.update(plainBytes);
      const aad = textEncoder.encode(`${transferId}:${chunkIndex}`);
      await this.cipher.sendEncryptedFrame(this.dc, FRAME_CHUNK, aad, plainBytes);

      recordCompletedChunk(manifest, chunkIndex);
      offset = end;
      chunkIndex++;

      const now = performance.now();
      const dt = (now - lastReportTime) / 1000;
      if (dt >= 0.15 || offset === file.size) {
        const deltaBytes = offset - lastReportBytes;
        const instSpeed = dt > 0 ? deltaBytes / dt : 0;
        emaSpeed = emaSpeed === 0 ? instSpeed : emaSpeed * 0.7 + instSpeed * 0.3;
        const totalElapsed = Math.max(0.001, (now - startTime) / 1000);
        const avgSpeed = offset / totalElapsed;
        const remaining = file.size - offset;
        const eta = emaSpeed > 0 ? remaining / emaSpeed : 0;

        this.onProgress({
          direction: "send",
          transferId,
          fileName: file.name,
          fileSize: file.size,
          transferred: offset,
          percentage: file.size === 0 ? 100 : (offset / file.size) * 100,
          currentSpeed: emaSpeed,
          averageSpeed: avgSpeed,
          etaSeconds: eta,
          fileIndex,
          totalFiles,
        });

        lastReportTime = now;
        lastReportBytes = offset;
      }

      if (file.size === 0) break;
    }

    const sha256 = hasher.digestHex();
    manifest.fileHash = sha256;

    await this._sendControl({
      kind: "FILE_END",
      transferId,
      sha256,
      totalBytes: file.size,
      chunkCount,
    });

    this.onFileComplete({
      direction: "send",
      transferId,
      fileName: file.name,
      fileSize: file.size,
      sha256,
      verified: true,
      manifest,
    });
  }

  async _handleIncomingFrame(rawBuffer) {
    const { frameType, aad, plaintext } = await this.cipher.decryptFrame(rawBuffer);

    if (frameType === FRAME_CHAT) {
      if (this.onChatFrame) {
        await this.onChatFrame(plaintext, aad);
      }
      return;
    }

    if (frameType === FRAME_CONTROL) {
      const msg = JSON.parse(textDecoder.decode(plaintext));
      await this._handleControlMessage(msg);
      return;
    }

    if (frameType === FRAME_CHUNK) {
      const state = this._recvState;
      if (!state) {
        throw new Error("Received file chunk without active FILE_START.");
      }

      const expectedAad = `${state.transferId}:${state.expectedChunkIndex}`;
      const actualAad = textDecoder.decode(aad);
      if (actualAad !== expectedAad) {
        throw new Error(`Chunk integrity error: expected ${expectedAad}, got ${actualAad}`);
      }

      if (state.receivedBytes + plaintext.length > state.size) {
        throw new Error("Received chunk exceeds declared file size.");
      }

      state.hasher.update(plaintext);
      if (state.writable) {
        await state.writable.write(plaintext);
      } else {
        state.blobParts.push(plaintext);
      }

      recordCompletedChunk(state.manifest, state.expectedChunkIndex);
      state.receivedBytes += plaintext.length;
      state.expectedChunkIndex++;

      const now = performance.now();
      const dt = (now - state.lastReportTime) / 1000;
      if (dt >= 0.15 || state.receivedBytes === state.size) {
        const delta = state.receivedBytes - state.lastReportBytes;
        const instSpeed = dt > 0 ? delta / dt : 0;
        state.emaSpeed = state.emaSpeed === 0 ? instSpeed : state.emaSpeed * 0.7 + instSpeed * 0.3;
        const elapsed = Math.max(0.001, (now - state.startTime) / 1000);
        const avgSpeed = state.receivedBytes / elapsed;
        const remaining = state.size - state.receivedBytes;
        const eta = state.emaSpeed > 0 ? remaining / state.emaSpeed : 0;

        this.onProgress({
          direction: "receive",
          transferId: state.transferId,
          fileName: state.name,
          fileSize: state.size,
          transferred: state.receivedBytes,
          percentage: state.size === 0 ? 100 : (state.receivedBytes / state.size) * 100,
          currentSpeed: state.emaSpeed,
          averageSpeed: avgSpeed,
          etaSeconds: eta,
          fileIndex: state.fileIndex,
          totalFiles: state.totalFiles,
        });

        state.lastReportTime = now;
        state.lastReportBytes = state.receivedBytes;
      }
    }
  }

  async _handleControlMessage(msg) {
    if (msg.kind === "TRANSFER_CANCEL") {
      if (this._abortController) this._abortController.abort();
      await this._cleanupRecvState(true);
      this.onCancelled("remote");
      return;
    }

    if (msg.kind === "FILE_START") {
      await this._cleanupRecvState(true);

      let writable = null;
      if (this.requestSaveHandle) {
        try {
          const handle = await this.requestSaveHandle({
            name: msg.name,
            size: msg.size,
            type: msg.type,
          });
          if (handle) {
            writable = await handle.createWritable();
          }
        } catch {
          writable = null;
        }
      }

      const manifest = createTransferManifest({
        transferId: msg.transferId,
        fileName: msg.name,
        fileSize: msg.size,
        chunkSize: msg.chunkSize,
      });
      this.manifests.set(msg.transferId, manifest);

      this._recvState = {
        transferId: msg.transferId,
        name: msg.name,
        size: msg.size,
        type: msg.type || "application/octet-stream",
        chunkSize: msg.chunkSize,
        chunkCount: msg.chunkCount,
        fileIndex: msg.fileIndex || 0,
        totalFiles: msg.totalFiles || 1,
        expectedChunkIndex: 0,
        receivedBytes: 0,
        hasher: new IncrementalSHA256(),
        writable,
        blobParts: writable ? null : [],
        manifest,
        startTime: performance.now(),
        lastReportTime: performance.now(),
        lastReportBytes: 0,
        emaSpeed: 0,
      };
      return;
    }

    if (msg.kind === "FILE_END") {
      const state = this._recvState;
      if (!state || state.transferId !== msg.transferId) {
        throw new Error("Unexpected FILE_END control frame.");
      }
      if (state.receivedBytes !== state.size) {
        await this._cleanupRecvState(true);
        throw new Error(`Incomplete file: received ${state.receivedBytes} of ${state.size} bytes.`);
      }

      const actualHash = state.hasher.digestHex();
      const verified = actualHash === msg.sha256;
      state.manifest.fileHash = actualHash;

      if (!verified) {
        await this._cleanupRecvState(true);
        throw new Error(
          `SHA-256 integrity check failed for ${state.name}! Expected ${msg.sha256}, got ${actualHash}`
        );
      }

      let downloadUrl = null;
      if (state.writable) {
        await state.writable.close();
      } else {
        const blob = new Blob(state.blobParts, { type: state.type });
        downloadUrl = URL.createObjectURL(blob);
      }

      const result = {
        direction: "receive",
        transferId: state.transferId,
        fileName: state.name,
        fileSize: state.size,
        fileType: state.type,
        sha256: actualHash,
        verified: true,
        savedToDisk: Boolean(state.writable),
        downloadUrl,
        manifest: state.manifest,
      };

      this._recvState = null;
      this.onFileReceived(result);
      this.onFileComplete(result);
    }
  }

  async _cleanupRecvState(abort) {
    const state = this._recvState;
    this._recvState = null;
    if (!state) return;
    if (state.writable) {
      try {
        if (abort) await state.writable.abort();
        else await state.writable.close();
      } catch {}
    }
    state.blobParts = null;
  }
}
