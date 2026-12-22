/**
 * Sanchar (संचार) Main Application Controller
 */

import { ChatManager } from "./chat.js";
import { CHAT_TYPES } from "./chat-protocol.js";
import { ChatUI } from "./chat-ui.js";
import { fetchIceConfig, PeerConnectionManager } from "./connection.js";
import {
  buildInvitationUrl,
  createTransferSession,
  deleteSession,
  fetchSessionCode,
  fetchSessionStatus,
  joinByCode,
  joinByQr,
  parseInvitationInput,
  regeneratePairing,
  respondToJoinRequest,
} from "./pairing.js";
import { generateQrSvg } from "./qr.js";
import { deriveSessionSecurity, generateEphemeralKeyPair } from "./security.js";
import { DEFAULT_CHUNK_SIZE, FileTransferEngine } from "./transfer.js";
import { formatBytes, formatDuration, formatSpeed } from "./utils.js";

const $ = (id) => document.getElementById(id);

const state = {
  mode: "send",
  deviceLabel: localStorage.getItem("sanchar_label") || `Browser-${Math.floor(100 + Math.random() * 900)}`,
  chunkSize: Number(localStorage.getItem("sanchar_chunk_size") || DEFAULT_CHUNK_SIZE),
  files: [],
  sessionId: null,
  token: null,
  inviteSecret: null,
  expiresAt: 0,
  codeRemaining: 30,
  codeInterval: 30,
  codeTimerId: null,
  statusPollId: null,
  localKeyObj: null,
  peerPublicKey: null,
  peerLabel: "Peer",
  cipher: null,
  connMgr: null,
  transferEngine: null,
  dataChannelOpen: false,
  localSasConfirmed: false,
  remoteSasConfirmed: false,
  saveFileHandle: null,
  qrStream: null,
  qrScanRaf: null,
  startedChatTransfers: new Set(),
  chatCollapsed: false,
  unreadChatCount: 0,
};

let chatUI = null;
const chatManager = new ChatManager({
  localSenderId: state.deviceLabel,
  onMessageAdded: (entry) => {
    chatUI?.appendMessage(entry);
    if (state.chatCollapsed && entry.direction === "in" && entry.type === CHAT_TYPES.CHAT_MESSAGE) {
      state.unreadChatCount += 1;
      const badge = $("chat-unread-badge");
      badge.textContent = String(state.unreadChatCount);
      badge.classList.remove("hidden");
    }
  },
  onMessageUpdated: (entry) => chatUI?.updateMessage(entry),
  onTypingChanged: (isTyping, label) => chatUI?.setTypingIndicator(isTyping, label),
  onConnectionChanged: (connected) => chatUI?.setConnectionState(connected),
  onCleared: () => chatUI?.clear(),
  onError: (err) => showToast(err.message, "error"),
});

function showToast(message, type = "info") {
  const container = $("toast-container");
  const el = document.createElement("div");
  el.className = `toast toast-${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

function setConnectionBadge(text, status = "idle") {
  const pill = $("connection-badge");
  pill.className = `status-pill status-${status}`;
  $("connection-badge-text").textContent = text;
}

function switchMode(mode) {
  state.mode = mode;
  $("tab-send").classList.toggle("active", mode === "send");
  $("tab-receive").classList.toggle("active", mode === "receive");
  $("panel-send").classList.toggle("hidden", mode !== "send");
  $("panel-receive").classList.toggle("hidden", mode !== "receive");
}

/* -------------------- File Selection (Sender) -------------------- */

function renderFileList() {
  const list = $("file-list");
  list.innerHTML = "";
  let totalBytes = 0;

  state.files.forEach((file, idx) => {
    totalBytes += file.size;
    const li = document.createElement("li");
    li.className = "file-item";

    const meta = document.createElement("div");
    meta.className = "file-meta";
    const nameEl = document.createElement("span");
    nameEl.className = "file-name";
    nameEl.textContent = file.name;
    const subEl = document.createElement("span");
    subEl.className = "file-sub";
    subEl.textContent = `${formatBytes(file.size)} · ${file.type || "application/octet-stream"}`;
    meta.append(nameEl, subEl);

    const rm = document.createElement("button");
    rm.className = "file-remove";
    rm.type = "button";
    rm.title = "Remove file";
    rm.textContent = "×";
    rm.addEventListener("click", () => {
      state.files.splice(idx, 1);
      renderFileList();
    });

    li.append(meta, rm);
    list.appendChild(li);
  });

  $("selected-summary").textContent =
    state.files.length === 0
      ? "No files selected"
      : `${state.files.length} file${state.files.length > 1 ? "s" : ""} · ${formatBytes(totalBytes)}`;
  $("btn-create-session").disabled = state.files.length === 0 || Boolean(state.sessionId);
}

function addFiles(fileList) {
  for (const file of fileList) {
    state.files.push(file);
  }
  renderFileList();
}

/* -------------------- Pairing & Session (Sender) -------------------- */

function updateCodeCountdownUI() {
  $("code-timer-text").textContent = `Rotates in ${state.codeRemaining}s`;
  const pct = Math.max(0, Math.min(100, (state.codeRemaining / state.codeInterval) * 100));
  $("code-progress-fill").style.width = `${pct}%`;
}

function startCodeCountdown() {
  stopCodeCountdown();
  updateCodeCountdownUI();
  state.codeTimerId = setInterval(async () => {
    state.codeRemaining -= 1;
    if (state.codeRemaining <= 0 && state.sessionId && state.token) {
      try {
        const info = await fetchSessionCode(state.sessionId, state.token);
        $("pairing-code").textContent = info.code;
        state.codeRemaining = info.expires_in;
        state.codeInterval = info.interval;
        if (info.status === "pending_approval" && $("approval-banner").classList.contains("hidden")) {
          const st = await fetchSessionStatus(state.sessionId, state.token).catch(() => null);
          if (st && st.status === "pending_approval") {
            state.peerPublicKey = st.receiver_public_key;
            state.peerLabel = st.receiver_label || "Receiver";
            $("approval-detail").textContent = `${state.peerLabel} wants to connect via ${st.join_method === "qr" ? "QR invitation" : "4-digit code"}.`;
            $("approval-banner").classList.remove("hidden");
            $("pairing-status-text").textContent = "Approval needed";
          }
        }
      } catch {
        state.codeRemaining = 5;
      }
    }
    updateCodeCountdownUI();
  }, 1000);
}

function stopCodeCountdown() {
  if (state.codeTimerId) {
    clearInterval(state.codeTimerId);
    state.codeTimerId = null;
  }
}

function renderQrInvitation() {
  const url = buildInvitationUrl({
    sessionId: state.sessionId,
    senderPublicKey: state.localKeyObj.publicKeyString,
    inviteSecret: state.inviteSecret,
    expiresAt: state.expiresAt,
  });
  $("qr-container").innerHTML = generateQrSvg(url, { sizePx: 148 });
  state.invitationUrl = url;
}

async function handleCreateSession() {
  if (state.files.length === 0) return;
  try {
    setConnectionBadge("Creating session...", "pending");
    state.localKeyObj = await generateEphemeralKeyPair();

    const created = await createTransferSession({
      senderLabel: state.deviceLabel,
      senderPublicKey: state.localKeyObj.publicKeyString,
      files: state.files,
    });

    state.sessionId = created.session_id;
    state.token = created.sender_token;
    state.inviteSecret = created.inviteSecret;
    state.expiresAt = created.expires_at;
    state.codeRemaining = created.expires_in;
    state.codeInterval = created.interval;

    $("pairing-code").textContent = created.code;
    $("pairing-empty").classList.add("hidden");
    $("pairing-active").classList.remove("hidden");
    $("btn-create-session").disabled = true;
    $("btn-close-session").classList.remove("hidden");
    $("pairing-status-text").textContent = "Waiting for receiver";

    renderQrInvitation();
    startCodeCountdown();

    await initSignaling("sender");
    setConnectionBadge("Waiting for peer", "pending");
    showToast("Transfer session ready.", "success");
  } catch (err) {
    setConnectionBadge("Error", "error");
    showToast(err.message, "error");
  }
}

async function handleRegenerate() {
  if (!state.sessionId || !state.token) return;
  try {
    // Reset peer, cipher, SAS, and WebRTC state for a clean new pairing
    state.cipher = null;
    state.peerPublicKey = null;
    state.peerLabel = "Peer";
    state.localSasConfirmed = false;
    state.remoteSasConfirmed = false;
    state.dataChannelOpen = false;
    state.startedChatTransfers.clear();
    state.connMgr?.resetPeerConnection();
    state.transferEngine = null;
    chatManager.clearSession();
    $("chat-panel").classList.add("hidden");
    $("btn-toggle-chat").classList.add("hidden");
    $("chat-unread-badge").classList.add("hidden");

    const senderSasBtn = $("btn-sender-confirm-sas");
    senderSasBtn.disabled = false;
    senderSasBtn.textContent = "Confirm Match & Send Files";

    state.localKeyObj = await generateEphemeralKeyPair();
    const regen = await regeneratePairing(state.sessionId, state.token, {
      senderPublicKey: state.localKeyObj.publicKeyString,
      files: state.files,
    });
    state.inviteSecret = regen.inviteSecret;
    state.expiresAt = regen.expires_at;
    state.codeRemaining = regen.expires_in;
    $("pairing-code").textContent = regen.code;
    $("approval-banner").classList.add("hidden");
    $("sender-sas-box").classList.add("hidden");
    $("pairing-status-text").textContent = "Waiting for receiver";
    setConnectionBadge("Waiting for peer", "pending");

    if (!state.connMgr || !state.connMgr.ws || state.connMgr.ws.readyState !== WebSocket.OPEN) {
      await initSignaling("sender");
    }

    renderQrInvitation();
    updateCodeCountdownUI();
    showToast("Pairing code & QR regenerated.", "info");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function handleSenderApproval(approve) {
  if (!state.sessionId || !state.token) return;
  try {
    await respondToJoinRequest(state.sessionId, state.token, {
      approve,
      senderPublicKey: state.localKeyObj.publicKeyString,
    });
    $("approval-banner").classList.add("hidden");
    if (!approve) {
      state.peerPublicKey = null;
      state.cipher = null;
      $("pairing-status-text").textContent = "Rejected peer";
      showToast("Peer request rejected.", "info");
      return;
    }

    if (!state.connMgr || !state.connMgr.ws || state.connMgr.ws.readyState !== WebSocket.OPEN) {
      await initSignaling("sender");
    }
    state.connMgr.resetPeerConnection();
    state.cipher = null;
    state.localSasConfirmed = false;
    state.remoteSasConfirmed = false;
    state.dataChannelOpen = false;
    const senderSasBtn = $("btn-sender-confirm-sas");
    senderSasBtn.disabled = false;
    senderSasBtn.textContent = "Confirm Match & Send Files";

    $("pairing-status-text").textContent = "Connecting P2P...";
    setConnectionBadge("Connecting WebRTC...", "pending");
    await state.connMgr.startAsSender();
    await prepareE2EE("sender");
  } catch (err) {
    showToast(err.message, "error");
  }
}

/* -------------------- Receiver Join Flow -------------------- */

async function handleJoinWithCode() {
  const code = $("input-code").value.trim();
  if (!/^\d{4}$/.test(code)) {
    showToast("Please enter a valid 4-digit code.", "error");
    return;
  }
  await executeReceiverJoin(async (pubKey) =>
    joinByCode({ code, receiverLabel: state.deviceLabel, receiverPublicKey: pubKey })
  );
}

async function handleJoinWithInvitation(parsed) {
  if (!parsed || !parsed.sessionId || !parsed.inviteSecret) {
    showToast("Invalid invitation link.", "error");
    return;
  }
  await executeReceiverJoin(
    async (pubKey) =>
      joinByQr({
        sessionId: parsed.sessionId,
        inviteSecret: parsed.inviteSecret,
        receiverLabel: state.deviceLabel,
        receiverPublicKey: pubKey,
      }),
    parsed.senderPublicKey,
    parsed.wsUrl
  );
}

async function executeReceiverJoin(joinFn, hintSenderPk = null, wsUrl = null) {
  try {
    setConnectionBadge("Requesting...", "pending");
    let forceAlgo = null;
    if (hintSenderPk && hintSenderPk.startsWith("P-256:")) forceAlgo = "P-256";
    if (hintSenderPk && hintSenderPk.startsWith("X25519:")) forceAlgo = "X25519";

    state.localKeyObj = await generateEphemeralKeyPair(forceAlgo);
    const res = await joinFn(state.localKeyObj.publicKeyString);

    state.cipher = null;
    state.localSasConfirmed = false;
    state.remoteSasConfirmed = false;
    state.dataChannelOpen = false;
    state.startedChatTransfers.clear();
    $("btn-receiver-confirm-sas").disabled = false;
    $("btn-receiver-confirm-sas").textContent = "Confirm Match";
    $("receiver-sas-box").classList.add("hidden");

    state.sessionId = res.session_id;
    state.token = res.receiver_token;
    state.peerPublicKey = res.sender_public_key || hintSenderPk;
    state.peerLabel = res.sender_label || "Sender";

    // If sender used a different algo than our default, regenerate to match if needed
    if (state.peerPublicKey) {
      const peerAlgo = state.peerPublicKey.split(":")[0];
      if (peerAlgo !== state.localKeyObj.algo) {
        state.localKeyObj = await generateEphemeralKeyPair(peerAlgo);
      }
    }

    $("receiver-session-empty").classList.add("hidden");
    $("receiver-session-info").classList.remove("hidden");
    $("receiver-sender-name").textContent = res.sender_label || "Sender";
    $("receiver-approval-state").textContent = "Waiting for sender approval...";
    $("receiver-peer-badge").textContent = "Pending approval";
    renderIncomingFiles(res.files || []);

    await initSignaling("receiver", wsUrl);
    startApprovalPolling();
    showToast("Connection request sent. Waiting for sender approval.", "info");
  } catch (err) {
    setConnectionBadge("Error", "error");
    showToast(err.message, "error");
  }
}

function renderIncomingFiles(files) {
  const list = $("receiver-file-list");
  list.innerHTML = "";
  for (const f of files) {
    const li = document.createElement("li");
    li.className = "file-item";
    const meta = document.createElement("div");
    meta.className = "file-meta";
    const name = document.createElement("span");
    name.className = "file-name";
    name.textContent = f.name;
    const sub = document.createElement("span");
    sub.className = "file-sub";
    sub.textContent = `${formatBytes(f.size)} · ${f.type || "application/octet-stream"}`;
    meta.append(name, sub);
    li.appendChild(meta);
    list.appendChild(li);
  }
}

function startApprovalPolling() {
  stopApprovalPolling();
  state.statusPollId = setInterval(async () => {
    if (!state.sessionId || !state.token) return;
    try {
      const st = await fetchSessionStatus(state.sessionId, state.token);
      if (st.status === "approved") {
        stopApprovalPolling();
        if (st.sender_public_key) state.peerPublicKey = st.sender_public_key;
        $("receiver-approval-state").textContent = "Approved — establishing P2P";
        $("receiver-peer-badge").textContent = "Approved";
        await prepareE2EE("receiver");
      } else if (st.status === "rejected") {
        stopApprovalPolling();
        $("receiver-approval-state").textContent = "Rejected by sender";
        setConnectionBadge("Rejected", "error");
        showToast("Sender rejected your connection request.", "error");
      }
    } catch {}
  }, 2000);
}

function stopApprovalPolling() {
  if (state.statusPollId) {
    clearInterval(state.statusPollId);
    state.statusPollId = null;
  }
}

/* -------------------- Signaling, WebRTC & E2EE -------------------- */

async function initSignaling(role, wsUrl = null) {
  if (state.connMgr) state.connMgr.close();
  const iceConfig = await fetchIceConfig();

  state.connMgr = new PeerConnectionManager({
    sessionId: state.sessionId,
    role,
    token: state.token,
    wsUrl,
    iceConfig,
    onSignalingEvent: async (msg) => {
      if (msg.type === "join_request" && role === "sender") {
        state.peerPublicKey = msg.receiver_public_key;
        state.peerLabel = msg.receiver_label || "Receiver";
        $("approval-detail").textContent = `${msg.receiver_label || "Peer"} wants to connect via ${msg.join_method === "qr" ? "QR invitation" : "4-digit code"}.`;
        $("approval-banner").classList.remove("hidden");
        $("pairing-status-text").textContent = "Approval needed";
        showToast("Incoming connection request!", "info");
      } else if (msg.type === "approval_result" && role === "receiver") {
        stopApprovalPolling();
        if (msg.approved) {
          if (msg.sender_public_key) state.peerPublicKey = msg.sender_public_key;
          $("receiver-approval-state").textContent = "Approved — establishing P2P";
          $("receiver-peer-badge").textContent = "Approved";
          await prepareE2EE("receiver");
        } else {
          $("receiver-approval-state").textContent = "Rejected by sender";
          setConnectionBadge("Rejected", "error");
          showToast("Connection rejected by sender.", "error");
        }
      } else if (msg.type === "sas_confirm" && msg.verified) {
        state.remoteSasConfirmed = true;
        maybeStartTransfer();
      } else if (msg.type === "peer_disconnected") {
        if (!state.dataChannelOpen) {
          showToast("Peer signaling reconnecting...", "info");
        }
      }
    },
    onConnectionState: (connState) => {
      if (connState === "connected" || connState === "completed") {
        setConnectionBadge("P2P Connected", "connected");
      } else if (connState === "disconnected") {
        setConnectionBadge("Reconnecting...", "pending");
      } else if (connState === "failed" || connState === "closed") {
        setConnectionBadge("Disconnected", "error");
        chatManager.handleDisconnected("Peer connection closed.");
        if (connState === "failed" && !iceConfig.turnConfigured) {
          showToast("P2P failed (strict NAT/firewall). Configure SANCHAR_TURN_URLS for relay fallback.", "error");
        }
      }
    },
    onConnectionPath: (pathInfo) => {
      const badge = $("connection-path-badge");
      badge.textContent = pathInfo.mode;
      badge.title = `Local: ${pathInfo.localType}, Remote: ${pathInfo.remoteType}`;
    },
    onDataChannel: (dc) => {
      dc.onopen = () => {
        state.dataChannelOpen = true;
        setConnectionBadge("Encrypted P2P", "connected");
        attachTransferEngine(dc);
        chatManager.attachChannel({
          dc,
          cipher: state.cipher,
          localSenderId: state.deviceLabel,
          peerLabel: state.peerLabel,
          authorized: true,
        });
        maybeStartTransfer();
      };
      dc.onclose = () => {
        state.dataChannelOpen = false;
        chatManager.handleDisconnected("DataChannel closed.");
      };
    },
    onError: (err) => showToast(err.message, "error"),
  });

  await state.connMgr.connectSignaling();
}

async function prepareE2EE(role) {
  if (!state.peerPublicKey || !state.localKeyObj) return;
  if (state.cipher) return;

  state.cipher = await deriveSessionSecurity({
    localKeyObj: state.localKeyObj,
    peerPublicKeyString: state.peerPublicKey,
    sessionId: state.sessionId,
    role,
  });

  if (role === "sender") {
    $("sender-sas-code").textContent = state.cipher.sas;
    $("sender-sas-box").classList.remove("hidden");
  } else {
    $("receiver-sas-code").textContent = state.cipher.sas;
    $("receiver-sas-box").classList.remove("hidden");
    if ("showSaveFilePicker" in window) {
      $("btn-choose-save-dir").classList.remove("hidden");
    }
  }
}

function attachTransferEngine(dc) {
  if (!state.cipher) return;
  state.transferEngine = new FileTransferEngine({
    dc,
    cipher: state.cipher,
    chunkSize: state.chunkSize,
    onChatFrame: (plaintext, aad) => chatManager.handleIncomingFrame(plaintext, aad),
    requestSaveHandle: async (fileMeta) => {
      if (state.saveFileHandle) {
        const h = state.saveFileHandle;
        state.saveFileHandle = null;
        return h;
      }
      return null;
    },
    onProgress: (p) => {
      if (!state.startedChatTransfers.has(p.transferId)) {
        state.startedChatTransfers.add(p.transferId);
        chatManager.recordFileTransferEvent(
          CHAT_TYPES.FILE_TRANSFER_STARTED,
          { transferId: p.transferId, fileName: p.fileName, fileSize: p.fileSize },
          p.direction === "send"
        );
      }
      chatManager.updateFileTransferProgress(p.transferId, p.percentage, formatSpeed(p.currentSpeed));

      $("transfer-dashboard").classList.remove("hidden");
      $("transfer-file-name").textContent = `${p.fileName} (${(p.fileIndex || 0) + 1}/${p.totalFiles || 1})`;
      const fill = $("transfer-progress-fill");
      fill.style.width = `${p.percentage.toFixed(1)}%`;
      fill.classList.toggle("is-active", p.percentage < 100);
      fill.classList.toggle("is-complete", p.percentage >= 100);
      $("stat-percent").textContent = `${p.percentage.toFixed(1)}%`;
      $("stat-speed").textContent = formatSpeed(p.currentSpeed);
      $("stat-transferred").textContent = `${formatBytes(p.transferred)} / ${formatBytes(p.fileSize)}`;
      $("stat-eta").textContent = formatDuration(p.etaSeconds);
    },
    onFileComplete: (res) => {
      $("completed-files-wrap").classList.remove("hidden");
      const li = document.createElement("li");
      li.className = "file-item";

      const meta = document.createElement("div");
      meta.className = "file-meta";
      const nameEl = document.createElement("span");
      nameEl.className = "file-name";
      nameEl.textContent = `${res.fileName} (${formatBytes(res.fileSize)})`;
      const hashEl = document.createElement("span");
      hashEl.className = "file-sub";
      hashEl.textContent = `SHA-256: ${res.sha256.slice(0, 16)}... · Verified`;
      meta.append(nameEl, hashEl);
      li.appendChild(meta);

      if (res.downloadUrl) {
        const a = document.createElement("a");
        a.href = res.downloadUrl;
        a.download = res.fileName;
        a.className = "btn btn-primary btn-sm";
        a.textContent = "Save File";
        li.appendChild(a);
        // Trigger automatic download for convenience
        a.click();
      } else if (res.savedToDisk) {
        const tag = document.createElement("span");
        tag.className = "badge-e2ee";
        tag.textContent = "Saved to Disk";
        li.appendChild(tag);
      }

      $("completed-files-list").appendChild(li);
      chatManager.recordFileTransferEvent(
        CHAT_TYPES.FILE_TRANSFER_COMPLETED,
        {
          transferId: res.transferId,
          fileName: res.fileName,
          fileSize: res.fileSize,
          sha256: res.sha256,
        },
        res.direction === "send"
      );
      showToast(`Verified: ${res.fileName}`, "success");
    },
    onTransferError: (err) => {
      chatManager.addSystemEvent(`Transfer error: ${err.message}`);
      showToast(err.message, "error");
    },
    onCancelled: (who) => {
      showToast(`Transfer cancelled (${who}).`, "info");
    },
  });
}

async function maybeStartTransfer() {
  if (
    state.mode === "send" &&
    state.localSasConfirmed &&
    state.remoteSasConfirmed &&
    state.dataChannelOpen &&
    state.transferEngine &&
    state.files.length > 0
  ) {
    $("transfer-dashboard").classList.remove("hidden");
    try {
      await state.transferEngine.sendFiles(state.files);
    } catch (err) {
      showToast(err.message, "error");
    }
  }
}

/* -------------------- QR Camera Scanner -------------------- */

async function startQrScanner() {
  if (!("BarcodeDetector" in window)) {
    showToast("Camera QR scanning is not supported in this browser; paste the invite link below.", "info");
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    state.qrStream = stream;
    const video = $("qr-video");
    video.srcObject = stream;
    await video.play();
    $("qr-scanner-wrap").classList.remove("hidden");

    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    const scanLoop = async () => {
      if (!state.qrStream) return;
      try {
        const codes = await detector.detect(video);
        if (codes.length > 0) {
          const parsed = parseInvitationInput(codes[0].rawValue);
          if (parsed) {
            stopQrScanner();
            await handleJoinWithInvitation(parsed);
            return;
          }
        }
      } catch {}
      state.qrScanRaf = requestAnimationFrame(scanLoop);
    };
    state.qrScanRaf = requestAnimationFrame(scanLoop);
  } catch (err) {
    showToast(`Camera error: ${err.message}`, "error");
  }
}

function stopQrScanner() {
  if (state.qrScanRaf) cancelAnimationFrame(state.qrScanRaf);
  state.qrScanRaf = null;
  if (state.qrStream) {
    state.qrStream.getTracks().forEach((t) => t.stop());
    state.qrStream = null;
  }
  $("qr-scanner-wrap").classList.add("hidden");
}

/* -------------------- Reset & Cleanup -------------------- */

async function closeCurrentSession() {
  stopCodeCountdown();
  stopApprovalPolling();
  stopQrScanner();
  const sid = state.sessionId;
  const tok = state.token;
  const isSend = state.mode === "send";

  state.connMgr?.close();
  state.connMgr = null;
  state.transferEngine = null;
  state.cipher = null;
  state.sessionId = null;
  state.token = null;
  state.dataChannelOpen = false;
  state.localSasConfirmed = false;
  state.remoteSasConfirmed = false;
  state.startedChatTransfers.clear();
  state.chatCollapsed = false;
  state.unreadChatCount = 0;
  chatManager.clearSession();
  $("chat-panel").classList.add("hidden");
  $("btn-toggle-chat").classList.add("hidden");
  $("chat-unread-badge").classList.add("hidden");

  if (isSend && sid && tok) {
    await deleteSession(sid, tok);
  }

  $("pairing-active").classList.add("hidden");
  $("pairing-empty").classList.remove("hidden");
  $("approval-banner").classList.add("hidden");
  $("sender-sas-box").classList.add("hidden");
  $("btn-close-session").classList.add("hidden");
  $("pairing-status-text").textContent = "Waiting for files";
  setConnectionBadge("Idle", "idle");
  renderFileList();
}

/* -------------------- Initialization & Events -------------------- */

function bindEvents() {
  $("tab-send").addEventListener("click", () => switchMode("send"));
  $("tab-receive").addEventListener("click", () => switchMode("receive"));

  const dropZone = $("drop-zone");
  const fileInput = $("file-input");

  $("btn-browse").addEventListener("click", (e) => {
    e.stopPropagation();
    fileInput.click();
  });
  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    if (e.dataTransfer?.files?.length) addFiles(e.dataTransfer.files);
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files?.length) addFiles(fileInput.files);
    fileInput.value = "";
  });

  $("btn-create-session").addEventListener("click", handleCreateSession);
  $("btn-close-session").addEventListener("click", closeCurrentSession);
  $("btn-regenerate").addEventListener("click", handleRegenerate);

  $("btn-copy-code").addEventListener("click", async () => {
    const code = $("pairing-code").textContent;
    await navigator.clipboard?.writeText(code).catch(() => {});
    showToast("4-digit code copied.", "success");
  });
  $("btn-copy-link").addEventListener("click", async () => {
    if (state.invitationUrl) {
      await navigator.clipboard?.writeText(state.invitationUrl).catch(() => {});
      showToast("Invitation link copied.", "success");
    }
  });

  $("btn-approve").addEventListener("click", () => handleSenderApproval(true));
  $("btn-reject").addEventListener("click", () => handleSenderApproval(false));

  $("btn-sender-confirm-sas").addEventListener("click", async () => {
    state.localSasConfirmed = true;
    $("btn-sender-confirm-sas").disabled = true;
    $("btn-sender-confirm-sas").textContent = "Waiting for receiver SAS confirmation...";
    try {
      if (state.connMgr && (!state.connMgr.ws || state.connMgr.ws.readyState !== WebSocket.OPEN)) {
        await state.connMgr.connectSignaling();
      }
      state.connMgr?.sendSignaling("sas_confirm", { verified: true });
    } catch (err) {
      showToast(err.message, "error");
    }
    maybeStartTransfer();
  });

  $("btn-receiver-confirm-sas").addEventListener("click", async () => {
    state.localSasConfirmed = true;
    $("btn-receiver-confirm-sas").disabled = true;
    $("btn-receiver-confirm-sas").textContent = "SAS Confirmed";
    try {
      if (state.connMgr && (!state.connMgr.ws || state.connMgr.ws.readyState !== WebSocket.OPEN)) {
        await state.connMgr.connectSignaling();
      }
      state.connMgr?.sendSignaling("sas_confirm", { verified: true });
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.addEventListener("visibilitychange", () => {
    if (
      document.visibilityState === "visible" &&
      state.connMgr &&
      !state.connMgr._closed &&
      (!state.connMgr.ws || state.connMgr.ws.readyState === WebSocket.CLOSED)
    ) {
      state.connMgr.connectSignaling().catch(() => {});
    }
  });

  $("btn-choose-save-dir").addEventListener("click", async () => {
    try {
      const name = $("receiver-file-list").querySelector(".file-name")?.textContent || "sanchar-download";
      state.saveFileHandle = await window.showSaveFilePicker({ suggestedName: name });
      showToast("Disk streaming target selected.", "success");
    } catch {}
  });

  $("btn-join-code").addEventListener("click", handleJoinWithCode);
  $("btn-join-link").addEventListener("click", () => {
    const parsed = parseInvitationInput($("input-invite-url").value);
    handleJoinWithInvitation(parsed);
  });
  $("btn-scan-qr").addEventListener("click", startQrScanner);
  $("btn-stop-scan").addEventListener("click", stopQrScanner);

  $("btn-cancel-transfer").addEventListener("click", async () => {
    await state.transferEngine?.cancel();
  });

  const toggleChatDrawer = (forceCollapse = null) => {
    const panel = $("chat-panel");
    const nextCollapsed = forceCollapse !== null ? forceCollapse : !state.chatCollapsed;
    state.chatCollapsed = nextCollapsed;
    panel.classList.toggle("collapsed", nextCollapsed);
    $("btn-toggle-chat").setAttribute("aria-expanded", String(!nextCollapsed));
    if (!nextCollapsed) {
      state.unreadChatCount = 0;
      $("chat-unread-badge").classList.add("hidden");
    }
  };
  $("btn-toggle-chat").addEventListener("click", () => toggleChatDrawer());
  $("btn-collapse-chat").addEventListener("click", () => toggleChatDrawer(true));

  // Settings Modal
  const dialog = $("settings-dialog");
  $("btn-settings").addEventListener("click", async () => {
    $("setting-device-label").value = state.deviceLabel;
    $("setting-chunk-size").value = String(state.chunkSize);
    $("setting-fs-info").textContent =
      "showSaveFilePicker" in window
        ? "Supported (direct disk streaming enabled for 1 GB+ files)"
        : "Not supported in this browser (using Blob fallback)";
    const ice = await fetchIceConfig();
    $("setting-ice-info").textContent = ice.turnConfigured
      ? "STUN + TURN relay configured"
      : "STUN only (configure SANCHAR_TURN_URLS for symmetric NAT fallback)";
    dialog.showModal();
  });
  $("btn-close-settings").addEventListener("click", () => dialog.close());
  $("btn-save-settings").addEventListener("click", () => {
    const newLabel = $("setting-device-label").value.trim();
    if (newLabel) {
      state.deviceLabel = newLabel.slice(0, 48);
      localStorage.setItem("sanchar_label", state.deviceLabel);
    }
    state.chunkSize = Number($("setting-chunk-size").value) || DEFAULT_CHUNK_SIZE;
    localStorage.setItem("sanchar_chunk_size", String(state.chunkSize));
    state.transferEngine?.setChunkSize(state.chunkSize);
    dialog.close();
    showToast("Settings saved.", "success");
  });
}

function checkUrlFragmentInvite() {
  if (location.hash && location.hash.includes("sid=") && location.hash.includes("inv=")) {
    const parsed = parseInvitationInput(location.hash);
    if (parsed) {
      switchMode("receive");
      // Clear fragment from address bar after reading so secret isn't left in history
      history.replaceState(null, "", location.pathname);
      handleJoinWithInvitation(parsed);
    }
  }
}

chatUI = new ChatUI({
  elements: {
    panel: $("chat-panel"),
    toggleBtn: $("btn-toggle-chat"),
    statusPill: $("chat-status-pill"),
    typingIndicator: $("chat-typing-indicator"),
    list: $("chat-messages"),
    scrollBtn: $("btn-chat-scroll-latest"),
    modeTextBtn: $("btn-chat-mode-text"),
    modeCodeBtn: $("btn-chat-mode-code"),
    langSelect: $("chat-lang-select"),
    input: $("chat-input"),
    sendBtn: $("btn-chat-send"),
  },
  chatManager,
  onToast: showToast,
});

bindEvents();
checkUrlFragmentInvite();
