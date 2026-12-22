/**
 * WebRTC Connection Engine + WebSocket Signaling Client.
 * Attempts direct P2P first via STUN; falls back to TURN relay when configured.
 */

import { randomId } from "./utils.js";

export async function fetchIceConfig() {
  const resp = await fetch("/api/ice-config");
  if (!resp.ok) {
    return { iceServers: [{ urls: ["stun:stun.l.google.com:19302"] }], turnConfigured: false };
  }
  return resp.json();
}

export class PeerConnectionManager {
  constructor({
    sessionId,
    role,
    token,
    wsUrl = null,
    iceConfig = null,
    onSignalingEvent = () => {},
    onConnectionState = () => {},
    onConnectionPath = () => {},
    onDataChannel = () => {},
    onError = () => {},
  }) {
    this.sessionId = sessionId;
    this.role = role;
    this.token = token;
    this.wsUrl =
      wsUrl || `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws/signaling`;
    this.iceConfig = iceConfig;
    this.onSignalingEvent = onSignalingEvent;
    this.onConnectionState = onConnectionState;
    this.onConnectionPath = onConnectionPath;
    this.onDataChannel = onDataChannel;
    this.onError = onError;

    this.ws = null;
    this.pc = null;
    this.dc = null;
    this._pendingCandidates = [];
    this._remoteDescSet = false;
    this._pingTimer = null;
    this._reconnectTimer = null;
    this._iceRestartTimer = null;
    this._reconnectAttempts = 0;
    this._closed = false;
  }

  async connectSignaling() {
    if (!this.iceConfig) {
      this.iceConfig = await fetchIceConfig();
    }
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }

    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      let settled = false;

      ws.onopen = () => {
        ws.send(
          JSON.stringify({
            type: "auth",
            session_id: this.sessionId,
            role: this.role,
            token: this.token,
          })
        );
      };

      ws.onmessage = async (event) => {
        let msg;
        try {
          msg = JSON.parse(event.data);
        } catch {
          return;
        }

        if (msg.type === "auth_ok") {
          this._reconnectAttempts = 0;
          if (!settled) {
            settled = true;
            this._startPing();
            resolve(msg);
          }
          return;
        }

        if (msg.type === "error") {
          if (!settled) {
            settled = true;
            reject(new Error(msg.error || "Signaling auth failed."));
          } else {
            this.onError(new Error(msg.error || "Signaling error."));
          }
          return;
        }

        await this._handleSignalingMessage(msg);
      };

      ws.onerror = () => {
        if (!settled) {
          settled = true;
          reject(new Error("WebSocket signaling connection failed."));
        }
      };

      ws.onclose = () => {
        this._stopPing();
        if (!this._closed) {
          this.onSignalingEvent({ type: "ws_closed" });
          this._scheduleReconnect();
        }
      };
    });
  }

  _scheduleReconnect() {
    if (this._closed || this._reconnectTimer || this._reconnectAttempts >= 6) return;
    const delayMs = Math.min(8000, 1000 * Math.pow(2, this._reconnectAttempts));
    this._reconnectAttempts += 1;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      if (!this._closed && (!this.ws || this.ws.readyState === WebSocket.CLOSED)) {
        this.connectSignaling().catch(() => {});
      }
    }, delayMs);
  }

  _startPing() {
    this._stopPing();
    this._pingTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
      }
    }, 12000);
  }

  _stopPing() {
    if (this._pingTimer) {
      clearInterval(this._pingTimer);
      this._pingTimer = null;
    }
  }

  sendSignaling(type, body = {}) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error("Signaling WebSocket is not connected.");
    }
    this.ws.send(
      JSON.stringify({
        type,
        msg_id: randomId(12),
        ...body,
      })
    );
  }

  _ensurePeerConnection() {
    if (this.pc) return this.pc;

    const pc = new RTCPeerConnection({
      iceServers: this.iceConfig?.iceServers || [{ urls: "stun:stun.l.google.com:19302" }],
      iceCandidatePoolSize: 4,
    });
    this.pc = pc;
    this._remoteDescSet = false;
    this._pendingCandidates = [];

    pc.onicecandidate = (event) => {
      if (event.candidate && this.ws?.readyState === WebSocket.OPEN) {
        this.sendSignaling("ice", { candidate: event.candidate.toJSON() });
      }
    };

    pc.oniceconnectionstatechange = async () => {
      const state = pc.iceConnectionState;
      this.onConnectionState(state);
      if (state === "connected" || state === "completed") {
        this._clearIceRestartTimer();
        await this._inspectConnectionPath();
      } else if (state === "disconnected" && this.role === "sender" && !this._closed) {
        this._scheduleIceRestart(4000);
      } else if (state === "failed" && this.role === "sender" && !this._closed) {
        this._clearIceRestartTimer();
        await this._triggerIceRestart();
      }
    };

    pc.onconnectionstatechange = () => {
      this.onConnectionState(pc.connectionState);
      if (pc.connectionState === "connected") {
        this._clearIceRestartTimer();
        this._inspectConnectionPath();
      }
    };

    if (this.role === "receiver") {
      pc.ondatachannel = (event) => {
        this._setupDataChannel(event.channel);
      };
    }

    return pc;
  }

  _setupDataChannel(channel) {
    this.dc = channel;
    channel.binaryType = "arraybuffer";
    this.onDataChannel(channel);
  }

  async startAsSender() {
    const pc = this._ensurePeerConnection();
    const dc = pc.createDataChannel("sanchar-transfer", { ordered: true });
    this._setupDataChannel(dc);

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    this.sendSignaling("offer", { sdp: pc.localDescription.toJSON() });
  }

  async _handleSignalingMessage(msg) {
    if (msg.type === "offer") {
      const pc = this._ensurePeerConnection();
      await pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
      this._remoteDescSet = true;
      await this._flushPendingCandidates();

      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      this.sendSignaling("answer", { sdp: pc.localDescription.toJSON() });
      return;
    }

    if (msg.type === "answer") {
      if (!this.pc) return;
      await this.pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
      this._remoteDescSet = true;
      await this._flushPendingCandidates();
      return;
    }

    if (msg.type === "ice") {
      const candidate = new RTCIceCandidate(msg.candidate);
      if (this._remoteDescSet && this.pc) {
        await this.pc.addIceCandidate(candidate).catch(() => {});
      } else {
        this._pendingCandidates.push(candidate);
      }
      return;
    }

    // Forward app-level signaling events (join_request, approval_result, sas_confirm, peer_ready, peer_disconnected)
    this.onSignalingEvent(msg);
  }

  async _flushPendingCandidates() {
    if (!this.pc || !this._remoteDescSet) return;
    const queue = this._pendingCandidates.splice(0);
    for (const c of queue) {
      await this.pc.addIceCandidate(c).catch(() => {});
    }
  }

  async _inspectConnectionPath() {
    if (!this.pc) return;
    try {
      const stats = await this.pc.getStats();
      let selectedPair = null;
      const candidates = new Map();

      stats.forEach((report) => {
        if (report.type === "local-candidate" || report.type === "remote-candidate") {
          candidates.set(report.id, report);
        } else if (report.type === "candidate-pair" && report.state === "succeeded" && report.nominated) {
          selectedPair = report;
        }
      });

      if (!selectedPair) {
        stats.forEach((report) => {
          if (report.type === "transport" && report.selectedCandidatePairId) {
            selectedPair = stats.get(report.selectedCandidatePairId);
          }
        });
      }

      if (selectedPair) {
        const local = candidates.get(selectedPair.localCandidateId);
        const remote = candidates.get(selectedPair.remoteCandidateId);
        const isRelay = local?.candidateType === "relay" || remote?.candidateType === "relay";
        this.onConnectionPath({
          mode: isRelay ? "TURN Relay" : "Direct P2P",
          isRelay,
          localType: local?.candidateType || "unknown",
          remoteType: remote?.candidateType || "unknown",
        });
      }
    } catch {
      // Ignore stats errors on unsupported browsers
    }
  }

  _clearIceRestartTimer() {
    if (this._iceRestartTimer) {
      clearTimeout(this._iceRestartTimer);
      this._iceRestartTimer = null;
    }
  }

  _scheduleIceRestart(delayMs) {
    if (this._iceRestartTimer || this._closed) return;
    this._iceRestartTimer = setTimeout(() => {
      this._iceRestartTimer = null;
      if (this.pc && this.pc.iceConnectionState === "disconnected" && !this._closed) {
        this._triggerIceRestart();
      }
    }, delayMs);
  }

  async _triggerIceRestart() {
    if (!this.pc || this._closed) return;
    try {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        await this.connectSignaling();
      }
      const offer = await this.pc.createOffer({ iceRestart: true });
      await this.pc.setLocalDescription(offer);
      this.sendSignaling("offer", { sdp: this.pc.localDescription.toJSON() });
    } catch (err) {
      this.onError(err);
    }
  }

  resetPeerConnection() {
    this._clearIceRestartTimer();
    this._remoteDescSet = false;
    this._pendingCandidates = [];
    try {
      this.dc?.close();
    } catch {}
    try {
      this.pc?.close();
    } catch {}
    this.dc = null;
    this.pc = null;
  }

  close() {
    this._closed = true;
    this._stopPing();
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    this.resetPeerConnection();
    try {
      this.ws?.close();
    } catch {}
    this.ws = null;
  }
}
