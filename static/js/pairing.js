/**
 * Pairing client: 4-digit rotating code + QR invitation URL fragment handling + sender approval.
 */

import { randomId, sha256HexString } from "./utils.js";

export async function createTransferSession({ senderLabel, senderPublicKey, files }) {
  const inviteSecret = randomId(24);
  const inviteCommitment = await sha256HexString(inviteSecret);

  const resp = await fetch("/api/sessions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      sender_label: senderLabel,
      sender_public_key: senderPublicKey,
      invite_commitment: inviteCommitment,
      files: files.map((f) => ({ name: f.name, size: f.size, type: f.type || "application/octet-stream" })),
    }),
  });

  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || "Failed to create transfer session.");
  }

  return {
    ...data,
    inviteSecret,
  };
}

export function buildInvitationUrl({ sessionId, senderPublicKey, inviteSecret, expiresAt }) {
  const wsProto = location.protocol === "https:" ? "wss:" : "ws:";
  const wsUrl = `${wsProto}//${location.host}/ws/signaling`;
  const params = new URLSearchParams({
    v: "1",
    sid: sessionId,
    ws: wsUrl,
    pk: senderPublicKey,
    inv: inviteSecret,
    exp: String(Math.floor(expiresAt)),
  });
  return `${location.origin}/#${params.toString()}`;
}

export function parseInvitationInput(raw) {
  if (!raw || typeof raw !== "string") return null;
  let fragment = raw.trim();
  const hashIdx = fragment.indexOf("#");
  if (hashIdx !== -1) {
    fragment = fragment.slice(hashIdx + 1);
  }
  const params = new URLSearchParams(fragment);
  const sid = params.get("sid");
  const inv = params.get("inv");
  const pk = params.get("pk");
  const v = params.get("v");
  const exp = Number(params.get("exp") || "0");
  const ws = params.get("ws") || "";

  if (!sid || !inv) return null;
  return { version: v || "1", sessionId: sid, inviteSecret: inv, senderPublicKey: pk, expiresAt: exp, wsUrl: ws };
}

export async function fetchSessionCode(sessionId, senderToken) {
  const resp = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/code`, {
    headers: { Authorization: `Bearer ${senderToken}` },
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || "Failed to refresh pairing code.");
  return data;
}

export async function regeneratePairing(sessionId, senderToken, { senderPublicKey, files }) {
  const inviteSecret = randomId(24);
  const inviteCommitment = await sha256HexString(inviteSecret);

  const resp = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/regenerate`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${senderToken}`,
    },
    body: JSON.stringify({
      invite_commitment: inviteCommitment,
      sender_public_key: senderPublicKey,
      files: files.map((f) => ({ name: f.name, size: f.size, type: f.type || "application/octet-stream" })),
    }),
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || "Failed to regenerate pairing.");
  return { ...data, inviteSecret };
}

export async function joinByCode({ code, receiverLabel, receiverPublicKey }) {
  const resp = await fetch("/api/sessions/join", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      method: "code",
      code,
      receiver_label: receiverLabel,
      receiver_public_key: receiverPublicKey,
    }),
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || "Failed to join with code.");
  return data;
}

export async function joinByQr({ sessionId, inviteSecret, receiverLabel, receiverPublicKey }) {
  const inviteProof = await sha256HexString(inviteSecret);
  const resp = await fetch("/api/sessions/join", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      method: "qr",
      session_id: sessionId,
      invite_proof: inviteProof,
      receiver_label: receiverLabel,
      receiver_public_key: receiverPublicKey,
    }),
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || "Failed to join via QR invitation.");
  return data;
}

export async function respondToJoinRequest(sessionId, senderToken, { approve, senderPublicKey }) {
  const resp = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/approve`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${senderToken}`,
    },
    body: JSON.stringify({ approve, sender_public_key: senderPublicKey }),
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || "Failed to send approval decision.");
  return data;
}

export async function fetchSessionStatus(sessionId, token) {
  const resp = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/status`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || "Failed to fetch session status.");
  return data;
}

export async function deleteSession(sessionId, senderToken) {
  await fetch(`/api/sessions/${encodeURIComponent(sessionId)}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${senderToken}` },
  }).catch(() => {});
}
