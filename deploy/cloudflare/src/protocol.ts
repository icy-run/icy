// The parts of icy's relay protocol an inbox needs: the frames, and the exact bytes each signature
// covers. It mirrors crates/icy-types/src/relay.rs and crates/icy-approve/src/crypto.rs, and
// test/protocol.test.ts holds it to fixed bytes.

export type FinalVerdict = "allow" | "deny";
export type Verdict = FinalVerdict | "ask";

export interface ApprovalEvent {
  call_id: string;
  canonical_diff: {
    namespaced_tool: string;
    upstream: string;
    tool: string;
    canonical_args: unknown;
    resolved_paths: { canonical: string }[];
    resolved_urls: { normalized: string }[];
    money: { amount: string; currency: string } | null;
  };
  provenance: { source_id: string; kind: string; trust: string; sens: string }[];
  taint_state: { trust: string; sens: string; tainted_sources: string[] };
  body_sha256: string;
  expires_at: string;
}

export interface AuditRow {
  call_id: string;
  agent_id: string;
  namespaced_tool: string;
  final_verdict: Verdict;
  approved_by: string | null;
  created_at: string;
}

export type DeviceFrame =
  | { type: "auth_challenge_response"; payload: { device_id: string; nonce: string; device_sig: string } }
  | { type: "heartbeat"; payload: { device_id: string; sent_at: string } }
  | { type: "approval_request"; payload: ApprovalEvent }
  | { type: "audit_batch"; payload: AuditRow[] }
  | { type: "session_paused"; payload: { session_id: string; reason: string } }
  | { type: "pin_diff_request"; payload: { pin_request_id: string; upstream: string; expires_at: string } };

const VERDICT_TAG = { allow: 0, deny: 2 } as const;

/**
 * How sure icy can be of who answered. icy knows four strengths: sms, discord, totp and passkey. A
 * pasted token is none of them, so the inbox claims the weakest. icy takes a single answer at that
 * strength, and refuses it for a standing approval or for a changed tool description.
 */
const AUTH_STRENGTH = { name: "sms", tag: 0 } as const;

const utf8 = new TextEncoder();

export const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

/** Decodes exactly `length` bytes of hex, or returns null. */
export const fromHex = (hex: unknown, length: number): Uint8Array<ArrayBuffer> | null => {
  if (typeof hex !== "string" || hex.length !== length * 2 || !/^[0-9a-f]*$/i.test(hex)) return null;
  return Uint8Array.from({ length }, (_, i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16));
};

const concat = (...parts: Uint8Array[]): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
};

/** A string as its UTF-8 bytes behind their length, a big-endian u64. */
const lengthPrefixed = (text: string): Uint8Array => {
  const bytes = utf8.encode(text);
  const length = new Uint8Array(8);
  new DataView(length.buffer).setBigUint64(0, BigInt(bytes.length));
  return concat(length, bytes);
};

/** A time as big-endian seconds (i64) and nanoseconds (u32). JavaScript has milliseconds. */
const timestamp = (ms: number): Uint8Array => {
  const seconds = Math.floor(ms / 1000);
  const out = new Uint8Array(12);
  const view = new DataView(out.buffer);
  view.setBigInt64(0, BigInt(seconds));
  view.setUint32(8, (ms - seconds * 1000) * 1_000_000);
  return out;
};

const uuidBytes = (uuid: string): Uint8Array => {
  const bytes = fromHex(uuid.replaceAll("-", ""), 16);
  if (!bytes) throw new Error("not a UUID");
  return bytes;
};

export const authChallengeBytes = (deviceId: string, nonce: Uint8Array) =>
  concat(utf8.encode("icy.v1.auth_challenge\0"), lengthPrefixed(deviceId), nonce);

export const approvalDecisionBytes = (
  callId: string,
  verdict: FinalVerdict,
  bodySha256: Uint8Array,
  decidedBy: string,
  decidedAt: number,
) =>
  concat(
    utf8.encode("icy.v1.approval_decision\0"),
    uuidBytes(callId),
    Uint8Array.of(VERDICT_TAG[verdict]),
    bodySha256,
    Uint8Array.of(AUTH_STRENGTH.tag),
    lengthPrefixed(decidedBy),
    timestamp(decidedAt),
    Uint8Array.of(0), // no standing approval
  );

/** Always the global scope: the inbox freezes everything or nothing. */
export const freezeCommandBytes = (active: boolean, issuedAt: number) =>
  concat(
    utf8.encode("icy.v1.freeze_command\0"),
    Uint8Array.of(0),
    Uint8Array.of(active ? 1 : 0),
    timestamp(issuedAt),
  );

const toDevice = (type: string, payload: object) =>
  JSON.stringify({ direction: "cloud_to_device", frame: { type, payload } });

const sign = async (key: CryptoKey, bytes: Uint8Array<ArrayBuffer>) =>
  toHex(new Uint8Array(await crypto.subtle.sign("Ed25519", key, bytes)));

export const challengeFrame = (nonce: Uint8Array) => toDevice("auth_challenge", { nonce: toHex(nonce) });

export const decisionFrame = async (
  key: CryptoKey,
  callId: string,
  verdict: FinalVerdict,
  bodySha256: string,
  decidedBy: string,
  decidedAt: number,
) => {
  const body = fromHex(bodySha256, 32);
  if (!body) throw new Error("body_sha256 is not 32 bytes of hex");
  return toDevice("approval_decision", {
    call_id: callId,
    verdict,
    body_sha256: bodySha256,
    auth_strength: AUTH_STRENGTH.name,
    decided_by: decidedBy,
    decided_at: new Date(decidedAt).toISOString(),
    grant: null,
    cloud_sig: await sign(key, approvalDecisionBytes(callId, verdict, body, decidedBy, decidedAt)),
  });
};

export const freezeFrame = async (key: CryptoKey, active: boolean, issuedAt: number) =>
  toDevice("freeze_command", {
    scope: { kind: "global" },
    active,
    issued_at: new Date(issuedAt).toISOString(),
    cloud_sig: await sign(key, freezeCommandBytes(active, issuedAt)),
  });

/** Reads one frame from a device, or null if it isn't one. */
export const parseDeviceFrame = (text: string): DeviceFrame | null => {
  try {
    const envelope = JSON.parse(text);
    if (envelope?.direction !== "device_to_cloud") return null;
    const frame = envelope.frame;
    return typeof frame?.type === "string" && typeof frame.payload === "object" && frame.payload !== null
      ? frame
      : null;
  } catch {
    return null;
  }
};
