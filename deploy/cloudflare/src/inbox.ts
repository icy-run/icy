// The inbox: one Durable Object that holds the paired computers, what waits for an answer, and the
// key that signs the answers. Computers and open pages both connect by WebSocket, and hibernation
// lets the object sleep between messages, which keeps it inside Cloudflare's free plan.
import { DurableObject } from "cloudflare:workers";
import {
  authChallengeBytes,
  challengeFrame,
  decisionFrame,
  freezeFrame,
  fromHex,
  parseDeviceFrame,
  toHex,
} from "./protocol.ts";
import type { ApprovalEvent, AuditRow, DeviceFrame, FinalVerdict } from "./protocol.ts";
import type { Env } from "./worker.ts";

/** Who a socket belongs to. It survives hibernation, as the socket's attachment. */
type Peer =
  | { kind: "page" }
  | { kind: "stranger"; nonce: string; since: number }
  | { kind: "device"; deviceId: string };

type AskStatus = "pending" | "approved" | "denied" | "expired" | "disconnected";

const HANDSHAKE_MS = 10_000;
const MAX_STRANGERS = 20;
const MAX_ASK_BYTES = 1_000_000;
const KEEP_CLOSED_MS = 60 * 60 * 1000;
const KEEP_CALLS = 1000;
const KEEP_NOTICES = 50;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

const json = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: { "cache-control": "no-store" } });

const peerOf = (socket: WebSocket) => socket.deserializeAttachment() as Peer;

export class Inbox extends DurableObject<Env> {
  private readonly sql: SqlStorage;
  private key!: CryptoKey;
  private publicKey = "";

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    void ctx.blockConcurrencyWhile(async () => {
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS devices (
          id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, paired_at INTEGER NOT NULL,
          freeze_sent_at INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS asks (
          call_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, event TEXT NOT NULL, status TEXT NOT NULL,
          created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS calls (
          seq INTEGER PRIMARY KEY AUTOINCREMENT, agent TEXT NOT NULL, tool TEXT NOT NULL,
          verdict TEXT NOT NULL, approved_by TEXT, at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS notices (
          seq INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, at INTEGER NOT NULL);
      `);
      await this.loadKey();
    });
  }

  /** The key icy checks answers against. It is made once, and never leaves this object. */
  private async loadKey() {
    let jwk = await this.ctx.storage.get<JsonWebKey>("signing_key");
    if (!jwk) {
      const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
      jwk = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey;
      await this.ctx.storage.put("signing_key", jwk);
    }
    this.key = await crypto.subtle.importKey("jwk", jwk, "Ed25519", false, ["sign"]);
    const x = atob(jwk.x!.replaceAll("-", "+").replaceAll("_", "/"));
    this.publicKey = toHex(Uint8Array.from(x, (char) => char.charCodeAt(0)));
  }

  override async fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);
    const upgrade = request.headers.get("upgrade") === "websocket";

    if (pathname === "/v1/relay") {
      if (!upgrade) return json({ error: "icy connects here by WebSocket." }, 426);
      return this.acceptStranger();
    }
    // Everything below is the owner's: the Worker let only them through.
    if (pathname === "/api/events" && upgrade) return this.acceptPage();
    if (pathname === "/api/state" && request.method === "GET") return json(this.state());
    if (request.method !== "POST") return json({ error: "Not found." }, 404);

    const body = await request.json<Record<string, unknown>>().catch(() => null);
    if (!body) return json({ error: "Send JSON." }, 400);
    switch (pathname) {
      case "/api/answer":
        return this.answer(body);
      case "/api/freeze":
        return this.freeze(body);
      case "/api/devices":
        return this.pair(body);
      case "/api/devices/remove":
        return this.unpair(body);
      default:
        return json({ error: "Not found." }, 404);
    }
  }

  // --- The owner's page -------------------------------------------------------------------------

  private acceptPage() {
    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server, ["page"]);
    server.serializeAttachment({ kind: "page" } satisfies Peer);
    server.send(JSON.stringify(this.state()));
    return new Response(null, { status: 101, webSocket: client });
  }

  private state() {
    this.expire();
    const online = new Set(this.deviceSockets().map(([id]) => id));
    return {
      publicKey: this.publicKey,
      frozen: this.frozen().active,
      asks: this.sql
        .exec<{ event: string; device_id: string }>(
          "SELECT event, device_id FROM asks WHERE status = 'pending' ORDER BY created_at, rowid",
        )
        .toArray()
        .map((row) => ({ device: row.device_id, ...(JSON.parse(row.event) as ApprovalEvent) })),
      calls: this.sql
        .exec("SELECT seq, agent, tool, verdict, approved_by, at FROM calls ORDER BY seq DESC LIMIT 50")
        .toArray(),
      notices: this.sql.exec("SELECT seq, text, at FROM notices ORDER BY seq DESC LIMIT 5").toArray(),
      devices: this.sql
        .exec<{ id: string }>("SELECT id FROM devices ORDER BY paired_at")
        .toArray()
        .map(({ id }) => ({ id, online: online.has(id) })),
    };
  }

  private refreshPages() {
    const pages = this.ctx.getWebSockets("page");
    if (pages.length === 0) return;
    const state = JSON.stringify(this.state());
    for (const page of pages) this.send(page, state);
  }

  private async answer(body: Record<string, unknown>) {
    const { call_id: callId, verdict } = body;
    if (typeof callId !== "string" || (verdict !== "allow" && verdict !== "deny")) {
      return json({ error: "Name the call, and allow or deny." }, 400);
    }
    this.expire();
    const ask = this.sql
      .exec<{ event: string; device_id: string; status: AskStatus }>(
        "SELECT event, device_id, status FROM asks WHERE call_id = ?",
        callId,
      )
      .toArray()[0];
    if (!ask) return json({ error: "That request isn't here." }, 404);
    if (ask.status !== "pending") return json({ error: "That request is already closed." }, 409);
    const socket = this.socketOf(ask.device_id);
    if (!socket) return json({ error: "That computer isn't connected, so your answer can't reach it." }, 409);

    // Closed before anything is awaited, so two answers can't both be sent.
    this.close(callId, verdict === "allow" ? "approved" : "denied");
    const event = JSON.parse(ask.event) as ApprovalEvent;
    const frame = await decisionFrame(this.key, callId, verdict as FinalVerdict, event.body_sha256, "owner", Date.now());
    const sent = this.send(socket, frame);
    if (!sent) this.close(callId, "disconnected");
    this.refreshPages();
    return sent
      ? json({ ok: true })
      : json({ error: "That computer disconnected before your answer reached it." }, 409);
  }

  private frozen() {
    return this.ctx.storage.kv.get<{ active: boolean; at: number }>("freeze") ?? { active: false, at: 0 };
  }

  private async freeze(body: Record<string, unknown>) {
    if (typeof body.active !== "boolean") return json({ error: "Say whether to freeze." }, 400);
    // icy refuses a command older than the last one it took.
    const at = Math.max(Date.now(), this.frozen().at + 1);
    this.ctx.storage.kv.put("freeze", { active: body.active, at });
    // icy denies whatever was waiting when it freezes.
    if (body.active) this.sql.exec("UPDATE asks SET status = 'denied' WHERE status = 'pending'");
    for (const [deviceId, socket] of this.deviceSockets()) await this.syncFreeze(deviceId, socket);
    this.refreshPages();
    return json({ ok: true });
  }

  /**
   * Brings one computer up to date. A freeze is repeated on every connection. An unfreeze is sent
   * once, so an old one can't undo a freeze made later at the computer itself.
   */
  private async syncFreeze(deviceId: string, socket: WebSocket) {
    const { active, at } = this.frozen();
    const sentAt =
      this.sql.exec<{ at: number }>("SELECT freeze_sent_at AS at FROM devices WHERE id = ?", deviceId).toArray()[0]
        ?.at ?? 0;
    if (at === 0 || (!active && sentAt >= at)) return;
    if (this.send(socket, await freezeFrame(this.key, active, at))) {
      this.sql.exec("UPDATE devices SET freeze_sent_at = ? WHERE id = ?", at, deviceId);
    }
  }

  private async pair(body: Record<string, unknown>) {
    const { device_id: id } = body;
    const pubkey = fromHex(body.pubkey, 32);
    if (typeof id !== "string" || !/^[\x21-\x7e]{1,128}$/.test(id) || !pubkey) {
      return json({ error: "That pairing link is incomplete. Run icy login again." }, 400);
    }
    const existing = this.sql.exec<{ pubkey: string }>("SELECT pubkey FROM devices WHERE id = ?", id).toArray()[0];
    if (existing && existing.pubkey !== toHex(pubkey)) {
      return json({ error: "A computer with that name is paired with another key. Remove it first." }, 409);
    }
    // A computer paired later has nothing to unfreeze.
    const { active, at } = this.frozen();
    this.sql.exec(
      "INSERT OR IGNORE INTO devices (id, pubkey, paired_at, freeze_sent_at) VALUES (?, ?, ?, ?)",
      id,
      toHex(pubkey),
      Date.now(),
      active ? 0 : at,
    );
    this.refreshPages();
    return json({ ok: true });
  }

  private unpair(body: Record<string, unknown>) {
    const { device_id: id } = body;
    if (typeof id !== "string") return json({ error: "Name the computer." }, 400);
    this.sql.exec("DELETE FROM devices WHERE id = ?", id);
    this.dropDevice(id, "This computer was removed.");
    this.refreshPages();
    return json({ ok: true });
  }

  // --- icy --------------------------------------------------------------------------------------

  private async acceptStranger() {
    // Nobody is known yet, so a crowd at the door pushes out whoever has waited longest.
    const waiting = this.strangers().sort(([a], [b]) => a.since - b.since);
    for (const [, socket] of waiting.slice(0, Math.max(0, waiting.length - MAX_STRANGERS + 1))) {
      socket.close(1008, "Too many connections are waiting.");
    }
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server, ["icy"]);
    server.serializeAttachment({ kind: "stranger", nonce: toHex(nonce), since: Date.now() } satisfies Peer);
    server.send(challengeFrame(nonce));
    await this.wakeBy(Date.now() + HANDSHAKE_MS);
    return new Response(null, { status: 101, webSocket: client });
  }

  override async webSocketMessage(socket: WebSocket, message: string | ArrayBuffer) {
    const peer = peerOf(socket);
    if (peer.kind === "page") return;
    const text = typeof message === "string" ? message : new TextDecoder().decode(message);
    const frame = parseDeviceFrame(text);

    if (peer.kind === "stranger") {
      const deviceId = frame?.type === "auth_challenge_response" ? await this.recognise(peer, frame.payload) : null;
      if (!deviceId) return socket.close(1008, "This computer isn't paired with this inbox.");
      // Whatever it asked over an earlier connection can't be answered over this one.
      this.dropDevice(deviceId, "This computer connected again.");
      socket.serializeAttachment({ kind: "device", deviceId } satisfies Peer);
      await this.syncFreeze(deviceId, socket);
      return this.refreshPages();
    }

    if (frame && this.receive(peer.deviceId, frame, text.length)) {
      await this.wakeForAsks();
      this.refreshPages();
    }
  }

  /** The paired computer that signed this socket's nonce, or null. */
  private async recognise(
    peer: { nonce: string },
    { device_id: id, nonce, device_sig }: { device_id: string; nonce: string; device_sig: string },
  ) {
    const signature = fromHex(device_sig, 64);
    if (typeof id !== "string" || nonce !== peer.nonce || !signature) return null;
    const device = this.sql.exec<{ pubkey: string }>("SELECT pubkey FROM devices WHERE id = ?", id).toArray()[0];
    if (!device) return null;
    try {
      const key = await crypto.subtle.importKey("raw", fromHex(device.pubkey, 32)!, "Ed25519", false, ["verify"]);
      const good = await crypto.subtle.verify("Ed25519", key, signature, authChallengeBytes(id, fromHex(nonce, 32)!));
      return good ? id : null;
    } catch {
      return null;
    }
  }

  /** Takes in one frame, and says whether there is anything new to show. */
  private receive(deviceId: string, frame: DeviceFrame, size: number): boolean {
    switch (frame.type) {
      case "approval_request":
        return this.ask(deviceId, frame.payload, size);
      case "audit_batch":
        return this.record(frame.payload);
      case "session_paused":
        return this.notice(`icy paused a session: ${String(frame.payload.reason).slice(0, 300)}`);
      case "pin_diff_request":
        return this.notice(
          `The tools from ${String(frame.payload.upstream).slice(0, 100)} changed since icy first saw them, so icy blocks the changed ones. If you expected this, run icy pin refresh on ${deviceId}.`,
        );
      default:
        return false;
    }
  }

  private ask(deviceId: string, event: ApprovalEvent, size: number) {
    const expiresAt = Date.parse(event.expires_at);
    if (!UUID.test(event.call_id) || !fromHex(event.body_sha256, 32) || !(expiresAt > Date.now())) return false;
    if (size > MAX_ASK_BYTES) {
      return this.notice(`${deviceId} sent a request too large to show, so icy will deny it.`);
    }
    this.sql.exec(
      "INSERT OR IGNORE INTO asks (call_id, device_id, event, status, created_at, expires_at) VALUES (?, ?, ?, 'pending', ?, ?)",
      event.call_id,
      deviceId,
      JSON.stringify(event),
      Date.now(),
      expiresAt,
    );
    return true;
  }

  private record(rows: AuditRow[]) {
    if (!Array.isArray(rows) || rows.length === 0) return false;
    for (const row of rows) {
      this.sql.exec(
        "INSERT INTO calls (agent, tool, verdict, approved_by, at) VALUES (?, ?, ?, ?, ?)",
        String(row.agent_id),
        String(row.namespaced_tool),
        String(row.final_verdict),
        row.approved_by == null ? null : String(row.approved_by),
        String(row.created_at),
      );
      // Settled some other way, such as an answer in Telegram.
      if (row.final_verdict !== "ask") {
        const status = row.final_verdict === "allow" ? "approved" : "denied";
        this.sql.exec("UPDATE asks SET status = ? WHERE status = 'pending' AND call_id = ?", status, String(row.call_id));
      }
    }
    this.sql.exec("DELETE FROM calls WHERE seq <= (SELECT MAX(seq) FROM calls) - ?", KEEP_CALLS);
    return true;
  }

  private notice(text: string) {
    this.sql.exec("INSERT INTO notices (text, at) VALUES (?, ?)", text, Date.now());
    this.sql.exec("DELETE FROM notices WHERE seq <= (SELECT MAX(seq) FROM notices) - ?", KEEP_NOTICES);
    return true;
  }

  override webSocketClose(socket: WebSocket) {
    this.gone(socket);
  }

  override webSocketError(socket: WebSocket) {
    this.gone(socket);
  }

  /** An ask can't be answered here once its connection drops: icy denies it, or another channel settles it. */
  private gone(socket: WebSocket) {
    const peer = peerOf(socket);
    if (peer.kind !== "device") return;
    const replaced = this.deviceSockets().some(([id, other]) => id === peer.deviceId && other !== socket);
    if (!replaced) this.disconnectAsks(peer.deviceId);
    this.refreshPages();
  }

  // --- Bookkeeping ------------------------------------------------------------------------------

  private open() {
    return this.ctx.getWebSockets("icy").filter((socket) => socket.readyState === WebSocket.OPEN);
  }

  private deviceSockets(): [string, WebSocket][] {
    return this.open().flatMap((socket) => {
      const peer = peerOf(socket);
      return peer.kind === "device" ? [[peer.deviceId, socket] as [string, WebSocket]] : [];
    });
  }

  private strangers() {
    return this.open().flatMap((socket) => {
      const peer = peerOf(socket);
      return peer.kind === "stranger" ? [[peer, socket] as const] : [];
    });
  }

  private socketOf(deviceId: string) {
    return this.deviceSockets().find(([id]) => id === deviceId)?.[1];
  }

  private dropDevice(deviceId: string, why: string) {
    for (const [id, socket] of this.deviceSockets()) if (id === deviceId) socket.close(1000, why);
    this.disconnectAsks(deviceId);
  }

  private disconnectAsks(deviceId: string) {
    this.sql.exec("UPDATE asks SET status = 'disconnected' WHERE status = 'pending' AND device_id = ?", deviceId);
  }

  private close(callId: string, status: AskStatus) {
    this.sql.exec("UPDATE asks SET status = ? WHERE call_id = ?", status, callId);
  }

  private expire() {
    this.sql.exec("UPDATE asks SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?", Date.now());
  }

  private send(socket: WebSocket, text: string) {
    try {
      socket.send(text);
      return true;
    } catch {
      return false;
    }
  }

  private async wakeBy(at: number) {
    const set = await this.ctx.storage.getAlarm();
    if (set === null || set > at) await this.ctx.storage.setAlarm(at);
  }

  /** Wakes when the next ask runs out of time, or a closed one is due to be deleted. */
  private async wakeForAsks() {
    const next = this.sql
      .exec<{ at: number | null }>(
        "SELECT MIN(CASE status WHEN 'pending' THEN expires_at ELSE expires_at + ? END) AS at FROM asks",
        KEEP_CLOSED_MS,
      )
      .one().at;
    if (next !== null) await this.wakeBy(next);
  }

  override async alarm() {
    const now = Date.now();
    for (const [peer, socket] of this.strangers()) {
      if (peer.since + HANDSHAKE_MS <= now) socket.close(1008, "This computer didn't say who it is.");
      else await this.wakeBy(peer.since + HANDSHAKE_MS);
    }
    this.expire();
    // A closed ask is history, and icy keeps the history that counts.
    this.sql.exec("DELETE FROM asks WHERE status <> 'pending' AND expires_at <= ?", now - KEEP_CLOSED_MS);
    await this.wakeForAsks();
    this.refreshPages();
  }
}
