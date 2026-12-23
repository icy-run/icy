// Runs the inbox as Cloudflare would, in wrangler dev, and connects computers that sign as icy does.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { approvalDecisionBytes, authChallengeBytes, freezeCommandBytes, fromHex } from "../src/protocol.ts";

const TOKEN = randomBytes(32).toString("hex");
const root = join(import.meta.dirname, "..");
const data = mkdtempSync(join(tmpdir(), "icy-inbox-"));
let wrangler: ChildProcess;
let origin = "";
let cookie = "";

const freePort = () =>
  new Promise<number>((resolve) => {
    const server = createServer().listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => resolve(port));
    });
  });

const until = async <T>(what: string, check: () => T | Promise<T>): Promise<NonNullable<T>> => {
  for (let i = 0; i < 300; i++) {
    const value = await check();
    if (value) return value as NonNullable<T>;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`timed out waiting for ${what}`);
};

const call = async (method: string, path: string, body?: object, headers: Record<string, string> = {}) => {
  const response = await fetch(origin + path, {
    method,
    headers: { origin, cookie, "content-type": "application/json", ...headers },
    body: body && JSON.stringify(body),
  });
  return { status: response.status, headers: response.headers, body: (await response.json()) as any };
};
const state = async () => (await call("GET", "/api/state")).body;

class Computer {
  readonly id = `test-${randomUUID()}`;
  readonly keys = generateKeyPairSync("ed25519");
  readonly pubkey = this.keys.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  frames: any[] = [];
  closed = false;
  socket!: WebSocket;

  async connect({ key = this.keys.privateKey, id = this.id }: { key?: KeyObject; id?: string } = {}) {
    this.frames = [];
    this.closed = false;
    const socket = new WebSocket(`${origin.replace("http", "ws")}/v1/relay`);
    this.socket = socket;
    socket.addEventListener("message", ({ data }) => this.frames.push(JSON.parse(String(data)).frame));
    socket.addEventListener("close", () => {
      if (socket === this.socket) this.closed = true;
    });
    const { nonce } = await this.frame("auth_challenge");
    this.send("auth_challenge_response", {
      device_id: id,
      nonce,
      device_sig: sign(null, authChallengeBytes(id, fromHex(nonce, 32)!), key).toString("hex"),
    });
  }

  async join() {
    await call("POST", "/api/devices", { device_id: this.id, pubkey: this.pubkey });
    await this.connect();
    await this.online();
  }

  online() {
    return until("the computer to connect", async () =>
      (await state()).devices.some((device: any) => device.id === this.id && device.online),
    );
  }

  frame(type: string) {
    return until(type, () => {
      const at = this.frames.findIndex((frame) => frame.type === type);
      return at < 0 ? null : this.frames.splice(at, 1)[0].payload;
    });
  }

  send(type: string, payload: unknown) {
    this.socket.send(JSON.stringify({ direction: "device_to_cloud", frame: { type, payload } }));
  }

  async ask({ seconds = 60 } = {}) {
    const callId = randomUUID();
    this.send("approval_request", {
      call_id: callId,
      canonical_diff: {
        namespaced_tool: "gmail__send",
        upstream: "gmail",
        tool: "send",
        canonical_args: { to: "sam@example.com" },
        resolved_paths: [],
        resolved_urls: [],
        money: null,
      },
      provenance: [],
      taint_state: { trust: "trusted", sens: "public", tainted_sources: [] },
      body_sha256: createHash("sha256").update(callId).digest("hex"),
      expires_at: new Date(Date.now() + seconds * 1000).toISOString(),
    });
    await until("the request", async () => pending(await state(), callId));
    return callId;
  }
}

const pending = (from: any, callId: string) => from.asks.some((ask: any) => ask.call_id === callId);

const signedByInbox = async (bytes: Uint8Array, signature: string) => {
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from((await state()).publicKey, "hex")]);
  return verify(null, bytes, { key: spki, format: "der", type: "spki" }, Buffer.from(signature, "hex"));
};

before(async () => {
  const port = await freePort();
  origin = `http://127.0.0.1:${port}`;
  let log = "";
  wrangler = spawn(
    process.execPath,
    [
      join(root, "node_modules/wrangler/bin/wrangler.js"),
      ...["dev", "--port", String(port), "--ip", "127.0.0.1", "--inspector-port", String(await freePort())],
      ...["--persist-to", data, "--var", `ICY_INBOX_TOKEN:${TOKEN}`],
    ],
    { cwd: root, env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false" }, stdio: ["ignore", "pipe", "pipe"] },
  );
  for (const stream of [wrangler.stdout!, wrangler.stderr!]) stream.on("data", (chunk) => (log += chunk));
  await until("wrangler dev", () => fetch(`${origin}/api/state`).then((r) => r.status === 401, () => false)).catch(
    (error) => {
      throw new Error(`${error.message}\n${log}`);
    },
  );
  const { status, headers } = await call("POST", "/api/session", { token: TOKEN });
  assert.equal(status, 200);
  assert.match(headers.get("set-cookie")!, /HttpOnly; Secure; SameSite=Strict/);
  cookie = headers.get("set-cookie")!.split(";")[0]!;
});

after(() => {
  wrangler.kill();
  rmSync(data, { recursive: true, force: true, maxRetries: 5 });
});

test("nobody gets in without the token", async () => {
  assert.equal((await call("POST", "/api/session", { token: "wrong" })).status, 401);
  for (const bad of ["", "__Host-icy=1.abc", cookie.replace(/=\d/, "=9")]) {
    assert.equal((await call("GET", "/api/state", undefined, { cookie: bad })).status, 401);
    assert.equal((await call("POST", "/api/freeze", { active: true }, { cookie: bad })).status, 401);
  }
});

test("another site can't act for the owner", async () => {
  assert.equal((await call("POST", "/api/freeze", { active: true }, { origin: "https://evil.example" })).status, 403);
  assert.equal((await state()).frozen, false);
});

test("a computer that isn't paired, or signs with another key, is turned away", async () => {
  const stranger = new Computer();
  await stranger.connect();
  await until("the stranger to be dropped", () => stranger.closed);

  const owner = new Computer();
  await owner.join();
  const thief = new Computer();
  await thief.connect({ id: owner.id });
  await until("the thief to be dropped", () => thief.closed);
  assert.equal(owner.closed, false);
  const swap = await call("POST", "/api/devices", { device_id: owner.id, pubkey: thief.pubkey });
  assert.equal(swap.status, 409);
});

test("an answer is signed, and given once", async () => {
  const computer = new Computer();
  await computer.join();
  for (const verdict of ["allow", "deny"] as const) {
    const callId = await computer.ask();
    const answers = await Promise.all(["allow", "deny", verdict].map(() => call("POST", "/api/answer", { call_id: callId, verdict })));
    assert.deepEqual(answers.map((answer) => answer.status).sort(), [200, 409, 409]);
    const sent = await computer.frame("approval_decision");
    assert.deepEqual([sent.call_id, sent.verdict, sent.auth_strength, sent.grant], [callId, verdict, "sms", null]);
    const bytes = approvalDecisionBytes(callId, verdict, fromHex(sent.body_sha256, 32)!, sent.decided_by, Date.parse(sent.decided_at));
    assert.ok(await signedByInbox(bytes, sent.cloud_sig));
    assert.equal(pending(await state(), callId), false);
  }
  assert.equal(computer.frames.length, 0);
});

test("a request runs out of time", async () => {
  const computer = new Computer();
  await computer.join();
  const callId = await computer.ask({ seconds: 2 });
  await until("it to expire", async () => !pending(await state(), callId));
  assert.equal((await call("POST", "/api/answer", { call_id: callId, verdict: "allow" })).status, 409);
});

test("a request closes when its computer disconnects, and stays closed when it returns", async () => {
  const computer = new Computer();
  await computer.join();
  const dropped = await computer.ask();
  computer.socket.close();
  await until("the request to close", async () => !pending(await state(), dropped));

  await computer.connect();
  await computer.online();
  const replaced = await computer.ask();
  await computer.connect(); // without closing the first connection, as after a network change
  await until("the request to close", async () => !pending(await state(), replaced));
  assert.equal((await call("POST", "/api/answer", { call_id: replaced, verdict: "allow" })).status, 409);
  await computer.online();
  await computer.ask();
});

test("a request closes when it is answered somewhere else", async () => {
  const computer = new Computer();
  await computer.join();
  const callId = await computer.ask();
  computer.send("audit_batch", [
    { call_id: callId, agent_id: "claude", namespaced_tool: "gmail__send", final_verdict: "allow", approved_by: "telegram", created_at: new Date().toISOString() },
  ]);
  await until("the request to close", async () => !pending(await state(), callId));
  assert.equal((await call("POST", "/api/answer", { call_id: callId, verdict: "deny" })).status, 409);
});

test("a removed computer is cut off", async () => {
  const computer = new Computer();
  await computer.join();
  await call("POST", "/api/devices/remove", { device_id: computer.id });
  await until("it to be dropped", () => computer.closed);
  await computer.connect();
  await until("it to be refused", () => computer.closed);
});

test("a freeze closes what was waiting, and holds across connections", async () => {
  const computer = new Computer();
  await computer.join();
  const callId = await computer.ask();
  await call("POST", "/api/freeze", { active: true });
  const freeze = await computer.frame("freeze_command");
  assert.equal(freeze.active, true);
  assert.ok(await signedByInbox(freezeCommandBytes(true, Date.parse(freeze.issued_at)), freeze.cloud_sig));
  assert.equal(pending(await state(), callId), false);

  await computer.connect();
  assert.equal((await computer.frame("freeze_command")).active, true);

  // Unfrozen while away: told once on return, and not again.
  computer.socket.close();
  await until("it to go", async () => !(await state()).devices.find((each: any) => each.id === computer.id).online);
  await call("POST", "/api/freeze", { active: false });
  await computer.connect();
  assert.equal((await computer.frame("freeze_command")).active, false);
  await computer.connect();
  await computer.online();
  await computer.ask();
  assert.equal(computer.frames.some((frame) => frame.type === "freeze_command"), false);
});

test("an open page hears of calls as they happen", async () => {
  const computer = new Computer();
  await computer.join();
  const page = new WebSocket(`${origin.replace("http", "ws")}/api/events`, { headers: { cookie, origin } } as any);
  const heard: any[] = [];
  page.addEventListener("message", ({ data }) => heard.push(JSON.parse(String(data))));
  await until("the first state", () => heard.length);
  computer.send("audit_batch", [
    { call_id: randomUUID(), agent_id: "claude", namespaced_tool: "files__heard", final_verdict: "allow", approved_by: null, created_at: new Date().toISOString() },
  ]);
  await until("the call", () => heard.at(-1).calls[0]?.tool === "files__heard");
  page.close();
});
