// The front door: signs the owner in, and lets only them through to the inbox. icy itself connects
// at /v1/relay, where it proves who it is with its device key (src/inbox.ts).
import type { Inbox } from "./inbox.ts";

export { Inbox } from "./inbox.ts";

export interface Env {
  INBOX: DurableObjectNamespace<Inbox>;
  ICY_INBOX_TOKEN?: string;
}

const COOKIE = "__Host-icy";
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MIN_TOKEN_LENGTH = 32;

const utf8 = new TextEncoder();

const json = (body: unknown, status = 200, headers: HeadersInit = {}) =>
  Response.json(body, { status, headers: { "cache-control": "no-store", ...headers } });

const hmacKey = (token: string) =>
  crypto.subtle.importKey("raw", utf8.encode(token), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);

const base64 = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes)));

/** Compares in constant time, whatever the lengths. */
const sameToken = async (given: string, expected: string) => {
  const [a, b] = await Promise.all([given, expected].map((t) => crypto.subtle.digest("SHA-256", utf8.encode(t))));
  return crypto.subtle.timingSafeEqual(a!, b!);
};

// A session is its expiry, signed with the token, so a new token signs everyone out.
const newSession = async (token: string) => {
  const expires = String(Date.now() + SESSION_MS);
  return `${expires}.${base64(await crypto.subtle.sign("HMAC", await hmacKey(token), utf8.encode(expires)))}`;
};

const signedIn = async (request: Request, token: string) => {
  const cookie = (request.headers.get("cookie") ?? "")
    .split("; ")
    .find((each) => each.startsWith(`${COOKIE}=`))
    ?.slice(COOKIE.length + 1);
  const [expires, signature] = cookie?.split(".") ?? [];
  if (!expires || !signature || !(Number(expires) > Date.now())) return false;
  try {
    const bytes = Uint8Array.from(atob(signature), (char) => char.charCodeAt(0));
    return await crypto.subtle.verify("HMAC", await hmacKey(token), bytes, utf8.encode(expires));
  } catch {
    return false;
  }
};

const cookie = (value: string, seconds: number) =>
  `${COOKIE}=${value}; Path=/; Max-Age=${seconds}; HttpOnly; Secure; SameSite=Strict`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const inbox = env.INBOX.get(env.INBOX.idFromName("inbox"));

    if (url.pathname === "/v1/relay") return inbox.fetch(request);
    if (!url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);

    const token = env.ICY_INBOX_TOKEN?.trim() ?? "";
    if (token.length < MIN_TOKEN_LENGTH) {
      return json(
        {
          error: `Set ICY_INBOX_TOKEN to at least ${MIN_TOKEN_LENGTH} characters, in the Worker's Settings, under Variables and Secrets.`,
        },
        500,
      );
    }

    // Only this inbox's own page may change anything or listen in.
    const upgrade = request.headers.get("upgrade") === "websocket";
    if ((request.method !== "GET" || upgrade) && request.headers.get("origin") !== url.origin) {
      return json({ error: "Wrong origin." }, 403);
    }

    if (url.pathname === "/api/session" && request.method === "POST") {
      const body = await request.json<{ token?: unknown }>().catch(() => null);
      const given = typeof body?.token === "string" ? body.token.trim() : "";
      if (!(await sameToken(given, token))) return json({ error: "That token isn't right." }, 401);
      return json({ ok: true }, 200, { "set-cookie": cookie(await newSession(token), SESSION_MS / 1000) });
    }
    if (url.pathname === "/api/session" && request.method === "DELETE") {
      return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
    }

    if (!(await signedIn(request, token))) return json({ error: "Sign in first." }, 401);
    return inbox.fetch(request);
  },
} satisfies ExportedHandler<Env>;
