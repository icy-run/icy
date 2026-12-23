// The inbox's page. Everything an agent sent is shown as text, never as HTML.
const $ = (id) => document.getElementById(id);
const cards = new Map();
let state = null;
let socket = null;
let retry = 0;

const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

// Characters that are invisible or reorder text could make a request look like another one.
const plain = (text) =>
  String(text).replace(
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u{e0000}-\u{e007f}]/gu,
    (char) => `\\u{${char.codePointAt(0).toString(16)}}`,
  );

const problem = (text) => {
  $("problem").textContent = text ?? "";
  $("problem").hidden = !text;
};

const call = async (method, path, body) => {
  const response = await fetch(path, {
    method,
    headers: { "content-type": "application/json" },
    body: body && JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(data.error ?? "Something went wrong."), { status: response.status });
  return data;
};

/** Runs what a button does, with the button off meanwhile and any failure on the page. */
const doing = async (buttons, action) => {
  for (const button of buttons) button.disabled = true;
  try {
    problem();
    await action();
    return true;
  } catch (error) {
    if (error.status === 401 && state) return signedOut(), false;
    problem(error instanceof TypeError ? "Couldn't reach the inbox. Nothing was sent, or it may not have arrived." : error.message);
    return false;
  } finally {
    for (const button of buttons) button.disabled = false;
  }
};

const show = (view) => {
  for (const id of ["sign-in", "pair", "inbox"]) $(id).hidden = id !== view;
  $("sign-out").hidden = view === "sign-in";
};

const signedOut = () => {
  state = null;
  socket?.close();
  show("sign-in");
  $("link").textContent = "";
  $("token").focus();
};

// --- Asks ---------------------------------------------------------------------------------------

const fact = (list, name, value, className) => {
  list.append(el("dt", "", name), el("dd", className, plain(value)));
};

const card = (ask) => {
  const { canonical_diff: diff, taint_state: taint, provenance } = ask;
  const node = el("article", "ask");
  node.append(el("h3", "tool", plain(diff.namespaced_tool)));

  const facts = el("dl");
  if (diff.money) fact(facts, "Money", `${diff.money.amount} ${diff.money.currency}`);
  for (const path of diff.resolved_paths) fact(facts, "File", path.canonical);
  for (const url of diff.resolved_urls) fact(facts, "Address", url.normalized);
  fact(facts, "Computer", ask.device);
  const sources = [...new Set([...taint.tainted_sources, ...provenance.map((each) => each.source_id)])];
  if (sources.length > 0) fact(facts, "Session read", sources.join(", "));
  node.append(facts);
  if (taint.trust === "untrusted") {
    node.append(el("p", "warn", "This session has read content icy doesn't trust, which may be steering the agent."));
  }
  if (taint.sens === "sensitive") node.append(el("p", "warn", "This session has read something sensitive."));

  node.append(el("pre", "", plain(JSON.stringify(diff.canonical_args, null, 2))));
  const left = el("p", "hint");
  const row = el("div", "row");
  const deny = el("button", "", "Deny");
  const allow = el("button", "primary", "Approve");
  row.append(deny, allow);
  node.append(left, row);
  const answer = (verdict) => doing([deny, allow], () => call("POST", "/api/answer", { call_id: ask.call_id, verdict }));
  deny.addEventListener("click", () => answer("deny"));
  allow.addEventListener("click", () => answer("allow"));

  const tick = () => {
    const seconds = Math.ceil((Date.parse(ask.expires_at) - Date.now()) / 1000);
    left.textContent =
      seconds > 0 ? `icy denies this in ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}.` : "Out of time. icy denied this.";
    if (seconds <= 0) deny.disabled = allow.disabled = true;
  };
  tick();
  return { node, tick };
};

setInterval(() => cards.forEach(({ tick }) => tick()), 1000);

const renderAsks = (asks) => {
  const ids = new Set(asks.map((ask) => ask.call_id));
  for (const [id, { node }] of cards) {
    if (ids.has(id)) continue;
    node.remove();
    cards.delete(id);
  }
  // New ones go at the end, so the buttons under a finger never move down onto another request.
  for (const ask of asks) {
    if (cards.has(ask.call_id)) continue;
    const made = card(ask);
    cards.set(ask.call_id, made);
    $("asks").append(made.node);
    if (document.hidden && globalThis.Notification?.permission === "granted") {
      try {
        new Notification("icy needs an answer", { body: plain(ask.canonical_diff.namespaced_tool), tag: ask.call_id });
      } catch {
        // Some phones only let a service worker notify.
      }
    }
  }
  $("no-asks").hidden = asks.length > 0;
  document.title = asks.length > 0 ? `(${asks.length}) icy inbox` : "icy inbox";
};

// --- Everything else ----------------------------------------------------------------------------

const VERDICTS = { allow: "Allowed", deny: "Denied", ask: "Asked" };
const when = (at) => new Date(at).toLocaleString([], { dateStyle: "short", timeStyle: "medium" });

const render = () => {
  renderAsks(state.asks);

  $("freeze").classList.toggle("on", state.frozen);
  $("freeze-text").textContent = state.frozen
    ? "Frozen. icy denies every call on every computer here."
    : "Freeze to stop every agent at once.";
  $("freeze-button").textContent = state.frozen ? "Unfreeze" : "Freeze everything";

  $("calls").replaceChildren(
    ...state.calls.map((each) => {
      const item = el("li");
      const verdict = each.approved_by ? "Allowed by a person" : (VERDICTS[each.verdict] ?? each.verdict);
      item.append(
        el("span", each.verdict === "deny" ? "warn" : "", verdict),
        el("span", "tool", plain(each.tool)),
        el("span", "push", `${plain(each.agent)}, ${when(each.at)}`),
      );
      return item;
    }),
  );
  $("no-calls").hidden = state.calls.length > 0;

  $("notices").replaceChildren(
    ...state.notices.map((each) => {
      const item = el("li", "", plain(each.text));
      item.append(el("span", "push", when(each.at)));
      return item;
    }),
  );
  $("notices-section").hidden = state.notices.length === 0;

  $("devices").replaceChildren(
    ...state.devices.map(({ id, online }) => {
      const item = el("li");
      const remove = el("button", "quiet push", "Remove");
      remove.setAttribute("aria-label", `Remove ${id}`);
      remove.addEventListener("click", () => doing([remove], () => call("POST", "/api/devices/remove", { device_id: id })));
      item.append(el("span", "tool", plain(id)), el("span", "hint", online ? "Connected" : "Not connected"), remove);
      return item;
    }),
  );
  if (state.devices.length === 0) $("connect").open = true;

  $("step-config").textContent = `[cloud]\nrelay_url = "${location.origin.replace(/^http/, "ws")}/v1/relay"\nenabled = true`;
  $("step-login").textContent = `icy login --cloud-url ${location.origin}`;
  $("step-up").textContent = `ICY_CLOUD_PUBKEY_HEX=${state.publicKey} icy up`;
};

const listen = () => {
  socket = new WebSocket(`${location.origin.replace(/^http/, "ws")}/api/events`);
  const mine = socket;
  mine.addEventListener("message", ({ data }) => {
    retry = 0;
    state = JSON.parse(data);
    $("link").textContent = "Live";
    render();
  });
  mine.addEventListener("close", () => {
    if (!state || mine !== socket) return;
    $("link").textContent = "Reconnecting…";
    setTimeout(open, Math.min(30_000, 1000 * 2 ** retry++));
  });
};

const open = async () => {
  try {
    state = await call("GET", "/api/state");
  } catch (error) {
    if (error.status === 401) return signedOut();
    if (error.status) return problem(error.message);
    $("link").textContent = "Reconnecting…";
    return setTimeout(open, Math.min(30_000, 1000 * 2 ** retry++));
  }
  render();
  const link = new URLSearchParams(location.search);
  if (location.pathname === "/devices/pair") await askToPair(link.get("device_id") ?? "", link.get("pubkey") ?? "");
  else show("inbox");
  listen();
};

/** Works the fingerprint out from the key itself, not from what the link says it is. */
const askToPair = async (device, pubkey) => {
  const bytes = Uint8Array.from(pubkey.match(/../g) ?? [], (hex) => parseInt(hex, 16));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  $("pair-device").textContent = plain(device);
  $("pair-fingerprint").textContent = `sha256:${Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
  show("pair");
  const done = () => {
    history.replaceState(null, "", "/");
    show("inbox");
  };
  $("pair-no").onclick = done;
  $("pair-yes").onclick = async () => {
    if (await doing([$("pair-yes"), $("pair-no")], () => call("POST", "/api/devices", { device_id: device, pubkey }))) {
      $("connect").open = true;
      done();
    }
  };
};

$("sign-in").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("sign-in").querySelector("button");
  if (await doing([button], () => call("POST", "/api/session", { token: $("token").value }))) {
    $("token").value = "";
    await open();
  }
});
$("sign-out").addEventListener("click", async () => {
  if (await doing([$("sign-out")], () => call("DELETE", "/api/session"))) signedOut();
});
$("freeze-button").addEventListener("click", () =>
  doing([$("freeze-button")], () => call("POST", "/api/freeze", { active: !state.frozen })),
);
$("notify").hidden = globalThis.Notification?.permission !== "default";
$("notify").addEventListener("click", async () => {
  await Notification.requestPermission();
  $("notify").hidden = Notification.permission !== "default";
});

open();
