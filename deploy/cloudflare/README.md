# icy inbox on Cloudflare

When a rule says `ask`, icy waits for a person. This is a place to answer: a private web page on your
own Cloudflare account, for your phone or any browser. It shows what each agent wants to do, and
sends your answer back to icy.

icy itself keeps running on your computer, next to your agents and their tools. Only the inbox is
hosted.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/icydotrun/icy/tree/main/deploy/cloudflare)

## Deploy

You need a [Cloudflare account](https://dash.cloudflare.com/sign-up). The inbox is built to fit the
free plan: it is one Worker and one Durable Object.

1. Make your sign-in token, and save it in a password manager.

   ```sh
   openssl rand -hex 32
   ```

2. Press the button. Cloudflare asks to connect GitHub or GitLab, and copies this folder into a new
   repository there.
3. Paste the token as `ICY_INBOX_TOKEN`, then deploy.
4. Open the address Cloudflare gives you, which ends in `workers.dev`, and sign in with the token.

## Connect icy

The inbox shows these steps with your own address and key filled in, under **Connect a computer**.

1. In `icy.toml`, point icy at your inbox:

   ```toml
   [cloud]
   relay_url = "wss://icy-inbox.example.workers.dev/v1/relay"
   enabled = true
   ```

2. Pair the computer. Open the `pair_url` this prints, check the fingerprint, and press **Pair**.

   ```sh
   icy login --cloud-url https://icy-inbox.example.workers.dev
   ```

3. Start icy with the inbox's public key. icy then takes answers from your
   inbox instead of app.icy.run. Telegram, Discord and Slack keep working if you've set them up.

   ```sh
   ICY_CLOUD_PUBKEY_HEX=<key from the inbox> icy up
   ```

icy connects out to the inbox, so you don't open a port on your computer.

## What to know

- **The token is the key to your approvals.** Anyone who has it can approve what your agents ask. Never
  put it where an agent can read it. To replace it, change `ICY_INBOX_TOKEN` in the Worker's settings,
  which also signs everyone out.
- **No answer means no.** icy denies a request when its time runs out. If this is the only place you
  answer, it also denies when it loses the inbox. The default is 2 minutes. Raise
  `approval_timeout_secs` under `[gateway]` to give yourself longer.
- **Alerts only work while the page is open.** It doesn't send push notifications yet.
- **Each approval covers one call.** Standing approvals need a passkey, which this inbox doesn't have.
  For the same reason, a changed tool description is reported here but accepted on the computer, with
  `icy pin refresh`.
- **What is stored.** The Durable Object holds each request with its arguments until about an hour after
  it closes, and the agent, tool and verdict of the last 1,000 calls. It is all in your Cloudflare
  account, and none of it goes to icy.run.
- **Freeze** stops every connected computer. One that is offline freezes when it reconnects.
  To stop it sooner, set `max_offline_secs = 300` under `[cloud]` in its `icy.toml`: icy then refuses
  every call once it has been offline for five minutes.

## Work on it

```sh
npm install
cp .dev.vars.example .dev.vars   # then set a token in it
npm run dev
npm test
```

`src/protocol.ts` mirrors icy's relay protocol, in `crates/icy-types/src/relay.rs` and
`crates/icy-approve/src/crypto.rs`. Change them together.

The deploy flow, and the rule that an agent never holds the token that answers, follow
[Loopback](https://github.com/LoopBackTools/loopback), a self-hosted inbox for coding agents.
