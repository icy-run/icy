# Approve from Discord

icy-local can ask you in Discord before an agent runs a tool, using a bot you create and own.
It needs no hosted service and no public address: icy-local opens the connection to Discord.

## 1. Create the bot

1. Open <https://discord.com/developers/applications> and choose **New Application**.
2. On **General Information**, leave **Interactions Endpoint URL** empty. If it is set, Discord
   sends taps there and icy never sees them.
3. On **Bot**, choose **Reset Token** and copy the token. Leave every privileged intent off.
4. On **OAuth2**, under the URL generator, tick the **bot** scope, then **View Channels** and
   **Send Messages**. Open the URL it makes and add the bot to your server.

## 2. Pick a private channel

Everyone in the channel can read the questions, so use a private one, and add the bot to it.

Turn on **Developer Mode** in Discord's settings, under **Advanced**. Then right-click the channel
to copy its ID, and right-click your own name to copy your user ID.

## 3. Configure icy-local

Set the token as an environment variable for the user that runs `icy up`. Never put it in
`icy.toml`.

```sh
read -rs ICY_DISCORD_TOKEN && export ICY_DISCORD_TOKEN   # paste the token, then press Enter
```

Add to `icy.toml`. The IDs are numbers, but they need quotes:

```toml
[discord]
token_env = "ICY_DISCORD_TOKEN"
channel_id = "123456789012345678"
approver_ids = ["123456789012345678"]
```

`icy service install` doesn't pass on variables from your shell. If you use it, set the token in
the service's own environment.

Restart `icy up`. The next call that needs approval appears in the channel with **Approve** and
**Deny** buttons.

## What to expect

- Only the users in `approver_ids` can answer. Anyone else who taps gets a private refusal.
- One tap answers one call. It cannot grant a longer approval or approve a changed tool.
- No answer within `approval_timeout_secs`, or no connection to Discord, means the call is denied.
- Discord limits messages to 2000 characters, so long arguments are cut. The question says how
  much is missing.
- Discord stores the questions. icy masks known credential formats and the fields in
  `[sealed_handles].redact_fields`, but other arguments are sent as they are.
- Run one icy-local per bot. Discord sends each tap to every open connection, so two copies would
  get in each other's way.
