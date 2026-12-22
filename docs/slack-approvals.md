# Approve from Slack

icy-local can ask you in Slack before an agent runs a tool, using a Slack app you create and own.
It needs no hosted service and no public address: icy-local opens the connection to Slack.

## 1. Create the app

1. Open <https://api.slack.com/apps>, choose **Create New App**, then **From a manifest**.
2. Pick your workspace, choose the **YAML** tab, and paste:

   ```yaml
   display_information:
     name: icy approvals
   features:
     bot_user:
       display_name: icy
       always_online: false
   oauth_config:
     scopes:
       bot:
         - chat:write
   settings:
     interactivity:
       is_enabled: true
     socket_mode_enabled: true
   ```

3. On **Basic Information**, under **App-Level Tokens**, generate a token with the
   `connections:write` scope. It starts with `xapp-`.
4. On **Install App**, install it to your workspace and copy the bot token. It starts with `xoxb-`.

## 2. Pick a private channel

Everyone in the channel can read the questions, so use a private one. In it, run
`/invite @icy`. Copy the channel ID from the channel's details (it starts with `C`), and your
member ID from your Slack profile menu (it starts with `U`).

## 3. Configure icy-local

Set both tokens as environment variables for the user that runs `icy up`. Never put them in
`icy.toml`.

```sh
export ICY_SLACK_BOT_TOKEN='<bot token>'
export ICY_SLACK_APP_TOKEN='<app-level token>'
```

Add to `icy.toml`:

```toml
[slack]
bot_token_env = "ICY_SLACK_BOT_TOKEN"
app_token_env = "ICY_SLACK_APP_TOKEN"
channel_id = "C0123456789"
approver_ids = ["U0123456789"]
```

`icy service install` doesn't pass on variables from your shell. If you use it, set both tokens in
the service's own environment.

Restart `icy up`. The next call that needs approval appears in the channel with **Approve** and
**Deny** buttons.

## What to expect

- Only the members in `approver_ids` can answer. Anyone else who taps gets a private refusal.
- One tap answers one call. It cannot grant a longer approval or approve a changed tool.
- No answer within `approval_timeout_secs`, or no connection to Slack, means the call is denied.
- Slack stores the questions. icy masks known credential formats and the fields in
  `[sealed_handles].redact_fields`, but other arguments are sent as they are.
- A free Slack workspace allows 10 apps, and this counts as one.
- Run one icy-local per Slack app. Slack sends each tap to only one of an app's open connections,
  so two copies would miss each other's answers.
