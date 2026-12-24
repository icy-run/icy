# Held actions

An ask that nobody answers in time can wait instead of being denied. The owner answers it later, and a yes lets that exact call go out once.

This needs a paired service that knows the messages below. It is off by default, because a service that doesn't know them may reject them.

```toml
[gateway]
on_ask_timeout = "stage"   # hold unanswered asks

[cloud]
enabled = true
relay_url = "wss://..."
held_actions = true        # send held actions to the owner
```

## What happens

1. The agent makes a call and nobody answers the ask. icy replies with the error code `ICY_ACTION_STAGED` and a `stage_id`, and sends the service a `held_action`.
2. The owner has 24 hours to answer. The service sends back a signed `held_action_decision`.
3. After a yes, the agent makes the same call again with the header `X-Icy-Stage-Id: <stage_id>`. icy sends it once.
4. icy reports the outcome to the service in a `held_action_result`.

The agent can look up its own action at any time:

```
GET /v1/actions/<stage_id>
{"stage_id": "...", "status": "approved", "answer_by": "...", "send_by": "...", "call_id": null}
```

| Status | Meaning |
| --- | --- |
| `waiting` | The owner hasn't answered. |
| `approved` | The owner said yes and the call hasn't been repeated yet. |
| `rejected` | The owner said no. |
| `expired` | The question or the yes ran out. |
| `not_sent` | Closed without being sent. |
| `sent` | Sent, and the tool didn't report an error. |
| `tool_error` | Sent, and the tool reported an error. |
| `unknown` | It may have been sent. Check before trying again. |

## What a yes covers

- **One call.** The agent, the tool, the arguments and the files must be the same as when it was held. If a file or repository it depends on has changed, the call isn't sent.
- **Fifteen minutes** from when the owner answered, or less if the service sets an earlier `expires_at`.
- **Nothing else.** Your rules, freezes, paused sessions and watch-only mode are all checked again and still win. If one of them stops the call, the yes stays unused until it runs out.
- **A freeze ends it.** Every unused yes the freeze covers is cancelled (`not_sent`) and stays cancelled after the freeze. A yes that was given before the freeze ended isn't accepted, whenever it arrives, and icy asks again.

A yes is marked as used before the call is sent. If icy stops in between, the status is `unknown` and the yes can't be used again.

| Error code | Meaning |
| --- | --- |
| `ICY_PASS_NOT_APPROVED` | There is no yes for this action. |
| `ICY_PASS_EXPIRED` | The yes is too old. |
| `ICY_PASS_USED` | The yes was already used. |
| `ICY_PASS_MISMATCH` | This isn't the call that was held. |
| `ICY_REJECTED_BY_STALE_STATE` | A file or repository changed. |

## For services

The messages are defined in [`held-action`](../schemas/held-action.schema.json), [`held-action-decision`](../schemas/held-action-decision.schema.json) and [`held-action-result`](../schemas/held-action-result.schema.json).

- Arguments that match `redact_fields` arrive as `{"redacted": true}`, and `masked_fields` lists where they are. Show the owner that they are hidden.
- `body_sha256` covers everything else in the message. Copy it into the decision.
- Sign the decision with the service's Ed25519 key. The signed bytes are, in order: `icy.v1.held_action_decision` and a zero byte; the 16 bytes of `stage_id`; the 32 bytes of `body_sha256`; one byte for `approved` (1 or 0); one byte for `auth_strength` (0 SMS, 1 Discord, 2 TOTP, 3 passkey); the byte length of `decided_by` as 8 bytes, then its UTF-8 text; `decided_at`; `expires_at`. Each time is 8 bytes of Unix seconds and 4 bytes of nanoseconds. All numbers are big-endian.
- icy sends recent held actions and results again each time it connects, so expect repeats and match them by `stage_id`.
