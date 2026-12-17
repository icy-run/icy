# Approve Claude Code's own tools with icy

icy governs the MCP tools that go through it. Claude Code's built-in tools (its shell, file
edits, web fetches) don't. A `PreToolUse` hook closes that gap: before Claude Code runs a
tool, it calls `icy ask`, which sends the request to your phone and waits.

`icy ask` exits `0` when you approve and `2` when you deny, when nobody answers in time, or
when the daemon can't be reached. Claude Code treats exit code `2` from a `PreToolUse` hook as
"block this call" and shows the reason to the model.

## Setup

1. Run `icy daemon` with an approval adapter configured (see `icy.toml`).
2. Make sure the agent exists: `icy agent add claude-code`.
3. Add the hook to `~/.claude/settings.json` (all projects) or `.claude/settings.json`
   (one project):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "icy ask --agent claude-code --summary -",
            "timeout": 180
          }
        ]
      }
    ]
  }
}
```

`--summary -` reads the hook's JSON from stdin and turns it into one line, such as
`Bash: git push origin main`. Long secrets in it are redacted before it leaves your machine.

Keep `timeout` (seconds) longer than `[approvals] timeout_seconds`, so icy decides, not
Claude Code.

## Choosing what to gate

Asking about every shell command gets old fast. Match only the tools that act on the world,
for example `"matcher": "Bash|Write|Edit"`, and let reads through. `icy freeze claude-code`
blocks the hook's approvals too, so the kill switch covers both paths.

## Record without asking

To log every built-in tool call and its result without approvals (for example to collect real
traffic for testing), use `icy observe`. It never blocks: if the daemon is down it exits `0`
and the call runs normally.

```json
{
  "hooks": {
    "PreToolUse":  [{ "matcher": "*", "hooks": [{ "type": "command", "command": "icy observe --agent claude-code", "timeout": 5 }] }],
    "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "icy observe --agent claude-code", "timeout": 5 }] }]
  }
}
```

Rows show up in `icy log` with the tool as `hook:<Tool>` and the decision `observed`. Previews
are redacted the same way as MCP calls.
