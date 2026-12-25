# Signed receipts

icy signs a receipt for each entry in its log: every decision, call sent, result, answer and freeze.
Each receipt holds the hash of the one before it. If someone edits, removes or reorders an entry,
`icy audit verify` says so.

It works without setup from the first `icy up`. If icy can't write a call's receipt, it doesn't send
the call.

```sh
icy audit verify
```

It changes nothing and works while icy runs. It exits with 0 if it found no changes, 1 if something
is wrong, and 2 if the log is fine but the outside copy couldn't be read.

## Keep a copy outside your computer

Receipts on one computer have a limit. Someone who controls it can cut off the end of the log, or use
the key in `~/.icy` to sign a new one. To show that, icy can copy the newest receipt's number and hash
to a private GitHub repository. No tool names, addresses or arguments go there.

1. Make a **private** repository for this and nothing else. icy refuses to copy
   to a public one.
2. Make a [fine-grained token](https://github.com/settings/personal-access-tokens/new). Under
   **Repository access**, choose **Only select repositories** and pick that one. Under
   **Permissions**, give **Contents** read and write access.
3. Add this to `icy.toml`:

   ```toml
   [receipts]
   github_repo = "your-name/icy-receipts"
   token_env = "ICY_RECEIPTS_TOKEN"   # the variable's name, never the token
   ```

4. Set `ICY_RECEIPTS_TOKEN` where icy runs, and restart icy. If you use `icy service install`, set it
   in the service's own environment.

icy copies a few seconds after each answer or freeze, every five minutes if there is something new,
and when it stops. Change the five minutes with `interval_secs` (60 or more). If a copy fails, icy
logs it, keeps working and tries again.

Then `icy audit verify` also compares the log with the copy, if the same variable is set in that
shell. To check from another computer, copy `icy.db` there and name this computer's public key, which
is `public_key_hex` in `~/.icy/device.json`:

```sh
icy audit verify --db icy.db --trust-key <public key>
```

## After a change you made yourself

- **You deleted `icy.db` or started a new one.** The copy still knows the old log, so verify reports it
  as missing. Pass the ID it prints with `--earlier-log`.
- **You made a new device key.** Pass the earlier public key with `--trust-key`.

## What it doesn't show

- **Anything before the first receipt.** Entries from an older icy are counted, not checked.
- **The last few minutes.** What happened after the newest copy can still be cut off unseen.
- **A change by someone who has the token.** The token can also delete files in the repository. GitHub
  keeps the commit history, but a force push can hide that too. To prevent it, add a
  [ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)
  that blocks force pushes and deletions. Private repositories need a paid GitHub plan for that.
- **That the outcome was right.** A result's receipt shows what the tool server answered, not that it
  did what it says.
- **Calls that didn't go through icy.**

`Sent without a result` means that icy stopped, or lost the connection, before it knew how a call
ended. The call may have gone through.
