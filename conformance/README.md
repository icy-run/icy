# Conformance cases

> **Not run today.** These 127 cases describe icy v0.1, the crate in the root `src/` folder, which
> is no longer part of the workspace. No `cargo test` run or CI job covers them, and the current
> code in `crates/` and `bins/` differs from them in places. The tests of the current code are in
> each crate's `tests/` folder.

Language-neutral test cases for the parts of icy whose behaviour must not drift: which rule applies
to a tool call, what is redacted from previews, and how tool names are split. They are plain JSON so
that any implementation, in any language, can run them.

| File | Covers |
| --- | --- |
| `policy.json` | `allow` / `ask` / `deny` matching: exact names, globs, ties, the `ask` default |
| `names.json` | Splitting `upstream__tool` names |
| `redact.json` | Argument previews, the argument hash, and redaction of free text |
| `canon.json` | Canonical tool names, the name-change deny, and refused path forms |
| `outbound.json` | Whether a tool counts as outbound: config, `openWorldHint`, the owner's answer |
| `when.json` | Conditional rules on argument values: every test type, negation, missing and unreadable values |

`tests/conformance.rs` ran every case against the v0.1 crate.

## Rules for the cases

- Each file carries `"contract": 1`. A change that would make an existing case fail (a different
  decision, a different hash) raises the number and needs a note in the pull request saying why.
- Adding cases, or adding stricter redaction, keeps the number.
- Redaction cases set a floor: `must_hide` strings may not appear, `must_show` strings must appear.
  An implementation may redact more than the cases ask for, never less.
- Keep test secrets obviously fake and shorter than real tokens, so secret scanners do not flag them.

## Changing behaviour

Change the cases and the Rust code in the same pull request. Other implementations pin a commit of
this folder and update when they are ready.
