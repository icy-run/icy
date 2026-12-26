//! Bounds a shell command before it is parsed.
//!
//! `brush-parser` calls itself for every open bracket or block, and tries `(` and `case` more than
//! one way. Without a bound, a short command can take minutes to parse or overflow the stack.

use brush_parser::{Token, TokenizerOptions, uncached_tokenize_str};

/// Longest command that is read.
const MAX_BYTES: usize = 64 * 1024;
/// Most brackets and blocks that may be open at once, and most `!`, `time` and `coproc` in a row.
const MAX_OPEN: usize = 32;
/// Most parsing work for one tool call, nested commands included. See [`parse_cost`].
pub(crate) const MAX_PARSE_COST: u64 = 1 << 18;

/// Estimates the work of parsing `script`: each token counts double for every `(` and `case` that is
/// open around it. Fails if the script is too long or nested too deeply.
///
/// Only a closer that surely ends the innermost block counts as one, so nesting is never
/// underestimated.
pub(crate) fn parse_cost(script: &str, options: &TokenizerOptions) -> Result<u64, String> {
    if script.len() > MAX_BYTES {
        return Err(format!(
            "the command is longer than {} KB, so icy doesn't read it",
            MAX_BYTES / 1024
        ));
    }
    let too_deep = || format!("more than {MAX_OPEN} brackets or blocks are open at once");

    let tokens = uncached_tokenize_str(script, options)
        .map_err(|err| format!("failed to parse shell syntax: {err}"))?;
    let mut open: Vec<&str> = Vec::new();
    let mut doubling = 0_u32;
    let mut prefixes = 0_usize;
    // Whether a command may start or a block may end here.
    let mut at_start = true;
    let mut cost = 0_u64;
    for token in &tokens {
        let (text, is_operator) = match token {
            Token::Operator(text, _) => (text.as_str(), true),
            Token::Word(text, _) => (text.as_str(), false),
        };
        let closes = match (text, open.last().copied()) {
            (")", Some("(")) => is_operator,
            ("}", Some("{"))
            | ("fi", Some("if"))
            | ("esac", Some("case"))
            | ("done", Some("while" | "until" | "for" | "select")) => at_start && !is_operator,
            _ => false,
        };
        let opens = match text {
            "(" => is_operator,
            "{" | "if" | "while" | "until" | "for" | "select" | "case" => !is_operator,
            _ => false,
        };
        let doubles = |block: &str| matches!(block, "(" | "case");
        if closes {
            if open.pop().is_some_and(doubles) {
                doubling -= 1;
            }
        } else if opens {
            if open.len() == MAX_OPEN {
                return Err(too_deep());
            }
            open.push(text);
            doubling += u32::from(doubles(text));
        }
        if matches!(text, "!" | "time" | "coproc") {
            prefixes += 1;
            if prefixes > MAX_OPEN {
                return Err(too_deep());
            }
        } else {
            prefixes = 0;
        }
        at_start = is_operator || closes;
        cost = cost.saturating_add(1 << doubling);
    }
    Ok(cost)
}

/// Whether `word` may hold more than [`MAX_OPEN`] nested `{`. Quoted ones count only if it isn't
/// clear that they are quoted.
pub(crate) fn too_many_braces(word: &str) -> bool {
    let unclear = word.contains("$'") || word.contains('`') || word.contains("$(");
    let mut quote = None;
    let mut skip = false;
    let mut count = 0_usize;
    for c in word.chars() {
        if std::mem::take(&mut skip) {
            continue;
        }
        match (c, quote) {
            ('\\', None | Some('"')) if !unclear => skip = true,
            (_, Some(open)) if c == open => quote = None,
            ('\'' | '"', None) => quote = Some(c),
            ('{', None) => count += 1,
            ('{', Some(_)) if unclear => count += 1,
            _ => {}
        }
    }
    count > MAX_OPEN
}
