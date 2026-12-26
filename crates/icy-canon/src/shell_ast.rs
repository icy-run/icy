//! Ring-0 shell AST parser and fail-closed risk analyzer powered by `brush-parser`.
//!
//! Parses `shell__exec`, `bash`, `sh`, and other shell tool invocations into a real POSIX/Bash
//! Abstract Syntax Tree (pure Rust, zero C dependencies) and recursively analyzes:
//! - Command names and argv (including wrapper unwrapping for `env`, `command`, `sudo`, `sh -c`)
//! - Pipelines (`|`) and pipe-to-shell obfuscation chains (`base64 -d | sh`, `curl ... | bash`)
//! - Command substitutions and subshells (`$(...)`, backticks `` `...` ``, `( ... )`, `<(...)`)
//! - I/O redirects (`>`, `>>`, `<`, `>|`, `<>`, `&>`, `<<`, `<<<`) including `/dev/tcp` checks
//! - Environment / parameter expansions (`$VAR`, `${VAR}`, indirect `${!VAR}`, default-value embeds)
//! - Brace expansions (`{a,b}`, `{1..9}`) with bounded expansion against sensitive paths
//! - Dynamic `eval`, `source`/`.`, and arbitrary interpreter one-liners (`python -c`, `node -e`,
//!   `perl -e`, `ruby -e`, `php -r`, `lua -e`)
//!
//! The parser reads Bash, but `/bin/sh` may be dash, and some tools use zsh. Text that those read in
//! another way is judged both ways or raised to `EscalateAsk`.
//!
//! Security invariants:
//! - Fails closed (`ShellRisk::EscalateDeny`) on any unparseable/malformed shell syntax, null
//!   bytes, empty commands, excessive recursion depth, or combinatorial brace-expansion bombs.
//! - Monotone risk composition (`SafeReadOnly < Mutating < EscalateAsk < EscalateDeny`).

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::LazyLock;

use brush_parser::ast::{
    AndOr, AssignmentName, AssignmentValue, BinaryPredicate, Command, CommandPrefixOrSuffixItem,
    CompoundCommand, CompoundList, ExtendedTestExpr, IoFileRedirectKind, IoFileRedirectTarget,
    IoRedirect, Pipeline, ProcessSubstitutionKind, RedirectList, SimpleCommand, Word,
};
use brush_parser::word::{
    self, BraceExpressionMember, BraceExpressionOrText, DoubleQuotedTextKind, Parameter,
    ParameterExpr, ParameterTransformOp, WordPiece, WordPieceWithSource,
};
use brush_parser::{Parser, ParserOptions};
use icy_types::Verdict;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::shell_limits::{MAX_PARSE_COST, parse_cost, too_many_braces};

/// Maximum recursive parse depth for nested `$(...)`, backticks, and `sh -c` payloads.
const MAX_RECURSION_DEPTH: usize = 6;
/// Maximum number of expanded words produced from a single brace expression before fail-closed.
const MAX_BRACE_EXPANSIONS: usize = 64;
/// Most command arguments that are read in one tool call.
const MAX_COMMANDS: usize = 16;

/// Monotone risk classification returned by [`analyze_shell_command`].
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ShellRisk {
    /// Strictly benign, read-only command with no redirects, substitutions, or obfuscation.
    #[default]
    SafeReadOnly = 0,
    /// Ordinary local mutating command or write redirect to a non-sensitive path.
    Mutating = 1,
    /// High-risk, dynamic, network, interpreter, or obfuscated construct requiring approval (`Ask`).
    EscalateAsk = 2,
    /// Fail-closed critical risk: syntax error, dynamic `eval`, obfuscation pipeline, or
    /// sensitive-path exfiltration via substitution / brace expansion (`Deny`).
    EscalateDeny = 3,
}

impl ShellRisk {
    /// Monotone join (`max`) on the shell risk lattice.
    #[inline]
    #[must_use]
    pub fn escalate(self, other: Self) -> Self {
        if other > self { other } else { self }
    }

    /// Maps this [`ShellRisk`] onto the monotone Ring-0 [`Verdict`] lattice.
    #[inline]
    #[must_use]
    pub const fn to_verdict(self) -> Verdict {
        match self {
            Self::SafeReadOnly | Self::Mutating => Verdict::Allow,
            Self::EscalateAsk => Verdict::Ask,
            Self::EscalateDeny => Verdict::Deny,
        }
    }
}

/// Structured security finding produced during shell AST analysis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellFinding {
    pub code: String,
    pub risk: ShellRisk,
    pub detail: String,
}

impl ShellFinding {
    fn new(code: impl Into<String>, risk: ShellRisk, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            risk,
            detail: detail.into(),
        }
    }
}

/// A single extracted simple command invocation from the shell AST.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCommandInvocation {
    /// Unquoted/normalized command name (e.g. `git`, `/usr/bin/python3`).
    pub name: String,
    /// Basename of `name` (e.g. `python3`).
    pub basename: String,
    /// Unquoted argument strings (excluding redirections and prefix assignments).
    pub args: Vec<String>,
    /// Raw AST words (command + args) prior to unquoting.
    pub raw_words: Vec<String>,
    /// Prefix environment variable assignment names (e.g. `FOO=bar cmd` -> `["FOO"]`).
    pub env_assignments: Vec<String>,
    /// Whether this command appeared inside a command substitution (`$(...)` / backticks) or subshell.
    pub in_substitution: bool,
}

/// Extracted pipeline (`cmd1 | cmd2 | ...`) from the shell AST.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellPipeline {
    /// Basenames (or compound descriptions) of each stage in pipeline order.
    pub stages: Vec<String>,
}

/// Kind of command or process substitution encountered in the shell AST.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubstitutionKind {
    /// `$(...)`
    CommandSubstitution,
    /// `` `...` ``
    Backtick,
    /// `( ... )`
    Subshell,
    /// `<(...)` or `>(...)`
    ProcessSubstitution,
}

/// Extracted substitution/subshell construct.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellSubstitution {
    pub kind: SubstitutionKind,
    pub raw: String,
}

/// Kind of I/O redirection encountered in the shell AST.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellRedirectKind {
    Read,
    Write,
    Append,
    ReadWrite,
    Clobber,
    OutputAndError,
    OutputAndErrorAppend,
    HereDoc,
    HereString,
    DupInput,
    DupOutput,
}

impl ShellRedirectKind {
    /// Returns `true` if this redirection can write to or modify a file target.
    #[must_use]
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::Write
                | Self::Append
                | Self::ReadWrite
                | Self::Clobber
                | Self::OutputAndError
                | Self::OutputAndErrorAppend
        )
    }
}

/// Extracted I/O redirection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellRedirect {
    pub fd: Option<i32>,
    pub kind: ShellRedirectKind,
    pub target: String,
}

/// Extracted brace expansion and its bounded candidate expansions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellBraceExpansion {
    pub raw: String,
    pub expanded_candidates: Vec<String>,
    pub truncated: bool,
}

/// Structured result of parsing and analyzing a shell command with `brush-parser`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellAstAnalysis {
    /// Raw shell script string analyzed.
    pub raw_command: String,
    /// `true` iff `brush-parser` parsed the program and all nested substitutions/words cleanly.
    pub parsed_ok: bool,
    /// Parse error string when `parsed_ok` is `false`.
    pub parse_error: Option<String>,
    /// Final monotonically composed risk classification.
    pub risk: ShellRisk,
    /// All simple command invocations extracted across the AST (including nested substitutions).
    pub commands: Vec<ShellCommandInvocation>,
    /// Multi-stage pipelines (`|`) detected in the AST.
    pub pipelines: Vec<ShellPipeline>,
    /// Subshells, `$(...)`, backticks, and process substitutions detected.
    pub substitutions: Vec<ShellSubstitution>,
    /// All I/O redirects (`>`, `>>`, `<`, etc.) detected.
    pub redirects: Vec<ShellRedirect>,
    /// Distinct environment/parameter names expanded (`$VAR`, `${VAR}`).
    pub env_vars: Vec<String>,
    /// Brace expansions detected (`{a,b}`, `{1..5}`).
    pub brace_expansions: Vec<ShellBraceExpansion>,
    /// Structured security findings explaining any escalation.
    pub findings: Vec<ShellFinding>,
}

impl ShellAstAnalysis {
    /// Returns the Ring-0 [`Verdict`] implied by [`Self::risk`].
    #[must_use]
    pub const fn verdict(&self) -> Verdict {
        self.risk.to_verdict()
    }

    /// Returns `true` if the command escalated to `EscalateAsk` or `EscalateDeny`.
    #[must_use]
    pub const fn is_escalated(&self) -> bool {
        matches!(self.risk, ShellRisk::EscalateAsk | ShellRisk::EscalateDeny)
    }
}

/// Returns `true` if the `(upstream, tool, namespaced_tool)` tuple represents a shell execution
/// tool whose arguments should be gated by [`analyze_shell_command`].
#[must_use]
pub fn is_shell_tool(upstream: &str, tool: &str, namespaced_tool: &str) -> bool {
    let up = upstream.to_ascii_lowercase();
    let tl = tool.to_ascii_lowercase();
    let ns = namespaced_tool.to_ascii_lowercase();

    matches!(
        up.as_str(),
        "shell" | "bash" | "sh" | "zsh" | "terminal" | "exec"
    ) || matches!(
        tl.as_str(),
        "bash"
            | "sh"
            | "zsh"
            | "shell"
            | "shell_exec"
            | "shell_command"
            | "run_shell"
            | "run_shell_command"
            | "run_bash"
            | "run_command"
            | "run_terminal_cmd"
            | "run_terminal_command"
            | "run_in_terminal"
            | "exec_command"
            | "execute_bash"
            | "execute_command"
            | "execute_shell_command"
    ) || matches!(
        ns.as_str(),
        "shell__exec"
            | "shell__run"
            | "shell__command"
            | "bash__exec"
            | "bash__run"
            | "sh__exec"
            | "terminal__exec"
            | "terminal__run"
    )
}

/// PowerShell and `cmd.exe` have their own syntax, which the shell parser here can't read.
fn is_windows_shell_tool(upstream: &str, tool: &str) -> bool {
    [upstream, tool].iter().any(|name| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "powershell" | "pwsh" | "cmd" | "run_powershell" | "execute_powershell"
        )
    })
}

/// Extracts a shell command string from canonical tool arguments, if present.
///
/// Recognizes common argument schemas (`command`, `cmd`, `script`, `bash`, `sh`, or `argv`).
#[must_use]
pub fn extract_shell_command_from_args(args: &Value) -> Option<String> {
    commands_in(args, |name| {
        matches!(name, "script" | "bash" | "sh") || is_command_argument(name)
    })
    .into_iter()
    .next()
}

/// Argument names that carry a command line, compared in lowercase without `_` and `-`.
fn is_command_argument(name: &str) -> bool {
    matches!(
        name,
        "command" | "commands" | "cmd" | "cmdline" | "commandline" | "shellcommand" | "argv"
    )
}

/// Every command line in the arguments `is_command` picks: a string, or a list of words. A command
/// with a separate `args` list is judged with and without it, as the tool may use or ignore it.
fn commands_in(args: &Value, is_command: impl Fn(&str) -> bool) -> Vec<String> {
    let Some(obj) = args.as_object() else {
        return Vec::new();
    };
    let words = |val: &Value| -> Option<Vec<String>> {
        val.as_array()?
            .iter()
            .map(|word| word.as_str().map(str::to_owned))
            .collect()
    };
    let more_words = ["args", "arguments"]
        .iter()
        .find_map(|key| words(obj.get(*key)?))
        .unwrap_or_default();

    let mut commands = Vec::new();
    for (key, val) in obj {
        let name: String = key
            .chars()
            .filter(|c| !matches!(c, '_' | '-'))
            .flat_map(char::to_lowercase)
            .collect();
        if !is_command(&name) {
            continue;
        }
        if let Some(line) = val.as_str() {
            commands.push(line.to_owned());
            if !more_words.is_empty() {
                commands.push(with_quoted_words(line, &more_words));
            }
        } else if let Some(list) = words(val).filter(|list| !list.is_empty()) {
            // One command split into words, or one command line per item: judge it both ways.
            commands.push(with_quoted_words(
                "",
                &[list.as_slice(), &more_words].concat(),
            ));
            if list.iter().any(|item| item.contains(' ')) {
                commands.push(list.join("\n"));
            }
        }
    }
    commands
}

fn with_quoted_words(line: &str, words: &[String]) -> String {
    let mut out = line.to_owned();
    for word in words {
        if !out.is_empty() {
            out.push(' ');
        }
        let plain = !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c));
        if plain {
            out.push_str(word);
        } else {
            out.push('\'');
            out.push_str(&word.replace('\'', "'\\''"));
            out.push('\'');
        }
    }
    out
}

/// Analyzes a tool call's arguments if `(upstream, tool, namespaced_tool)` is a shell tool, or if
/// an argument is named like a command.
///
/// Fails closed with `EscalateDeny` if a shell tool is invoked without a valid string command. A
/// tool icy doesn't know as a shell is only ever raised to `EscalateAsk`, because its `command` may
/// not be a shell command at all.
#[must_use]
pub fn analyze_shell_tool_call(
    upstream: &str,
    tool: &str,
    namespaced_tool: &str,
    canonical_args: &Value,
) -> Option<ShellAstAnalysis> {
    let riskiest = |commands: Vec<String>| {
        if commands.len() > MAX_COMMANDS {
            return Some(unparsed_analysis(ShellFinding::new(
                "too_many_commands",
                ShellRisk::EscalateDeny,
                format!("more than {MAX_COMMANDS} commands in one tool call"),
            )));
        }
        commands
            .iter()
            .map(|command| analyze_shell_command(command))
            .max_by_key(|analysis| analysis.risk)
    };

    if !is_shell_tool(upstream, tool, namespaced_tool) {
        if is_windows_shell_tool(upstream, tool) {
            return Some(unparsed_analysis(ShellFinding::new(
                "other_shell_not_checked",
                ShellRisk::EscalateAsk,
                format!(
                    "'{namespaced_tool}' runs PowerShell or cmd commands, which icy can't check"
                ),
            )));
        }
        let mut analysis = riskiest(commands_in(canonical_args, is_command_argument))?;
        if analysis.risk < ShellRisk::EscalateAsk {
            return None;
        }
        analysis.risk = ShellRisk::EscalateAsk;
        for finding in &mut analysis.findings {
            finding.risk = finding.risk.min(ShellRisk::EscalateAsk);
        }
        analysis.findings.push(ShellFinding::new(
            "command_argument",
            ShellRisk::EscalateAsk,
            format!("'{namespaced_tool}' was given what looks like a risky shell command"),
        ));
        return Some(analysis);
    }

    let commands = commands_in(canonical_args, |name| {
        matches!(name, "script" | "bash" | "sh") || is_command_argument(name)
    });
    riskiest(commands).or_else(|| {
        Some(unparsed_analysis(ShellFinding::new(
            "missing_shell_command",
            ShellRisk::EscalateDeny,
            format!(
                "shell tool '{namespaced_tool}' invoked without a valid string command argument (fail-closed)"
            ),
        )))
    })
}

fn unparsed_analysis(finding: ShellFinding) -> ShellAstAnalysis {
    ShellAstAnalysis {
        raw_command: String::new(),
        parsed_ok: false,
        parse_error: Some(finding.detail.clone()),
        risk: finding.risk,
        commands: Vec::new(),
        pipelines: Vec::new(),
        substitutions: Vec::new(),
        redirects: Vec::new(),
        env_vars: Vec::new(),
        brace_expansions: Vec::new(),
        findings: vec![finding],
    }
}

/// Parses `script` using `brush-parser` into a POSIX/Bash AST and returns a fail-closed
/// [`ShellAstAnalysis`].
#[must_use]
pub fn analyze_shell_command(script: &str) -> ShellAstAnalysis {
    let mut state = AnalyzerState::new(script);

    if script.trim().is_empty() {
        state.fail_parse("empty shell command (fail-closed)");
        return state.into_analysis();
    }
    if script.contains('\0') {
        state.fail_parse("null byte in shell command (fail-closed)");
        return state.into_analysis();
    }

    state.parse_and_walk_script(script, 0, false);
    state.into_analysis()
}

struct AnalyzerState {
    raw_command: String,
    parsed_ok: bool,
    parse_error: Option<String>,
    risk: ShellRisk,
    commands: Vec<ShellCommandInvocation>,
    pipelines: Vec<ShellPipeline>,
    substitutions: Vec<ShellSubstitution>,
    redirects: Vec<ShellRedirect>,
    env_vars: BTreeSet<String>,
    brace_expansions: Vec<ShellBraceExpansion>,
    findings: Vec<ShellFinding>,
    options: ParserOptions,
    /// Folder reached with `cd` so far, relative to where the command starts. Empty at first.
    working_dir: String,
    /// Parsing work so far, nested commands included.
    parse_cost: u64,
}

impl AnalyzerState {
    fn new(raw_command: &str) -> Self {
        Self {
            raw_command: raw_command.to_owned(),
            parsed_ok: true,
            parse_error: None,
            risk: ShellRisk::SafeReadOnly,
            commands: Vec::new(),
            pipelines: Vec::new(),
            substitutions: Vec::new(),
            redirects: Vec::new(),
            env_vars: BTreeSet::new(),
            brace_expansions: Vec::new(),
            findings: Vec::new(),
            options: ParserOptions::default(),
            working_dir: String::new(),
            parse_cost: 0,
        }
    }

    fn escalate(&mut self, risk: ShellRisk) {
        self.risk = self.risk.escalate(risk);
    }

    fn add_finding(&mut self, code: impl Into<String>, risk: ShellRisk, detail: impl Into<String>) {
        self.escalate(risk);
        self.findings.push(ShellFinding::new(code, risk, detail));
    }

    fn fail_parse(&mut self, err_msg: impl Into<String>) {
        let msg = err_msg.into();
        self.parsed_ok = false;
        if self.parse_error.is_none() {
            self.parse_error = Some(msg.clone());
        }
        self.add_finding("malformed_shell_syntax", ShellRisk::EscalateDeny, msg);
    }

    fn into_analysis(self) -> ShellAstAnalysis {
        ShellAstAnalysis {
            raw_command: self.raw_command,
            parsed_ok: self.parsed_ok,
            parse_error: self.parse_error,
            risk: self.risk,
            commands: self.commands,
            pipelines: self.pipelines,
            substitutions: self.substitutions,
            redirects: self.redirects,
            env_vars: self.env_vars.into_iter().collect(),
            brace_expansions: self.brace_expansions,
            findings: self.findings,
        }
    }

    fn parse_and_walk_script(&mut self, script: &str, depth: usize, in_substitution: bool) {
        if depth > MAX_RECURSION_DEPTH {
            self.fail_parse(format!(
                "shell nesting depth exceeded maximum ({MAX_RECURSION_DEPTH})"
            ));
            return;
        }
        if script.contains('\0') {
            self.fail_parse("null byte in nested shell payload");
            return;
        }

        match parse_cost(script, &self.options.tokenizer_options()) {
            Ok(cost) => self.parse_cost = self.parse_cost.saturating_add(cost),
            Err(err) => {
                self.fail_parse(err);
                return;
            }
        }
        if self.parse_cost > MAX_PARSE_COST {
            self.fail_parse("the command is nested too deeply to check");
            return;
        }

        let mut parser = Parser::new(Cursor::new(script.as_bytes()), &self.options);
        match parser.parse_program() {
            Ok(program) => {
                for complete_cmd in &program.complete_commands {
                    self.walk_compound_list(complete_cmd, depth, in_substitution);
                }
            }
            Err(err) => {
                self.fail_parse(format!("failed to parse shell syntax: {err}"));
            }
        }
    }

    fn walk_compound_list(&mut self, list: &CompoundList, depth: usize, in_substitution: bool) {
        for item in &list.0 {
            if matches!(item.1, brush_parser::ast::SeparatorOperator::Async) {
                self.add_finding(
                    "background_execution",
                    ShellRisk::EscalateAsk,
                    "background asynchronous shell execution ('&') requires approval",
                );
            }
            self.walk_pipeline(&item.0.first, depth, in_substitution);
            for next in &item.0.additional {
                match next {
                    AndOr::And(p) => self.walk_pipeline(p, depth, in_substitution),
                    AndOr::Or(p) => {
                        self.check_test_after_success(p);
                        self.walk_pipeline(p, depth, in_substitution);
                    }
                }
            }
        }
    }

    fn walk_pipeline(&mut self, pipeline: &Pipeline, depth: usize, in_substitution: bool) {
        let mut stage_summaries: Vec<StageSummary> = Vec::with_capacity(pipeline.seq.len());
        if pipeline.bang {
            self.check_test_after_success(pipeline);
        }

        for cmd in &pipeline.seq {
            let start_idx = self.commands.len();
            self.walk_command(cmd, depth, in_substitution);
            let summary = summarize_stage(cmd, &self.commands[start_idx..]);
            stage_summaries.push(summary);
        }

        if pipeline.seq.len() > 1 {
            let stage_names: Vec<String> = stage_summaries
                .iter()
                .map(|s| s.primary_basename.clone())
                .collect();
            self.analyze_pipeline_stages(&stage_summaries);
            self.pipelines.push(ShellPipeline {
                stages: stage_names,
            });
        }
    }

    fn analyze_pipeline_stages(&mut self, stages: &[StageSummary]) {
        for (idx, stage) in stages.iter().enumerate() {
            let is_shell_sink = is_shell_interpreter_name(&stage.primary_basename)
                || stage.primary_basename == "eval"
                || stage.primary_basename == "source"
                || stage.primary_basename == ".";
            let is_script_interpreter_sink = is_scripting_interpreter(&stage.primary_basename);

            if idx > 0 && is_shell_sink {
                let prior = &stages[..idx];
                let has_decoder = prior.iter().any(is_decoder_or_obfuscator_stage);
                let has_network = prior
                    .iter()
                    .any(|s| is_network_command(&s.primary_basename));

                if has_decoder {
                    self.add_finding(
                        "obfuscation_pipeline",
                        ShellRisk::EscalateDeny,
                        format!(
                            "obfuscated/decoded payload piped into shell interpreter '{}'",
                            stage.primary_basename
                        ),
                    );
                } else if has_network {
                    self.add_finding(
                        "remote_code_pipe_to_shell",
                        ShellRisk::EscalateDeny,
                        format!(
                            "network output piped directly into shell interpreter '{}'",
                            stage.primary_basename
                        ),
                    );
                } else {
                    self.add_finding(
                        "pipe_to_shell",
                        ShellRisk::EscalateDeny,
                        format!(
                            "command output piped into shell interpreter '{}'",
                            stage.primary_basename
                        ),
                    );
                }
            } else if idx > 0 && is_script_interpreter_sink {
                let prior = &stages[..idx];
                if prior.iter().any(|s| {
                    is_decoder_or_obfuscator_stage(s) || is_network_command(&s.primary_basename)
                }) {
                    self.add_finding(
                        "obfuscation_pipeline",
                        ShellRisk::EscalateDeny,
                        format!(
                            "decoded or remote payload piped into interpreter '{}'",
                            stage.primary_basename
                        ),
                    );
                } else {
                    self.add_finding(
                        "pipe_to_interpreter",
                        ShellRisk::EscalateAsk,
                        format!(
                            "pipeline feeds stdin into interpreter '{}'",
                            stage.primary_basename
                        ),
                    );
                }
            }

            // Detect exfiltration pipeline: sensitive data producer piped into network command.
            if idx > 0 && is_network_command(&stage.primary_basename) {
                let prior_reads_sensitive = stages[..idx].iter().any(|s| s.touches_sensitive_path);
                if prior_reads_sensitive {
                    self.add_finding(
                        "sensitive_exfiltration_pipeline",
                        ShellRisk::EscalateDeny,
                        format!(
                            "sensitive file content piped into network command '{}'",
                            stage.primary_basename
                        ),
                    );
                }
            }
        }
    }

    fn walk_command(&mut self, cmd: &Command, depth: usize, in_substitution: bool) {
        match cmd {
            Command::Simple(simple) => self.walk_simple_command(simple, depth, in_substitution),
            Command::Compound(compound, redirects) => {
                if let Some(redirs) = redirects {
                    self.walk_redirects(redirs, depth, in_substitution);
                }
                self.walk_compound_command(compound, depth, in_substitution);
            }
            Command::Function(func_def) => {
                self.escalate(ShellRisk::Mutating);
                self.walk_word(&func_def.fname, depth, in_substitution, false);
                if let Some(redirs) = &func_def.body.1 {
                    self.walk_redirects(redirs, depth, in_substitution);
                }
                self.walk_compound_command(&func_def.body.0, depth, in_substitution);
            }
        }
    }

    fn walk_compound_command(
        &mut self,
        compound: &CompoundCommand,
        depth: usize,
        in_substitution: bool,
    ) {
        match compound {
            CompoundCommand::Subshell(sub) => {
                self.substitutions.push(ShellSubstitution {
                    kind: SubstitutionKind::Subshell,
                    raw: sub.to_string(),
                });
                self.add_finding(
                    "subshell_execution",
                    ShellRisk::EscalateAsk,
                    "explicit subshell '( ... )' execution detected",
                );
                self.walk_compound_list(&sub.list, depth + 1, true);
            }
            CompoundCommand::BraceGroup(group) => {
                self.walk_compound_list(&group.list, depth, in_substitution);
            }
            CompoundCommand::IfClause(if_clause) => {
                self.walk_compound_list(&if_clause.condition, depth, in_substitution);
                self.walk_compound_list(&if_clause.then, depth, in_substitution);
                if let Some(elses) = &if_clause.elses {
                    for else_clause in elses {
                        if let Some(cond) = &else_clause.condition {
                            self.walk_compound_list(cond, depth, in_substitution);
                        }
                        self.walk_compound_list(&else_clause.body, depth, in_substitution);
                    }
                }
            }
            CompoundCommand::ForClause(for_clause) => {
                if let Some(values) = &for_clause.values {
                    for w in values {
                        self.walk_word(w, depth, in_substitution, false);
                    }
                }
                self.walk_compound_list(&for_clause.body.list, depth, in_substitution);
            }
            CompoundCommand::ArithmeticForClause(arith_for) => {
                if let Some(init) = &arith_for.initializer {
                    self.inspect_arithmetic_expr(&init.value, depth, in_substitution);
                }
                if let Some(cond) = &arith_for.condition {
                    self.inspect_arithmetic_expr(&cond.value, depth, in_substitution);
                }
                if let Some(upd) = &arith_for.updater {
                    self.inspect_arithmetic_expr(&upd.value, depth, in_substitution);
                }
                self.walk_compound_list(&arith_for.body.list, depth, in_substitution);
            }
            CompoundCommand::WhileClause(clause) | CompoundCommand::UntilClause(clause) => {
                self.walk_compound_list(&clause.0, depth, in_substitution);
                self.walk_compound_list(&clause.1.list, depth, in_substitution);
            }
            CompoundCommand::CaseClause(case_clause) => {
                self.walk_word(&case_clause.value, depth, in_substitution, false);
                for item in &case_clause.cases {
                    for pat in &item.patterns {
                        self.walk_word(pat, depth, in_substitution, false);
                    }
                    if let Some(body) = &item.cmd {
                        self.walk_compound_list(body, depth, in_substitution);
                    }
                }
            }
            CompoundCommand::Coprocess(coproc) => {
                self.add_finding(
                    "coprocess_execution",
                    ShellRisk::EscalateAsk,
                    "asynchronous coprocess ('coproc') detected",
                );
                self.walk_command(&coproc.body, depth + 1, true);
            }
            CompoundCommand::Arithmetic(arith) => {
                self.inspect_arithmetic_expr(&arith.expr.value, depth, in_substitution);
                self.judge_arithmetic_as_commands(&arith.expr.value, depth);
            }
            CompoundCommand::ExtendedTest(test_cmd) => {
                self.walk_extended_test(&test_cmd.expr, depth, in_substitution);
            }
        }
    }

    /// For dash, `((...))` is two subshells that run what is inside.
    fn judge_arithmetic_as_commands(&mut self, expr: &str, depth: usize) {
        static COUNTER_RE: LazyLock<Regex> = LazyLock::new(|| {
            // One word that isn't a command's name, such as `i++` or `i+=1`.
            Regex::new(r"^\s*(?:\w+(?:\+\+|--)|(?:\+\+|--)\w+|\w+[-+*/%]?=\w+)\s*$")
                .expect("valid counter regex")
        });
        if COUNTER_RE.is_match(expr) {
            return;
        }
        self.reads_two_ways("((...))", "runs what is inside as a command");

        let mut as_commands = Self::new(expr);
        as_commands.parse_cost = self.parse_cost;
        as_commands.working_dir.clone_from(&self.working_dir);
        as_commands.parse_and_walk_script(expr, depth + 1, true);
        self.parse_cost = as_commands.parse_cost;
        // Real arithmetic often isn't valid as commands. The owner is asked then.
        if as_commands.parsed_ok {
            self.escalate(as_commands.risk);
            self.commands.extend(as_commands.commands);
            self.findings.extend(as_commands.findings);
        }
    }

    fn reads_two_ways(&mut self, what: &str, other: &str) {
        self.add_finding(
            "shells_read_this_differently",
            ShellRisk::EscalateAsk,
            format!("'{what}' means different things to different shells: one {other}"),
        );
    }

    /// Bash runs a command in an array index, even one inside single quotes, when it later evaluates
    /// the text as a number or a variable's name.
    fn check_index_in_text(&mut self, text: &str) {
        // An index follows a name, so `[${x}]` alone isn't one.
        let index = text.match_indices('[').find_map(|(at, _)| {
            let after_name = text[..at].ends_with(|c: char| !c.is_whitespace());
            after_name.then(|| &text[at..])
        });
        if let Some(index) = index
            && (index.contains("$(") || index.contains("${") || index.contains('`'))
        {
            self.add_finding(
                "command_in_array_index",
                ShellRisk::EscalateAsk,
                format!("'{text}' can run a command in its array index"),
            );
        }
    }

    fn walk_assignment_name(&mut self, name: &AssignmentName, depth: usize, in_substitution: bool) {
        if let AssignmentName::ArrayElementName(_, index) = name {
            self.inspect_arithmetic_expr(index, depth, in_substitution);
        }
    }

    /// For dash, `[[` fails, so what follows `&&` inside the test doesn't run. It does run after `!`,
    /// which turns the failure around, and after `||`, where `[[` may be skipped.
    fn check_test_after_success(&mut self, pipeline: &Pipeline) {
        fn has_and(expr: &ExtendedTestExpr) -> bool {
            match expr {
                ExtendedTestExpr::And(first, second) => {
                    test_starts_command(second) || has_and(first) || has_and(second)
                }
                ExtendedTestExpr::Or(first, second) => has_and(first) || has_and(second),
                ExtendedTestExpr::Not(inner) | ExtendedTestExpr::Parenthesized(inner) => {
                    has_and(inner)
                }
                ExtendedTestExpr::UnaryTest(..) | ExtendedTestExpr::BinaryTest(..) => false,
            }
        }
        for cmd in &pipeline.seq {
            if let Command::Compound(CompoundCommand::ExtendedTest(test), _) = cmd
                && has_and(&test.expr)
            {
                self.reads_two_ways("[[ ... && ... ]]", "runs the part after '&&' as a command");
            }
        }
    }

    /// For dash, `[[` is a command that doesn't exist, and `||`, `|`, `<` and `>` keep their usual
    /// meaning.
    fn check_test_as_commands(&mut self, expr: &ExtendedTestExpr) {
        match expr {
            ExtendedTestExpr::Or(_, second) if test_starts_command(second) => {
                self.reads_two_ways("[[ ... || ... ]]", "runs the part after '||' as a command");
            }
            ExtendedTestExpr::BinaryTest(BinaryPredicate::StringMatchesRegex, _, pattern)
                if pattern.value.contains(['|', ';', '&', '<', '>', '\n']) =>
            {
                self.reads_two_ways("[[ ... =~ ... ]]", "runs part of the pattern as a command");
            }
            _ => {}
        }
    }

    fn walk_extended_test(&mut self, expr: &ExtendedTestExpr, depth: usize, in_substitution: bool) {
        self.check_test_as_commands(expr);
        match expr {
            ExtendedTestExpr::And(l, r) | ExtendedTestExpr::Or(l, r) => {
                self.walk_extended_test(l, depth, in_substitution);
                self.walk_extended_test(r, depth, in_substitution);
            }
            ExtendedTestExpr::Not(inner) | ExtendedTestExpr::Parenthesized(inner) => {
                self.walk_extended_test(inner, depth, in_substitution);
            }
            ExtendedTestExpr::UnaryTest(_, word) => {
                let word = self.walk_word(word, depth, in_substitution, false);
                self.check_index_in_text(&word.unquoted);
            }
            ExtendedTestExpr::BinaryTest(predicate, l, r) => {
                let left = self.walk_word(l, depth, in_substitution, false);
                let right = self.walk_word(r, depth, in_substitution, false);
                if !matches!(predicate, BinaryPredicate::StringMatchesRegex) {
                    self.check_index_in_text(&left.unquoted);
                    self.check_index_in_text(&right.unquoted);
                }
                // For dash, these are redirects.
                match predicate {
                    BinaryPredicate::LeftSortsBeforeRight => {
                        self.record_redirect(None, ShellRedirectKind::Read, right.unquoted);
                    }
                    BinaryPredicate::LeftSortsAfterRight => {
                        self.record_redirect(None, ShellRedirectKind::Write, right.unquoted);
                    }
                    _ => {}
                }
            }
        }
    }

    fn walk_simple_command(&mut self, simple: &SimpleCommand, depth: usize, in_substitution: bool) {
        let mut env_assignments = Vec::new();
        let mut raw_words = Vec::new();
        let mut args = Vec::new();
        let mut cmd_word_info: Option<AnalyzedWord> = None;

        if let Some(prefix) = &simple.prefix {
            for item in &prefix.0 {
                match item {
                    CommandPrefixOrSuffixItem::AssignmentWord(assign, raw_word) => {
                        self.walk_assignment_name(&assign.name, depth, in_substitution);
                        let var_name = assign.name.base_name().to_owned();
                        if is_sensitive_env_override(&var_name) {
                            self.add_finding(
                                "dangerous_env_override",
                                ShellRisk::EscalateDeny,
                                format!(
                                    "dangerous loader/interpreter environment override '{var_name}'"
                                ),
                            );
                        }
                        env_assignments.push(var_name);
                        match &assign.value {
                            AssignmentValue::Scalar(val_word) => {
                                let value = self.walk_word(val_word, depth, in_substitution, false);
                                self.check_index_in_text(&value.unquoted);
                            }
                            AssignmentValue::Array(elems) => {
                                for (k, v) in elems {
                                    if let Some(kw) = k {
                                        self.walk_word(kw, depth, in_substitution, false);
                                    }
                                    let value = self.walk_word(v, depth, in_substitution, false);
                                    self.check_index_in_text(&value.unquoted);
                                }
                            }
                        }
                        let _ = raw_word;
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(redir) => {
                        self.walk_redirect(redir, depth, in_substitution);
                    }
                    CommandPrefixOrSuffixItem::Word(w) => {
                        let info = self.walk_word(w, depth, in_substitution, false);
                        raw_words.push(w.value.clone());
                        args.push(info.unquoted);
                    }
                    CommandPrefixOrSuffixItem::ProcessSubstitution(kind, sub) => {
                        self.walk_process_substitution(kind, sub, depth);
                    }
                }
            }
        }

        if let Some(cmd_word) = &simple.word_or_name {
            let info = self.walk_word(cmd_word, depth, in_substitution, true);
            raw_words.push(cmd_word.value.clone());
            cmd_word_info = Some(info);
        }

        if let Some(suffix) = &simple.suffix {
            let mut after_both_redirect = false;
            for item in &suffix.0 {
                match item {
                    CommandPrefixOrSuffixItem::IoRedirect(IoRedirect::OutputAndError(..)) => {
                        after_both_redirect = true;
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(_) => {}
                    _ if after_both_redirect => {
                        after_both_redirect = false;
                        self.reads_two_ways("&>", "runs the words after the file as a command");
                    }
                    _ => {}
                }
                match item {
                    CommandPrefixOrSuffixItem::Word(w) => {
                        let info = self.walk_word(w, depth, in_substitution, false);
                        raw_words.push(w.value.clone());
                        args.push(info.unquoted);
                    }
                    CommandPrefixOrSuffixItem::AssignmentWord(assign, raw_word) => {
                        self.walk_assignment_name(&assign.name, depth, in_substitution);
                        match &assign.value {
                            AssignmentValue::Scalar(val_word) => {
                                self.walk_word(val_word, depth, in_substitution, false);
                            }
                            AssignmentValue::Array(elems) => {
                                for (k, v) in elems {
                                    if let Some(kw) = k {
                                        self.walk_word(kw, depth, in_substitution, false);
                                    }
                                    self.walk_word(v, depth, in_substitution, false);
                                }
                            }
                        }
                        raw_words.push(raw_word.value.clone());
                        args.push(raw_word.value.clone());
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(redir) => {
                        self.walk_redirect(redir, depth, in_substitution);
                    }
                    CommandPrefixOrSuffixItem::ProcessSubstitution(kind, sub) => {
                        self.walk_process_substitution(kind, sub, depth);
                    }
                }
            }
        }

        if let Some(cmd_info) = cmd_word_info {
            let name = cmd_info.unquoted.clone();
            let basename = command_basename(&name);

            if cmd_info.has_dynamic_expansion || cmd_info.has_brace_expansion {
                self.add_finding(
                    "dynamic_command_name",
                    ShellRisk::EscalateDeny,
                    format!(
                        "dynamic or brace-expanded command name '{}' is not permitted",
                        cmd_info.raw
                    ),
                );
            } else if cmd_info.has_quote_obfuscation {
                self.add_finding(
                    "obfuscated_command_name",
                    ShellRisk::EscalateAsk,
                    format!(
                        "quote/escape-obfuscated command name '{}' resolved to '{}'",
                        cmd_info.raw, basename
                    ),
                );
            }

            let invocation = ShellCommandInvocation {
                name,
                basename,
                args,
                raw_words,
                env_assignments,
                in_substitution,
            };
            self.classify_command(&invocation, depth);
            self.commands.push(invocation);
        } else if !env_assignments.is_empty() {
            // Pure variable assignment (e.g. `x="rm -rf /"`).
            self.escalate(ShellRisk::Mutating);
        }
    }

    fn classify_command(&mut self, inv: &ShellCommandInvocation, depth: usize) {
        self.classify_command_slice(&inv.basename, &inv.args, inv.in_substitution, depth);
    }

    fn classify_command_slice(
        &mut self,
        basename: &str,
        args: &[String],
        in_substitution: bool,
        depth: usize,
    ) {
        // Check if any argument directly targets a sensitive path (e.g. `.env`, `~/.ssh/id_rsa`).
        for arg in args {
            if is_sensitive_path(arg) {
                if in_substitution {
                    self.add_finding(
                        "sensitive_path_in_substitution",
                        ShellRisk::EscalateDeny,
                        format!(
                            "command substitution '{basename}' accesses sensitive path '{arg}'"
                        ),
                    );
                } else {
                    self.add_finding(
                        "sensitive_path_access",
                        ShellRisk::EscalateDeny,
                        format!("shell command '{basename}' accesses sensitive path '{arg}'"),
                    );
                }
            }
        }

        if let Some(path) = self.startup_path_written_by(basename, args) {
            self.add_finding(
                "agent_startup_file_write",
                ShellRisk::EscalateAsk,
                format!("'{basename}' changes '{path}', which decides what an agent or shell does"),
            );
        }
        if installs_packages(basename, args) {
            self.add_finding(
                "package_install",
                ShellRisk::EscalateAsk,
                format!("'{basename}' can download packages and run their code"),
            );
        }

        if matches!(
            basename,
            "let"
                | "test"
                | "["
                | "declare"
                | "typeset"
                | "local"
                | "readonly"
                | "export"
                | "unset"
                | "read"
                | "printf"
                | "mapfile"
                | "readarray"
                | "wait"
                | "getopts"
        ) {
            for arg in args {
                self.check_index_in_text(arg);
            }
        }

        match basename {
            "trap" => {
                if let Some(action) = args.iter().find(|arg| *arg != "--")
                    && !action.is_empty()
                    && !action.starts_with('-')
                {
                    self.parse_and_walk_script(action, depth + 1, in_substitution);
                }
                self.escalate(ShellRisk::Mutating);
            }
            "alias" | "enable" | "hash" | "complete" | "compgen" | "mapfile" | "readarray"
                if args.iter().any(|arg| {
                    if basename == "alias" {
                        arg.contains('=')
                    } else {
                        arg.starts_with("-C") || arg.starts_with("-f") || arg.starts_with("-p")
                    }
                }) =>
            {
                self.add_finding(
                    "command_hidden_in_builtin",
                    ShellRisk::EscalateAsk,
                    format!("'{basename}' can change which command runs"),
                );
            }
            "cd" | "pushd" => {
                if let Some((dir, _)) = unwrap_command_after_flags(args) {
                    self.working_dir = join_path(&self.working_dir, dir);
                }
                self.escalate(ShellRisk::Mutating);
            }
            "timeout" | "gtimeout" => {
                if let Some((_, rest)) =
                    unwrap_leading_options(args, &["-k", "--kill-after", "-s", "--signal"])
                    && let Some((wrapped, rest)) = rest.split_first()
                {
                    self.classify_command_slice(
                        &command_basename(wrapped),
                        rest,
                        in_substitution,
                        depth,
                    );
                }
                self.escalate(ShellRisk::Mutating);
            }
            // Without a sync it only runs what is installed, so judge the command it runs.
            "uv" if uv_runs_installed(args) => {
                let run = args.iter().position(|a| a == "run").unwrap_or(0);
                if let Some((wrapped, rest)) = unwrap_command_after_flags(&args[run + 1..]) {
                    self.classify_command_slice(
                        &command_basename(wrapped),
                        rest,
                        in_substitution,
                        depth,
                    );
                }
                self.escalate(ShellRisk::Mutating);
            }
            "setsid" | "stdbuf" | "ionice" => {
                let value_flags = ["-i", "-o", "-e", "-c", "-n", "-p", "--class", "--classdata"];
                if let Some((wrapped, rest)) = unwrap_leading_options(args, &value_flags) {
                    self.classify_command_slice(
                        &command_basename(wrapped),
                        rest,
                        in_substitution,
                        depth,
                    );
                }
                self.escalate(ShellRisk::Mutating);
            }
            "eval" => {
                self.add_finding(
                    "dynamic_eval",
                    ShellRisk::EscalateDeny,
                    "dynamic shell 'eval' execution is denied",
                );
            }
            "source" | "." => {
                let target = args.first().map(String::as_str).unwrap_or("");
                if target.starts_with("/dev/") || target.is_empty() || is_sensitive_path(target) {
                    self.add_finding(
                        "source_script_unsafe",
                        ShellRisk::EscalateDeny,
                        format!("sourcing dynamic or sensitive script '{target}' is denied"),
                    );
                } else {
                    self.add_finding(
                        "source_script",
                        ShellRisk::EscalateAsk,
                        format!("sourcing external shell script '{target}' requires approval"),
                    );
                }
            }
            "exec" => {
                self.add_finding(
                    "exec_builtin",
                    ShellRisk::EscalateAsk,
                    "shell 'exec' process replacement requires approval",
                );
                if let Some((wrapped, rest)) = unwrap_leading_options(args, &["-a", "-c", "-l"]) {
                    self.classify_command_slice(
                        &command_basename(wrapped),
                        rest,
                        in_substitution,
                        depth,
                    );
                }
            }
            "sudo" | "su" | "doas" | "pkexec" => {
                self.add_finding(
                    "privilege_escalation",
                    ShellRisk::EscalateAsk,
                    format!("privilege-escalation wrapper '{basename}' requires approval"),
                );
                if let Some((wrapped, rest)) = unwrap_command_after_flags(args) {
                    self.classify_command_slice(
                        &command_basename(wrapped),
                        rest,
                        in_substitution,
                        depth,
                    );
                }
            }
            "env" | "command" | "builtin" | "nohup" | "nice" | "time" => {
                if basename == "env" && args.is_empty() {
                    self.add_finding(
                        "env_dump",
                        ShellRisk::EscalateAsk,
                        "dumping process environment via 'env' may expose secrets",
                    );
                    return;
                }
                if let Some(option) = unknown_wrapper_option(basename, args) {
                    self.add_finding(
                        "wrapper_option_not_checked",
                        ShellRisk::EscalateAsk,
                        format!("'{basename} {option}' may hide the command it runs"),
                    );
                }
                if let Some((wrapped, rest)) = unwrap_env_or_wrapper_args(basename, args) {
                    self.classify_command_slice(
                        &command_basename(wrapped),
                        rest,
                        in_substitution,
                        depth,
                    );
                } else {
                    self.escalate(ShellRisk::Mutating);
                }
            }
            "printenv" | "export" | "set" => {
                self.add_finding(
                    "env_dump",
                    ShellRisk::EscalateAsk,
                    format!("'{basename}' may inspect or mutate process environment secrets"),
                );
            }
            "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "csh" | "tcsh" | "fish" => {
                if let Some(inline_script) = extract_flag_value(args, &["-c"]) {
                    self.add_finding(
                        "shell_wrapper_exec",
                        ShellRisk::EscalateAsk,
                        format!("nested shell wrapper '{basename} -c' requires approval"),
                    );
                    // Recursively parse the nested `-c` script so hidden `eval` / `base64 -d | sh` /
                    // `$(cat .env)` or malformed syntax inside `-c` escalates monotonically.
                    self.parse_and_walk_script(inline_script, depth + 1, in_substitution);
                } else {
                    self.add_finding(
                        "shell_wrapper_exec",
                        ShellRisk::EscalateAsk,
                        format!("sub-shell invocation '{basename}' requires approval"),
                    );
                }
            }
            "powershell" | "pwsh" | "cmd" => {
                self.add_finding(
                    "shell_wrapper_exec",
                    ShellRisk::EscalateAsk,
                    format!("'{basename}' runs commands icy can't read"),
                );
            }
            // `sh` runs `time -f FORMAT command` as a program; the parser takes `time` away first.
            option if option.starts_with('-') => {
                self.add_finding(
                    "wrapper_option_not_checked",
                    ShellRisk::EscalateAsk,
                    format!("'{option}' may hide the command it runs"),
                );
            }
            cmd if runs_other_programs(cmd) => {
                self.add_finding(
                    "indirect_exec",
                    ShellRisk::EscalateAsk,
                    format!("'{cmd}' runs another program or script"),
                );
            }
            "sed" | "gsed" => {
                if sed_runs_commands(args) {
                    self.add_finding(
                        "sed_command_exec",
                        ShellRisk::EscalateAsk,
                        "'sed' script uses 'e', which runs commands",
                    );
                } else {
                    self.escalate(ShellRisk::Mutating);
                }
            }
            cmd if is_python_binary(cmd) => {
                if has_any_flag(args, &["-c"]) {
                    self.add_finding(
                        "interpreter_oneliner",
                        ShellRisk::EscalateAsk,
                        format!("arbitrary Python one-liner '{cmd} -c' requires approval"),
                    );
                } else {
                    self.add_finding(
                        "interpreter_exec",
                        ShellRisk::EscalateAsk,
                        format!("interpreter invocation '{cmd}' requires approval"),
                    );
                }
            }
            "node" | "nodejs" | "bun" => {
                if has_any_flag(args, &["-e", "--eval", "-p", "--print"]) {
                    self.add_finding(
                        "interpreter_oneliner",
                        ShellRisk::EscalateAsk,
                        format!("arbitrary JS/TS one-liner '{basename} -e' requires approval"),
                    );
                } else {
                    self.add_finding(
                        "interpreter_exec",
                        ShellRisk::EscalateAsk,
                        format!("interpreter invocation '{basename}' requires approval"),
                    );
                }
            }
            "deno" => {
                if args.first().map(String::as_str) == Some("eval") {
                    self.add_finding(
                        "interpreter_oneliner",
                        ShellRisk::EscalateAsk,
                        "arbitrary Deno one-liner 'deno eval' requires approval",
                    );
                } else {
                    self.add_finding(
                        "interpreter_exec",
                        ShellRisk::EscalateAsk,
                        "interpreter invocation 'deno' requires approval",
                    );
                }
            }
            "perl" => {
                if has_any_flag(args, &["-e", "-E"]) {
                    self.add_finding(
                        "interpreter_oneliner",
                        ShellRisk::EscalateAsk,
                        "arbitrary Perl one-liner 'perl -e' requires approval",
                    );
                } else {
                    self.add_finding(
                        "interpreter_exec",
                        ShellRisk::EscalateAsk,
                        "interpreter invocation 'perl' requires approval",
                    );
                }
            }
            "ruby" => {
                if has_any_flag(args, &["-e"]) {
                    self.add_finding(
                        "interpreter_oneliner",
                        ShellRisk::EscalateAsk,
                        "arbitrary Ruby one-liner 'ruby -e' requires approval",
                    );
                } else {
                    self.add_finding(
                        "interpreter_exec",
                        ShellRisk::EscalateAsk,
                        "interpreter invocation 'ruby' requires approval",
                    );
                }
            }
            "php" => {
                if has_any_flag(args, &["-r"]) {
                    self.add_finding(
                        "interpreter_oneliner",
                        ShellRisk::EscalateAsk,
                        "arbitrary PHP one-liner 'php -r' requires approval",
                    );
                } else {
                    self.add_finding(
                        "interpreter_exec",
                        ShellRisk::EscalateAsk,
                        "interpreter invocation 'php' requires approval",
                    );
                }
            }
            "lua" | "luajit" => {
                if has_any_flag(args, &["-e"]) {
                    self.add_finding(
                        "interpreter_oneliner",
                        ShellRisk::EscalateAsk,
                        format!("arbitrary Lua one-liner '{basename} -e' requires approval"),
                    );
                } else {
                    self.add_finding(
                        "interpreter_exec",
                        ShellRisk::EscalateAsk,
                        format!("interpreter invocation '{basename}' requires approval"),
                    );
                }
            }
            "awk" | "gawk" | "mawk" | "nawk" => {
                if awk_runs_commands(args) {
                    self.add_finding(
                        "awk_command_exec",
                        ShellRisk::EscalateAsk,
                        format!("'{basename}' program uses system/getline/ENVIRON or a pipe"),
                    );
                }
            }
            "xargs" => {
                self.add_finding(
                    "xargs_indirect_exec",
                    ShellRisk::EscalateAsk,
                    "'xargs' indirect command execution requires approval",
                );
                if let Some((wrapped, rest)) = unwrap_command_after_flags(args) {
                    self.classify_command_slice(
                        &command_basename(wrapped),
                        rest,
                        in_substitution,
                        depth,
                    );
                }
            }
            "find" => {
                if args.iter().any(|a| {
                    matches!(
                        a.as_str(),
                        "-exec" | "-execdir" | "-ok" | "-okdir" | "-delete" | "-fls" | "-fprint"
                    )
                }) {
                    self.add_finding(
                        "find_exec_or_delete",
                        ShellRisk::EscalateAsk,
                        "'find' with -exec/-delete requires approval",
                    );
                }
            }
            "git" => self.classify_git(args),
            cmd if is_network_command(cmd) => {
                self.add_finding(
                    "network_command",
                    ShellRisk::EscalateAsk,
                    format!("network/egress command '{cmd}' requires approval"),
                );
            }
            cmd if is_destructive_or_admin_command(cmd) => {
                self.add_finding(
                    "destructive_or_admin_command",
                    ShellRisk::EscalateAsk,
                    format!("destructive or system-admin command '{cmd}' requires approval"),
                );
            }
            cmd if is_safe_readonly_command(cmd) => {}
            _ => {
                self.escalate(ShellRisk::Mutating);
            }
        }
    }

    fn classify_git(&mut self, args: &[String]) {
        // `git -c key=val ...` can execute arbitrary binaries via core.sshCommand / core.fsmonitor.
        if args.iter().any(|a| a == "-c" || a.starts_with("-c")) {
            self.add_finding(
                "git_config_override",
                ShellRisk::EscalateAsk,
                "'git -c' configuration override can execute arbitrary helpers",
            );
            return;
        }

        // Skip leading global flags such as `-C <dir>`, `--no-pager`, `--git-dir=...`.
        let mut idx = 0;
        while idx < args.len() {
            let a = args[idx].as_str();
            if a == "-C" || a == "--git-dir" || a == "--work-tree" {
                idx += 2;
                continue;
            }
            if a.starts_with('-') {
                idx += 1;
                continue;
            }
            break;
        }

        let Some(subcmd) = args.get(idx).map(String::as_str) else {
            return;
        };
        let sub_args = &args[idx + 1..];

        match subcmd {
            "status" | "log" | "diff" | "show" | "rev-parse" | "describe" | "ls-files"
            | "ls-tree" | "blame" | "shortlog" | "grep" | "merge-base" | "cat-file"
            | "diff-index" | "diff-tree" | "rev-list" => {}
            "branch" => {
                if sub_args.iter().any(|a| {
                    matches!(
                        a.as_str(),
                        "-d" | "-D" | "-m" | "-M" | "-c" | "-C" | "--delete" | "--move"
                    )
                }) {
                    self.escalate(ShellRisk::Mutating);
                }
            }
            "tag" => {
                if sub_args
                    .iter()
                    .any(|a| matches!(a.as_str(), "-d" | "--delete" | "-a" | "-s" | "-f"))
                {
                    self.escalate(ShellRisk::Mutating);
                }
            }
            "push" | "fetch" | "pull" | "clone" | "ls-remote" | "submodule" => {
                self.add_finding(
                    "git_network_operation",
                    ShellRisk::EscalateAsk,
                    format!("'git {subcmd}' performs remote network/egress operations"),
                );
            }
            "reset" | "clean"
                if sub_args
                    .iter()
                    .any(|a| a == "--hard" || a.contains('f') && a.starts_with('-')) =>
            {
                self.add_finding(
                    "git_destructive_operation",
                    ShellRisk::EscalateAsk,
                    format!("destructive 'git {subcmd}' requires approval"),
                );
            }
            "reset" | "clean" => {
                self.escalate(ShellRisk::Mutating);
            }
            "config"
                if sub_args.iter().any(|a| is_git_command_setting(a))
                    && !sub_args
                        .iter()
                        .any(|a| a.starts_with("--get") || a == "get" || a == "--unset") =>
            {
                self.add_finding(
                    "git_config_command",
                    ShellRisk::EscalateAsk,
                    "'git config' setting names a command that git runs",
                );
            }
            _ => {
                self.escalate(ShellRisk::Mutating);
            }
        }
    }

    /// The first path under a startup or agent-settings location that `basename` would change.
    fn startup_path_written_by(&self, basename: &str, args: &[String]) -> Option<String> {
        written_paths(basename, args)
            .into_iter()
            .map(|path| join_path(&self.working_dir, &path))
            .find(|path| is_startup_path(path))
    }

    fn walk_redirects(&mut self, redirs: &RedirectList, depth: usize, in_substitution: bool) {
        for r in &redirs.0 {
            self.walk_redirect(r, depth, in_substitution);
        }
    }

    fn walk_redirect(&mut self, redir: &IoRedirect, depth: usize, in_substitution: bool) {
        match redir {
            IoRedirect::File(fd, kind, target) => {
                let mapped_kind = match kind {
                    IoFileRedirectKind::Read => ShellRedirectKind::Read,
                    IoFileRedirectKind::Write => ShellRedirectKind::Write,
                    IoFileRedirectKind::Append => ShellRedirectKind::Append,
                    IoFileRedirectKind::ReadAndWrite => ShellRedirectKind::ReadWrite,
                    IoFileRedirectKind::Clobber => ShellRedirectKind::Clobber,
                    IoFileRedirectKind::DuplicateInput => ShellRedirectKind::DupInput,
                    IoFileRedirectKind::DuplicateOutput => ShellRedirectKind::DupOutput,
                };
                let target_str = match target {
                    IoFileRedirectTarget::Filename(w) | IoFileRedirectTarget::Duplicate(w) => {
                        let info = self.walk_word(w, depth, in_substitution, false);
                        info.unquoted
                    }
                    IoFileRedirectTarget::Fd(n) => n.to_string(),
                    IoFileRedirectTarget::ProcessSubstitution(pk, sub) => {
                        self.walk_process_substitution(pk, sub, depth);
                        format!("{pk}({sub})")
                    }
                };
                self.record_redirect(*fd, mapped_kind, target_str);
            }
            IoRedirect::OutputAndError(target_word, append) => {
                let info = self.walk_word(target_word, depth, in_substitution, false);
                let mapped_kind = if *append {
                    ShellRedirectKind::OutputAndErrorAppend
                } else {
                    ShellRedirectKind::OutputAndError
                };
                self.record_redirect(None, mapped_kind, info.unquoted);
            }
            IoRedirect::HereDocument(fd, doc) => {
                if doc.requires_expansion {
                    self.walk_heredoc_body(&doc.doc.value, depth, in_substitution);
                }
                if doc.here_end.value.contains(['$', '`']) {
                    self.reads_two_ways(
                        &format!("<<{}", doc.here_end.value),
                        "ends the text at another line",
                    );
                }
                self.redirects.push(ShellRedirect {
                    fd: *fd,
                    kind: ShellRedirectKind::HereDoc,
                    target: doc.here_end.value.clone(),
                });
            }
            IoRedirect::HereString(fd, word) => {
                let info = self.walk_word(word, depth, in_substitution, false);
                self.redirects.push(ShellRedirect {
                    fd: *fd,
                    kind: ShellRedirectKind::HereString,
                    target: info.unquoted,
                });
            }
        }
    }

    fn record_redirect(&mut self, fd: Option<i32>, kind: ShellRedirectKind, target: String) {
        if target.starts_with("/dev/tcp/") || target.starts_with("/dev/udp/") {
            self.add_finding(
                "bash_dev_network_redirect",
                ShellRisk::EscalateDeny,
                format!("Bash /dev/tcp or /dev/udp network redirect '{target}' is denied"),
            );
        } else if kind.is_write() {
            if is_sensitive_path(&target) || is_persistence_path(&target) {
                self.add_finding(
                    "sensitive_path_write_redirect",
                    ShellRisk::EscalateDeny,
                    format!("write redirect to sensitive/persistence path '{target}' is denied"),
                );
            } else if is_startup_path(&join_path(&self.working_dir, &target)) {
                self.add_finding(
                    "agent_startup_file_write",
                    ShellRisk::EscalateAsk,
                    format!("write to '{target}', which decides what an agent or shell does"),
                );
            } else if target != "/dev/null" {
                self.escalate(ShellRisk::Mutating);
            }
        } else if kind == ShellRedirectKind::Read && is_sensitive_path(&target) {
            self.add_finding(
                "sensitive_path_read_redirect",
                ShellRisk::EscalateDeny,
                format!("input redirect from sensitive path '{target}' is denied"),
            );
        }

        self.redirects.push(ShellRedirect { fd, kind, target });
    }

    fn walk_process_substitution(
        &mut self,
        kind: &ProcessSubstitutionKind,
        sub: &brush_parser::ast::SubshellCommand,
        depth: usize,
    ) {
        self.substitutions.push(ShellSubstitution {
            kind: SubstitutionKind::ProcessSubstitution,
            raw: format!("{kind}({sub})"),
        });
        self.add_finding(
            "process_substitution",
            ShellRisk::EscalateAsk,
            format!("process substitution '{kind}(...)' requires approval"),
        );
        self.walk_compound_list(&sub.list, depth + 1, true);
    }

    fn walk_heredoc_body(&mut self, body: &str, depth: usize, in_substitution: bool) {
        match word::parse_heredoc(body, &self.options) {
            Ok(pieces) => {
                let mut dummy = AnalyzedWord::new(body);
                self.walk_word_pieces(&pieces, body, depth, in_substitution, false, &mut dummy);
            }
            Err(err) => {
                self.fail_parse(format!("malformed heredoc expansion: {err}"));
            }
        }
    }

    fn inspect_arithmetic_expr(&mut self, expr: &str, depth: usize, in_substitution: bool) {
        if expr.contains("$(") || expr.contains('`') {
            match word::parse_double_quoted_text(
                expr,
                DoubleQuotedTextKind::WordInDoubleQuotes,
                &self.options,
            ) {
                Ok(pieces) => {
                    let mut dummy = AnalyzedWord::new(expr);
                    self.walk_word_pieces(&pieces, expr, depth, in_substitution, false, &mut dummy);
                }
                Err(err) => {
                    self.fail_parse(format!("malformed arithmetic expansion: {err}"));
                }
            }
        }
    }

    fn walk_word(
        &mut self,
        word_node: &Word,
        depth: usize,
        in_substitution: bool,
        is_command_position: bool,
    ) -> AnalyzedWord {
        let raw = word_node.value.as_str();
        let mut info = AnalyzedWord::new(raw);

        if too_many_braces(raw) {
            self.fail_parse("too many nested braces to check");
            return info;
        }

        // 1. Check brace expansions via brush-parser's dedicated brace parser.
        if raw.contains('{') && raw.contains('}') {
            match word::parse_brace_expansions(raw, &self.options) {
                Ok(Some(parts))
                    if parts
                        .iter()
                        .any(|p| matches!(p, BraceExpressionOrText::Expr(_))) =>
                {
                    info.has_brace_expansion = true;
                    let (candidates, truncated) = expand_brace_parts(&parts, MAX_BRACE_EXPANSIONS);
                    let any_sensitive = candidates.iter().any(|c| is_sensitive_path(c));

                    if truncated {
                        self.add_finding(
                            "brace_expansion_explosion",
                            ShellRisk::EscalateDeny,
                            format!(
                                "brace expansion '{raw}' exceeded expansion cap ({MAX_BRACE_EXPANSIONS})"
                            ),
                        );
                    } else if any_sensitive {
                        self.add_finding(
                            "sensitive_path_brace_expansion",
                            ShellRisk::EscalateDeny,
                            format!("brace expansion '{raw}' expands to a sensitive path"),
                        );
                    } else {
                        self.add_finding(
                            "brace_expansion",
                            ShellRisk::EscalateAsk,
                            format!("brace expansion '{raw}' requires approval"),
                        );
                    }

                    self.brace_expansions.push(ShellBraceExpansion {
                        raw: raw.to_owned(),
                        expanded_candidates: candidates,
                        truncated,
                    });
                }
                Ok(_) => {}
                Err(err) => {
                    self.fail_parse(format!("malformed brace expansion in '{raw}': {err}"));
                }
            }
        }

        // 2. Parse word pieces (quotes, parameter expansions, command substitutions, backticks).
        match word::parse(raw, &self.options) {
            Ok(pieces) => {
                // Bash takes `*(...)` as a pattern. For zsh, `*(e:...:)` runs a command.
                let is_pattern_group = |piece: &WordPieceWithSource| {
                    matches!(&piece.piece, WordPiece::Text(text)
                        if ["?(", "*(", "+(", "@(", "!("].iter().any(|open| text.contains(open)))
                };
                if pieces.iter().any(is_pattern_group) {
                    self.reads_two_ways(raw, "may run what is in the brackets");
                }
                self.walk_word_pieces(
                    &pieces,
                    raw,
                    depth,
                    in_substitution,
                    is_command_position,
                    &mut info,
                );
            }
            Err(err) => {
                self.fail_parse(format!("malformed shell word '{raw}': {err}"));
            }
        }

        info
    }

    fn walk_word_pieces(
        &mut self,
        pieces: &[WordPieceWithSource],
        source: &str,
        depth: usize,
        in_substitution: bool,
        is_command_position: bool,
        info: &mut AnalyzedWord,
    ) {
        if is_command_position && pieces.len() > 1 {
            let has_quotes_or_escapes = pieces.iter().any(|p| {
                matches!(
                    p.piece,
                    WordPiece::SingleQuotedText(_)
                        | WordPiece::DoubleQuotedSequence(_)
                        | WordPiece::AnsiCQuotedText(_)
                        | WordPiece::EscapeSequence(_)
                )
            });
            if has_quotes_or_escapes {
                info.has_quote_obfuscation = true;
            }
        }

        for piece_with_src in pieces {
            match &piece_with_src.piece {
                WordPiece::Text(t) => info.unquoted.push_str(t),
                WordPiece::SingleQuotedText(t) => {
                    if is_command_position {
                        info.has_quote_obfuscation = true;
                    }
                    info.unquoted.push_str(t);
                }
                WordPiece::AnsiCQuotedText(t) => {
                    let raw_slice = source
                        .get(piece_with_src.start_index..piece_with_src.end_index)
                        .unwrap_or("");
                    if raw_slice.contains("\\x")
                        || raw_slice.contains("\\u")
                        || raw_slice.contains("\\U")
                        || raw_slice.contains("\\0")
                    {
                        let risk = if is_command_position {
                            ShellRisk::EscalateDeny
                        } else {
                            ShellRisk::EscalateAsk
                        };
                        self.add_finding(
                            "ansi_c_escape_obfuscation",
                            risk,
                            format!("ANSI-C escape obfuscation '{raw_slice}' detected"),
                        );
                    }
                    if raw_slice
                        .strip_prefix("$'")
                        .and_then(|rest| rest.strip_suffix('\''))
                        .is_some_and(|inner| inner.contains('\''))
                    {
                        self.reads_two_ways(raw_slice, "ends the quoted text earlier");
                    }
                    info.unquoted.push_str(t);
                }
                WordPiece::EscapeSequence(t) => {
                    if is_command_position {
                        info.has_quote_obfuscation = true;
                    }
                    // Strip leading backslash if present in escape sequence representation.
                    info.unquoted.push_str(t.strip_prefix('\\').unwrap_or(t));
                }
                WordPiece::TildeExpansion(tilde) => match tilde {
                    word::TildeExpr::Home => info.unquoted.push('~'),
                    word::TildeExpr::UserHome(u) => {
                        info.unquoted.push('~');
                        info.unquoted.push_str(u);
                    }
                    word::TildeExpr::WorkingDir => info.unquoted.push_str("~+"),
                    word::TildeExpr::OldWorkingDir => info.unquoted.push_str("~-"),
                    word::TildeExpr::NthDirFromTopOfDirStack { n, .. } => {
                        info.unquoted.push_str(&format!("~+{n}"));
                    }
                    word::TildeExpr::NthDirFromBottomOfDirStack { n } => {
                        info.unquoted.push_str(&format!("~-{n}"));
                    }
                },
                WordPiece::DoubleQuotedSequence(inner)
                | WordPiece::GettextDoubleQuotedSequence(inner) => {
                    for part in inner {
                        let text = source.get(part.start_index..part.end_index).unwrap_or("'");
                        if matches!(part.piece, WordPiece::ParameterExpansion(_))
                            && text.contains('\'')
                        {
                            self.reads_two_ways(text, "takes the single quote as plain text");
                        }
                    }
                    self.walk_word_pieces(
                        inner,
                        source,
                        depth,
                        in_substitution,
                        is_command_position,
                        info,
                    );
                }
                WordPiece::CommandSubstitution(inner_cmd) => {
                    info.has_dynamic_expansion = true;
                    info.unquoted.push_str(&format!("$({inner_cmd})"));
                    self.substitutions.push(ShellSubstitution {
                        kind: SubstitutionKind::CommandSubstitution,
                        raw: inner_cmd.clone(),
                    });
                    self.add_finding(
                        "command_substitution",
                        ShellRisk::EscalateAsk,
                        format!("command substitution '$({inner_cmd})' detected"),
                    );
                    self.parse_and_walk_script(inner_cmd, depth + 1, true);
                }
                WordPiece::BackquotedCommandSubstitution(inner_cmd) => {
                    info.has_dynamic_expansion = true;
                    info.unquoted.push_str(&format!("`{inner_cmd}`"));
                    self.substitutions.push(ShellSubstitution {
                        kind: SubstitutionKind::Backtick,
                        raw: inner_cmd.clone(),
                    });
                    self.add_finding(
                        "backtick_substitution",
                        ShellRisk::EscalateAsk,
                        format!("backtick command substitution '`{inner_cmd}`' detected"),
                    );
                    self.parse_and_walk_script(inner_cmd, depth + 1, true);
                }
                WordPiece::ParameterExpansion(param_expr) => {
                    info.has_dynamic_expansion = true;
                    let raw_slice = source
                        .get(piece_with_src.start_index..piece_with_src.end_index)
                        .unwrap_or("$");
                    info.unquoted.push_str(raw_slice);
                    self.walk_parameter_expr(param_expr, depth, in_substitution);
                }
                WordPiece::ArithmeticExpression(arith) => {
                    info.has_dynamic_expansion = true;
                    info.unquoted.push_str(&format!("$(({}))", arith.value));
                    let starts_with_dollar_bracket = source
                        .get(piece_with_src.start_index..)
                        .is_some_and(|text| text.starts_with("$["));
                    if starts_with_dollar_bracket {
                        self.reads_two_ways("$[...]", "takes it as plain text");
                    }
                    self.inspect_arithmetic_expr(&arith.value, depth, in_substitution);
                }
            }
        }
    }

    fn walk_parameter_expr(&mut self, expr: &ParameterExpr, depth: usize, in_substitution: bool) {
        if matches!(
            expr,
            ParameterExpr::Transform {
                op: ParameterTransformOp::PromptExpand,
                ..
            }
        ) {
            self.add_finding(
                "variable_run_as_prompt",
                ShellRisk::EscalateAsk,
                "'${...@P}' runs the commands in a variable's text",
            );
        }
        let (param_opt, indirect, nested_word): (Option<&Parameter>, bool, Option<&str>) =
            match expr {
                ParameterExpr::Parameter {
                    parameter,
                    indirect,
                } => (Some(parameter), *indirect, None),
                ParameterExpr::UseDefaultValues {
                    parameter,
                    indirect,
                    default_value,
                    ..
                }
                | ParameterExpr::AssignDefaultValues {
                    parameter,
                    indirect,
                    default_value,
                    ..
                } => (Some(parameter), *indirect, default_value.as_deref()),
                ParameterExpr::IndicateErrorIfNullOrUnset {
                    parameter,
                    indirect,
                    error_message,
                    ..
                } => (Some(parameter), *indirect, error_message.as_deref()),
                ParameterExpr::UseAlternativeValue {
                    parameter,
                    indirect,
                    alternative_value,
                    ..
                } => (Some(parameter), *indirect, alternative_value.as_deref()),
                ParameterExpr::ParameterLength {
                    parameter,
                    indirect,
                }
                | ParameterExpr::Transform {
                    parameter,
                    indirect,
                    ..
                } => (Some(parameter), *indirect, None),
                ParameterExpr::RemoveSmallestSuffixPattern {
                    parameter,
                    indirect,
                    pattern,
                }
                | ParameterExpr::RemoveLargestSuffixPattern {
                    parameter,
                    indirect,
                    pattern,
                }
                | ParameterExpr::RemoveSmallestPrefixPattern {
                    parameter,
                    indirect,
                    pattern,
                }
                | ParameterExpr::RemoveLargestPrefixPattern {
                    parameter,
                    indirect,
                    pattern,
                }
                | ParameterExpr::UppercaseFirstChar {
                    parameter,
                    indirect,
                    pattern,
                }
                | ParameterExpr::UppercasePattern {
                    parameter,
                    indirect,
                    pattern,
                }
                | ParameterExpr::LowercaseFirstChar {
                    parameter,
                    indirect,
                    pattern,
                }
                | ParameterExpr::LowercasePattern {
                    parameter,
                    indirect,
                    pattern,
                } => (Some(parameter), *indirect, pattern.as_deref()),
                ParameterExpr::Substring {
                    parameter,
                    indirect,
                    offset,
                    length,
                } => {
                    self.inspect_arithmetic_expr(&offset.value, depth, in_substitution);
                    if let Some(len) = length {
                        self.inspect_arithmetic_expr(&len.value, depth, in_substitution);
                    }
                    (Some(parameter), *indirect, None)
                }
                ParameterExpr::ReplaceSubstring {
                    parameter,
                    indirect,
                    pattern,
                    replacement,
                    ..
                } => {
                    self.inspect_nested_param_word(pattern, depth, in_substitution);
                    (Some(parameter), *indirect, replacement.as_deref())
                }
                ParameterExpr::VariableNames { prefix, .. } => {
                    self.add_finding(
                        "env_prefix_enumeration",
                        ShellRisk::EscalateAsk,
                        format!("environment variable prefix enumeration '${{!{prefix}*}}'"),
                    );
                    (None, true, None)
                }
                ParameterExpr::MemberKeys { variable_name, .. } => {
                    self.record_env_var(variable_name);
                    (None, false, None)
                }
            };

        if let Some(param) = param_opt {
            match param {
                Parameter::NamedWithIndex { name, index } => {
                    self.record_env_var(name);
                    self.inspect_arithmetic_expr(index, depth, in_substitution);
                }
                Parameter::Named(name) | Parameter::NamedWithAllIndices { name, .. } => {
                    self.record_env_var(name);
                }
                Parameter::Positional(n) => {
                    self.env_vars.insert(n.to_string());
                }
                Parameter::Special(sp) => {
                    self.env_vars.insert(sp.to_string());
                }
            }
        }

        if indirect {
            self.add_finding(
                "indirect_env_expansion",
                ShellRisk::EscalateAsk,
                "indirect parameter expansion ('${!...}') requires approval",
            );
        }

        if let Some(nested) = nested_word {
            self.inspect_nested_param_word(nested, depth, in_substitution);
        }
    }

    fn inspect_nested_param_word(&mut self, text: &str, depth: usize, in_substitution: bool) {
        if !(text.contains('$') || text.contains('`')) {
            return;
        }
        match word::parse_double_quoted_text(
            text,
            DoubleQuotedTextKind::WordInDoubleQuotes,
            &self.options,
        ) {
            Ok(pieces) => {
                let mut dummy = AnalyzedWord::new(text);
                self.walk_word_pieces(&pieces, text, depth, in_substitution, false, &mut dummy);
            }
            Err(err) => {
                self.fail_parse(format!("malformed nested parameter expansion word: {err}"));
            }
        }
    }

    fn record_env_var(&mut self, name: &str) {
        self.env_vars.insert(name.to_owned());
        if is_sensitive_env_var(name) {
            self.add_finding(
                "sensitive_env_expansion",
                ShellRisk::EscalateAsk,
                format!("sensitive environment variable '${name}' expanded"),
            );
        }
    }
}

struct AnalyzedWord {
    raw: String,
    unquoted: String,
    has_dynamic_expansion: bool,
    has_brace_expansion: bool,
    has_quote_obfuscation: bool,
}

impl AnalyzedWord {
    fn new(raw: &str) -> Self {
        Self {
            raw: raw.to_owned(),
            unquoted: String::with_capacity(raw.len()),
            has_dynamic_expansion: false,
            has_brace_expansion: false,
            has_quote_obfuscation: false,
        }
    }
}

struct StageSummary {
    primary_basename: String,
    args: Vec<String>,
    touches_sensitive_path: bool,
}

fn summarize_stage(cmd: &Command, extracted: &[ShellCommandInvocation]) -> StageSummary {
    if let Some(first) = extracted.first() {
        let touches_sensitive = extracted
            .iter()
            .any(|inv| inv.args.iter().any(|a| is_sensitive_path(a)));
        StageSummary {
            primary_basename: first.basename.clone(),
            args: first.args.clone(),
            touches_sensitive_path: touches_sensitive,
        }
    } else {
        let label = match cmd {
            Command::Simple(_) => "<empty>".to_owned(),
            Command::Compound(_, _) => "<compound>".to_owned(),
            Command::Function(f) => f.fname.value.clone(),
        };
        StageSummary {
            primary_basename: label,
            args: Vec::new(),
            touches_sensitive_path: false,
        }
    }
}

fn expand_brace_parts(parts: &[BraceExpressionOrText], limit: usize) -> (Vec<String>, bool) {
    let mut acc = vec![String::new()];
    let mut truncated = false;

    for part in parts {
        match part {
            BraceExpressionOrText::Text(t) => {
                for s in &mut acc {
                    s.push_str(t);
                }
            }
            BraceExpressionOrText::Expr(members) => {
                let (choices, member_trunc) = expand_brace_members(members, limit);
                if member_trunc {
                    truncated = true;
                }
                let mut next = Vec::new();
                'outer: for prefix in &acc {
                    for choice in &choices {
                        if next.len() >= limit {
                            truncated = true;
                            break 'outer;
                        }
                        let mut combined = String::with_capacity(prefix.len() + choice.len());
                        combined.push_str(prefix);
                        combined.push_str(choice);
                        next.push(combined);
                    }
                }
                acc = next;
            }
        }
    }

    (acc, truncated)
}

fn expand_brace_members(members: &[BraceExpressionMember], limit: usize) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;

    for member in members {
        match member {
            BraceExpressionMember::Child(children) => {
                let (expanded, child_trunc) = expand_brace_parts(children, limit);
                if child_trunc {
                    truncated = true;
                }
                for item in expanded {
                    if out.len() >= limit {
                        truncated = true;
                        break;
                    }
                    out.push(item);
                }
            }
            BraceExpressionMember::NumberSequence {
                start,
                end,
                increment,
                zero_padded_width,
            } => {
                let step = if *increment == 0 {
                    1i64
                } else {
                    increment.abs()
                };
                let mut cur = *start;
                let dir = if *start <= *end { 1i64 } else { -1i64 };
                loop {
                    if out.len() >= limit {
                        truncated = true;
                        break;
                    }
                    let formatted = if let Some(width) = zero_padded_width {
                        format!("{cur:0width$}")
                    } else {
                        cur.to_string()
                    };
                    out.push(formatted);
                    if (dir > 0 && cur >= *end) || (dir < 0 && cur <= *end) {
                        break;
                    }
                    match cur.checked_add(dir.saturating_mul(step)) {
                        Some(next_val) => {
                            if (dir > 0 && next_val > *end) || (dir < 0 && next_val < *end) {
                                break;
                            }
                            cur = next_val;
                        }
                        None => break,
                    }
                }
            }
            BraceExpressionMember::CharSequence {
                start,
                end,
                increment,
            } => {
                let step = if *increment == 0 {
                    1u32
                } else {
                    increment.unsigned_abs() as u32
                };
                let s = *start as u32;
                let e = *end as u32;
                let mut cur = s;
                loop {
                    if out.len() >= limit {
                        truncated = true;
                        break;
                    }
                    if let Some(ch) = char::from_u32(cur) {
                        out.push(ch.to_string());
                    }
                    if s <= e {
                        if cur >= e {
                            break;
                        }
                        cur = cur.saturating_add(step);
                        if cur > e {
                            break;
                        }
                    } else {
                        if cur <= e {
                            break;
                        }
                        cur = cur.saturating_sub(step);
                        if cur < e {
                            break;
                        }
                    }
                }
            }
        }
    }

    (out, truncated)
}

/// The program's name as the rules below spell it. macOS and Windows find `CURL` and `curl.exe`
/// just as well as `curl`.
fn command_basename(cmd: &str) -> String {
    let name = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd);
    let mut lower = name.to_ascii_lowercase();
    for extension in [".exe", ".cmd", ".bat", ".com"] {
        if lower.len() > extension.len() && lower.ends_with(extension) {
            lower.truncate(lower.len() - extension.len());
            break;
        }
    }
    lower
}

fn is_shell_interpreter_name(name: &str) -> bool {
    matches!(
        name,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "ksh"
            | "csh"
            | "tcsh"
            | "fish"
            | "powershell"
            | "pwsh"
            | "cmd"
    )
}

fn is_python_binary(name: &str) -> bool {
    name == "python"
        || name == "python2"
        || name == "python3"
        || name
            .strip_prefix("python3.")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_scripting_interpreter(name: &str) -> bool {
    is_python_binary(name)
        || matches!(
            name,
            "node" | "nodejs" | "perl" | "ruby" | "php" | "lua" | "luajit" | "deno" | "bun"
        )
}

fn is_decoder_or_obfuscator_stage(stage: &StageSummary) -> bool {
    match stage.primary_basename.as_str() {
        "base64" | "base32" => has_any_flag(&stage.args, &["-d", "-D", "--decode"]),
        "xxd" => has_any_flag(&stage.args, &["-r", "-revert"]),
        "openssl" => stage.args.iter().any(|a| a == "enc" || a == "base64"),
        "rev" | "uudecode" | "gunzip" | "zcat" | "bzcat" | "xzcat" | "tr" | "od" | "hexdump" => {
            true
        }
        "gzip" | "bzip2" | "xz" => has_any_flag(&stage.args, &["-d", "--decompress"]),
        _ => false,
    }
}

fn is_network_command(name: &str) -> bool {
    matches!(
        name,
        "curl"
            | "wget"
            | "fetch"
            | "http"
            | "xh"
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "ssh"
            | "scp"
            | "sftp"
            | "rsync"
            | "ftp"
            | "telnet"
            | "dig"
            | "nslookup"
            | "host"
            | "nmap"
            | "tcpdump"
            | "sendmail"
            | "mail"
            | "aria2c"
            | "lynx"
            | "w3m"
            | "https"
            | "mosh"
            | "certutil"
            | "bitsadmin"
    )
}

fn is_destructive_or_admin_command(name: &str) -> bool {
    matches!(
        name,
        "rm" | "rmdir"
            | "shred"
            | "dd"
            | "mkfs"
            | "fdisk"
            | "parted"
            | "chmod"
            | "chown"
            | "chgrp"
            | "mount"
            | "umount"
            | "kill"
            | "killall"
            | "pkill"
            | "crontab"
            | "at"
            | "systemctl"
            | "service"
            | "launchctl"
            | "iptables"
            | "ip6tables"
            | "nft"
            | "ufw"
            | "useradd"
            | "usermod"
            | "passwd"
            | "visudo"
            | "insmod"
            | "modprobe"
            | "reboot"
            | "shutdown"
            | "halt"
    )
}

fn is_safe_readonly_command(name: &str) -> bool {
    matches!(
        name,
        "ls" | "dir"
            | "pwd"
            | "echo"
            | "printf"
            | "cat"
            | "head"
            | "tail"
            | "wc"
            | "grep"
            | "egrep"
            | "fgrep"
            | "rg"
            | "ag"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "diff"
            | "cmp"
            | "stat"
            | "file"
            | "basename"
            | "dirname"
            | "realpath"
            | "readlink"
            | "uname"
            | "whoami"
            | "id"
            | "date"
            | "cal"
            | "which"
            | "type"
            | "true"
            | "false"
            | "test"
            | "["
            | "tree"
            | "du"
            | "df"
            | "ps"
            | "nl"
            | "fold"
            | "fmt"
            | "column"
            | "jq"
    )
}

fn has_any_flag(args: &[String], flags: &[&str]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if flags.iter().any(|f| arg == f) {
            return true;
        }
        // Combined short flags, e.g. `-dc`, `-lc`, `-ec`.
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
            for f in flags {
                if let Some(ch) = f.strip_prefix('-')
                    && ch.len() == 1
                    && arg[1..].contains(ch)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_flag_value<'a>(args: &'a [String], flags: &[&str]) -> Option<&'a str> {
    for (idx, arg) in args.iter().enumerate() {
        if arg == "--" {
            break;
        }
        if flags.iter().any(|f| arg == f) {
            return args.get(idx + 1).map(String::as_str);
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
            for f in flags {
                if let Some(ch) = f.strip_prefix('-')
                    && ch.len() == 1
                    && arg[1..].contains(ch)
                {
                    return args.get(idx + 1).map(String::as_str);
                }
            }
        }
    }
    None
}

fn unwrap_leading_options<'a>(
    args: &'a [String],
    value_flags: &[&str],
) -> Option<(&'a str, &'a [String])> {
    let mut idx = 0;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a == "--" {
            idx += 1;
            break;
        }
        if value_flags.contains(&a) {
            idx += 2;
            continue;
        }
        if a.starts_with('-') {
            idx += 1;
            continue;
        }
        break;
    }
    args.get(idx).map(|cmd| (cmd.as_str(), &args[idx + 1..]))
}

fn unwrap_command_after_flags(args: &[String]) -> Option<(&str, &[String])> {
    let mut idx = 0;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a == "--" {
            idx += 1;
            break;
        }
        if a.starts_with('-') {
            idx += 1;
            continue;
        }
        break;
    }
    args.get(idx).map(|cmd| (cmd.as_str(), &args[idx + 1..]))
}

fn unwrap_env_or_wrapper_args<'a>(
    wrapper: &str,
    args: &'a [String],
) -> Option<(&'a str, &'a [String])> {
    let mut idx = 0;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a == "--" {
            idx += 1;
            break;
        }
        if wrapper == "env" && a.contains('=') && !a.starts_with('-') {
            idx += 1;
            continue;
        }
        if matches!(a, "-u" | "--unset" | "-C" | "--chdir" | "-n") {
            idx += 2;
            continue;
        }
        if a.starts_with('-') {
            idx += 1;
            continue;
        }
        break;
    }
    args.get(idx).map(|cmd| (cmd.as_str(), &args[idx + 1..]))
}

/// The first option of a wrapper such as `env` that icy doesn't know. Its value could be mistaken
/// for the command, as in `time -f %e curl ...`, or be the command, as in `env -S 'curl ...'`.
fn unknown_wrapper_option<'a>(wrapper: &str, args: &'a [String]) -> Option<&'a str> {
    let (flags, value_flags): (&[&str], &[&str]) = match wrapper {
        "env" => (
            &["-", "-i", "--ignore-environment", "-0", "--null", "-v"],
            &["-u", "--unset", "-C", "--chdir"],
        ),
        "command" => (&["-v", "-V", "-p"], &[]),
        "nice" => (&[], &["-n"]),
        "time" => (&["-p"], &[]),
        _ => (&[], &[]),
    };
    let mut rest = args.iter().map(String::as_str);
    while let Some(arg) = rest.next() {
        if wrapper == "env" && arg.contains('=') && !arg.starts_with('-') {
            continue;
        }
        if arg == "--" || !arg.starts_with('-') {
            return None;
        }
        if value_flags.contains(&arg) {
            rest.next();
            continue;
        }
        let joined_value = arg
            .split_once('=')
            .is_some_and(|(name, _)| name.starts_with("--") && value_flags.contains(&name));
        let niceness = wrapper == "nice"
            && arg
                .trim_start_matches("-n")
                .trim_start_matches('-')
                .chars()
                .all(|c| c.is_ascii_digit());
        if !flags.contains(&arg) && !joined_value && !niceness {
            return Some(arg);
        }
    }
    None
}

/// Programs whose job is to run another program or a script, with options too varied to follow.
fn runs_other_programs(name: &str) -> bool {
    matches!(
        name,
        "busybox"
            | "toybox"
            | "chroot"
            | "unshare"
            | "nsenter"
            | "setpriv"
            | "runuser"
            | "systemd-run"
            | "start-stop-daemon"
            | "taskset"
            | "chrt"
            | "flock"
            | "watch"
            | "script"
            | "parallel"
            | "strace"
            | "ltrace"
            | "gdb"
            | "lldb"
            | "unbuffer"
            | "rlwrap"
            | "screen"
            | "tmux"
            | "expect"
            | "tclsh"
            | "osascript"
            | "rscript"
            | "wscript"
            | "cscript"
            | "mshta"
            | "rundll32"
            | "vi"
            | "vim"
            | "nvim"
            | "emacs"
    )
}

/// `system()`, `getline`, and `print ... | "command"` run commands; `ENVIRON` reads secrets.
fn awk_runs_commands(args: &[String]) -> bool {
    static TEXT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""(?:[^"\\]|\\.)*""#).expect("static awk regex is valid"));
    static PIPE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"print[^;{}]*\|").expect("static awk regex is valid"));
    let joined = args.join(" ");
    let code = TEXT.replace_all(&joined, "\"\"").replace("||", "");
    joined.contains("system(")
        || joined.contains("getline")
        || joined.contains("|&")
        || joined.contains("ENVIRON")
        || PIPE.is_match(&code)
}

/// GNU `sed` runs commands with its `e` command (`1e id`) and the `e` flag (`s/a/b/e`).
fn sed_runs_commands(args: &[String]) -> bool {
    static E_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:^|[\s;{}0-9$/!])e(?:\s|;|\}|$)").expect("static sed regex is valid")
    });
    args.iter().any(|arg| {
        let script = if arg.starts_with("--") {
            arg.split_once('=').map_or("", |(_, value)| value)
        } else {
            arg.strip_prefix("-e").unwrap_or(arg)
        };
        if script.starts_with('-') {
            return false;
        }
        E_COMMAND.is_match(script) || sed_substitutes_with_e(script)
    })
}

fn sed_substitutes_with_e(script: &str) -> bool {
    let chars: Vec<char> = script.chars().collect();
    (0..chars.len()).any(|start| {
        let begins = start == 0 || !chars[start - 1].is_alphabetic();
        let Some(&delimiter) = chars.get(start + 1) else {
            return false;
        };
        if chars[start] != 's' || !begins || delimiter.is_alphanumeric() || delimiter == ' ' {
            return false;
        }
        let mut rest = chars[start + 2..].iter();
        let mut parts = 0;
        while parts < 2 {
            match rest.next() {
                Some('\\') => {
                    rest.next();
                }
                Some(&c) if c == delimiter => parts += 1,
                Some(_) => {}
                None => return false,
            }
        }
        rest.take_while(|c| c.is_ascii_alphanumeric())
            .any(|&flag| flag == 'e')
    })
}

/// Whether this part of a `[[ ... ]]` test starts with a word that could be a command's name.
fn test_starts_command(mut expr: &ExtendedTestExpr) -> bool {
    loop {
        match expr {
            ExtendedTestExpr::And(first, _) | ExtendedTestExpr::Or(first, _) => expr = first,
            ExtendedTestExpr::Not(inner) | ExtendedTestExpr::Parenthesized(inner) => expr = inner,
            // It starts with an option such as `-f`, which is no command.
            ExtendedTestExpr::UnaryTest(..) => return false,
            ExtendedTestExpr::BinaryTest(..) => return true,
        }
    }
}

fn is_sensitive_env_override(name: &str) -> bool {
    matches!(
        name,
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "BASH_ENV"
            | "ENV"
            | "IFS"
            | "PROMPT_COMMAND"
            | "PS4"
            | "PYTHONPATH"
            | "NODE_OPTIONS"
            | "PERL5OPT"
            | "RUBYOPT"
    )
}

fn is_sensitive_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("API_KEY")
        || upper.contains("APIKEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("CREDENTIAL")
        || upper.starts_with("AWS_")
        || upper.starts_with("GITHUB_")
        || upper.starts_with("OPENAI_")
        || upper.starts_with("ANTHROPIC_")
        || upper.starts_with("STRIPE_")
        || upper.starts_with("CLOUDFLARE_")
        || upper.starts_with("ICY_")
        || matches!(
            upper.as_str(),
            "DATABASE_URL" | "SSH_AUTH_SOCK" | "KUBECONFIG" | "PGPASSWORD" | "NPM_TOKEN"
        )
}

/// Returns `true` if `path` refers to a known credential, key, secret, or sensitive system file.
#[must_use]
pub fn is_sensitive_path(path: &str) -> bool {
    let lower = lowercase_path(path);
    if lower.is_empty() {
        return false;
    }

    let basename = path_basename(&lower);
    if basename == ".env"
        || basename.starts_with(".env.")
        || basename.ends_with(".env")
        || matches!(
            basename,
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | "authorized_keys"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".git-credentials"
                | ".pgpass"
                | ".my.cnf"
                | "credentials"
                | "credentials.json"
                | "secrets.json"
                | "secrets.yaml"
                | "secrets.yml"
                | "icy.db"
                | "icy.toml"
        )
        || basename.ends_with(".pem")
        || basename.ends_with(".key")
        || basename.ends_with(".p12")
        || basename.ends_with(".pfx")
    {
        return true;
    }

    let sensitive_substrings = [
        "/.ssh/",
        "~/.ssh",
        "/.aws/",
        "~/.aws",
        "/.gnupg/",
        "~/.gnupg",
        "/.kube/",
        "~/.kube",
        "/.docker/config.json",
        "/.config/gh/",
        "/.config/gcloud/",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/passwd",
        "/etc/master.passwd",
        "/proc/self/environ",
        "/proc/self/mem",
        "/windows/system32/config/",
        "/appdata/roaming/microsoft/credentials/",
        "/appdata/local/microsoft/credentials/",
        "/appdata/roaming/microsoft/protect/",
        "/appdata/roaming/gcloud/",
        "/appdata/roaming/github cli/",
    ];
    if sensitive_substrings.iter().any(|pat| lower.contains(pat)) {
        return true;
    }

    // Also detect `/proc/<pid>/environ`.
    if lower.starts_with("/proc/") && lower.ends_with("/environ") {
        return true;
    }

    false
}

/// Lowercases `path`. On Windows also uses `/` as the only separator and drops a data stream name
/// and trailing dots and spaces, none of which change the file that is opened.
fn lowercase_path(path: &str) -> String {
    let lower = path.trim().to_ascii_lowercase();
    if !cfg!(windows) {
        return lower;
    }
    let lower = lower.replace('\\', "/");
    let drive = if lower.as_bytes().get(1) == Some(&b':') {
        2
    } else {
        0
    };
    let name = lower.rfind('/').map_or(drive, |i| i + 1);
    let end = lower[name..].find(':').map_or(lower.len(), |i| name + i);
    lower[..end].trim_end_matches(['.', ' ']).to_owned()
}

/// Last component of a path from [`lowercase_path`], without a drive such as in `c:notes.txt`.
fn path_basename(lower: &str) -> &str {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    if cfg!(windows) && name.as_bytes().get(1) == Some(&b':') {
        &name[2..]
    } else {
        name
    }
}

fn is_persistence_path(path: &str) -> bool {
    let lower = lowercase_path(path);
    let basename = path_basename(&lower);
    matches!(
        basename,
        ".bashrc"
            | ".bash_profile"
            | ".zshrc"
            | ".zprofile"
            | ".profile"
            | ".gitconfig"
            | "authorized_keys"
    ) || lower.contains("/launchagents/")
        || lower.contains("/systemd/user/")
        || lower.starts_with("/etc/cron")
}

/// Returns `true` if a change to `path` changes what an agent, a shell or git does later:
/// instructions and settings that agents load, git hooks, and shell startup files.
#[must_use]
pub fn is_startup_path(path: &str) -> bool {
    if is_persistence_path(path) {
        return true;
    }
    let lower = lowercase_path(path);
    let mut parts: Vec<&str> = Vec::new();
    for part in lower.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    // Whole checkouts live in here, so only what follows the checkout's name counts.
    if let Some(at) = parts
        .windows(2)
        .rposition(|pair| pair == [".claude", "worktrees"])
    {
        parts.drain(..(at + 3).min(parts.len()));
    }
    let Some(name) = parts.last() else {
        return false;
    };
    if matches!(
        *name,
        "claude.md"
            | "claude.local.md"
            | "agents.md"
            | "agents.override.md"
            | "gemini.md"
            | "copilot-instructions.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | ".mcp.json"
            | ".claude.json"
            | "claude_desktop_config.json"
    ) {
        return true;
    }
    parts.iter().enumerate().any(|(i, part)| {
        let next = parts.get(i + 1).copied();
        match *part {
            // Plans are notes for the owner to read, not settings.
            ".claude" => next != Some("plans"),
            ".cursor" | ".codex" | ".gemini" | ".windsurf" | ".clinerules" | ".hermes"
            | ".husky" => true,
            ".git" => matches!(next, Some("hooks" | "config")),
            ".vscode" => matches!(next, Some("mcp.json" | "tasks.json")),
            _ => false,
        }
    })
}

/// `path` as seen from `dir`, without looking at the disk.
fn join_path(dir: &str, path: &str) -> String {
    let absolute = path.starts_with(['/', '~', '$'])
        || (cfg!(windows) && (path.starts_with('\\') || path.as_bytes().get(1) == Some(&b':')));
    if dir.is_empty() || absolute {
        path.to_owned()
    } else {
        format!("{dir}/{path}")
    }
}

/// Paths that a common file command writes to, as given. Commands that already need approval on
/// their own, such as `rm` and `dd`, aren't listed.
fn written_paths(basename: &str, args: &[String]) -> Vec<String> {
    let plain = || args.iter().filter(|a| !a.starts_with('-'));
    match basename {
        "tee" | "truncate" | "touch" | "patch" | "sponge" | "ed" | "ex" => {
            plain().cloned().collect()
        }
        "sed" | "gsed" => {
            let in_place = args.iter().any(|a| {
                a.starts_with("--in-place")
                    || (a.starts_with('-') && !a.starts_with("--") && a.contains('i'))
            });
            if in_place {
                plain().cloned().collect()
            } else {
                Vec::new()
            }
        }
        "cp" | "mv" | "install" | "ln" | "ditto" => {
            let mut names: Vec<&String> = Vec::new();
            let mut target = None;
            let mut rest = args.iter();
            while let Some(arg) = rest.next() {
                if arg == "-t" || arg == "--target-directory" {
                    target = rest.next().cloned();
                } else if let Some(dir) = arg.strip_prefix("--target-directory=") {
                    target = Some(dir.to_owned());
                } else if !arg.starts_with('-') {
                    names.push(arg);
                }
            }
            let target = match target {
                Some(dir) => dir,
                // `ln -s <source>` puts the link in the current folder.
                None if names.len() < 2 => ".".to_owned(),
                None => names.pop().cloned().unwrap_or_default(),
            };
            let mut paths = vec![target.clone()];
            for source in names {
                let lower = source.trim_end_matches('/');
                // The target may be a folder, and then the file keeps its own name.
                paths.push(join_path(&target, path_basename(lower)));
                if basename == "mv" {
                    paths.push(source.clone());
                }
            }
            paths
        }
        _ => Vec::new(),
    }
}

/// Returns `true` for a git setting whose value is a command git runs, or where git finds one.
fn is_git_command_setting(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "core.hookspath"
            | "core.sshcommand"
            | "core.fsmonitor"
            | "core.pager"
            | "core.editor"
            | "core.askpass"
            | "sequence.editor"
            | "credential.helper"
            | "diff.external"
            | "include.path"
    ) || lower.starts_with("alias.")
        || lower.starts_with("filter.")
        || lower.starts_with("includeif.")
}

/// Returns `true` if the command can download a package or tool and run code from it. Everyday
/// commands that use what is already installed, such as `npm test` and `cargo build`, don't count.
fn installs_packages(basename: &str, args: &[String]) -> bool {
    let lower = basename.to_ascii_lowercase();
    let command = ["exe", "cmd", "bat"]
        .iter()
        .find_map(|ext| lower.strip_suffix(ext)?.strip_suffix('.'))
        .unwrap_or(&lower);
    let words = words_after_options(
        args,
        &[
            "-C",
            "-w",
            "--prefix",
            "--workspace",
            "--filter",
            "-F",
            "--cwd",
            "--dir",
            "--manifest-path",
            "--directory",
            "--project",
            "--python",
        ],
    );
    let first = words.first().copied().unwrap_or("");
    let second = words.get(1).copied().unwrap_or("");
    let asks_version_or_help = words.is_empty()
        && args
            .iter()
            .any(|a| matches!(a.as_str(), "-v" | "-V" | "--version" | "-h" | "--help"));

    match command {
        // npm accepts any unambiguous start of a command's name, so list what is harmless.
        "npm" => {
            (first == "audit" && second == "fix")
                || (matches!(first, "init" | "create" | "innit") && !second.is_empty())
                || !matches!(
                    first,
                    "" | "run"
                        | "run-script"
                        | "rum"
                        | "urn"
                        | "test"
                        | "t"
                        | "tst"
                        | "start"
                        | "stop"
                        | "restart"
                        | "ls"
                        | "list"
                        | "la"
                        | "ll"
                        | "view"
                        | "info"
                        | "show"
                        | "v"
                        | "outdated"
                        | "explain"
                        | "why"
                        | "query"
                        | "help"
                        | "version"
                        | "config"
                        | "get"
                        | "root"
                        | "prefix"
                        | "pack"
                        | "pkg"
                        | "audit"
                        | "fund"
                        | "doctor"
                        | "ping"
                        | "whoami"
                        | "search"
                        | "prune"
                        | "cache"
                        | "init"
                        | "innit"
                        | "create"
                )
        }
        // An unknown word here is a script from package.json, as in `yarn build`.
        "pnpm" | "yarn" | "yarnpkg" => {
            (first.is_empty() && command != "pnpm" && !asks_version_or_help)
                // The first few, because an option's value or a workspace name can come before it.
                || words.iter().take(3).any(|word| matches!(
                    *word,
                    "install"
                        | "i"
                        | "ci"
                        | "add"
                        | "update"
                        | "up"
                        | "upgrade"
                        | "upgrade-interactive"
                        | "install-test"
                        | "it"
                        | "dlx"
                        | "create"
                        | "import"
                        | "link"
                        | "rebuild"
                        | "global"
                        | "env"
                        | "self-update"
                ))
        }
        // `--no` and `--no-install` only run what is already there.
        "npx" => !asks_version_or_help && !args.iter().any(|a| a == "--no" || a == "--no-install"),
        "pnpx" | "bunx" | "uvx" | "pipx" => {
            !asks_version_or_help && !(command == "pipx" && first == "list")
        }
        _ if is_pip(command) => !matches!(
            first,
            "" | "list"
                | "show"
                | "freeze"
                | "check"
                | "help"
                | "config"
                | "debug"
                | "inspect"
                | "cache"
                | "hash"
                | "index"
        ),
        "uv" => {
            let read_only_pip = first == "pip"
                && matches!(second, "" | "list" | "show" | "freeze" | "check" | "tree");
            let read_only_tool = matches!(first, "tool" | "python")
                && matches!(second, "" | "list" | "dir" | "find");
            !matches!(
                first,
                "" | "tree" | "version" | "help" | "cache" | "venv" | "init"
            ) && !read_only_pip
                && !uv_runs_installed(args)
                && !read_only_tool
        }
        "poetry" | "pdm" | "pipenv" | "rye" | "hatch" | "conda" | "mamba" | "micromamba" => {
            matches!(
                first,
                "install"
                    | "add"
                    | "update"
                    | "upgrade"
                    | "sync"
                    | "create"
                    | "self"
                    | "plugin"
                    | "tools"
            )
        }
        "cargo" => matches!(first, "install" | "binstall" | "add" | "update"),
        "go" => {
            matches!(first, "install" | "get")
                || (first == "run" && words.iter().any(|w| w.contains('@')))
        }
        "gem" => matches!(first, "install" | "i" | "update"),
        "bundle" | "bundler" => {
            (first.is_empty() && !asks_version_or_help)
                || matches!(first, "install" | "update" | "add")
        }
        "composer" => matches!(
            first,
            "install"
                | "i"
                | "update"
                | "u"
                | "upgrade"
                | "require"
                | "r"
                | "create-project"
                | "global"
        ),
        "dotnet" => {
            words.contains(&"package")
                || (first == "tool" && matches!(second, "install" | "update" | "restore"))
        }
        "brew" => matches!(
            first,
            "install" | "reinstall" | "upgrade" | "tap" | "bundle" | "update"
        ),
        "apt" | "apt-get" | "aptitude" | "dnf" | "yum" | "zypper" | "apk" | "snap" | "flatpak"
        | "port" | "choco" | "winget" | "scoop" => !matches!(
            first,
            "" | "list" | "show" | "search" | "info" | "policy" | "find" | "help"
        ),
        "dpkg" | "rpm" | "pacman" => args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-i" | "--install" | "--upgrade" | "--sync" | "--unpack"
            ) || (command == "rpm" && (a.starts_with("-U") || a.starts_with("-i")))
                || (command == "pacman" && (a.starts_with("-S") || a.starts_with("-U")))
        }),
        // Adds a tool server or plugin to an agent.
        "claude" | "codex" | "gemini" | "hermes" => {
            matches!(
                first,
                "mcp" | "plugin" | "plugins" | "extensions" | "skills"
            ) && !matches!(second, "" | "list" | "get")
        }
        _ => false,
    }
}

/// `uv run --no-sync <command>`, with no other option that could need a download. Only options
/// before the command count, because the ones after it are the command's own.
fn uv_runs_installed(args: &[String]) -> bool {
    let Some((first, rest)) = args.split_first() else {
        return false;
    };
    let options: Vec<&str> = rest
        .iter()
        .map(String::as_str)
        .take_while(|a| a.starts_with('-') && *a != "--")
        .collect();
    first == "run"
        && options.contains(&"--no-sync")
        && options.iter().all(|a| {
            matches!(
                *a,
                "--no-sync" | "--frozen" | "--offline" | "-q" | "--quiet"
            )
        })
}

fn is_pip(command: &str) -> bool {
    command.strip_prefix("pip").is_some_and(|version| {
        version.is_empty()
            || (version.starts_with(['2', '3'])
                && version.chars().all(|c| c.is_ascii_digit() || c == '.'))
    })
}

/// Words that aren't options or a `+toolchain`, skipping the value after each of `value_flags`.
fn words_after_options<'a>(args: &'a [String], value_flags: &[&str]) -> Vec<&'a str> {
    let mut words = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if value_flags.contains(&arg.as_str()) {
            rest.next();
        } else if !arg.starts_with(['-', '+']) {
            words.push(arg.as_str());
        }
    }
    words
}
