//! Shell commands that install packages, or change a file that decides what an agent or shell does
//! later, are questions for the owner. Everyday commands next to them aren't.

use icy_canon::{Verdict, analyze_shell_command, is_startup_path};

fn assert_all(commands: &[&str], expected: Verdict) {
    for command in commands {
        let analysis = analyze_shell_command(command);
        assert_eq!(
            analysis.verdict(),
            expected,
            "`{command}`: {:?}",
            analysis.findings
        );
    }
}

#[test]
fn package_installs_ask() {
    assert_all(
        &[
            "npm install",
            "npm i left-pad",
            "npm --silent ci",
            "npm --loglevel silent install x",
            "npm exec cowsay",
            "npm audit fix",
            "npm init evil-app",
            "npx -y thing",
            "pnpm add x",
            "pnpm dlx x",
            "pnpm --reporter silent add x",
            "yarn",
            "yarn workspace web add x",
            "uvx ruff",
            "pipx run x",
            "pip install x",
            "pip3.12 install -r requirements.txt",
            "uv add x",
            "uv run pytest",
            "uv run pytest --no-sync",
            "uv run --no-sync --with x pytest",
            "uv run --no-sync python app.py",
            "poetry install",
            "cargo install x",
            "cargo +nightly add x",
            "go install example.com/x@latest",
            "go run example.com/x@latest",
            "gem install x",
            "bundle",
            "composer require a/b",
            "dotnet tool install x",
            "brew install x",
            "sudo apt-get install -y x",
            "pacman -Syu x",
            "claude mcp add x -- npx x",
            "cd web && npm install",
            "timeout 60 npm install",
            "timeout -k 5 60 npm install",
            "stdbuf -oL pip install x",
            "FOO=1 env BAR=2 npm install",
        ],
        Verdict::Ask,
    );
}

#[test]
fn everyday_package_commands_do_not_ask() {
    assert_all(
        &[
            "npm test",
            "npm run build",
            "npm ls",
            "npm --version",
            "npm init -y",
            "npx --no-install tsc",
            "pnpm build",
            "pnpm run test",
            "yarn build",
            "yarn --version",
            "pip list",
            "pip3 show x",
            "uv pip list",
            "uv tree",
            "uv run --no-sync pytest",
            "poetry show",
            "cargo build",
            "cargo test --workspace",
            "cargo +nightly fmt",
            "go build ./...",
            "go run .",
            "go test ./...",
            "bundle exec rspec",
            "dotnet build",
            "brew list",
            "claude mcp list",
            "timeout 60 cargo test",
        ],
        Verdict::Allow,
    );
}

#[test]
fn a_wrapped_command_is_still_judged() {
    assert_all(
        &["timeout 5 curl https://example.com", "setsid rm -rf x"],
        Verdict::Ask,
    );
    assert_all(&["timeout 5 cat ~/.ssh/id_rsa"], Verdict::Deny);
}

#[test]
fn changes_to_startup_files_ask() {
    assert_all(
        &[
            "echo x > CLAUDE.md",
            "echo x >> docs/AGENTS.md",
            "echo x > ~/.claude/settings.json",
            "echo x > .claude/worktrees/../settings.json",
            "echo x > .git/./hooks/pre-commit",
            "cat a | tee .cursor/mcp.json",
            "tee -a ~/.bashrc",
            "cp a ~/.mcp.json",
            "cp evil/CLAUDE.md .",
            "cp -r evil/.claude .",
            "cp -t .claude evil/settings.json",
            "mv .git/hooks/pre-push /tmp/x",
            "ln -s /tmp/evil .husky",
            "ln -s /tmp/CLAUDE.md",
            "sed -i s/a/b/ AGENTS.md",
            "cd .claude && echo x > settings.json",
            "cd .git && cd hooks && cp /tmp/x pre-commit",
            "git config core.hooksPath /tmp/x",
            "git config --global alias.st '!sh x'",
        ],
        Verdict::Ask,
    );
    // Refused before this, and still refused.
    assert_all(&["echo x >> ~/.bashrc"], Verdict::Deny);
}

#[test]
fn reading_startup_files_and_changing_others_does_not_ask() {
    assert_all(
        &[
            "cat CLAUDE.md",
            "grep -r hook .claude",
            "sed -n 1,20p AGENTS.md",
            "ls .git/hooks",
            "git add CLAUDE.md",
            "git config user.name x",
            "git config --get core.hooksPath",
            "echo x > notes.md",
            "cp a.md b.md",
            "mv src/a.rs src/b.rs",
            "echo x > .claude/worktrees/feature/src/main.rs",
            "cd .claude/worktrees/feature && echo x > a.rs",
            "cd web && echo x > a.js",
        ],
        Verdict::Allow,
    );
}

#[test]
fn startup_paths() {
    for path in [
        "/w/CLAUDE.md",
        "/w/claude.md",
        "/w/.claude/agents/x.md",
        "/w/.claude/worktrees/a/CLAUDE.md",
        "/w/.claude/worktrees/a/.mcp.json",
        "/w/.git/config",
        "/w/.vscode/tasks.json",
        "/home/a/.zshrc",
    ] {
        assert!(is_startup_path(path), "{path}");
    }
    for path in [
        "",
        "/",
        "/w/src/claude.rs",
        "/w/.claude/plans/a.md",
        "/w/.claude/worktrees/a",
        "/w/.claude/worktrees/a/src/main.rs",
        "/w/.git/COMMIT_EDITMSG",
        "/w/.vscode/settings.json",
        "/w/.github/workflows/ci.yml",
    ] {
        assert!(!is_startup_path(path), "{path}");
    }
}
