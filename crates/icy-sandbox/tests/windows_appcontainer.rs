//! Runs real children in the Windows `AppContainer` sandbox.
//!
//! Has its own `main` because the program under test must double as the sandbox launcher.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    icy_sandbox::init_launcher();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "probe") {
        std::process::exit(windows::probe(&args[1..]));
    }
    windows::run_all();
}

#[cfg(windows)]
mod windows {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use icy_sandbox::{SandboxProfile, apply_std_pre_exec};

    const ALLOWED: i32 = 10;
    const DENIED: i32 = 20;

    /// Child side: tries one operation and reports the result as an exit code.
    pub fn probe(args: &[String]) -> i32 {
        let result = match args[0].as_str() {
            "read" => std::fs::read(&args[1]).map(drop),
            "write" => std::fs::write(&args[1], b"written"),
            "connect" => {
                TcpStream::connect_timeout(&args[1].parse().unwrap(), Duration::from_secs(3))
                    .map(drop)
            }
            "echo" => {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).unwrap();
                print!("{line}{}", args[1]);
                Ok(())
            }
            "nested" => {
                let code = Command::new(std::env::current_exe().unwrap())
                    .args(["probe", "read", &args[1]])
                    .status()
                    .unwrap()
                    .code();
                return code.unwrap();
            }
            "tick" => loop {
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(&args[1])
                    .unwrap();
                file.write_all(b".").unwrap();
                std::thread::sleep(Duration::from_millis(50));
            },
            other => panic!("unknown probe {other}"),
        };
        if result.is_ok() { ALLOWED } else { DENIED }
    }

    fn command(profile: &SandboxProfile, args: &[&str]) -> Command {
        let exe = std::env::current_exe().unwrap();
        let profile = profile.clone().with_read_path(&exe);
        let mut cmd = Command::new(exe);
        cmd.arg("probe").args(args);
        apply_std_pre_exec(&mut cmd, &profile).unwrap();
        cmd
    }

    fn outcome(profile: &SandboxProfile, args: &[&str]) -> i32 {
        command(profile, args).status().unwrap().code().unwrap()
    }

    pub fn run_all() {
        let base = tempfile::tempdir().unwrap();
        let dir = |name: &str| {
            let path = base.path().join(name);
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("file.txt"), b"original").unwrap();
            path
        };
        let (rw, ro, outside) = (dir("rw dir"), dir("ro"), dir("outside"));
        let file = |dir: &Path| dir.join("file.txt").to_str().unwrap().to_owned();
        let new = |dir: &Path| dir.join("new.txt").to_str().unwrap().to_owned();
        let profile = SandboxProfile::new()
            .with_write_path(&rw)
            .with_read_path(&ro);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        // The probe itself works without the sandbox, so a denial below means something.
        assert_eq!(probe(&["connect".into(), address.clone()]), ALLOWED);
        assert_eq!(probe(&["read".into(), file(&outside)]), ALLOWED);

        for (args, expected) in [
            (["read", &file(&rw)], ALLOWED),
            (["write", &file(&rw)], ALLOWED),
            (["write", &new(&rw)], ALLOWED),
            (["read", &file(&ro)], ALLOWED),
            (["write", &file(&ro)], DENIED),
            (["write", &new(&ro)], DENIED),
            (["read", &file(&outside)], DENIED),
            (["write", &file(&outside)], DENIED),
            (["write", &new(&outside)], DENIED),
            (["nested", &file(&rw)], ALLOWED),
            (["nested", &file(&outside)], DENIED),
            (["connect", &address], DENIED),
        ] {
            assert_eq!(outcome(&profile, &args), expected, "{args:?}");
            println!("ok {} -> {expected}", args[0]);
        }
        assert_eq!(
            std::fs::read(outside.join("file.txt")).unwrap(),
            b"original"
        );

        // Access given to one profile must not carry over to another.
        assert_eq!(
            outcome(&SandboxProfile::new(), &["read", &file(&rw)]),
            DENIED
        );

        // Standard input and output reach the child, and arguments arrive unchanged.
        let tricky = r#"a "b\" c\\"#;
        let mut child = command(&profile, &["echo", tricky])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"hello\n").unwrap();
        let mut out = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        child.wait().unwrap();
        assert_eq!(out, format!("hello\n{tricky}"));

        // Killing the launcher kills the sandboxed child.
        let ticks = rw.join("ticks");
        let size = || std::fs::metadata(&ticks).map_or(0, |m| m.len());
        let mut child = command(&profile, &["tick", ticks.to_str().unwrap()])
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if size() > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(size() > 0, "child never started");
        child.kill().unwrap();
        child.wait().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let after_kill = size();
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(size(), after_kill, "child outlived its launcher");
        println!("all AppContainer checks passed");
    }
}
