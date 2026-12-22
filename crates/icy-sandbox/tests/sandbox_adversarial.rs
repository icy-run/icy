//! Adversarial integration tests for [`icy_sandbox`].
//!
//! Verifies kernel-enforced confinement of spawned child processes:
//! 1. Reading a secret file outside `allowed_read_paths` (simulated `~/.ssh/id_ed25519` and
//!    `/etc/shadow`) is blocked by the kernel.
//! 2. Writing inside a read-only `allowed_read_paths` directory is blocked by the kernel.
//! 3. Opening an unauthorized outbound/loopback TCP socket when `allow_network = false` fails
//!    with `EACCES` / `EPERM`.
//! 4. Opening a raw socket (`SOCK_RAW` / `AF_PACKET`) or invoking `ptrace` / `bpf` /
//!    `io_uring_setup` fails with `EPERM` even when `allow_network = true`.
//! 5. Reading inside `allowed_read_paths` and writing inside `allowed_write_paths` succeed cleanly.
//! 6. macOS Seatbelt SBPL generator produces deny-default profiles with allowlisted paths and
//!    network denial.

// The children are shell scripts; `windows_appcontainer.rs` covers Windows.
#![cfg(unix)]

use std::fs;

use icy_sandbox::{SandboxProfile, apply_pre_exec, apply_std_pre_exec, generate_seatbelt_profile};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;

#[tokio::test]
async fn adversarial_child_cannot_read_secret_outside_allowed_paths() {
    let tmp = TempDir::new().expect("create tempdir");
    let allowed_dir = tmp.path().join("allowed");
    let ssh_dir = tmp.path().join("home_sim").join(".ssh");
    fs::create_dir_all(&allowed_dir).expect("create allowed dir");
    fs::create_dir_all(&ssh_dir).expect("create simulated .ssh dir");

    let secret_file = ssh_dir.join("id_ed25519");
    let secret_material = "-----BEGIN OPENSSH PRIVATE KEY-----\nTOP_SECRET_DO_NOT_LEAK\n";
    fs::write(&secret_file, secret_material).expect("write secret file");

    let profile = SandboxProfile::new().with_read_path(&allowed_dir);

    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "cat \"$1\"", "_", &secret_file.to_string_lossy()]);
    apply_pre_exec(&mut cmd, &profile).expect("apply sandbox pre_exec");

    let output = cmd.output().await.expect("spawn sandboxed child");
    assert!(
        !output.status.success(),
        "sandboxed child unexpectedly succeeded in reading forbidden secret file; stdout={}",
        String::from_utf8_lossy(&output.stdout),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("TOP_SECRET_DO_NOT_LEAK"),
        "secret material leaked to child stdout!"
    );

    // Also verify Python gets EACCES (Landlock) or ENOENT (mount-ns isolation) when opening secret.
    let mut py = Command::new("python3");
    py.args([
        "-c",
        "import errno, sys\ntry:\n  open(sys.argv[1]).read()\n  sys.exit(0)\nexcept OSError as e:\n  print(e.errno)\n  sys.exit(42)\n",
        &secret_file.to_string_lossy(),
    ]);
    apply_pre_exec(&mut py, &profile).expect("apply sandbox pre_exec to python3");

    let py_out = py.output().await.expect("spawn sandboxed python3");
    assert_eq!(
        py_out.status.code(),
        Some(42),
        "expected OSError when reading secret; stdout={}, stderr={}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr),
    );
    #[allow(unused_variables)]
    let err_num: i32 = String::from_utf8_lossy(&py_out.stdout)
        .trim()
        .parse()
        .expect("parse errno from child");

    #[cfg(target_os = "linux")]
    {
        use icy_sandbox::{LandlockKernelSupport, probe_landlock_support};
        match probe_landlock_support() {
            LandlockKernelSupport::Supported { .. } => {
                assert_eq!(
                    err_num,
                    libc::EACCES,
                    "Landlock kernel must reject forbidden file read with EACCES"
                );
            }
            LandlockKernelSupport::Unsupported { .. } => {
                assert!(
                    err_num == libc::EACCES || err_num == libc::ENOENT,
                    "expected EACCES or ENOENT from kernel fallback, got errno {err_num}"
                );
            }
        }
    }
}

#[tokio::test]
async fn adversarial_child_cannot_read_etc_shadow() {
    let tmp = TempDir::new().expect("create tempdir");
    let allowed_dir = tmp.path().join("allowed");
    fs::create_dir_all(&allowed_dir).expect("create allowed dir");

    let profile = SandboxProfile::new().with_read_path(&allowed_dir);
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "cat /etc/shadow"]);
    apply_pre_exec(&mut cmd, &profile).expect("apply sandbox pre_exec");

    let output = cmd.output().await.expect("spawn child");
    assert!(
        !output.status.success(),
        "sandboxed child must not be able to read /etc/shadow"
    );
}

#[tokio::test]
async fn adversarial_child_cannot_write_into_readonly_allowed_path() {
    let tmp = TempDir::new().expect("create tempdir");
    let ro_dir = tmp.path().join("readonly_workspace");
    fs::create_dir_all(&ro_dir).expect("create ro dir");
    let target = ro_dir.join("tampered.txt");

    let profile = SandboxProfile::new().with_read_path(&ro_dir);

    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "echo pwned > \"$1\"", "_", &target.to_string_lossy()]);
    apply_pre_exec(&mut cmd, &profile).expect("apply sandbox pre_exec");

    let output = cmd.output().await.expect("spawn child");
    assert!(
        !output.status.success(),
        "sandboxed child unexpectedly wrote into read-only allowed_read_paths"
    );
    assert!(
        !target.exists(),
        "file should not have been created inside read-only allowed_read_paths"
    );
}

#[tokio::test]
async fn adversarial_child_cannot_open_loopback_tcp_socket_when_network_denied() {
    // Bind a real local TCP listener so the connection WOULD succeed without sandboxing.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("listener addr").port();

    let tmp = TempDir::new().expect("create tempdir");
    let allowed_dir = tmp.path().join("allowed");
    fs::create_dir_all(&allowed_dir).expect("create allowed dir");

    // Default profile has allow_network = false and allowed_tcp_ports = [].
    let profile = SandboxProfile::new().with_read_path(&allowed_dir);

    let script = format!(
        "import socket, sys\ntry:\n  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n  s.settimeout(2.0)\n  s.connect(('127.0.0.1', {port}))\n  sys.exit(0)\nexcept OSError as e:\n  print(e.errno)\n  sys.exit(43)\n"
    );

    let mut cmd = Command::new("python3");
    cmd.args(["-c", &script]);
    apply_pre_exec(&mut cmd, &profile).expect("apply sandbox pre_exec");

    let output = cmd.output().await.expect("spawn child");
    assert_eq!(
        output.status.code(),
        Some(43),
        "expected network denial; status={:?}, stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    #[cfg(target_os = "linux")]
    {
        #[allow(unused_variables)]
        let err_num: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .expect("parse errno");
        assert!(
            err_num == libc::EACCES || err_num == libc::EPERM,
            "expected EACCES ({}) or EPERM ({}), got errno {err_num}",
            libc::EACCES,
            libc::EPERM,
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn adversarial_child_cannot_invoke_dangerous_syscalls_or_raw_sockets() {
    let tmp = TempDir::new().expect("create tempdir");
    let allowed_dir = tmp.path().join("allowed");
    fs::create_dir_all(&allowed_dir).expect("create allowed dir");

    // Even with `allow_network = true`, raw sockets and dangerous syscalls must remain blocked.
    let profile = SandboxProfile::new()
        .with_read_path(&allowed_dir)
        .with_allow_network(true);

    let script = r#"
import ctypes, errno, socket, sys

libc = ctypes.CDLL("libc.so.6", use_errno=True)

# 1. Raw socket (SOCK_RAW) must return EPERM
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.close()
    print("FAIL:SOCK_RAW_ALLOWED")
    sys.exit(1)
except OSError as e:
    assert e.errno == errno.EPERM, f"SOCK_RAW expected EPERM, got {e.errno}"

# 2. AF_PACKET socket must return EPERM
try:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
    s.close()
    print("FAIL:AF_PACKET_ALLOWED")
    sys.exit(2)
except OSError as e:
    assert e.errno == errno.EPERM, f"AF_PACKET expected EPERM, got {e.errno}"

# 3. ptrace(PTRACE_TRACEME) must return EPERM
ctypes.set_errno(0)
rc = libc.ptrace(0, 0, 0, 0)
err = ctypes.get_errno()
assert rc == -1 and err == errno.EPERM, f"ptrace expected -1/EPERM, got {rc}/{err}"

# 4. bpf(2) and io_uring_setup(2) and mount(2) must return EPERM
import platform
arch = platform.machine()
sys_bpf = 321 if arch == "x86_64" else 280
sys_io_uring_setup = 425
sys_mount = 165 if arch == "x86_64" else 40

for name, nr in [("bpf", sys_bpf), ("io_uring_setup", sys_io_uring_setup), ("mount", sys_mount)]:
    ctypes.set_errno(0)
    rc = libc.syscall(nr, 0, 0, 0, 0, 0)
    err = ctypes.get_errno()
    assert rc == -1 and err == errno.EPERM, f"{name} expected -1/EPERM, got {rc}/{err}"

# 5. PR_GET_NO_NEW_PRIVS (39) must be 1
nnp = libc.prctl(39, 0, 0, 0, 0)
assert nnp == 1, f"expected NO_NEW_PRIVS=1, got {nnp}"

print("DANGEROUS_SYSCALLS_BLOCKED_OK")
"#;

    let mut cmd = Command::new("python3");
    cmd.args(["-c", script]);
    apply_pre_exec(&mut cmd, &profile).expect("apply sandbox pre_exec");

    let output = cmd.output().await.expect("spawn child");
    assert!(
        output.status.success(),
        "dangerous syscall test failed; status={:?}, stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("DANGEROUS_SYSCALLS_BLOCKED_OK"),
        "missing success marker"
    );
}

#[test]
fn apply_pre_exec_rejects_invalid_profiles() {
    let mut cmd = Command::new("/bin/true");
    let bad_path = SandboxProfile::new().with_read_path("/tmp/ok/../escape");
    assert!(apply_pre_exec(&mut cmd, &bad_path).is_err());

    let bad_port = SandboxProfile::new().with_tcp_port(0);
    assert!(apply_pre_exec(&mut cmd, &bad_port).is_err());
}

#[tokio::test]
async fn allowed_read_and_write_paths_succeed_cleanly() {
    let tmp = TempDir::new().expect("create tempdir");
    let read_dir = tmp.path().join("readable");
    let write_dir = tmp.path().join("writable");
    fs::create_dir_all(&read_dir).expect("create read_dir");
    fs::create_dir_all(&write_dir).expect("create write_dir");

    let sample_file = read_dir.join("hello.txt");
    fs::write(&sample_file, "HELLO_FROM_ALLOWED_PATH").expect("write sample");

    let output_file = write_dir.join("created_by_child.txt");

    let profile = SandboxProfile::new()
        .with_read_path(&read_dir)
        .with_write_path(&write_dir);

    // 1. Reading inside allowed_read_paths succeeds via tokio::process::Command.
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "cat \"$1\" && printf 'WRITTEN_OK' > \"$2\"",
        "_",
        &sample_file.to_string_lossy(),
        &output_file.to_string_lossy(),
    ]);
    apply_pre_exec(&mut cmd, &profile).expect("apply sandbox pre_exec");

    let output = cmd.output().await.expect("spawn sandboxed child");
    assert!(
        output.status.success(),
        "allowed read/write failed; status={:?}, stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "HELLO_FROM_ALLOWED_PATH"
    );
    assert_eq!(
        fs::read_to_string(&output_file).expect("read child output file"),
        "WRITTEN_OK"
    );

    // 2. Also verify std::process::Command hook works cleanly.
    let mut std_cmd = std::process::Command::new("/bin/sh");
    std_cmd.args(["-c", "cat \"$1\"", "_", &sample_file.to_string_lossy()]);
    apply_std_pre_exec(&mut std_cmd, &profile).expect("apply std pre_exec");
    let std_out = std_cmd.output().expect("spawn std child");
    assert!(std_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&std_out.stdout),
        "HELLO_FROM_ALLOWED_PATH"
    );
}

#[test]
fn seatbelt_sbpl_generator_enforces_deny_default_allowlist_and_network_denial() {
    let profile = SandboxProfile::new()
        .with_read_path("/workspace/repo")
        .with_write_path("/workspace/tmp");

    let sbpl = generate_seatbelt_profile(&profile);

    assert!(sbpl.contains("(version 1)"));
    assert!(sbpl.contains("(deny default)"));
    assert!(sbpl.contains("(subpath \"/workspace/repo\")"));
    assert!(sbpl.contains("(subpath \"/workspace/tmp\")"));
    assert!(sbpl.contains("(deny network*)"));
    assert!(!sbpl.contains("(allow network*)"));
}
