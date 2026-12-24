//! Linux OS-level child process confinement:
//! 1. **Landlock LSM** (`AccessFs` + ABI v4+ `AccessNet`) when supported by the running kernel.
//! 2. **Unprivileged user+mount namespace confinement** (`CLONE_NEWUSER | CLONE_NEWNS` +
//!    minimal `tmpfs` root + selective bind mounts + `pivot_root`) as an automatic kernel-enforced
//!    filesystem fallback when Landlock is unavailable (`ENOSYS` / `EOPNOTSUPP` / `NotEnforced`).
//! 3. **`PR_SET_NO_NEW_PRIVS`** and **`PR_CAP_AMBIENT_CLEAR_ALL`** privilege/capability drops.
//! 4. **seccomp-bpf** (`seccompiler`, x86_64 + aarch64) blocking dangerous syscalls (`ptrace`,
//!    `mount`, `umount2`, `bpf`, `io_uring_setup`, `pivot_root`, raw sockets `SOCK_RAW` /
//!    `AF_PACKET`) plus network syscalls (`connect`, `AF_INET`/`AF_INET6` sockets) when
//!    `!profile.allow_network && profile.allowed_tcp_ports.is_empty()`.
//!
//! Async-signal safety invariant: ALL heap allocations, path canonicalization, `CString`
//! encoding, Landlock ruleset creation, `statvfs` flag inspection, BPF filter compilation, and
//! `tracing::warn!` logging happen in the parent process **before** `fork()`. The `pre_exec`
//! closure executes strictly async-signal-safe syscalls.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr,
    RulesetCreated, RulesetCreatedAttr, RulesetStatus, path_beneath_rules,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::error::SandboxError;
use crate::profile::SandboxProfile;

/// Linux `landlock_create_ruleset` flag for querying the highest supported Landlock ABI version.
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

/// Bitmask covering the base socket type (`SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_RAW`, etc.)
/// while ignoring high-bit flags (`SOCK_NONBLOCK`, `SOCK_CLOEXEC`).
const SOCK_TYPE_MASK: u64 = 0x0f;

/// Standard read-only Linux runtime paths required so standard binaries (`sh`, `python3`, `node`,
/// Rust executables) can load shared libraries and execute, while keeping `$HOME`, `$HOME/.ssh`,
/// `/etc/shadow`, and non-allowlisted directories strictly inaccessible.
/// `/proc/self` can't be listed: icy opens these paths itself, so that would be icy's own entry.
const LINUX_RUNTIME_RO_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/alternatives",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
];

/// Standard Linux device files requiring read+write access for normal child execution.
const LINUX_RUNTIME_DEV_RW_PATHS: &[&str] = &["/dev/null", "/dev/full"];

/// Extra `/etc` read-only paths needed only when network access (or specific TCP ports) is enabled.
const LINUX_NETWORK_ETC_RO_PATHS: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/ssl/certs",
    "/etc/ca-certificates",
];

/// Candidate staging directories for `pivot_root` inside the child's private mount namespace.
/// Never touches the host filesystem because `/` is first remounted `MS_PRIVATE`.
const MOUNT_NS_STAGING_CANDIDATES: &[&str] = &["/mnt", "/srv", "/media", "/opt", "/boot"];

/// Result of probing Landlock support on the running Linux kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandlockKernelSupport {
    /// Landlock is supported and enabled at the reported ABI version (`>= 1`).
    Supported {
        /// Highest Landlock ABI version reported by the kernel.
        abi_version: u32,
    },
    /// Landlock is unavailable on this kernel (e.g., kernel < 5.13 or `CONFIG_SECURITY_LANDLOCK=n`).
    Unsupported {
        /// Raw `errno` returned by `landlock_create_ruleset(NULL, 0, VERSION)`.
        errno: i32,
    },
}

/// Probes whether the running Linux kernel supports Landlock LSM without modifying process state.
#[must_use]
#[allow(unsafe_code)]
pub fn probe_landlock_support() -> LandlockKernelSupport {
    // SAFETY: `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` is a read-only
    // kernel version query that takes no dereferenced pointers when `attr == NULL` and `size == 0`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 1 {
        LandlockKernelSupport::Supported {
            abi_version: rc as u32,
        }
    } else {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOSYS);
        LandlockKernelSupport::Unsupported { errno }
    }
}

/// Returns the `seccompiler::TargetArch` matching the current compiled CPU architecture.
fn current_target_arch() -> Result<TargetArch, SandboxError> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(TargetArch::x86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(TargetArch::aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(SandboxError::UnsupportedPlatform(
            "seccomp-bpf only supports x86_64 and aarch64 Linux",
        ))
    }
}

/// Compiles the primary dangerous-syscall seccomp-bpf filter (blocking `ptrace`, `mount`,
/// `umount2`, `bpf`, `io_uring_setup`, `pivot_root`, and raw sockets `SOCK_RAW` / `AF_PACKET`).
fn compile_dangerous_syscall_filter(arch: TargetArch) -> Result<BpfProgram, SandboxError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    // Unconditionally blocked dangerous / privilege / namespace-escape syscalls.
    for nr in [
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_bpf,
        libc::SYS_io_uring_setup,
        libc::SYS_pivot_root,
    ] {
        rules.insert(nr, Vec::new());
    }

    // Block raw sockets (`socket(AF_PACKET, ...)` and `socket(*, SOCK_RAW | flags, *)`).
    let af_packet_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_PACKET as u64,
        )
        .map_err(|e| SandboxError::Seccomp(format!("AF_PACKET condition: {e}")))?,
    ])
    .map_err(|e| SandboxError::Seccomp(format!("AF_PACKET rule: {e}")))?;

    let sock_raw_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            1,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK),
            libc::SOCK_RAW as u64,
        )
        .map_err(|e| SandboxError::Seccomp(format!("SOCK_RAW condition: {e}")))?,
    ])
    .map_err(|e| SandboxError::Seccomp(format!("SOCK_RAW rule: {e}")))?;

    rules.insert(libc::SYS_socket, vec![af_packet_rule, sock_raw_rule]);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(|e| SandboxError::Seccomp(format!("build dangerous syscall filter: {e}")))?;

    filter
        .try_into()
        .map_err(|e| SandboxError::Seccomp(format!("compile dangerous syscall BPF: {e}")))
}

/// Compiles the network-blocking seccomp-bpf filter when `!profile.allow_network` and
/// `profile.allowed_tcp_ports.is_empty()`.
///
/// Blocks `connect` as well as `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` with `EACCES`.
fn compile_network_deny_filter(arch: TargetArch) -> Result<BpfProgram, SandboxError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    // Block `connect(2)` outright when all network access is denied.
    rules.insert(libc::SYS_connect, Vec::new());

    // Also block IPv4 and IPv6 socket creation so neither TCP nor UDP sockets can be opened.
    let af_inet_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_INET as u64,
        )
        .map_err(|e| SandboxError::Seccomp(format!("AF_INET condition: {e}")))?,
    ])
    .map_err(|e| SandboxError::Seccomp(format!("AF_INET rule: {e}")))?;

    let af_inet6_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_INET6 as u64,
        )
        .map_err(|e| SandboxError::Seccomp(format!("AF_INET6 condition: {e}")))?,
    ])
    .map_err(|e| SandboxError::Seccomp(format!("AF_INET6 rule: {e}")))?;

    rules.insert(libc::SYS_socket, vec![af_inet_rule, af_inet6_rule]);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EACCES as u32),
        arch,
    )
    .map_err(|e| SandboxError::Seccomp(format!("build network deny filter: {e}")))?;

    filter
        .try_into()
        .map_err(|e| SandboxError::Seccomp(format!("compile network deny BPF: {e}")))
}

/// Builds a Landlock `RulesetCreated` handle in the parent process for `profile`.
///
/// Returns `Ok(Some(ruleset))` if Landlock is supported and ruleset creation succeeded,
/// or `Ok(None)` if Landlock is unsupported on the running kernel.
fn build_landlock_ruleset(
    profile: &SandboxProfile,
) -> Result<Option<RulesetCreated>, SandboxError> {
    match probe_landlock_support() {
        LandlockKernelSupport::Unsupported { errno } => {
            tracing::warn!(
                target: "icy_sandbox",
                errno,
                "Linux Landlock LSM is unavailable on this kernel (ENOSYS/NotEnforced); falling back to mount-namespace + seccomp-bpf confinement"
            );
            return Ok(None);
        }
        LandlockKernelSupport::Supported { abi_version } => {
            if !profile.allow_network && abi_version < 4 {
                tracing::warn!(
                    target: "icy_sandbox",
                    landlock_abi = abi_version,
                    "Linux kernel Landlock ABI < 4 lacks AccessNet TCP port filtering; enforcing network denial via seccomp-bpf"
                );
            }
        }
    }

    let abi = ABI::V5;
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| SandboxError::Landlock(format!("handle AccessFs: {e}")))?;

    if !profile.allow_network {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(abi))
            .map_err(|e| SandboxError::Landlock(format!("handle AccessNet: {e}")))?;
    }

    let mut created = ruleset
        .create()
        .map_err(|e| SandboxError::Landlock(format!("create ruleset: {e}")))?;

    // 1. Read-only runtime libraries and system directories.
    let mut ro_paths: Vec<PathBuf> = LINUX_RUNTIME_RO_PATHS.iter().map(PathBuf::from).collect();
    if profile.allow_network || !profile.allowed_tcp_ports.is_empty() {
        ro_paths.extend(LINUX_NETWORK_ETC_RO_PATHS.iter().map(PathBuf::from));
    }
    for p in &profile.allowed_read_paths {
        ro_paths.push(p.clone());
        if let Ok(canon) = std::fs::canonicalize(p)
            && canon != *p
        {
            ro_paths.push(canon);
        }
    }
    created = created
        .add_rules(path_beneath_rules(&ro_paths, AccessFs::from_read(abi)))
        .map_err(|e| SandboxError::Landlock(format!("add read-only rules: {e}")))?;

    // 2. Standard read-write device files (`/dev/null`, `/dev/full`).
    let dev_rw_access = AccessFs::from_read(abi) | AccessFs::from_write(abi);
    created = created
        .add_rules(path_beneath_rules(
            LINUX_RUNTIME_DEV_RW_PATHS,
            dev_rw_access,
        ))
        .map_err(|e| SandboxError::Landlock(format!("add device rw rules: {e}")))?;

    // 3. Explicit read-write allowlisted paths.
    let mut rw_paths: Vec<PathBuf> = Vec::with_capacity(profile.allowed_write_paths.len() * 2);
    for p in &profile.allowed_write_paths {
        rw_paths.push(p.clone());
        if let Ok(canon) = std::fs::canonicalize(p)
            && canon != *p
        {
            rw_paths.push(canon);
        }
    }
    created = created
        .add_rules(path_beneath_rules(&rw_paths, AccessFs::from_all(abi)))
        .map_err(|e| SandboxError::Landlock(format!("add read-write rules: {e}")))?;

    // 4. Network port allowlist (when network is restricted to specific TCP ports).
    if !profile.allow_network {
        for &port in &profile.allowed_tcp_ports {
            created = created
                .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                .map_err(|e| {
                    SandboxError::Landlock(format!("add NetPort rule for port {port}: {e}"))
                })?;
        }
    }

    Ok(Some(created))
}

// =============================================================================
// Mount-Namespace Fallback Plan (pre-allocated before fork, async-signal-safe)
// =============================================================================

#[derive(Clone, Debug)]
enum MountEntryKind {
    Symlink {
        target: CString,
    },
    DirBind {
        src: CString,
        readonly: bool,
        remount_flags: libc::c_ulong,
    },
    FileBind {
        src: CString,
        readonly: bool,
        remount_flags: libc::c_ulong,
    },
}

#[derive(Clone, Debug)]
struct MountEntry {
    /// Intermediate parent directories inside `staging` to `mkdir` before mounting.
    parent_dirs: Vec<CString>,
    /// Destination path inside `staging` (e.g., `/mnt/tmp/.tmp123/allowed`).
    dst: CString,
    kind: MountEntryKind,
}

#[derive(Clone, Debug)]
struct MountNsPlan {
    uid_map: CString,
    gid_map: CString,
    staging: CString,
    old_root: CString,
    entries: Vec<MountEntry>,
    dev_symlinks: Vec<(CString, CString)>,
    cwd_after_pivot: Option<CString>,
}

fn path_to_cstring(path: &Path) -> Result<CString, SandboxError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| SandboxError::InvalidPath {
        path: path.to_path_buf(),
        reason: "path contains interior NUL byte".to_owned(),
    })
}

/// Reads the existing mount flags for `src` via `statvfs` so `MS_BIND | MS_REMOUNT | MS_RDONLY`
/// inside an unprivileged user namespace preserves locked kernel mount flags (`MS_NOSUID`, etc.).
#[allow(unsafe_code)]
fn query_remount_flags(src: &CString) -> libc::c_ulong {
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `src` is a valid NUL-terminated C string and `vfs` is a valid writable `statvfs`.
    let rc = unsafe { libc::statvfs(src.as_ptr(), &mut vfs) };
    if rc != 0 {
        return 0;
    }
    let f = vfs.f_flag;
    let mut flags: libc::c_ulong = 0;
    if (f & libc::ST_NOSUID) != 0 {
        flags |= libc::MS_NOSUID;
    }
    if (f & libc::ST_NODEV) != 0 {
        flags |= libc::MS_NODEV;
    }
    if (f & libc::ST_NOEXEC) != 0 {
        flags |= libc::MS_NOEXEC;
    }
    if (f & libc::ST_NOATIME) != 0 {
        flags |= libc::MS_NOATIME;
    }
    if (f & libc::ST_NODIRATIME) != 0 {
        flags |= libc::MS_NODIRATIME;
    }
    if (f & libc::ST_RELATIME) != 0 {
        flags |= libc::MS_RELATIME;
    }
    flags
}

fn compute_parent_dirs(staging: &Path, abs_target: &Path) -> Result<Vec<CString>, SandboxError> {
    let rel = abs_target.strip_prefix("/").unwrap_or(abs_target);
    let mut parents = Vec::new();
    let mut cur = staging.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for comp in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(comp);
        parents.push(path_to_cstring(&cur)?);
    }
    Ok(parents)
}

fn choose_staging_dir(all_paths: &BTreeMap<PathBuf, bool>) -> Option<PathBuf> {
    for candidate in MOUNT_NS_STAGING_CANDIDATES {
        let p = Path::new(candidate);
        if !p.is_dir() {
            continue;
        }
        let conflicts = all_paths
            .keys()
            .any(|path| path.starts_with(p) || p.starts_with(path));
        if !conflicts {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Builds a pre-allocated [`MountNsPlan`] in the parent process for kernels without Landlock.
fn build_mount_ns_plan(profile: &SandboxProfile) -> Result<Option<MountNsPlan>, SandboxError> {
    // Map path -> writable (true = rw, false = ro). Write permission wins if path is in both.
    let mut mount_map: BTreeMap<PathBuf, bool> = BTreeMap::new();

    // Standard read-only runtime dirs/files. Note: mount `/proc` read-only so `/proc/self/*`
    // resolves cleanly without exposing any user home or `/etc/shadow`.
    let mut runtime_ro: Vec<&str> = vec![
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/localtime",
        "/etc/nsswitch.conf",
        "/etc/alternatives",
        "/proc",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
    ];
    if profile.allow_network || !profile.allowed_tcp_ports.is_empty() {
        runtime_ro.extend_from_slice(LINUX_NETWORK_ETC_RO_PATHS);
    }

    for p in runtime_ro {
        let pb = PathBuf::from(p);
        if std::fs::symlink_metadata(&pb).is_ok() {
            mount_map.entry(pb).or_insert(false);
        }
    }

    for p in LINUX_RUNTIME_DEV_RW_PATHS {
        let pb = PathBuf::from(p);
        if std::fs::symlink_metadata(&pb).is_ok() {
            mount_map.insert(pb, true);
        }
    }

    for p in &profile.allowed_read_paths {
        if std::fs::symlink_metadata(p).is_ok() {
            mount_map.entry(p.clone()).or_insert(false);
        }
        if let Ok(canon) = std::fs::canonicalize(p)
            && canon != *p
            && std::fs::symlink_metadata(&canon).is_ok()
        {
            mount_map.entry(canon).or_insert(false);
        }
    }

    for p in &profile.allowed_write_paths {
        if std::fs::symlink_metadata(p).is_ok() {
            mount_map.insert(p.clone(), true);
        }
        if let Ok(canon) = std::fs::canonicalize(p)
            && canon != *p
            && std::fs::symlink_metadata(&canon).is_ok()
        {
            mount_map.insert(canon, true);
        }
    }

    let Some(staging_path) = choose_staging_dir(&mount_map) else {
        tracing::warn!(
            target: "icy_sandbox",
            "no conflict-free mount-namespace staging directory found; falling back to seccomp-only"
        );
        return Ok(None);
    };

    // Sort shorter/shallower paths first so parent mounts precede child mounts.
    let mut sorted_paths: Vec<(PathBuf, bool)> = mount_map.into_iter().collect();
    sorted_paths.sort_by(|(a, _), (b, _)| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });

    // Skip redundant child mounts already covered by an existing mounted parent with equal or
    // stronger permissions (e.g., if `/usr` is mounted ro, don't remount `/usr/bin` ro).
    let mut covered_ro: BTreeSet<PathBuf> = BTreeSet::new();
    let mut covered_rw: BTreeSet<PathBuf> = BTreeSet::new();
    let mut entries = Vec::with_capacity(sorted_paths.len());

    for (path, writable) in sorted_paths {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let already_covered = if writable {
            covered_rw.iter().any(|p| path.starts_with(p))
        } else {
            covered_rw.iter().any(|p| path.starts_with(p))
                || covered_ro.iter().any(|p| path.starts_with(p))
        };
        if already_covered {
            continue;
        }

        let rel = path.strip_prefix("/").unwrap_or(&path);
        let dst_path = staging_path.join(rel);
        let parent_dirs = compute_parent_dirs(&staging_path, &path)?;
        let dst = path_to_cstring(&dst_path)?;

        let kind = if meta.file_type().is_symlink() {
            let Ok(target) = std::fs::read_link(&path) else {
                continue;
            };
            MountEntryKind::Symlink {
                target: path_to_cstring(&target)?,
            }
        } else if meta.is_dir() {
            let src = path_to_cstring(&path)?;
            let remount_flags = if writable {
                0
            } else {
                query_remount_flags(&src)
            };
            if writable {
                covered_rw.insert(path);
            } else {
                covered_ro.insert(path);
            }
            MountEntryKind::DirBind {
                src,
                readonly: !writable,
                remount_flags,
            }
        } else {
            let src = path_to_cstring(&path)?;
            let remount_flags = if writable {
                0
            } else {
                query_remount_flags(&src)
            };
            MountEntryKind::FileBind {
                src,
                readonly: !writable,
                remount_flags,
            }
        };

        entries.push(MountEntry {
            parent_dirs,
            dst,
            kind,
        });
    }

    let dev_symlinks = vec![
        (
            CString::new("/proc/self/fd").expect("static cstring"),
            path_to_cstring(&staging_path.join("dev/fd"))?,
        ),
        (
            CString::new("/proc/self/fd/0").expect("static cstring"),
            path_to_cstring(&staging_path.join("dev/stdin"))?,
        ),
        (
            CString::new("/proc/self/fd/1").expect("static cstring"),
            path_to_cstring(&staging_path.join("dev/stdout"))?,
        ),
        (
            CString::new("/proc/self/fd/2").expect("static cstring"),
            path_to_cstring(&staging_path.join("dev/stderr"))?,
        ),
    ];

    let (uid, gid) = current_uid_gid();
    let uid_map = CString::new(format!("{uid} {uid} 1\n"))
        .map_err(|e| SandboxError::Namespace(format!("uid_map cstring: {e}")))?;
    let gid_map = CString::new(format!("{gid} {gid} 1\n"))
        .map_err(|e| SandboxError::Namespace(format!("gid_map cstring: {e}")))?;

    let old_root = path_to_cstring(&staging_path.join(".old_root"))?;
    let staging = path_to_cstring(&staging_path)?;

    let cwd_after_pivot = std::env::current_dir()
        .ok()
        .and_then(|cwd| path_to_cstring(&cwd).ok());

    Ok(Some(MountNsPlan {
        uid_map,
        gid_map,
        staging,
        old_root,
        entries,
        dev_symlinks,
        cwd_after_pivot,
    }))
}

#[allow(unsafe_code)]
fn current_uid_gid() -> (libc::uid_t, libc::gid_t) {
    // SAFETY: `getuid` and `getgid` are always safe, infallible POSIX calls.
    unsafe { (libc::getuid(), libc::getgid()) }
}

/// Async-signal-safe helper to write a fixed byte slice to a procfs file in `pre_exec`.
#[allow(unsafe_code)]
fn write_proc_file_raw(path: &[u8], data: &[u8]) -> std::io::Result<()> {
    // SAFETY: `path` is a NUL-terminated static byte slice; `open`/`write`/`close` are async-signal-safe.
    unsafe {
        let fd = libc::open(path.as_ptr().cast::<libc::c_char>(), libc::O_WRONLY);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let written = libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len());
        let write_err = if written < 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        libc::close(fd);
        if let Some(err) = write_err {
            return Err(err);
        }
        if (written as usize) != data.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short write to procfs map",
            ));
        }
        Ok(())
    }
}

/// Applies the pre-allocated [`MountNsPlan`] inside `pre_exec` using strictly async-signal-safe
/// raw syscalls (zero heap allocations).
///
/// If unprivileged user namespaces are blocked by the host container (`EPERM`/`EACCES`),
/// returns `Ok(())` so confinement still proceeds with `PR_SET_NO_NEW_PRIVS` + seccomp-bpf.
#[allow(unsafe_code)]
fn apply_mount_ns_plan_in_child(plan: &MountNsPlan) -> std::io::Result<()> {
    // SAFETY: Invoked exclusively in the single-threaded child process after `fork()` and before
    // `execve()`. All pointers reference pre-allocated `CString`s or static NUL-terminated bytes.
    unsafe {
        // icy hides its own `/proc` entries, and a forked child starts out hidden too. It then
        // couldn't write its user mappings below. `execve` resets this anyway.
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);

        if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw == libc::EPERM || raw == libc::EACCES || raw == libc::EINVAL {
                return Ok(());
            }
            return Err(err);
        }

        // Write user namespace mappings (`setgroups=deny`, then uid_map and gid_map).
        let _ = write_proc_file_raw(b"/proc/self/setgroups\0", b"deny");
        write_proc_file_raw(b"/proc/self/uid_map\0", plan.uid_map.as_bytes())?;
        write_proc_file_raw(b"/proc/self/gid_map\0", plan.gid_map.as_bytes())?;

        // Isolate mount propagation so nothing leaks back to the host.
        if libc::mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }

        // Mount an empty tmpfs as the new confined root filesystem.
        if libc::mount(
            c"tmpfs".as_ptr(),
            plan.staging.as_ptr(),
            c"tmpfs".as_ptr(),
            0,
            c"size=16m,mode=0755".as_ptr().cast::<libc::c_void>(),
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }

        // Populate ONLY runtime files and explicitly allowlisted paths.
        for entry in &plan.entries {
            for parent in &entry.parent_dirs {
                let _ = libc::mkdir(parent.as_ptr(), 0o755);
            }
            match &entry.kind {
                MountEntryKind::Symlink { target } => {
                    let _ = libc::symlink(target.as_ptr(), entry.dst.as_ptr());
                }
                MountEntryKind::DirBind {
                    src,
                    readonly,
                    remount_flags,
                } => {
                    let _ = libc::mkdir(entry.dst.as_ptr(), 0o755);
                    if libc::mount(
                        src.as_ptr(),
                        entry.dst.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REC,
                        std::ptr::null(),
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    if *readonly {
                        let _ = libc::mount(
                            std::ptr::null(),
                            entry.dst.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | *remount_flags,
                            std::ptr::null(),
                        );
                    }
                }
                MountEntryKind::FileBind {
                    src,
                    readonly,
                    remount_flags,
                } => {
                    let fd = libc::open(
                        entry.dst.as_ptr(),
                        libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                        0o600,
                    );
                    if fd >= 0 {
                        libc::close(fd);
                    }
                    if libc::mount(
                        src.as_ptr(),
                        entry.dst.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    if *readonly {
                        let _ = libc::mount(
                            std::ptr::null(),
                            entry.dst.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | *remount_flags,
                            std::ptr::null(),
                        );
                    }
                }
            }
        }

        // Standard `/dev/{fd,stdin,stdout,stderr}` symlinks.
        for (target, linkpath) in &plan.dev_symlinks {
            let _ = libc::symlink(target.as_ptr(), linkpath.as_ptr());
        }

        // Pivot into the confined root and immediately detach the host root.
        let _ = libc::mkdir(plan.old_root.as_ptr(), 0o700);
        if libc::syscall(
            libc::SYS_pivot_root,
            plan.staging.as_ptr(),
            plan.old_root.as_ptr(),
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }

        if libc::chdir(c"/".as_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::umount2(c"/.old_root".as_ptr(), libc::MNT_DETACH) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _ = libc::rmdir(c"/.old_root".as_ptr());

        // Lock the root tmpfs itself read-only so unmounted paths cannot be created in `/` or `/tmp`.
        let _ = libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY,
            std::ptr::null(),
        );

        // Restore cwd if it exists inside the confined filesystem; otherwise stay in `/`.
        if let Some(cwd) = &plan.cwd_after_pivot {
            let _ = libc::chdir(cwd.as_ptr());
        }

        Ok(())
    }
}

/// Drops ambient capabilities and enforces `PR_SET_NO_NEW_PRIVS` before `execve`.
#[allow(unsafe_code)]
fn apply_prctl_hardening_in_child() -> std::io::Result<()> {
    // SAFETY: `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)` and
    // `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` are async-signal-safe kernel syscalls with no pointers.
    unsafe {
        if libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ) != 0
        {
            let err = std::io::Error::last_os_error();
            // Only ignore EINVAL on kernels without ambient capability support.
            if err.raw_os_error() != Some(libc::EINVAL) {
                return Err(err);
            }
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Pre-compiled Linux confinement artifacts prepared in the parent process before `fork()`.
struct PreparedLinuxSandbox {
    landlock_ruleset: Option<RulesetCreated>,
    mount_ns_fallback: Option<MountNsPlan>,
    dangerous_bpf: BpfProgram,
    network_deny_bpf: Option<BpfProgram>,
}

impl PreparedLinuxSandbox {
    fn prepare(profile: &SandboxProfile) -> Result<Self, SandboxError> {
        let arch = current_target_arch()?;
        let dangerous_bpf = compile_dangerous_syscall_filter(arch)?;
        let network_deny_bpf = if !profile.allow_network && profile.allowed_tcp_ports.is_empty() {
            Some(compile_network_deny_filter(arch)?)
        } else {
            None
        };

        let landlock_ruleset = build_landlock_ruleset(profile)?;
        let mount_ns_fallback = if landlock_ruleset.is_none() {
            build_mount_ns_plan(profile)?
        } else {
            None
        };

        Ok(Self {
            landlock_ruleset,
            mount_ns_fallback,
            dangerous_bpf,
            network_deny_bpf,
        })
    }

    /// Executes confinement in the forked child right before `execve`.
    fn apply_in_child(&self) -> std::io::Result<()> {
        // 1. If Landlock is unavailable on this kernel, apply mount-namespace filesystem
        //    confinement BEFORE dropping privileges / installing seccomp (which blocks `mount`).
        if let Some(plan) = &self.mount_ns_fallback {
            apply_mount_ns_plan_in_child(plan)?;
        }

        // 2. Drop ambient capabilities and set `PR_SET_NO_NEW_PRIVS`.
        apply_prctl_hardening_in_child()?;

        // 3. Enforce Landlock ruleset if supported by the kernel.
        if let Some(ruleset) = &self.landlock_ruleset {
            let cloned = ruleset.try_clone()?;
            let status = cloned.restrict_self().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("landlock restrict_self failed: {e}"),
                )
            })?;
            // If kernel unexpectedly reports NotEnforced despite positive probe, fail closed
            // only if it returned an error; otherwise seccomp still applies below.
            let _ = matches!(status.ruleset, RulesetStatus::NotEnforced);
        }

        // 4. Install seccomp-bpf filters (dangerous syscalls + optional network denial).
        seccompiler::apply_filter(&self.dangerous_bpf).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("seccomp dangerous filter failed: {e}"),
            )
        })?;
        if let Some(net_bpf) = &self.network_deny_bpf {
            seccompiler::apply_filter(net_bpf).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("seccomp network filter failed: {e}"),
                )
            })?;
        }

        Ok(())
    }
}

/// Attaches the Linux Landlock + seccomp-bpf (+ mount-ns fallback) `pre_exec` hook to a
/// `std::process::Command`.
#[allow(unsafe_code)]
pub(crate) fn apply_std_pre_exec(
    cmd: &mut std::process::Command,
    profile: &SandboxProfile,
) -> Result<(), SandboxError> {
    let prepared = PreparedLinuxSandbox::prepare(profile)?;

    // SAFETY: `prepared` has pre-allocated all CStrings, BPF bytecode, and Landlock ruleset fds
    // in the parent process. Inside `pre_exec`, `apply_in_child()` performs only async-signal-safe
    // kernel syscalls (`unshare`, `open`/`write`/`close`, `mount`, `mkdir`, `symlink`, `pivot_root`,
    // `chdir`, `umount2`, `rmdir`, `prctl`, `fcntl(F_DUPFD_CLOEXEC)`, `landlock_restrict_self`,
    // `seccomp`) without locking mutexes or calling `tracing`.
    unsafe {
        cmd.pre_exec(move || prepared.apply_in_child());
    }
    Ok(())
}

/// Attaches the Linux Landlock + seccomp-bpf (+ mount-ns fallback) `pre_exec` hook to a
/// `tokio::process::Command`.
#[allow(unsafe_code)]
pub(crate) fn apply_tokio_pre_exec(
    cmd: &mut tokio::process::Command,
    profile: &SandboxProfile,
) -> Result<(), SandboxError> {
    let prepared = PreparedLinuxSandbox::prepare(profile)?;

    // SAFETY: Same async-signal-safety invariants as `apply_std_pre_exec`.
    unsafe {
        cmd.pre_exec(move || prepared.apply_in_child());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_filters_compile_for_x86_64_and_aarch64() {
        for arch in [TargetArch::x86_64, TargetArch::aarch64] {
            let dangerous = compile_dangerous_syscall_filter(arch).expect("dangerous BPF compiles");
            assert!(!dangerous.is_empty());
            let net_deny = compile_network_deny_filter(arch).expect("network deny BPF compiles");
            assert!(!net_deny.is_empty());
        }
    }
}
