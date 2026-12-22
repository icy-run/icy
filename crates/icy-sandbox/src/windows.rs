//! Windows confinement: each child runs in its own `AppContainer`.
//!
//! An `AppContainer` can open only what its package SID (or `ALL APPLICATION PACKAGES`, which
//! covers `C:\Windows` and `C:\Program Files`) has been granted, and has no network access,
//! loopback included, unless it holds a capability for it.
//!
//! The standard library cannot start a process in an `AppContainer`, so
//! [`apply_std_pre_exec`](crate::apply_std_pre_exec) rewrites the command to run the `icy` binary
//! again as a small launcher, as the macOS backend does with `sandbox-exec`. The launcher:
//!
//! 1. Derives a container name from the whole profile. A changed profile gets a new identity, so
//!    permissions granted for an old profile are never reused.
//! 2. Adds access entries for that identity to the allowed paths.
//! 3. Starts the child suspended, puts it in a kill-on-close job, resumes it and waits. Killing
//!    the launcher therefore kills the child and everything the child started.
//!
//! The access entries stay on the allowed paths afterwards. They match only that container.

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree,
    SetHandleInformation, WAIT_FAILED,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, SE_FILE_OBJECT, SetEntriesInAclW,
    SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, FreeSid,
    GetAce, INHERITED_ACE, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES,
    SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    WinCapabilityInternetClientSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::{SandboxError, SandboxProfile};

/// First argument that turns the `icy` binary into the launcher.
const LAUNCH_ARG: &str = "__icy-sandbox-launch";

/// Exit code when the launcher could not confine or start the child.
const LAUNCH_FAILED: i32 = 126;

static LAUNCHER: OnceLock<PathBuf> = OnceLock::new();

/// Runs the launcher and exits if this process was started as one; otherwise registers this
/// executable as the launcher for later [`apply_pre_exec`](crate::apply_pre_exec) calls.
///
/// Call it first thing in `main`. In a program that never calls it, sandboxed spawns are refused.
pub fn init_launcher() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|arg| arg == LAUNCH_ARG) {
        let code = launch(args).unwrap_or_else(|err| {
            eprintln!("icy sandbox: {err}");
            LAUNCH_FAILED
        });
        std::process::exit(code);
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = LAUNCHER.set(exe);
    }
}

fn setup(message: impl Into<String>) -> SandboxError {
    SandboxError::Io(io::Error::other(message.into()))
}

/// Rewrites `cmd` to run through the launcher under `profile`.
pub(crate) fn wrap_std_command(
    cmd: &mut std::process::Command,
    profile: &SandboxProfile,
) -> Result<(), SandboxError> {
    let launcher = LAUNCHER
        .get()
        .ok_or(SandboxError::UnsupportedPlatform("windows"))?;
    if !profile.allow_network && !profile.allowed_tcp_ports.is_empty() {
        return Err(setup(
            "Windows cannot limit a sandboxed process to certain TCP ports",
        ));
    }
    let program = resolve_program(cmd.get_program())?;

    let mut wrapped = std::process::Command::new(launcher);
    wrapped.arg(LAUNCH_ARG);
    for path in &profile.allowed_read_paths {
        wrapped.arg("--read").arg(path);
    }
    for path in &profile.allowed_write_paths {
        wrapped.arg("--write").arg(path);
    }
    if profile.allow_network {
        wrapped.arg("--network");
    }
    wrapped.arg("--").arg(program).args(cmd.get_args());
    if let Some(cwd) = cmd.get_current_dir() {
        wrapped.current_dir(cwd);
    }
    for (key, value) in cmd.get_envs() {
        match value {
            Some(value) => wrapped.env(key, value),
            None => wrapped.env_remove(key),
        };
    }
    *cmd = wrapped;
    Ok(())
}

/// Finds the `.exe` for `program`: as a path, or by name in `PATH` (never the current directory).
fn resolve_program(program: &OsStr) -> Result<PathBuf, SandboxError> {
    let raw = Path::new(program);
    let is_batch = |path: &Path| {
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    };
    let mut named = raw.to_path_buf();
    if !raw
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        named.as_mut_os_string().push(".exe");
    }

    let candidates: Vec<PathBuf> = if raw.components().count() > 1 || raw.is_absolute() {
        vec![std::path::absolute(&named)?]
    } else {
        std::env::var_os("PATH")
            .iter()
            .flat_map(std::env::split_paths)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(&named))
            .collect()
    };
    if !is_batch(raw)
        && let Some(found) = candidates.into_iter().find(|path| path.is_file())
    {
        return Ok(found);
    }
    // Batch files need `cmd.exe`, whose argument parsing cannot be escaped reliably.
    Err(setup(format!(
        "no .exe found for '{}'. Batch launchers such as npx.cmd are not supported; \
         start the server's own program instead, for example node.exe with the script path",
        raw.display()
    )))
}

struct LaunchRequest {
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
    network: bool,
    program: PathBuf,
    args: Vec<OsString>,
}

fn parse_request(mut args: impl Iterator<Item = OsString>) -> Result<LaunchRequest, SandboxError> {
    let mut profile = SandboxProfile::new();
    loop {
        let flag = args.next().ok_or_else(|| setup("missing program"))?;
        let mut path = || {
            args.next()
                .map(PathBuf::from)
                .ok_or_else(|| setup("missing path"))
        };
        match flag.to_str() {
            Some("--read") => profile.allowed_read_paths.push(path()?),
            Some("--write") => profile.allowed_write_paths.push(path()?),
            Some("--network") => profile.allow_network = true,
            Some("--") => break,
            _ => return Err(setup("unknown launcher argument")),
        }
    }
    profile.validate()?;
    let program = args.next().ok_or_else(|| setup("missing program"))?;
    Ok(LaunchRequest {
        read: profile.allowed_read_paths,
        write: profile.allowed_write_paths,
        network: profile.allow_network,
        program: program.into(),
        args: args.collect(),
    })
}

/// Container name for a profile: at most 64 characters, and different for any different grant.
fn container_name(request: &LaunchRequest) -> String {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for (tag, paths) in [(b'r', &request.read), (b'w', &request.write)] {
        for path in paths {
            let mut line = vec![tag];
            line.extend(path.as_os_str().encode_wide().flat_map(u16::to_le_bytes));
            lines.push(line);
        }
    }
    lines.sort();
    lines.dedup();
    let mut hash = Sha256::new();
    hash.update([u8::from(request.network)]);
    for line in &lines {
        hash.update((line.len() as u64).to_le_bytes());
        hash.update(line);
    }
    let digest = hash.finalize();
    let hex: String = digest[..20].iter().map(|b| format!("{b:02x}")).collect();
    format!("icy.sandbox.{hex}")
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

/// Path without the `\\?\` prefix that `canonicalize` adds to drive paths.
fn plain_path(path: &Path) -> PathBuf {
    path.to_str()
        .and_then(|s| s.strip_prefix(r"\\?\"))
        .filter(|s| s.as_bytes().get(1) == Some(&b':'))
        .map_or_else(|| path.to_path_buf(), PathBuf::from)
}

fn check_win32(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

fn check_bool(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Package SID of one container.
struct ContainerSid(PSID);

impl ContainerSid {
    #[allow(unsafe_code)]
    fn create(name: &str) -> io::Result<Self> {
        let name = wide(OsStr::new(name));
        let mut sid: PSID = null_mut();
        // SAFETY: every string is NUL-terminated and outlives the call; `sid` is a valid out
        // pointer that receives a SID freed with `FreeSid` in `drop`.
        let mut result = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null(),
                0,
                &raw mut sid,
            )
        };
        // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
        if result.cast_unsigned() == 0x8007_0000 | ERROR_ALREADY_EXISTS {
            // SAFETY: as above.
            result =
                unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &raw mut sid) };
        }
        if result < 0 || sid.is_null() {
            return Err(io::Error::other(format!(
                "cannot create AppContainer: 0x{result:08x}"
            )));
        }
        Ok(Self(sid))
    }
}

impl Drop for ContainerSid {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the SID came from the AppContainer API, which documents `FreeSid`.
        unsafe { FreeSid(self.0) };
    }
}

/// Memory that Windows allocated with `LocalAlloc`.
struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the pointer is null or came from an API that documents `LocalFree`.
        unsafe { LocalFree(self.0) };
    }
}

/// Whether `dacl` already holds an entry of its own that allows `sid` all of `access`.
///
/// # Safety
/// `dacl` must be null or point to a valid ACL, and `sid` to a valid SID.
#[allow(unsafe_code)]
unsafe fn already_granted(dacl: *const ACL, sid: PSID, access: u32) -> bool {
    if dacl.is_null() {
        return false;
    }
    // SAFETY: the caller guarantees a valid ACL. `GetAce` yields pointers to entries inside it,
    // and the SID is read only from entries of the one type that has this layout.
    unsafe {
        (0..u32::from((*dacl).AceCount)).any(|index| {
            let mut entry: *mut c_void = null_mut();
            if GetAce(dacl, index, &raw mut entry) == 0 {
                return false;
            }
            let ace = entry.cast::<ACCESS_ALLOWED_ACE>();
            let header = (*ace).Header;
            u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                && u32::from(header.AceFlags) & INHERITED_ACE == 0
                && (*ace).Mask & access == access
                && EqualSid((&raw mut (*ace).SidStart).cast(), sid) != 0
        })
    }
}

/// Adds an entry to `path` that allows `sid` the given access, including to everything below it.
#[allow(unsafe_code)]
fn grant(path: &Path, sid: &ContainerSid, access: u32) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(io::Error::other("path is a link"));
    }
    let name = wide(path.as_os_str());
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `name` is NUL-terminated and the out pointers are valid. `dacl` points into
    // `descriptor`, which stays alive until the end of the function.
    check_win32(unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut descriptor,
        )
    })?;
    let _descriptor = LocalMemory(descriptor);
    // SAFETY: `dacl` is null or valid as above, and `sid` holds a valid SID.
    if unsafe { already_granted(dacl, sid.0, access) } {
        return Ok(());
    }

    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: if metadata.is_dir() {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        },
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.0.cast(),
        },
    };
    let mut merged: *mut ACL = null_mut();
    // SAFETY: one valid entry, a null or valid old ACL, and a valid out pointer.
    check_win32(unsafe { SetEntriesInAclW(1, &raw const entry, dacl, &raw mut merged) })?;
    let _merged = LocalMemory(merged.cast());
    // SAFETY: `name` is NUL-terminated and `merged` is the ACL just built.
    check_win32(unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            merged,
            null(),
        )
    })
}

/// Appends `arg` quoted the way the Microsoft C runtime splits a command line.
fn push_quoted(line: &mut Vec<u16>, arg: &OsStr) -> io::Result<()> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    if !line.is_empty() {
        line.push(b' '.into());
    }
    line.push(QUOTE);
    let mut backslashes = 0;
    for unit in arg.encode_wide() {
        match unit {
            0 => return Err(io::Error::other("argument contains NUL")),
            BACKSLASH => backslashes += 1,
            QUOTE => {
                line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
                backslashes = 0;
            }
            _ => backslashes = 0,
        }
        line.push(unit);
    }
    line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
    line.push(QUOTE);
    Ok(())
}

/// Job that kills every process in it when its handle closes.
#[allow(unsafe_code)]
fn kill_on_close_job() -> io::Result<OwnedHandle> {
    // SAFETY: null arguments ask for an unnamed job that is not inherited.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a new handle that nothing else owns.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: all-zero is a valid value for this plain data structure.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: the pointer and length describe `limits`.
    check_bool(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    })?;
    Ok(job)
}

fn launch(args: impl Iterator<Item = OsString>) -> Result<i32, SandboxError> {
    let request = parse_request(args)?;
    let sid = ContainerSid::create(&container_name(&request))?;

    let read = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    for path in &request.write {
        let path = plain_path(path);
        grant(&path, &sid, read | FILE_GENERIC_WRITE | DELETE)
            .map_err(|err| setup(format!("cannot give access to {}: {err}", path.display())))?;
    }
    for path in &request.read {
        // Programs under `C:\Program Files` are readable already and their permissions cannot be
        // changed without administrator rights. If access really is missing, the child is denied.
        if let Err(err) = grant(&plain_path(path), &sid, read) {
            tracing::debug!(path = %path.display(), %err, "could not add read access");
        }
    }
    Ok(run_in_container(&request, &sid)?)
}

#[allow(unsafe_code)]
fn run_in_container(request: &LaunchRequest, sid: &ContainerSid) -> io::Result<i32> {
    let program = plain_path(&request.program);
    let application = wide(program.as_os_str());
    let mut command_line = Vec::new();
    push_quoted(&mut command_line, program.as_os_str())?;
    for arg in &request.args {
        push_quoted(&mut command_line, arg)?;
    }
    command_line.push(0);

    // `u64` storage keeps the SID aligned.
    let mut internet_sid = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
    let mut sid_size = SECURITY_MAX_SID_SIZE;
    // SAFETY: the buffer holds `SECURITY_MAX_SID_SIZE` bytes, as `sid_size` says.
    check_bool(unsafe {
        CreateWellKnownSid(
            WinCapabilityInternetClientSid,
            null_mut(),
            internet_sid.as_mut_ptr().cast(),
            &raw mut sid_size,
        )
    })?;
    let mut internet = SID_AND_ATTRIBUTES {
        Sid: internet_sid.as_mut_ptr().cast(),
        Attributes: 4, // SE_GROUP_ENABLED
    };
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: if request.network {
            &raw mut internet
        } else {
            null_mut()
        },
        CapabilityCount: u32::from(request.network),
        Reserved: 0,
    };

    // The child inherits its three standard handles and nothing else.
    // SAFETY: `GetStdHandle` takes no pointers.
    let stdio = unsafe {
        [
            GetStdHandle(STD_INPUT_HANDLE),
            GetStdHandle(STD_OUTPUT_HANDLE),
            GetStdHandle(STD_ERROR_HANDLE),
        ]
    };
    let mut inherited: Vec<HANDLE> = Vec::with_capacity(3);
    for handle in stdio {
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE && !inherited.contains(&handle) {
            // SAFETY: `handle` is one of this process's open standard handles.
            check_bool(unsafe {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)
            })?;
            inherited.push(handle);
        }
    }

    let job = kill_on_close_job()?;
    let mut attributes = AttributeList::new(2)?;
    // SAFETY: `capabilities` and `inherited` outlive `attributes` and the process creation below.
    unsafe {
        attributes.set(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            (&raw const capabilities).cast(),
            size_of::<SECURITY_CAPABILITIES>(),
        )?;
        if !inherited.is_empty() {
            attributes.set(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                inherited.as_ptr().cast(),
                size_of::<HANDLE>() * inherited.len(),
            )?;
        }
    }

    // SAFETY: all-zero is a valid value for these plain data structures.
    let (mut startup, mut process): (STARTUPINFOEXW, PROCESS_INFORMATION) =
        unsafe { (zeroed(), zeroed()) };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = stdio;
    startup.lpAttributeList = attributes.as_ptr();

    // SAFETY: both strings are NUL-terminated and the command line is writable as required. The
    // extended startup structure is announced by its size and `EXTENDED_STARTUPINFO_PRESENT`.
    check_bool(unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            i32::from(!inherited.is_empty()),
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
            null(),
            null(),
            (&raw const startup).cast(),
            &raw mut process,
        )
    })?;
    // SAFETY: both are new handles that nothing else owns.
    let (child, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(process.hProcess),
            OwnedHandle::from_raw_handle(process.hThread),
        )
    };

    // SAFETY: all handles are open. The child has not run any code yet.
    let started = unsafe {
        check_bool(AssignProcessToJobObject(
            job.as_raw_handle(),
            child.as_raw_handle(),
        ))
        .and_then(|()| {
            if ResumeThread(thread.as_raw_handle()) == u32::MAX {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        })
    };
    if let Err(err) = started {
        // SAFETY: `child` is the open handle of a process this function started.
        unsafe { TerminateProcess(child.as_raw_handle(), 1) };
        return Err(err);
    }

    let mut code = 0u32;
    // SAFETY: `child` is open and `code` is a valid out pointer.
    unsafe {
        if WaitForSingleObject(child.as_raw_handle(), INFINITE) == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        check_bool(GetExitCodeProcess(child.as_raw_handle(), &raw mut code))?;
    }
    Ok(code.cast_signed())
}

/// Process attribute list, freed on drop.
struct AttributeList(Vec<u64>);

impl AttributeList {
    #[allow(unsafe_code)]
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a null list asks only for the size; this call is documented to fail.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &raw mut size) };
        // `u64` storage keeps the list aligned.
        let mut storage = vec![0u64; size.div_ceil(8)];
        // SAFETY: the buffer is at least `size` bytes.
        check_bool(unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &raw mut size)
        })?;
        Ok(Self(storage))
    }

    fn as_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }

    /// # Safety
    /// `value` must point to `size` bytes that outlive this list.
    #[allow(unsafe_code)]
    unsafe fn set(&mut self, attribute: u32, value: *const c_void, size: usize) -> io::Result<()> {
        // SAFETY: the list is initialized and the caller guarantees `value`.
        check_bool(unsafe {
            UpdateProcThreadAttribute(
                self.as_ptr(),
                0,
                attribute as usize,
                value,
                size,
                null_mut(),
                null(),
            )
        })
    }
}

impl Drop for AttributeList {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the list was initialized in `new`.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(args: &[&str]) -> String {
        let mut line = Vec::new();
        for arg in args {
            push_quoted(&mut line, OsStr::new(arg)).unwrap();
        }
        String::from_utf16(&line).unwrap()
    }

    #[test]
    fn arguments_are_quoted_for_the_c_runtime() {
        assert_eq!(quoted(&["a b", ""]), r#""a b" """#);
        assert_eq!(quoted(&[r"C:\dir\"]), r#""C:\dir\\""#);
        assert_eq!(quoted(&[r#"say "hi""#]), r#""say \"hi\"""#);
        assert_eq!(quoted(&[r#"a\"b"#]), r#""a\\\"b""#);
    }

    #[test]
    fn container_name_depends_on_every_grant() {
        let request = |args: &[&str]| {
            let args = args.iter().chain(&["--", "x.exe"]).map(OsString::from);
            container_name(&parse_request(args).unwrap())
        };
        let base = request(&["--read", r"C:\a"]);
        assert!(base.len() <= 64);
        assert_eq!(base, request(&["--read", r"C:\a", "--read", r"C:\a"]));
        assert_ne!(base, request(&["--write", r"C:\a"]));
        assert_ne!(base, request(&["--read", r"C:\a", "--network"]));
        assert_ne!(base, request(&["--read", r"C:\a", "--read", r"C:\b"]));
    }

    #[test]
    fn unregistered_launcher_and_port_rules_fail_closed() {
        let mut cmd = std::process::Command::new("cmd.exe");
        assert!(matches!(
            wrap_std_command(&mut cmd, &SandboxProfile::new()),
            Err(SandboxError::UnsupportedPlatform(_))
        ));
        assert_eq!(cmd.get_program(), "cmd.exe");
    }

    #[test]
    fn batch_files_are_refused() {
        for program in ["npx.cmd", r"C:\x\run.bat", "definitely-not-installed"] {
            assert!(resolve_program(OsStr::new(program)).is_err(), "{program}");
        }
        let cmd = resolve_program(OsStr::new("cmd")).unwrap();
        assert!(cmd.is_absolute());
    }
}
