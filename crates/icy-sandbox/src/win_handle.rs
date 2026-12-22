//! Windows file operations used by `icy-canon`'s Ring-0 confinement, and private file creation.
//!
//! Lives here because `icy-canon` forbids `unsafe` entirely. Every function is a safe wrapper.
//! The confinement functions take open handles instead of paths and never follow a reparse point.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of, zeroed};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
    FileRenameInformation, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS,
    NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    GENERIC_WRITE, GetLastError, HANDLE, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE,
    OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetSecurityDescriptorDacl, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, WinBuiltinAdministratorsSid,
    WinCreatorOwnerRightsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, SetFileInformationByHandle, WRITE_DAC,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[allow(unsafe_code)]
fn status_to_io(status: NTSTATUS) -> io::Error {
    // SAFETY: `RtlNtStatusToDosError` is a pure conversion that takes no pointers.
    let code = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(code.cast_signed())
}

fn invalid_name() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid file name")
}

/// Opens the single component `name` relative to `parent`, never following a reparse point.
#[allow(unsafe_code)]
pub fn open_at(
    parent: &File,
    name: &str,
    access: u32,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
) -> io::Result<File> {
    // The object manager would treat a separator as a multi-component path.
    if name.is_empty() || name.contains(['\\', '/', '\0']) {
        return Err(invalid_name());
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let byte_len = u16::try_from(wide.len() * 2).map_err(|_| invalid_name())?;
    let object_name = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: `IO_STATUS_BLOCK` is a plain C output struct for which all-zero is valid.
    let mut io_status: IO_STATUS_BLOCK = unsafe { zeroed() };
    // SAFETY: every pointer refers to a live local that outlives this synchronous call,
    // `wide` backs `object_name` for exactly `byte_len` bytes, and `parent` is an open handle.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut io_status,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(status_to_io(status));
    }
    // SAFETY: the call succeeded, so `handle` is a valid handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Returns `(volume serial, file index)` of an open handle.
#[allow(unsafe_code)]
pub fn identity(file: &File) -> io::Result<(u64, u64)> {
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C output struct; all-zero is valid.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `file` is an open handle and `info` is a live, writable output struct.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((u64::from(info.dwVolumeSerialNumber), index))
}

/// Returns `(current, peak)` working set size of this process in bytes.
#[allow(unsafe_code)]
pub fn process_memory() -> io::Result<(u64, u64)> {
    // SAFETY: `PROCESS_MEMORY_COUNTERS` is a plain C output struct; all-zero is valid.
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
    let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    counters.cb = size;
    // SAFETY: the pseudo-handle is always valid, and `counters` is writable for `size` bytes.
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &raw mut counters, size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        counters.WorkingSetSize as u64,
        counters.PeakWorkingSetSize as u64,
    ))
}

/// Returns the normalized `\\?\C:\...` path of the object behind an open handle.
#[allow(unsafe_code)]
pub fn final_path(file: &File) -> io::Result<String> {
    let mut buf = vec![0u16; 512];
    loop {
        let capacity = u32::try_from(buf.len()).map_err(|_| invalid_name())?;
        // SAFETY: `buf` is writable for `capacity` UTF-16 units and `file` is an open handle.
        // Flags 0 means FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
        let written = unsafe {
            GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), capacity, 0)
        } as usize;
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        if written < buf.len() {
            return String::from_utf16(&buf[..written]).map_err(|_| invalid_name());
        }
        // Too small: `written` is the required size including the terminator.
        buf.resize(written + 1, 0);
    }
}

/// Atomically renames an open file to `leaf` inside `parent`, replacing an existing file.
#[allow(unsafe_code)]
pub fn rename_at(file: &File, parent: &File, leaf: &str) -> io::Result<()> {
    if leaf.is_empty() || leaf.contains(['\\', '/', '\0']) {
        return Err(invalid_name());
    }
    let wide: Vec<u16> = leaf.encode_utf16().collect();
    let name_bytes = wide.len() * 2;
    let name_offset = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let total = (name_offset + name_bytes).max(size_of::<FILE_RENAME_INFORMATION>());
    // `u64` elements give the buffer the 8-byte alignment the header needs.
    let mut buf = vec![0u64; total.div_ceil(8)];
    let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: `buf` is zeroed, aligned, and at least `total` bytes long, so the header fields
    // and the `name_bytes` that follow `name_offset` are in bounds.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = true;
        (*info).RootDirectory = parent.as_raw_handle();
        (*info).FileNameLength = u32::try_from(name_bytes).map_err(|_| invalid_name())?;
        std::ptr::copy_nonoverlapping(
            wide.as_ptr().cast::<u8>(),
            buf.as_mut_ptr().cast::<u8>().add(name_offset),
            name_bytes,
        );
    }
    // SAFETY: `IO_STATUS_BLOCK` is a plain C output struct for which all-zero is valid.
    let mut io_status: IO_STATUS_BLOCK = unsafe { zeroed() };
    // SAFETY: `file` is open with DELETE access and `buf` holds an initialized
    // FILE_RENAME_INFORMATION of `total` bytes that outlives this synchronous call.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &raw mut io_status,
            buf.as_ptr().cast(),
            u32::try_from(total).map_err(|_| invalid_name())?,
            FileRenameInformation,
        )
    };
    if status < 0 {
        return Err(status_to_io(status));
    }
    Ok(())
}

/// Marks an open file for deletion when its last handle closes.
#[allow(unsafe_code)]
pub fn delete_on_close(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `info` is a live FILE_DISPOSITION_INFO whose exact size is passed, and `file` is
    // open with DELETE access.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Replaces the permissions of an open file so that only its owner, administrators and the
/// system can open it. The file must have been opened with `WRITE_DAC` access.
#[allow(unsafe_code)]
pub fn restrict_to_owner(file: &File) -> io::Result<()> {
    // Protected (inherits nothing): full access for the owner, SYSTEM and Administrators.
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)\0"
        .encode_utf16()
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` is NUL-terminated and `descriptor` is a valid out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: `descriptor` is valid until it is freed after its last use, `dacl` points into it,
    // and `file` is an open handle.
    let code = unsafe {
        let code = if GetSecurityDescriptorDacl(
            descriptor,
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        ) == 0
        {
            GetLastError()
        } else {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            )
        };
        LocalFree(descriptor);
        code
    };
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

/// Creates a new file that only its owner, administrators and the system can open.
///
/// The permissions are set while the file is still empty.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(GENERIC_WRITE | WRITE_DAC)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(path)?;
    if let Err(err) = restrict_to_owner(&file) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(err);
    }
    Ok(file)
}

/// One entry of an access control list.
pub(crate) struct AccessEntry {
    pub(crate) kind: u32,
    pub(crate) flags: u32,
    pub(crate) mask: u32,
    /// Points into the list. Meaningful only for plain allow and deny entries.
    pub(crate) sid: PSID,
}

/// Reads the entries of `dacl`, or returns `None` if it is null or cannot be read completely.
///
/// # Safety
/// `dacl` must be null or point to a valid ACL that outlives the returned entries.
#[allow(unsafe_code)]
pub(crate) unsafe fn access_entries(dacl: *const ACL) -> Option<Vec<AccessEntry>> {
    // SAFETY: the caller guarantees a valid ACL if it is not null.
    let count = unsafe { dacl.as_ref() }?.AceCount;
    (0..u32::from(count))
        .map(|index| {
            let mut entry: *mut c_void = null_mut();
            // SAFETY: `dacl` is a valid ACL and `entry` is a valid out pointer.
            if unsafe { GetAce(dacl, index, &raw mut entry) } == 0 {
                return None;
            }
            // SAFETY: on success `entry` points to an entry in the ACL. Every kind of entry is at
            // least as large as this one and starts with the same header and mask.
            let ace = unsafe { entry.cast::<ACCESS_ALLOWED_ACE>().as_ref() }?;
            Some(AccessEntry {
                kind: u32::from(ace.Header.AceType),
                flags: u32::from(ace.Header.AceFlags),
                mask: ace.Mask,
                sid: entry.wrapping_byte_add(offset_of!(ACCESS_ALLOWED_ACE, SidStart)),
            })
        })
        .collect()
}

/// Whether only the owner, administrators and the system can open `file`.
#[allow(unsafe_code)]
pub fn is_restricted_to_owner(file: &File) -> io::Result<bool> {
    let (mut owner, mut dacl): (PSID, *mut ACL) = (null_mut(), null_mut());
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `file` is an open handle and the out pointers are valid. `owner` and `dacl` point
    // into `descriptor`, which is freed after their last use.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut descriptor,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    // SAFETY: `dacl` is null or a valid ACL, and `owner` is a valid SID.
    let restricted = unsafe {
        // A missing DACL gives everyone full access.
        access_entries(dacl).is_some_and(|entries| {
            entries.iter().all(|entry| match entry.kind {
                ACCESS_DENIED_ACE_TYPE => true,
                ACCESS_ALLOWED_ACE_TYPE => {
                    EqualSid(entry.sid, owner) != 0
                        || [
                            WinCreatorOwnerRightsSid,
                            WinLocalSystemSid,
                            WinBuiltinAdministratorsSid,
                        ]
                        .into_iter()
                        .any(|kind| IsWellKnownSid(entry.sid, kind) != 0)
                }
                _ => false,
            })
        })
    };
    // SAFETY: `descriptor` came from `GetSecurityInfo`, which documents `LocalFree`.
    unsafe { LocalFree(descriptor) };
    Ok(restricted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_files_are_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        drop(create_private_file(&path).unwrap());
        assert!(is_restricted_to_owner(&File::open(&path).unwrap()).unwrap());
        assert!(
            create_private_file(&path).is_err(),
            "must not replace a file"
        );
    }
}
