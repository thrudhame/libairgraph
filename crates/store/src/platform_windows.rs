//! windows-sys 0.61.2 bindings; all unsafe calls are confined to this module.

use super::*;
use std::{
    ffi::c_void,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle},
    },
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx, DACL_SECURITY_INFORMATION,
        EqualSid, GetAce, GetKernelObjectSecurity, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, InitializeAcl,
        InitializeSecurityDescriptor, OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FlushFileBuffers, GetDiskFreeSpaceExW,
        GetFileInformationByHandle, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        OPEN_EXISTING,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

fn bool_result(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut value: Vec<u16> = path.as_os_str().encode_wide().collect();
    if value.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in store path",
        ));
    }
    value.push(0);
    Ok(value)
}

/// Bytes available to the current caller on the filesystem containing `path`.
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    let path = std::fs::canonicalize(path)?;
    let directory = if std::fs::metadata(&path)?.is_dir() {
        path.as_path()
    } else {
        path.parent().expect("a file has a parent")
    };
    let path = wide(directory)?;
    let mut bytes = 0;
    // SAFETY: path is NUL-terminated, bytes is writable, and the other
    // two outputs are optional.
    bool_result(unsafe {
        GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut bytes,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    })?;
    Ok(bytes)
}

struct ProcessToken(HANDLE);

impl ProcessToken {
    fn open() -> io::Result<Self> {
        let mut handle = std::ptr::null_mut();
        // SAFETY: the current process handle is valid and the output is writable.
        bool_result(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) })?;
        Ok(Self(handle))
    }
}

impl Drop for ProcessToken {
    fn drop(&mut self) {
        // SAFETY: OpenProcessToken gave this guard sole ownership of the handle.
        unsafe { CloseHandle(self.0) };
    }
}

/// Aligned fixed buffers exceed TOKEN_USER plus SECURITY_MAX_SID_SIZE. Failure
/// (including a larger future structure) is propagated, never truncated.
fn with_user<T>(action: impl FnOnce(PSID) -> io::Result<T>) -> io::Result<T> {
    let mut token = [0u64; 128];
    let mut needed = 0;
    let process_token = ProcessToken::open()?;
    // SAFETY: aligned writable buffer and a live, owned query token handle.
    unsafe {
        bool_result(GetTokenInformation(
            process_token.0,
            TokenUser,
            token.as_mut_ptr().cast(),
            size_of_val(&token) as u32,
            &mut needed,
        ))?;
        if needed as usize > size_of_val(&token) || (needed as usize) < size_of::<TOKEN_USER>() {
            return Err(io::Error::other("invalid token-user size"));
        }
        let user = &*token.as_ptr().cast::<TOKEN_USER>();
        action(user.User.Sid)
    }
}

fn with_security<T>(
    action: impl FnOnce(*const SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    with_user(|sid| {
        let mut acl = [0u64; 32];
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let sd = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
        let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
        // SAFETY: SID lives in with_user, ACL is aligned and bounded; all backing
        // buffers stay alive until the create call in action has returned.
        unsafe {
            bool_result(InitializeAcl(
                acl_ptr,
                size_of_val(&acl) as u32,
                ACL_REVISION,
            ))?;
            bool_result(AddAccessAllowedAceEx(
                acl_ptr,
                ACL_REVISION,
                0,
                FILE_ALL_ACCESS,
                sid,
            ))?;
            bool_result(InitializeSecurityDescriptor(sd, 1))?;
            bool_result(SetSecurityDescriptorOwner(sd, sid, 0))?;
            bool_result(SetSecurityDescriptorDacl(sd, 1, acl_ptr, 0))?;
            bool_result(SetSecurityDescriptorControl(
                sd,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            ))?;
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        action(&attributes)
    })
}

pub fn create_directory(path: &Path) -> io::Result<()> {
    let path = wide(path)?;
    // SAFETY: both the path and the explicit owner-only descriptor live across call.
    with_security(|security| unsafe { bool_result(CreateDirectoryW(path.as_ptr(), security)) })
}

fn open(path: &Path, create_new: bool, directory: bool) -> io::Result<File> {
    let path = wide(path)?;
    with_security(|security| {
        let flags = FILE_FLAG_OPEN_REPARSE_POINT
            | if directory {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                FILE_ATTRIBUTE_NORMAL
            };
        // SAFETY: null-terminated path and descriptor are live, returned handle is
        // checked then transferred exactly once into File ownership.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                security,
                if create_new {
                    CREATE_NEW
                } else {
                    OPEN_EXISTING
                },
                flags,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful CreateFileW returned an owned synchronous handle.
        let file = unsafe { File::from_raw_handle(handle) };
        verify(&file, directory)?;
        Ok(file)
    })
}

pub fn open_directory(path: &Path) -> io::Result<File> {
    open(path, false, true)
}
pub fn open_file(path: &Path, create_new: bool) -> io::Result<File> {
    open(path, create_new, false)
}

fn verify(file: &File, directory: bool) -> io::Result<()> {
    let metadata = file.metadata()?;
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: live file handle and correctly sized writable result structure.
    unsafe {
        bool_result(GetFileInformationByHandle(
            file.as_raw_handle(),
            &mut information,
        ))?;
    }
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.is_dir() != directory
        || (!directory && !metadata.is_file())
        || (!directory && information.nNumberOfLinks != 1)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "non-private store path",
        ));
    }
    with_user(|sid| {
        let mut buffer = [0u64; 1024];
        let mut needed = 0;
        let sd = buffer.as_mut_ptr().cast::<c_void>();
        let mut owner = std::ptr::null_mut();
        let mut defaulted = 0;
        let mut control = 0;
        let mut revision = 0;
        let mut present = 0;
        let mut acl = std::ptr::null_mut();
        let mut ace = std::ptr::null_mut();
        // SAFETY: all outputs are aligned and live. Descriptor and ACE pointers
        // returned by Windows remain within buffer and are inspected before drop.
        unsafe {
            bool_result(GetKernelObjectSecurity(
                file.as_raw_handle(),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                sd,
                size_of_val(&buffer) as u32,
                &mut needed,
            ))?;
            bool_result(GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted))?;
            bool_result(GetSecurityDescriptorControl(
                sd,
                &mut control,
                &mut revision,
            ))?;
            bool_result(GetSecurityDescriptorDacl(
                sd,
                &mut present,
                &mut acl,
                &mut defaulted,
            ))?;
            if owner.is_null()
                || EqualSid(owner, sid) == 0
                || control & SE_DACL_PROTECTED == 0
                || present == 0
                || acl.is_null()
                || (*acl).AceCount != 1
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "owner-only protected DACL required",
                ));
            }
            bool_result(GetAce(acl, 0, &mut ace))?;
            let allowed = &*ace.cast::<ACCESS_ALLOWED_ACE>();
            // ACCESS_ALLOWED_ACE_TYPE is zero in the Windows ACL wire structure.
            if allowed.Header.AceType != 0
                || allowed.Header.AceFlags != 0
                || allowed.Mask != FILE_ALL_ACCESS
                || EqualSid((&allowed.SidStart as *const u32).cast_mut().cast(), sid) == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unexpected store access ACE",
                ));
            }
        }
        Ok(())
    })
}

pub fn sync_file(file: &File) -> io::Result<()> {
    // SAFETY: File owns a live synchronous handle with write access.
    unsafe { bool_result(FlushFileBuffers(file.as_raw_handle())) }
}

pub fn sync_directory(_directory: &File) -> io::Result<()> {
    // No directory fsync on Windows. Publication uses the write-through move
    // and installed file flush; scans retry interrupted directory cleanup.
    Ok(())
}

pub fn replace(source: &Path, destination: &Path) -> io::Result<()> {
    if source.parent() != destination.parent() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "replacement must stay in one directory",
        ));
    }
    let (source, destination) = (wide(source)?, wide(destination)?);
    // SAFETY: live terminated paths; no COPY_ALLOWED or delayed operation.
    unsafe {
        bool_result(MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ))
    }
}

pub fn sync_publication(_directory: &File, current: &Path) -> io::Result<()> {
    // MoveFileExW has already performed the write-through namespace operation.
    // Flush installed metadata too; do not pretend to fsync a Windows directory.
    sync_file(&open_file(current, false)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_token_queries_current_user() {
        let token = ProcessToken::open().unwrap();
        let mut flags = 0;
        // SAFETY: the guard owns a live handle and flags is writable.
        assert_ne!(
            unsafe { windows_sys::Win32::Foundation::GetHandleInformation(token.0, &mut flags) },
            0
        );
        with_user(|sid| {
            assert!(!sid.is_null());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn windows_paths_reject_nul_and_preserve_unicode() {
        assert!(wide(Path::new("bad\0path")).is_err());
        assert_eq!(
            wide(Path::new("store")).unwrap(),
            vec![115, 116, 111, 114, 101, 0]
        );
    }

    #[test]
    fn windows_rejects_cross_directory_replace() {
        assert!(replace(Path::new("a/new"), Path::new("b/current")).is_err());
    }
}
