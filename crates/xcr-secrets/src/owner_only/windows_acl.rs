// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! The Windows calls behind [`super`]: creating files and folders with an owner-only
//! access-control list, and checking one. The only `unsafe` code in `xcr-secrets`.
//!
//! The list is written in SDDL and turned into a security descriptor by Windows itself:
//! `O:<user>D:P(A;;FA;;;<user>)(A;;FA;;;SY)`, that is: owned by the current user, a protected
//! list (nothing inherited from the folder above), full access for the current user and for
//! `SYSTEM`, and nothing for anyone else. Folders add `OICI` so files made inside inherit the
//! same two entries. The current user is the user of this process's token.
//!
//! Only the handful of declarations needed are written out here, by hand, from the Windows SDK
//! headers (`winbase.h`, `fileapi.h`, `securitybaseapi.h`, `sddl.h`, `aclapi.h`, `winnt.h`):
//! this workspace takes no outside crates.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

type Bool = i32;
type Handle = *mut c_void;
type Psid = *mut c_void;
type SecurityDescriptor = *mut c_void;

/// `SECURITY_ATTRIBUTES`.
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct SecurityAttributes {
    length: u32,
    security_descriptor: SecurityDescriptor,
    inherit_handle: Bool,
}

/// `ACL` (the header of an access-control list; the entries follow it).
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct Acl {
    revision: u8,
    sbz1: u8,
    size: u16,
    ace_count: u16,
    sbz2: u16,
}

/// `ACE_HEADER`.
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct AceHeader {
    ace_type: u8,
    flags: u8,
    size: u16,
}

/// `ACCESS_ALLOWED_ACE` / `ACCESS_DENIED_ACE`: the header, the access mask, then the SID, which
/// starts where `sid_start` is.
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct AccessAce {
    header: AceHeader,
    mask: u32,
    sid_start: u32,
}

/// `SID_AND_ATTRIBUTES`, the start of `TOKEN_USER`.
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct SidAndAttributes {
    sid: Psid,
    attributes: u32,
}

const TOKEN_QUERY: u32 = 0x0008;
/// `TOKEN_INFORMATION_CLASS::TokenUser`.
const TOKEN_USER: u32 = 1;
/// `TOKEN_INFORMATION_CLASS::TokenOwner`.
const TOKEN_OWNER: u32 = 4;
const SDDL_REVISION_1: u32 = 1;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_NEW: u32 = 1;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
/// `SE_OBJECT_TYPE::SE_FILE_OBJECT`.
const SE_FILE_OBJECT: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const SE_DACL_PROTECTED: u16 = 0x1000;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// `WELL_KNOWN_SID_TYPE::WinLocalSystemSid`.
const WIN_LOCAL_SYSTEM_SID: u32 = 22;

/// Needed to read a handle's metadata (`File::metadata`).
pub(super) const FILE_READ_ATTRIBUTES: u32 = 0x0080;
pub(super) const READ_CONTROL: u32 = 0x0002_0000;
pub(super) const WRITE_DAC: u32 = 0x0004_0000;
pub(super) const WRITE_OWNER: u32 = 0x0008_0000;
pub(super) const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
pub(super) const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share_mode: u32,
        attributes: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> Bool;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        info_len: u32,
        return_len: *mut u32,
    ) -> Bool;
    fn ConvertSidToStringSidW(sid: Psid, text: *mut *mut u16) -> Bool;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut SecurityDescriptor,
        descriptor_len: *mut u32,
    ) -> Bool;
    fn GetSecurityDescriptorControl(
        descriptor: SecurityDescriptor,
        control: *mut u16,
        revision: *mut u32,
    ) -> Bool;
    fn GetSecurityDescriptorDacl(
        descriptor: SecurityDescriptor,
        present: *mut Bool,
        dacl: *mut *mut Acl,
        defaulted: *mut Bool,
    ) -> Bool;
    fn GetSecurityInfo(
        handle: Handle,
        object_type: u32,
        info: u32,
        owner: *mut Psid,
        group: *mut Psid,
        dacl: *mut *mut Acl,
        sacl: *mut *mut Acl,
        descriptor: *mut SecurityDescriptor,
    ) -> u32;
    fn SetSecurityInfo(
        handle: Handle,
        object_type: u32,
        info: u32,
        owner: Psid,
        group: Psid,
        dacl: *const Acl,
        sacl: *const Acl,
    ) -> u32;
    fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut c_void) -> Bool;
    fn EqualSid(a: Psid, b: Psid) -> Bool;
    fn IsWellKnownSid(sid: Psid, kind: u32) -> Bool;
}

/// Memory Windows allocated for us with `LocalAlloc`, freed on drop.
struct LocalMem(*mut c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a Windows call documented to allocate it with
            // `LocalAlloc` and to leave freeing it to the caller, and it is freed only here.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn check(ok: Bool) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `path` as a NUL-terminated UTF-16 string.
fn wide(path: &std::ffi::OsStr) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = path.encode_wide().collect();
    if out.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a NUL character",
        ));
    }
    out.push(0);
    Ok(out)
}

/// The user this process runs as (its token's `TOKEN_USER`), and the owner its token gives
/// to new objects by default (`TOKEN_OWNER`): the user, or for an elevated administrator the
/// `Administrators` group.
struct CurrentUser {
    /// The `TOKEN_USER` structure and the SID it points into, as Windows wrote them. `u64`s so
    /// the buffer is aligned for the pointer at its start.
    buf: Vec<u64>,
    /// The `TOKEN_OWNER` structure (a single SID pointer) and that SID, the same way.
    default_owner: Vec<u64>,
}

/// One kind of information about `token`, as Windows writes it, in a buffer aligned for the
/// pointer every such structure starts with.
fn token_information(token: &OwnedHandle, class: u32) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: a null buffer of length 0 only asks for the size needed, written to `len`.
    // The call reports failure (insufficient buffer) by design; `len` is checked instead.
    unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut len) };
    if (len as usize) < size_of::<SidAndAttributes>() {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` is writable for at least `len` bytes and 8-byte aligned, as the structure
    // (which starts with a pointer) needs.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    })?;
    Ok(buf)
}

/// The SID pointer at the start of a `TOKEN_USER` or `TOKEN_OWNER` buffer from
/// [`token_information`], valid while the buffer is.
fn first_sid(buf: &[u64]) -> Psid {
    // SAFETY: `buf` holds a structure written by `GetTokenInformation`, at least a
    // `SID_AND_ATTRIBUTES` long, whose first field points at a SID stored later in the same
    // buffer; the buffers are never changed after they are filled.
    unsafe { (*buf.as_ptr().cast::<SidAndAttributes>()).sid }
}

impl CurrentUser {
    fn get() -> io::Result<Self> {
        let mut token: Handle = null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle that is always valid and needs no
        // closing; `token` is a valid place for the new handle.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        // SAFETY: `OpenProcessToken` succeeded, so `token` is an open handle that nothing else
        // owns; `OwnedHandle` closes it once, when dropped.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        Ok(Self {
            buf: token_information(&token, TOKEN_USER)?,
            default_owner: token_information(&token, TOKEN_OWNER)?,
        })
    }

    /// The user's SID, valid while `self` is.
    fn sid(&self) -> Psid {
        first_sid(&self.buf)
    }

    /// The SID in its text form (`S-1-5-21-...`), for SDDL.
    fn sid_text(&self) -> io::Result<String> {
        let mut text: *mut u16 = null_mut();
        // SAFETY: `self.sid()` is a valid SID while `self` lives; `text` receives a string
        // allocated with `LocalAlloc`, freed by `LocalMem` below.
        check(unsafe { ConvertSidToStringSidW(self.sid(), &mut text) })?;
        let owned = LocalMem(text.cast());
        let mut len = 0;
        // SAFETY: on success `text` is a NUL-terminated UTF-16 string, so every index up to and
        // including the terminator is readable, and it stays allocated while `owned` lives.
        let units = unsafe {
            while *text.add(len) != 0 {
                len += 1;
            }
            std::slice::from_raw_parts(text, len)
        };
        let out = String::from_utf16(units)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID text is not UTF-16"));
        drop(owned);
        out
    }

    fn is(&self, sid: Psid) -> bool {
        // SAFETY: both are valid SIDs: ours lives as long as `self`, and callers pass one read
        // from a security descriptor they still hold.
        !sid.is_null() && unsafe { EqualSid(sid, self.sid()) } != 0
    }
}

/// The owner-only security descriptor for `user` (see the module documentation).
fn owner_only_descriptor(user: &CurrentUser, for_dir: bool) -> io::Result<LocalMem> {
    let sid = user.sid_text()?;
    let inherit = if for_dir { "OICI" } else { "" };
    let sddl = format!("O:{sid}D:P(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)");
    let sddl = wide(std::ffi::OsStr::new(&sddl))?;
    let mut descriptor: SecurityDescriptor = null_mut();
    // SAFETY: `sddl` is NUL-terminated; `descriptor` receives a self-relative descriptor
    // allocated with `LocalAlloc`, owned by the returned `LocalMem`; the length is optional.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    })?;
    Ok(LocalMem(descriptor))
}

/// Creates the folder `dir` (its parent must exist) with the owner-only list.
pub(super) fn create_dir(dir: &Path) -> io::Result<()> {
    let user = CurrentUser::get()?;
    let descriptor = owner_only_descriptor(&user, true)?;
    let attributes = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        security_descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let path = wide(dir.as_os_str())?;
    // SAFETY: `path` is NUL-terminated; `attributes` and the descriptor it points to are valid
    // for the call.
    check(unsafe { CreateDirectoryW(path.as_ptr(), &attributes) })
}

/// Creates the new file `path` for writing, failing if anything is already there, with the
/// owner-only list.
pub(super) fn create_new_file(path: &Path) -> io::Result<File> {
    let user = CurrentUser::get()?;
    let descriptor = owner_only_descriptor(&user, false)?;
    let attributes = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        security_descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let name = wide(path.as_os_str())?;
    // SAFETY: `name` is NUL-terminated; `attributes` and its descriptor are valid for the call;
    // no template file. No sharing while it is open.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    // INVALID_HANDLE_VALUE is -1.
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded, so `handle` is an open file handle that nothing else
    // owns; the `File` closes it once.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

/// The owner and access-control list of the open file or folder `file`, and the descriptor
/// they live in.
struct Security {
    owner: Psid,
    dacl: *mut Acl,
    control: u16,
    _descriptor: LocalMem,
}

fn security_of(file: &File) -> io::Result<Security> {
    let mut owner: Psid = null_mut();
    let mut dacl: *mut Acl = null_mut();
    let mut descriptor: SecurityDescriptor = null_mut();
    // SAFETY: `file` is an open handle with `READ_CONTROL` (every handle `super` passes is
    // opened for reading or with that right); the out pointers are valid; the descriptor is
    // allocated with `LocalAlloc`, and `owner` and `dacl` point into it.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = LocalMem(descriptor);
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `descriptor` is the valid descriptor just returned.
    check(unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) })?;
    Ok(Security {
        owner,
        dacl,
        control,
        _descriptor: descriptor,
    })
}

/// `true` if the open `file` is owned by the current user, or by the owner this process's token
/// gives new objects (the `Administrators` group, for an elevated administrator): a folder this
/// process could have made itself.
pub(super) fn is_ours(file: &File) -> io::Result<bool> {
    let user = CurrentUser::get()?;
    let security = security_of(file)?;
    let default_owner = first_sid(&user.default_owner);
    // SAFETY: both SIDs are valid: `security.owner` lives in the descriptor `security` holds,
    // `default_owner` in `user`'s buffer.
    let by_default_owner =
        !security.owner.is_null() && unsafe { EqualSid(security.owner, default_owner) } != 0;
    Ok(user.is(security.owner) || by_default_owner)
}

/// `true` if the open `file` (or folder) is owned by the current user and has a protected list
/// that allows no one but the current user and `SYSTEM`. Entries that deny access are fine;
/// any kind of allowing entry other than the plain one is refused, as is a missing list (which
/// would allow everyone).
pub(super) fn is_owner_only(file: &File) -> io::Result<bool> {
    let user = CurrentUser::get()?;
    let security = security_of(file)?;
    if !user.is(security.owner)
        || security.control & SE_DACL_PROTECTED == 0
        || security.dacl.is_null()
    {
        return Ok(false);
    }
    // SAFETY: `dacl` is non-null and points at the list inside the descriptor `security` holds.
    let count = unsafe { (*security.dacl).ace_count };
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = null_mut();
        // SAFETY: `index` is below the list's entry count; `ace` receives a pointer into the
        // list, valid while `security` lives.
        check(unsafe { GetAce(security.dacl, index, &mut ace) })?;
        // SAFETY: every entry starts with an `ACE_HEADER`.
        let ace_type = unsafe { (*ace.cast::<AceHeader>()).ace_type };
        match ace_type {
            ACCESS_DENIED_ACE_TYPE => continue,
            ACCESS_ALLOWED_ACE_TYPE => {
                // SAFETY: an entry of this type is an `ACCESS_ALLOWED_ACE`, whose SID starts at
                // `sid_start`, inside the entry.
                let sid: Psid = unsafe { (&raw mut (*ace.cast::<AccessAce>()).sid_start).cast() };
                // SAFETY: `sid` is a valid SID inside the list.
                let system = unsafe { IsWellKnownSid(sid, WIN_LOCAL_SYSTEM_SID) } != 0;
                if !(user.is(sid) || system) {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// Makes the open folder `dir` (opened with `WRITE_DAC` and `WRITE_OWNER`) owned by the current
/// user, with the protected owner-only list.
pub(super) fn protect_dir(dir: &File) -> io::Result<()> {
    let user = CurrentUser::get()?;
    let descriptor = owner_only_descriptor(&user, true)?;
    let mut present: Bool = 0;
    let mut defaulted: Bool = 0;
    let mut dacl: *mut Acl = null_mut();
    // SAFETY: `descriptor` is a valid descriptor; `dacl` receives a pointer into it, valid
    // while `descriptor` lives.
    check(unsafe {
        GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
    })?;
    if present == 0 || dacl.is_null() {
        return Err(io::Error::other("owner-only descriptor has no list"));
    }
    // SAFETY: `dir` is an open handle with `WRITE_DAC` and `WRITE_OWNER`; the owner is this
    // process's own user SID, which a process may always assign; `dacl` is a valid list; the
    // group and the system list are not changed (null).
    let status = unsafe {
        SetSecurityInfo(
            dir.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            user.sid(),
            null_mut(),
            dacl,
            null(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}
