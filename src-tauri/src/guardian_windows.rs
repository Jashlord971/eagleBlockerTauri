use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetLocalGroupAddMembers, NetLocalGroupDelMembers, NetLocalGroupGetMembers, NetUserAdd, NetUserDel,
    NetUserGetInfo, NetUserSetInfo, LOCALGROUP_MEMBERS_INFO_0, LOCALGROUP_MEMBERS_INFO_2, UF_ACCOUNTDISABLE, UF_DONT_EXPIRE_PASSWD,
    UF_NORMAL_ACCOUNT, UF_SCRIPT, USER_ACCOUNT_FLAGS, USER_INFO_1, USER_INFO_1003, USER_PRIV_USER,
};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows::Win32::Security::{
    GetTokenInformation, LogonUserW, LookupAccountNameW, LookupAccountSidW, TokenUser, LOGON32_LOGON_NETWORK,
    LOGON32_PROVIDER_DEFAULT, PSID, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::guardian::{Accounts, ACCOUNT};

const ADMINISTRATORS: &str = "S-1-5-32-544";
const USERS: &str = "S-1-5-32-545";
const ALREADY_MEMBER: u32 = 1378;
const NOT_A_MEMBER: u32 = 1377;
const USER_NOT_FOUND: u32 = 2221;

struct Sid(PSID);

impl Sid {
    fn parse(text: &str) -> Result<Sid, String> {
        let mut sid = PSID::default();
        unsafe { ConvertStringSidToSidW(&HSTRING::from(text), &mut sid) }.map_err(|e| format!("unreadable account id: {e}"))?;
        Ok(Sid(sid))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(HLOCAL(self.0 .0));
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn done(code: u32, what: &str) -> Result<(), String> {
    match code {
        0 => Ok(()),
        _ => Err(format!("{what} (Windows error {code})")),
    }
}

fn text_of(sid: PSID) -> Result<String, String> {
    let mut text = PWSTR::null();
    unsafe {
        ConvertSidToStringSidW(sid, &mut text).map_err(|e| e.to_string())?;
        let result = text.to_string().map_err(|e| e.to_string());
        let _ = LocalFree(HLOCAL(text.0.cast()));
        result
    }
}

fn group_name(group: &str) -> Result<String, String> {
    let sid = Sid::parse(group)?;
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut name_length, mut domain_length) = (256u32, 256u32);
    let mut kind = SID_NAME_USE::default();
    unsafe {
        LookupAccountSidW(
            None,
            sid.0,
            PWSTR(name.as_mut_ptr()),
            &mut name_length,
            PWSTR(domain.as_mut_ptr()),
            &mut domain_length,
            &mut kind,
        )
    }
    .map_err(|e| format!("the Windows group could not be found: {e}"))?;
    Ok(String::from_utf16_lossy(&name[..name_length as usize]))
}

struct Member {
    sid: String,
    name: String,
}

fn members(group: &str) -> Result<Vec<Member>, String> {
    let group = HSTRING::from(group_name(group)?);
    let mut buffer: *mut u8 = std::ptr::null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    let code = unsafe { NetLocalGroupGetMembers(None, &group, 2, &mut buffer, u32::MAX, &mut read, &mut total, None) };
    done(code, "the administrators could not be listed")?;
    let entries = unsafe { std::slice::from_raw_parts(buffer.cast::<LOCALGROUP_MEMBERS_INFO_2>(), read as usize) };
    let found = entries
        .iter()
        .map(|entry| {
            Ok(Member {
                sid: text_of(entry.lgrmi2_sid)?,
                name: unsafe { entry.lgrmi2_domainandname.to_string() }.map_err(|e| e.to_string())?,
            })
        })
        .collect();
    unsafe {
        NetApiBufferFree(Some(buffer.cast()));
    }
    found
}

fn change_membership(group: &str, user_sid: &str, add: bool) -> Result<(), String> {
    let group = HSTRING::from(group_name(group)?);
    let sid = Sid::parse(user_sid)?;
    let member = LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid: sid.0 };
    let data = std::ptr::addr_of!(member).cast::<u8>();
    let code = unsafe {
        if add {
            NetLocalGroupAddMembers(None, &group, 0, data, 1)
        } else {
            NetLocalGroupDelMembers(None, &group, 0, data, 1)
        }
    };
    match code {
        ALREADY_MEMBER if add => Ok(()),
        NOT_A_MEMBER if !add => Ok(()),
        other => done(other, "the account type could not be changed"),
    }
}

fn flags_of(name: &str) -> Result<Option<u32>, String> {
    let mut buffer: *mut u8 = std::ptr::null_mut();
    let code = unsafe { NetUserGetInfo(None, &HSTRING::from(name), 1, &mut buffer) };
    if code == USER_NOT_FOUND {
        return Ok(None);
    }
    done(code, "the Windows account could not be read")?;
    let flags = unsafe { (*buffer.cast::<USER_INFO_1>()).usri1_flags.0 };
    unsafe {
        NetApiBufferFree(Some(buffer.cast()));
    }
    Ok(Some(flags))
}

fn account_sid(name: &str) -> Result<String, String> {
    let name = HSTRING::from(name);
    let mut sid = [0u8; 128];
    let mut domain = [0u16; 256];
    let (mut sid_length, mut domain_length) = (128u32, 256u32);
    let mut kind = SID_NAME_USE::default();
    let sid_pointer = PSID(sid.as_mut_ptr().cast());
    unsafe {
        LookupAccountNameW(
            None,
            &name,
            sid_pointer,
            &mut sid_length,
            PWSTR(domain.as_mut_ptr()),
            &mut domain_length,
            &mut kind,
        )
    }
    .map_err(|e| format!("the Windows account could not be found: {e}"))?;
    text_of(sid_pointer)
}

pub struct WindowsAccounts;

impl Accounts for WindowsAccounts {
    fn is_admin(&self, user_sid: &str) -> Result<bool, String> {
        Ok(members(ADMINISTRATORS)?.iter().any(|member| member.sid == user_sid))
    }

    fn other_admins(&self, user_sid: &str) -> Result<Vec<String>, String> {
        Ok(members(ADMINISTRATORS)?
            .into_iter()
            .filter(|member| member.sid != user_sid)
            .filter(|member| {
                let short = member.name.rsplit('\\').next().unwrap_or(&member.name);
                short != ACCOUNT && !matches!(flags_of(short), Ok(Some(flags)) if flags & UF_ACCOUNTDISABLE.0 != 0)
            })
            .map(|member| member.name)
            .collect())
    }

    fn exists(&self) -> Result<bool, String> {
        Ok(flags_of(ACCOUNT)?.is_some())
    }

    fn create(&self, password: &str) -> Result<(), String> {
        let (mut name, mut secret) = (wide(ACCOUNT), wide(password));
        let mut comment = wide("Eagle Blocker uninstall protection");
        let info = USER_INFO_1 {
            usri1_name: PWSTR(name.as_mut_ptr()),
            usri1_password: PWSTR(secret.as_mut_ptr()),
            usri1_priv: USER_PRIV_USER,
            usri1_comment: PWSTR(comment.as_mut_ptr()),
            usri1_flags: USER_ACCOUNT_FLAGS(UF_SCRIPT.0 | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD.0),
            ..Default::default()
        };
        let code = unsafe { NetUserAdd(None, 1, std::ptr::addr_of!(info).cast(), None) };
        secret.fill(0);
        done(code, "the administrator account could not be created")?;
        change_membership(USERS, &account_sid(ACCOUNT)?, true)
    }

    fn set_password(&self, password: &str) -> Result<(), String> {
        let mut secret = wide(password);
        let info = USER_INFO_1003 { usri1003_password: PWSTR(secret.as_mut_ptr()) };
        let code = unsafe { NetUserSetInfo(None, &HSTRING::from(ACCOUNT), 1003, std::ptr::addr_of!(info).cast(), None) };
        secret.fill(0);
        done(code, "the password could not be set")
    }

    fn works_as_admin(&self, password: &str) -> bool {
        let Ok(sid) = account_sid(ACCOUNT) else { return false };
        if change_membership(ADMINISTRATORS, &sid, true).is_err() || !self.is_admin(&sid).unwrap_or(false) {
            return false;
        }
        let mut secret = wide(password);
        let mut token = HANDLE::default();
        let signed_in = unsafe {
            LogonUserW(
                &HSTRING::from(ACCOUNT),
                &HSTRING::from("."),
                PCWSTR(secret.as_ptr()),
                LOGON32_LOGON_NETWORK,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        };
        secret.fill(0);
        if signed_in.is_ok() {
            unsafe {
                let _ = CloseHandle(token);
            }
        }
        signed_in.is_ok()
    }

    fn delete(&self) -> Result<(), String> {
        let code = unsafe { NetUserDel(None, &HSTRING::from(ACCOUNT)) };
        match code {
            USER_NOT_FOUND => Ok(()),
            other => done(other, "the administrator account could not be removed"),
        }
    }

    fn add_admin(&self, user_sid: &str) -> Result<(), String> {
        change_membership(ADMINISTRATORS, user_sid, true)
    }

    fn remove_admin(&self, user_sid: &str) -> Result<(), String> {
        change_membership(USERS, user_sid, true)?;
        change_membership(ADMINISTRATORS, user_sid, false)
    }
}

pub fn client_user_sid(pipe: HANDLE) -> Option<String> {
    unsafe {
        let mut pid = 0u32;
        GetNamedPipeClientProcessId(pipe, &mut pid).ok()?;
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut token = HANDLE::default();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        let _ = CloseHandle(process);
        opened.ok()?;
        let mut buffer = [0u64; 64];
        let mut length = 0u32;
        let read = GetTokenInformation(token, TokenUser, Some(buffer.as_mut_ptr().cast()), 512, &mut length);
        let _ = CloseHandle(token);
        read.ok()?;
        text_of((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid).ok()
    }
}
