pub const TOR_PORTS: [u16; 4] = [9050, 9051, 9150, 9151];

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Listener {
    pub port: u16,
    pub pid: u32,
}

pub trait ListenerSource {
    fn listeners(&self) -> Vec<Listener>;
    fn program_name(&self, pid: u32) -> Option<String>;
}

pub struct RealListenerSource;

impl ListenerSource for RealListenerSource {
    fn listeners(&self) -> Vec<Listener> {
        list_listeners()
    }

    fn program_name(&self, pid: u32) -> Option<String> {
        image_name(pid)
    }
}

pub fn find_tor_listener(source: &dyn ListenerSource, own_exe: &str) -> Option<(String, u16)> {
    let own = own_exe.to_lowercase();
    let mut candidates: Vec<Listener> = source
        .listeners()
        .into_iter()
        .filter(|listener| listener.pid > 4 && TOR_PORTS.contains(&listener.port))
        .collect();
    candidates.sort_by_key(|listener| (listener.port, listener.pid));
    candidates.into_iter().find_map(|listener| {
        let name = source.program_name(listener.pid)?.to_lowercase();
        (!name.is_empty() && name != own).then_some((name, listener.port))
    })
}

fn list_listeners() -> Vec<Listener> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut found = Vec::new();
    for family in [AF_INET.0 as u32, AF_INET6.0 as u32] {
        let mut size = 0u32;
        unsafe { GetExtendedTcpTable(None, &mut size, false, family, TCP_TABLE_OWNER_PID_LISTENER, 0) };
        for _ in 0..4 {
            let mut buffer = vec![0u64; (size as usize).div_ceil(8) + 1];
            let result = unsafe {
                GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut c_void),
                    &mut size,
                    false,
                    family,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if result == ERROR_INSUFFICIENT_BUFFER.0 {
                continue;
            }
            if result != 0 {
                break;
            }
            if family == AF_INET.0 as u32 {
                let table = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                let count = unsafe { (*table).dwNumEntries } as usize;
                let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
                found.extend(rows.iter().map(|row| Listener {
                    port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
                    pid: row.dwOwningPid,
                }));
            } else {
                let table = buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                let count = unsafe { (*table).dwNumEntries } as usize;
                let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
                found.extend(rows.iter().map(|row| Listener {
                    port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
                    pid: row.dwOwningPid,
                }));
            }
            break;
        }
    }
    found
}

fn image_name(pid: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buffer = [0u16; 520];
        let mut length = buffer.len() as u32;
        let queried = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut length);
        let _ = CloseHandle(process);
        queried.ok()?;
        let path = String::from_utf16_lossy(&buffer[..length as usize]);
        path.rsplit('\\').next().map(str::to_string)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct FakeSource {
        listeners: Vec<Listener>,
        names: HashMap<u32, String>,
    }

    impl FakeSource {
        fn new(listeners: &[(u16, u32)], names: &[(u32, &str)]) -> Self {
            FakeSource {
                listeners: listeners.iter().map(|(port, pid)| Listener { port: *port, pid: *pid }).collect(),
                names: names.iter().map(|(pid, name)| (*pid, name.to_string())).collect(),
            }
        }
    }

    impl ListenerSource for FakeSource {
        fn listeners(&self) -> Vec<Listener> {
            self.listeners.clone()
        }

        fn program_name(&self, pid: u32) -> Option<String> {
            self.names.get(&pid).cloned()
        }
    }

    #[test]
    fn a_program_listening_on_a_tor_port_is_found_under_its_own_name() {
        let source = FakeSource::new(&[(9150, 400)], &[(400, "Notepad2.exe")]);
        assert_eq!(find_tor_listener(&source, "eagleblocker.exe"), Some(("notepad2.exe".to_string(), 9150)));
    }

    #[test]
    fn every_tor_port_counts() {
        for port in TOR_PORTS {
            let source = FakeSource::new(&[(port, 400)], &[(400, "x.exe")]);
            assert!(find_tor_listener(&source, "eagleblocker.exe").is_some(), "{port}");
        }
    }

    #[test]
    fn other_ports_are_ignored() {
        let source = FakeSource::new(&[(80, 400), (8080, 401), (9000, 402), (9149, 403)], &[(400, "a.exe"), (401, "b.exe"), (402, "c.exe"), (403, "d.exe")]);
        assert_eq!(find_tor_listener(&source, "eagleblocker.exe"), None);
    }

    #[test]
    fn the_app_itself_is_never_reported() {
        let source = FakeSource::new(&[(9150, 400)], &[(400, "EagleBlocker.exe")]);
        assert_eq!(find_tor_listener(&source, "eagleblocker.exe"), None);
    }

    #[test]
    fn a_program_whose_name_cannot_be_read_is_skipped() {
        let source = FakeSource::new(&[(9150, 400)], &[]);
        assert_eq!(find_tor_listener(&source, "eagleblocker.exe"), None);
    }

    #[test]
    fn system_process_ids_are_skipped() {
        let source = FakeSource::new(&[(9150, 0), (9050, 4)], &[(0, "idle"), (4, "system")]);
        assert_eq!(find_tor_listener(&source, "eagleblocker.exe"), None);
    }

    #[test]
    fn the_lowest_port_wins_so_the_answer_is_steady() {
        let source = FakeSource::new(&[(9151, 401), (9050, 400)], &[(400, "a.exe"), (401, "b.exe")]);
        assert_eq!(find_tor_listener(&source, "eagleblocker.exe"), Some(("a.exe".to_string(), 9050)));
    }

    #[test]
    fn a_skipped_program_does_not_hide_the_next_one() {
        let source = FakeSource::new(&[(9050, 400), (9150, 401)], &[(401, "tor2.exe")]);
        assert_eq!(find_tor_listener(&source, "eagleblocker.exe"), Some(("tor2.exe".to_string(), 9150)));
    }

    #[test]
    fn no_listeners_finds_nothing() {
        assert_eq!(find_tor_listener(&FakeSource::new(&[], &[]), "eagleblocker.exe"), None);
    }
}
