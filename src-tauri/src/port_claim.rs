use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::windows::io::{FromRawSocket, RawSocket};

use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{
    bind, closesocket, listen, setsockopt, socket, WSAStartup, AF_INET, AF_INET6, IPPROTO_TCP, IPPROTO_UDP, SOCKADDR, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKET, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, WSADATA,
};
use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

const LISTEN_BACKLOG: i32 = 128;

#[derive(Debug, Clone, PartialEq)]
pub struct Holder {
    pub pid: u32,
    pub program: Option<String>,
}

pub fn explain(port: u16, holders: &[Holder], own_pid: u32) -> String {
    let others: Vec<&Holder> = holders.iter().filter(|holder| holder.pid != own_pid).collect();
    if others.is_empty() {
        return format!("port {port} is already in use");
    }
    let names: Vec<String> = others
        .iter()
        .map(|holder| match &holder.program {
            Some(program) => format!("{program} (process {})", holder.pid),
            None => format!("process {}", holder.pid),
        })
        .collect();
    format!("port {port} is held by {}", names.join(", "))
}

fn start_winsock() {
    let mut data = WSADATA::default();
    unsafe {
        WSAStartup(0x0202, &mut data);
    }
}

fn claim(address: SocketAddr, kind: windows::Win32::Networking::WinSock::WINSOCK_SOCKET_TYPE, protocol: windows::Win32::Networking::WinSock::IPPROTO) -> Result<SOCKET, String> {
    start_winsock();
    let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
    unsafe {
        let handle = socket(family.0 as i32, kind, protocol.0).map_err(|e| e.to_string())?;
        let on = 1u32.to_ne_bytes();
        if setsockopt(handle, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, Some(&on)) != 0 {
            closesocket(handle);
            return Err("could not claim the port exclusively".to_string());
        }
        let outcome = match address {
            SocketAddr::V4(v4) => {
                let mut name = SOCKADDR_IN::default();
                name.sin_family = AF_INET;
                name.sin_port = v4.port().to_be();
                name.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
                bind(handle, &name as *const SOCKADDR_IN as *const SOCKADDR, std::mem::size_of::<SOCKADDR_IN>() as i32)
            }
            SocketAddr::V6(v6) => {
                let mut name = SOCKADDR_IN6::default();
                name.sin6_family = AF_INET6;
                name.sin6_port = v6.port().to_be();
                name.sin6_addr.u.Byte = v6.ip().octets();
                bind(handle, &name as *const SOCKADDR_IN6 as *const SOCKADDR, std::mem::size_of::<SOCKADDR_IN6>() as i32)
            }
        };
        if outcome != 0 {
            let reason = std::io::Error::last_os_error().to_string();
            closesocket(handle);
            return Err(reason);
        }
        if kind == SOCK_STREAM && listen(handle, LISTEN_BACKLOG) != 0 {
            let reason = std::io::Error::last_os_error().to_string();
            closesocket(handle);
            return Err(reason);
        }
        Ok(handle)
    }
}

pub fn udp(address: SocketAddr) -> Result<UdpSocket, String> {
    match claim(address, SOCK_DGRAM, IPPROTO_UDP) {
        Ok(handle) => Ok(unsafe { UdpSocket::from_raw_socket(handle.0 as RawSocket) }),
        Err(error) => Err(with_holders(address.port(), error, true)),
    }
}

pub fn tcp(address: SocketAddr) -> Result<TcpListener, String> {
    match claim(address, SOCK_STREAM, IPPROTO_TCP) {
        Ok(handle) => {
            let listener = unsafe { TcpListener::from_raw_socket(handle.0 as RawSocket) };
            Ok(listener)
        }
        Err(error) => Err(with_holders(address.port(), error, false)),
    }
}

fn with_holders(port: u16, error: String, is_udp: bool) -> String {
    let holders = if is_udp { udp_holders(port) } else { tcp_holders(port) };
    format!("{} ({error})", explain(port, &holders, std::process::id()))
}

fn program_of(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buffer = [0u16; 520];
        let mut length = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, windows::core::PWSTR(buffer.as_mut_ptr()), &mut length);
        let _ = CloseHandle(handle);
        result.ok()?;
        Some(String::from_utf16_lossy(&buffer[..length as usize]))
    }
}

fn holder(pid: u32) -> Holder {
    Holder { pid, program: program_of(pid) }
}

fn network_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn udp_holders(port: u16) -> Vec<Holder> {
    let mut size = 0u32;
    let mut buffer: Vec<u8> = Vec::new();
    unsafe {
        for _ in 0..4 {
            let status = GetExtendedUdpTable(
                if buffer.is_empty() { None } else { Some(buffer.as_mut_ptr() as *mut _) },
                &mut size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if status == NO_ERROR.0 {
                let table = &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                return rows.iter().filter(|row| network_port(row.dwLocalPort) == port).map(|row| holder(row.dwOwningPid)).collect();
            }
            if status != ERROR_INSUFFICIENT_BUFFER.0 {
                return Vec::new();
            }
            buffer = vec![0u8; size as usize];
        }
    }
    Vec::new()
}

fn tcp_holders(port: u16) -> Vec<Holder> {
    let mut size = 0u32;
    let mut buffer: Vec<u8> = Vec::new();
    unsafe {
        for _ in 0..4 {
            let status = GetExtendedTcpTable(
                if buffer.is_empty() { None } else { Some(buffer.as_mut_ptr() as *mut _) },
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if status == NO_ERROR.0 {
                let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                return rows.iter().filter(|row| network_port(row.dwLocalPort) == port).map(|row| holder(row.dwOwningPid)).collect();
            }
            if status != ERROR_INSUFFICIENT_BUFFER.0 {
                return Vec::new();
            }
            buffer = vec![0u8; size as usize];
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_held_by_another_program_names_it() {
        let holders = [Holder { pid: 4321, program: Some(r"C:\Windows\System32\svchost.exe".to_string()) }];
        assert_eq!(explain(53, &holders, 100), r"port 53 is held by C:\Windows\System32\svchost.exe (process 4321)");
    }

    #[test]
    fn a_holder_with_no_readable_name_is_shown_by_its_process_number() {
        let holders = [Holder { pid: 4, program: None }];
        assert_eq!(explain(80, &holders, 100), "port 80 is held by process 4");
    }

    #[test]
    fn our_own_process_is_not_reported_as_the_other_holder() {
        let holders = [Holder { pid: 100, program: None }, Holder { pid: 7, program: Some("a.exe".to_string()) }];
        assert_eq!(explain(53, &holders, 100), "port 53 is held by a.exe (process 7)");
        assert_eq!(explain(53, &holders[..1], 100), "port 53 is already in use");
    }

    #[test]
    fn no_known_holder_gives_the_plain_message() {
        assert_eq!(explain(53, &[], 100), "port 53 is already in use");
    }

    #[test]
    fn the_port_in_the_table_is_read_from_network_order() {
        assert_eq!(network_port(0x3500), 53);
        assert_eq!(network_port(0x5000), 80);
    }
}
