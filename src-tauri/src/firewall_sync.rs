use std::collections::BTreeSet;
use std::net::IpAddr;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::firewall_rules::{self, Feature, Settings};

const DNS_SWITCH: &str = crate::PROTECTIVE_DNS_KEY;
const PROTECTION_SWITCH: &str = crate::CONTENT_KEY;
use crate::DNS_STRICT;
const NO_WINDOW: u32 = 0x0800_0000;
const REAPPLY_EVERY: Duration = Duration::from_secs(600);

const STRICT_DNS: [&str; 4] = ["185.228.168.168", "185.228.169.168", "2a0d:2a00:1::", "2a0d:2a00:2::"];
const LENIENT_DNS: [&str; 4] = ["208.67.222.123", "208.67.220.123", "2620:119:35::123", "2620:119:53::123"];

pub trait Machine: Send + Sync {
    fn run_script(&self, script: &str) -> Result<(), String>;
    fn dns_servers(&self) -> Vec<IpAddr>;
}

fn flag(preferences: &Map<String, Value>, key: &str) -> bool {
    preferences.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub fn allowed_dns(preferences: &Map<String, Value>) -> Vec<IpAddr> {
    let strict = preferences.get(DNS_STRICT).and_then(Value::as_bool).unwrap_or(true);
    let servers = if strict { STRICT_DNS } else { LENIENT_DNS };
    servers.iter().filter_map(|server| server.parse().ok()).collect()
}

pub fn wanted_features(preferences: &Map<String, Value>) -> BTreeSet<Feature> {
    let mut features = BTreeSet::new();
    if crate::signed_out(preferences) {
        return features;
    }
    if flag(preferences, DNS_SWITCH) {
        features.insert(Feature::PlainDns);
        features.insert(Feature::EncryptedDns);
    }
    if flag(preferences, PROTECTION_SWITCH) {
        features.insert(Feature::Tor);
        features.insert(Feature::Vpn);
    }
    features
}

fn is_site_local_placeholder(address: &IpAddr) -> bool {
    matches!(address, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfec0)
}

fn is_reachable_without_the_rule(address: &IpAddr, allowed: &[IpAddr]) -> bool {
    if address.is_loopback() || is_site_local_placeholder(address) || allowed.contains(address) {
        return true;
    }
    match address {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

pub fn dns_is_ready(servers: &[IpAddr], allowed: &[IpAddr]) -> bool {
    servers.iter().all(|server| is_reachable_without_the_rule(server, allowed))
}

pub fn settings_for(preferences: &Map<String, Value>, adapter_dns: &[IpAddr]) -> Settings {
    let allowed = allowed_dns(preferences);
    let mut features = wanted_features(preferences);
    if !dns_is_ready(adapter_dns, &allowed) {
        features.remove(&Feature::PlainDns);
    }
    Settings { allowed_dns: allowed, allow_private_dns: true, features, tor_programs: Vec::new(), vpn_programs: Vec::new() }
}

pub fn script_for(preferences: &Map<String, Value>, adapter_dns: &[IpAddr]) -> Result<String, String> {
    let settings = settings_for(preferences, adapter_dns);
    if settings.features.is_empty() {
        Ok(firewall_rules::remove_script())
    } else {
        firewall_rules::apply_script(&settings)
    }
}

const BRAVE_POLICY_KEY: &str = r"HKLM:\SOFTWARE\Policies\BraveSoftware\Brave";

pub fn tor_policy_script(disabled: bool) -> String {
    if disabled {
        format!(
            "New-Item -Path '{BRAVE_POLICY_KEY}' -Force | Out-Null; New-ItemProperty -Path '{BRAVE_POLICY_KEY}' -Name TorDisabled -Value 1 -PropertyType DWord -Force | Out-Null"
        )
    } else {
        format!("Remove-ItemProperty -Path '{BRAVE_POLICY_KEY}' -Name TorDisabled -ErrorAction SilentlyContinue")
    }
}

struct Applied {
    script: String,
    at: Instant,
}

pub struct Syncer {
    machine: Box<dyn Machine>,
    applied: Mutex<Option<Applied>>,
    tor_policy: Mutex<bool>,
}

impl Syncer {
    pub fn new(machine: Box<dyn Machine>) -> Syncer {
        Syncer { machine, applied: Mutex::new(None), tor_policy: Mutex::new(false) }
    }

    pub fn real() -> Syncer {
        Syncer::new(Box::new(RealMachine))
    }

    pub fn sync(&self, preferences: &Map<String, Value>) -> Result<bool, String> {
        self.sync_at(preferences, Instant::now())
    }

    pub fn sync_at(&self, preferences: &Map<String, Value>, now: Instant) -> Result<bool, String> {
        let adapter_dns = if wanted_features(preferences).contains(&Feature::PlainDns) { self.machine.dns_servers() } else { Vec::new() };
        let mut script = script_for(preferences, &adapter_dns)?;
        let tor_wanted = wanted_features(preferences).contains(&Feature::Tor);
        let mut tor_policy = self.tor_policy.lock().map_err(|_| "firewall state is busy".to_string())?;
        if tor_wanted {
            script.push('\n');
            script.push_str(&tor_policy_script(true));
        } else if *tor_policy {
            script.push('\n');
            script.push_str(&tor_policy_script(false));
        }
        let mut applied = self.applied.lock().map_err(|_| "firewall state is busy".to_string())?;
        if let Some(last) = applied.as_ref() {
            if last.script == script && now.duration_since(last.at) < REAPPLY_EVERY {
                return Ok(false);
            }
        }
        self.machine.run_script(&script)?;
        *tor_policy = tor_wanted;
        *applied = Some(Applied { script, at: now });
        Ok(true)
    }

    pub fn remove(&self) -> Result<(), String> {
        let mut script = firewall_rules::remove_script();
        let had_tor_policy = self.tor_policy.lock().map(|applied| *applied).unwrap_or(false);
        if had_tor_policy {
            script.push('\n');
            script.push_str(&tor_policy_script(false));
        }
        self.machine.run_script(&script)?;
        if let Ok(mut applied) = self.applied.lock() {
            *applied = None;
        }
        if let Ok(mut tor_policy) = self.tor_policy.lock() {
            *tor_policy = false;
        }
        Ok(())
    }
}

pub struct RealMachine;

fn powershell(script: &str) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    let encoded: Vec<u8> = script.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
    let encoded = base64_encode(&encoded);
    Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded])
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|e| format!("could not run PowerShell: {e}"))
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(b[2] & 63) as usize] as char } else { '=' });
    }
    out
}

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

fn ip_from_socket_address(address: *const windows::Win32::Networking::WinSock::SOCKADDR) -> Option<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};

    if address.is_null() {
        return None;
    }
    let family = unsafe { (*address).sa_family };
    if family == AF_INET {
        let entry = unsafe { &*(address as *const SOCKADDR_IN) };
        let raw = unsafe { entry.sin_addr.S_un.S_addr };
        Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
    } else if family == AF_INET6 {
        let entry = unsafe { &*(address as *const SOCKADDR_IN6) };
        let bytes = unsafe { entry.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

fn adapter_dns_servers() -> Option<Vec<IpAddr>> {
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        let result = unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(first), &mut size) };
        if result == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if result != 0 {
            return None;
        }
        let mut servers = BTreeSet::new();
        let mut adapter = first as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            let entry = unsafe { &*adapter };
            if entry.OperStatus == IfOperStatusUp && entry.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                let mut dns = entry.FirstDnsServerAddress;
                while !dns.is_null() {
                    let server = unsafe { &*dns };
                    if let Some(address) = ip_from_socket_address(server.Address.lpSockaddr) {
                        servers.insert(address);
                    }
                    dns = server.Next;
                }
            }
            adapter = entry.Next;
        }
        return Some(servers.into_iter().collect());
    }
    None
}

impl Machine for RealMachine {
    fn run_script(&self, script: &str) -> Result<(), String> {
        let output = powershell(script)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("the firewall script failed: {}", String::from_utf8_lossy(&output.stderr).trim()))
        }
    }

    fn dns_servers(&self) -> Vec<IpAddr> {
        if let Some(servers) = adapter_dns_servers() {
            return servers;
        }
        let script = "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses } | Sort-Object -Unique";
        match powershell(script) {
            Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter_map(|line| line.trim().parse::<IpAddr>().ok())
                .collect(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[derive(Default)]
    struct State {
        scripts: Vec<String>,
        dns: Vec<IpAddr>,
        fail: bool,
    }

    struct FakeMachine(Arc<Mutex<State>>);

    impl Machine for FakeMachine {
        fn run_script(&self, script: &str) -> Result<(), String> {
            let mut state = self.0.lock().unwrap();
            if state.fail {
                return Err("denied".to_string());
            }
            state.scripts.push(script.to_string());
            Ok(())
        }

        fn dns_servers(&self) -> Vec<IpAddr> {
            self.0.lock().unwrap().dns.clone()
        }
    }

    fn fake(dns: &[&str]) -> (Syncer, Arc<Mutex<State>>) {
        let state = Arc::new(Mutex::new(State { dns: dns.iter().map(|text| text.parse().unwrap()).collect(), ..State::default() }));
        (Syncer::new(Box::new(FakeMachine(Arc::clone(&state)))), state)
    }

    #[test]
    fn the_brave_tor_policy_is_written_with_the_rules_and_removed_when_protection_goes_off() {
        let (syncer, state) = fake(&[]);
        let now = Instant::now();
        assert_eq!(syncer.sync_at(&on(false, true), now), Ok(true));
        let first = state.lock().unwrap().scripts.last().cloned().unwrap();
        assert!(first.contains("TorDisabled -Value 1 -PropertyType DWord"));
        assert!(first.contains("HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave"));
        assert_eq!(syncer.sync_at(&on(false, true), now), Ok(false));

        assert_eq!(syncer.sync_at(&on(false, false), now), Ok(true));
        let off = state.lock().unwrap().scripts.last().cloned().unwrap();
        assert!(off.contains("Remove-ItemProperty") && off.contains("TorDisabled"));
        assert!(!off.contains("-Value 1"));
    }

    #[test]
    fn a_policy_set_by_someone_else_is_left_alone_when_protection_was_never_on() {
        let (syncer, state) = fake(&[]);
        let now = Instant::now();
        assert_eq!(syncer.sync_at(&on(true, false), now), Ok(true));
        assert_eq!(syncer.sync_at(&on(false, false), now), Ok(true));
        for script in state.lock().unwrap().scripts.iter() {
            assert!(!script.contains("TorDisabled"), "{script}");
        }
    }

    #[test]
    fn removing_the_rules_also_removes_a_tor_policy_this_syncer_wrote() {
        let (syncer, state) = fake(&[]);
        syncer.sync_at(&on(false, true), Instant::now()).unwrap();
        syncer.remove().unwrap();
        assert!(state.lock().unwrap().scripts.last().unwrap().contains("Remove-ItemProperty"));
        syncer.remove().unwrap();
        assert!(!state.lock().unwrap().scripts.last().unwrap().contains("TorDisabled"));
    }

    #[test]
    fn a_failed_script_does_not_count_as_a_written_tor_policy() {
        let (syncer, state) = fake(&[]);
        state.lock().unwrap().fail = true;
        assert!(syncer.sync_at(&on(false, true), Instant::now()).is_err());
        state.lock().unwrap().fail = false;
        assert_eq!(syncer.sync_at(&on(false, false), Instant::now()), Ok(true));
        assert!(!state.lock().unwrap().scripts.last().unwrap().contains("TorDisabled"));
    }

    fn on(dns: bool, protection: bool) -> Map<String, Value> {
        map(json!({ crate::PROTECTIVE_DNS_KEY: dns, crate::CONTENT_KEY: protection, crate::DNS_STRICT: true }))
    }

    const READY: [&str; 3] = ["127.0.0.1", "185.228.168.168", "185.228.169.168"];

    #[test]
    fn the_dns_switch_wants_the_dns_rules_and_the_protection_switch_wants_tor_and_vpn() {
        assert_eq!(wanted_features(&on(true, false)), [Feature::PlainDns, Feature::EncryptedDns].into_iter().collect());
        assert_eq!(wanted_features(&on(false, true)), [Feature::Tor, Feature::Vpn].into_iter().collect());
        assert_eq!(wanted_features(&on(true, true)).len(), 4);
        assert!(wanted_features(&on(false, false)).is_empty());
        assert!(wanted_features(&Map::new()).is_empty());
    }

    #[test]
    fn the_allowed_servers_follow_the_chosen_level() {
        let strict: Vec<String> = allowed_dns(&map(json!({ crate::DNS_STRICT: true }))).iter().map(IpAddr::to_string).collect();
        assert!(strict.contains(&"185.228.168.168".to_string()));
        assert!(!strict.contains(&"208.67.222.123".to_string()));
        let lenient: Vec<String> = allowed_dns(&map(json!({ crate::DNS_STRICT: false }))).iter().map(IpAddr::to_string).collect();
        assert!(lenient.contains(&"208.67.222.123".to_string()));
        assert_eq!(allowed_dns(&Map::new()), allowed_dns(&map(json!({ crate::DNS_STRICT: true }))));
    }

    #[test]
    fn first_sync_applies_and_an_unchanged_second_sync_does_nothing() {
        let (syncer, state) = fake(&READY);
        assert_eq!(syncer.sync(&on(true, true)), Ok(true));
        assert_eq!(syncer.sync(&on(true, true)), Ok(false));
        let scripts = state.lock().unwrap().scripts.clone();
        assert_eq!(scripts.len(), 1);
        assert!(scripts[0].contains("New-NetFirewallRule"));
    }

    #[test]
    fn a_changed_setting_applies_again_and_turning_everything_off_removes_the_rules() {
        let (syncer, state) = fake(&READY);
        syncer.sync(&on(true, true)).unwrap();
        assert_eq!(syncer.sync(&on(false, true)), Ok(true));
        assert_eq!(syncer.sync(&on(false, false)), Ok(true));
        let scripts = state.lock().unwrap().scripts.clone();
        assert_eq!(scripts.len(), 3);
        assert!(!scripts[2].contains("New-NetFirewallRule"));
        assert!(scripts[2].contains("Remove-NetFirewallRule"));
    }

    #[test]
    fn the_plain_dns_block_waits_while_an_active_adapter_uses_a_server_that_would_be_blocked() {
        let (syncer, state) = fake(&["8.8.8.8"]);
        syncer.sync(&on(true, false)).unwrap();
        let script = state.lock().unwrap().scripts[0].clone();
        assert!(!script.contains("dns udp 53"));
        assert!(!script.contains("dns tcp 53"));
        assert!(script.contains("encrypted-dns"));
    }

    #[test]
    fn the_plain_dns_block_is_applied_once_the_adapter_points_at_allowed_servers() {
        let (syncer, state) = fake(&["8.8.8.8"]);
        syncer.sync(&on(true, false)).unwrap();
        state.lock().unwrap().dns = READY.iter().map(|text| text.parse().unwrap()).collect();
        assert_eq!(syncer.sync(&on(true, false)), Ok(true));
        let script = state.lock().unwrap().scripts[1].clone();
        assert!(script.contains("dns udp 53"));
        assert!(script.contains("dns tcp 53"));
    }

    #[test]
    fn private_loopback_and_placeholder_servers_do_not_hold_the_dns_block_back() {
        let servers: Vec<IpAddr> =
            ["127.0.0.1", "10.130.121.44", "192.168.1.1", "::1", "fe80::1", "fec0:0:0:ffff::1"].iter().map(|text| text.parse().unwrap()).collect();
        assert!(dns_is_ready(&servers, &allowed_dns(&Map::new())));
        let public: Vec<IpAddr> = vec!["1.1.1.1".parse().unwrap()];
        assert!(!dns_is_ready(&public, &allowed_dns(&Map::new())));
    }

    #[test]
    fn a_failed_run_is_retried_on_the_next_sync() {
        let (syncer, state) = fake(&READY);
        state.lock().unwrap().fail = true;
        assert!(syncer.sync(&on(true, true)).is_err());
        state.lock().unwrap().fail = false;
        assert_eq!(syncer.sync(&on(true, true)), Ok(true));
        assert_eq!(state.lock().unwrap().scripts.len(), 1);
    }

    #[test]
    fn the_rules_are_put_back_after_ten_minutes_even_if_nothing_changed() {
        let (syncer, state) = fake(&READY);
        let start = Instant::now();
        syncer.sync_at(&on(true, true), start).unwrap();
        assert_eq!(syncer.sync_at(&on(true, true), start + Duration::from_secs(300)), Ok(false));
        assert_eq!(syncer.sync_at(&on(true, true), start + Duration::from_secs(601)), Ok(true));
        assert_eq!(state.lock().unwrap().scripts.len(), 2);
    }

    #[test]
    fn removing_runs_the_removal_script_and_forgets_what_was_applied() {
        let (syncer, state) = fake(&READY);
        syncer.sync(&on(true, true)).unwrap();
        syncer.remove().unwrap();
        assert!(state.lock().unwrap().scripts[1].contains("Remove-NetFirewallRule"));
        assert_eq!(syncer.sync(&on(true, true)), Ok(true));
    }

    #[test]
    fn a_program_path_that_is_not_usable_is_never_placed_in_a_script() {
        let settings = Settings {
            allowed_dns: Vec::new(),
            allow_private_dns: true,
            features: [Feature::Tor].into_iter().collect(),
            tor_programs: vec!["C:\\x'; Remove-Item C:\\ -Recurse #.exe".to_string()],
            vpn_programs: Vec::new(),
        };
        assert!(firewall_rules::apply_script(&settings).is_err());
    }

    #[test]
    fn the_encoding_of_a_script_for_powershell_is_standard_base64_of_utf16() {
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert_eq!(base64_encode(b"Ma"), "TWE=");
        assert_eq!(base64_encode(b"M"), "TQ==");
        let utf16: Vec<u8> = "a".encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
        assert_eq!(base64_encode(&utf16), "YQA=");
    }

    #[test]
    fn an_ipv4_socket_address_is_read_in_the_right_byte_order() {
        use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR, SOCKADDR_IN};
        let mut entry = SOCKADDR_IN::default();
        entry.sin_family = AF_INET;
        entry.sin_addr.S_un.S_addr = u32::from_ne_bytes([185, 228, 168, 168]);
        let address = ip_from_socket_address(&entry as *const SOCKADDR_IN as *const SOCKADDR);
        assert_eq!(address, Some("185.228.168.168".parse().unwrap()));
    }

    #[test]
    fn an_ipv6_socket_address_is_read_in_the_right_byte_order() {
        use windows::Win32::Networking::WinSock::{AF_INET6, SOCKADDR, SOCKADDR_IN6};
        let expected: IpAddr = "2a0d:2a00:1::".parse().unwrap();
        let IpAddr::V6(v6) = expected else { unreachable!() };
        let mut entry = SOCKADDR_IN6::default();
        entry.sin6_family = AF_INET6;
        entry.sin6_addr.u.Byte = v6.octets();
        let address = ip_from_socket_address(&entry as *const SOCKADDR_IN6 as *const SOCKADDR);
        assert_eq!(address, Some(expected));
    }

    #[test]
    fn a_missing_or_unknown_socket_address_is_ignored() {
        use windows::Win32::Networking::WinSock::{SOCKADDR, SOCKADDR_IN};
        assert_eq!(ip_from_socket_address(std::ptr::null()), None);
        let entry = SOCKADDR_IN::default();
        assert_eq!(ip_from_socket_address(&entry as *const SOCKADDR_IN as *const SOCKADDR), None);
    }

    #[test]
    #[ignore]
    fn live_the_adapter_dns_read_matches_powershell_and_is_fast() {
        let started = Instant::now();
        let from_api = adapter_dns_servers().expect("the adapter list could not be read");
        let api_time = started.elapsed();

        let started = Instant::now();
        let script = "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses } | Sort-Object -Unique";
        let output = powershell(script).expect("PowerShell did not run");
        let mut from_powershell: Vec<IpAddr> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| line.trim().parse::<IpAddr>().ok())
            .collect();
        from_powershell.sort();
        from_powershell.dedup();
        let powershell_time = started.elapsed();

        println!("api: {:?} in {:?}", from_api, api_time);
        println!("powershell: {:?} in {:?}", from_powershell, powershell_time);
        let real: Vec<&IpAddr> = from_api.iter().filter(|address| !is_site_local_placeholder(address)).collect();
        let reference: Vec<&IpAddr> = from_powershell.iter().filter(|address| !is_site_local_placeholder(address)).collect();
        assert_eq!(real, reference);
        assert!(api_time < powershell_time);
    }
}
