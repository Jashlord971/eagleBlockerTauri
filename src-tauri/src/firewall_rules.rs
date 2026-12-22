use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const GROUP: &str = "EagleBlocker Firewall";

const DOH_V4: [&str; 24] = [
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11", "9.9.9.12", "149.112.112.12",
    "208.67.222.222", "208.67.220.220",
    "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "94.140.14.15", "94.140.15.16",
];
const DOH_V6: [&str; 24] = [
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2606:4700:4700::1112", "2606:4700:4700::1002",
    "2606:4700:4700::1113", "2606:4700:4700::1003",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2620:fe::fe", "2620:fe::9", "2620:fe::10", "2620:fe::fe:10", "2620:fe::11", "2620:fe::fe:11", "2620:fe::12", "2620:fe::fe:12",
    "2620:119:35::35", "2620:119:53::53",
    "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff", "2a10:50c0::1:ff", "2a10:50c0::2:ff", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff",
];
const TOR_PORTS: [u16; 2] = [9001, 9030];
const VPN_UDP_PORTS: [u16; 5] = [500, 1194, 1701, 4500, 51820];
const VPN_TCP_PORTS: [u16; 2] = [1194, 1723];
const GRE: u8 = 47;
const FORBIDDEN_IN_PATHS: [char; 12] = ['\'', '"', '`', '$', ';', '&', '|', '<', '>', '^', '%', '\n'];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Feature {
    PlainDns,
    EncryptedDns,
    Tor,
    Vpn,
}

impl Feature {
    fn label(self) -> &'static str {
        match self {
            Feature::PlainDns => "dns",
            Feature::EncryptedDns => "encrypted-dns",
            Feature::Tor => "tor",
            Feature::Vpn => "vpn",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Number(u8),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub name: String,
    pub protocol: Protocol,
    pub remote_ports: Vec<u16>,
    pub remote_addresses: Vec<String>,
    pub program: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub allowed_dns: Vec<IpAddr>,
    pub allow_private_dns: bool,
    pub features: BTreeSet<Feature>,
    pub tor_programs: Vec<String>,
    pub vpn_programs: Vec<String>,
}

fn merge(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.sort();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

fn complement(allowed: Vec<(u128, u128)>, max: u128) -> Vec<(u128, u128)> {
    let mut gaps = Vec::new();
    let mut next = 0u128;
    let mut covered_to_end = false;
    for (start, end) in merge(allowed) {
        if start > next {
            gaps.push((next, start - 1));
        }
        if end >= max {
            covered_to_end = true;
            break;
        }
        next = end + 1;
    }
    if !covered_to_end {
        gaps.push((next, max));
    }
    gaps
}

fn v4_range(address: u32, prefix: u32) -> (u128, u128) {
    let size = 1u128 << (32 - prefix);
    let start = (address as u128 / size) * size;
    (start, start + size - 1)
}

fn v6_range(address: u128, prefix: u32) -> (u128, u128) {
    if prefix == 0 {
        return (0, u128::MAX);
    }
    let size = 1u128 << (128 - prefix);
    let start = (address / size) * size;
    (start, start + (size - 1))
}

fn v4_text((start, end): (u128, u128)) -> String {
    let (start, end) = (Ipv4Addr::from(start as u32), Ipv4Addr::from(end as u32));
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

fn v6_text((start, end): (u128, u128)) -> String {
    let (start, end) = (Ipv6Addr::from(start), Ipv6Addr::from(end));
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

fn dns_exclusions(settings: &Settings) -> (Vec<(u128, u128)>, Vec<(u128, u128)>) {
    let mut v4 = vec![v4_range(u32::from(Ipv4Addr::new(127, 0, 0, 0)), 8)];
    let mut v6 = vec![(1u128, 1u128)];
    if settings.allow_private_dns {
        for (octets, prefix) in [([10, 0, 0, 0], 8), ([172, 16, 0, 0], 12), ([192, 168, 0, 0], 16), ([169, 254, 0, 0], 16)] {
            v4.push(v4_range(u32::from(Ipv4Addr::from(octets)), prefix));
        }
        v6.push(v6_range(u128::from(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10));
        v6.push(v6_range(u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7));
    }
    for address in &settings.allowed_dns {
        match address {
            IpAddr::V4(a) => v4.push((u32::from(*a) as u128, u32::from(*a) as u128)),
            IpAddr::V6(a) => v6.push((u128::from(*a), u128::from(*a))),
        }
    }
    (v4, v6)
}

fn rule(feature: Feature, detail: &str, protocol: Protocol, ports: &[u16], addresses: Vec<String>) -> Rule {
    Rule {
        name: format!("{GROUP} {} {detail}", feature.label()),
        protocol,
        remote_ports: ports.to_vec(),
        remote_addresses: addresses,
        program: None,
    }
}

fn plain_dns_rules(settings: &Settings) -> Vec<Rule> {
    let (v4, v6) = dns_exclusions(settings);
    let mut addresses: Vec<String> = complement(v4, u32::MAX as u128).into_iter().map(v4_text).collect();
    addresses.extend(complement(v6, u128::MAX).into_iter().map(v6_text));
    vec![
        rule(Feature::PlainDns, "udp 53", Protocol::Udp, &[53], addresses.clone()),
        rule(Feature::PlainDns, "tcp 53", Protocol::Tcp, &[53], addresses),
    ]
}

fn provider_addresses(settings: &Settings) -> Vec<String> {
    let allowed: BTreeSet<IpAddr> = settings.allowed_dns.iter().copied().collect();
    DOH_V4
        .iter()
        .map(|text| text.parse::<IpAddr>())
        .chain(DOH_V6.iter().map(|text| text.parse::<IpAddr>()))
        .filter_map(Result::ok)
        .filter(|address| !allowed.contains(address))
        .map(|address| address.to_string())
        .collect()
}

fn encrypted_dns_rules(settings: &Settings) -> Vec<Rule> {
    let providers = provider_addresses(settings);
    vec![
        rule(Feature::EncryptedDns, "dot tcp 853", Protocol::Tcp, &[853], Vec::new()),
        rule(Feature::EncryptedDns, "doq udp 853", Protocol::Udp, &[853], Vec::new()),
        rule(Feature::EncryptedDns, "doh tcp 443", Protocol::Tcp, &[443], providers.clone()),
        rule(Feature::EncryptedDns, "doh udp 443", Protocol::Udp, &[443], providers),
    ]
}

pub fn valid_program(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.len() <= 260
        && bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && &path[1..3] == ":\\"
        && !path.chars().any(|c| c.is_control() || FORBIDDEN_IN_PATHS.contains(&c))
        && !path.contains("..")
        && !path.ends_with('\\')
}

fn short_hash(text: &str) -> u32 {
    text.to_lowercase()
        .bytes()
        .fold(0x811c9dc5u32, |hash, byte| (hash ^ byte as u32).wrapping_mul(0x01000193))
}

fn program_rule(feature: Feature, path: &str) -> Result<Rule, String> {
    if !valid_program(path) {
        return Err(format!("not a usable program path: {path:?}"));
    }
    let stem = path.rsplit('\\').next().unwrap_or(path);
    Ok(Rule {
        name: format!("{GROUP} {} program {stem} {:08x}", feature.label(), short_hash(path)),
        protocol: Protocol::Any,
        remote_ports: Vec::new(),
        remote_addresses: Vec::new(),
        program: Some(path.to_string()),
    })
}

fn program_rules(feature: Feature, paths: &[String]) -> Result<Vec<Rule>, String> {
    let mut seen = BTreeSet::new();
    paths
        .iter()
        .filter(|path| seen.insert(path.to_lowercase()))
        .map(|path| program_rule(feature, path))
        .collect()
}

fn tor_rules(settings: &Settings) -> Result<Vec<Rule>, String> {
    let mut rules = vec![rule(Feature::Tor, "relay ports", Protocol::Tcp, &TOR_PORTS, Vec::new())];
    rules.extend(program_rules(Feature::Tor, &settings.tor_programs)?);
    Ok(rules)
}

fn vpn_rules(settings: &Settings) -> Result<Vec<Rule>, String> {
    let mut rules = vec![
        rule(Feature::Vpn, "udp ports", Protocol::Udp, &VPN_UDP_PORTS, Vec::new()),
        rule(Feature::Vpn, "tcp ports", Protocol::Tcp, &VPN_TCP_PORTS, Vec::new()),
        rule(Feature::Vpn, "gre", Protocol::Number(GRE), &[], Vec::new()),
    ];
    rules.extend(program_rules(Feature::Vpn, &settings.vpn_programs)?);
    Ok(rules)
}

pub fn rules(settings: &Settings) -> Result<Vec<Rule>, String> {
    let mut all = Vec::new();
    for feature in &settings.features {
        match feature {
            Feature::PlainDns => all.extend(plain_dns_rules(settings)),
            Feature::EncryptedDns => all.extend(encrypted_dns_rules(settings)),
            Feature::Tor => all.extend(tor_rules(settings)?),
            Feature::Vpn => all.extend(vpn_rules(settings)?),
        }
    }
    Ok(all)
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn command(rule: &Rule) -> String {
    let mut line = format!(
        "New-NetFirewallRule -DisplayName {} -Group {} -Direction Outbound -Action Block -Profile Any -Enabled True",
        quote(&rule.name),
        quote(GROUP)
    );
    let protocol = match &rule.protocol {
        Protocol::Any => None,
        Protocol::Tcp => Some("TCP".to_string()),
        Protocol::Udp => Some("UDP".to_string()),
        Protocol::Number(number) => Some(number.to_string()),
    };
    if let Some(protocol) = protocol {
        line.push_str(&format!(" -Protocol {protocol}"));
    }
    if !rule.remote_ports.is_empty() {
        let ports: Vec<String> = rule.remote_ports.iter().map(u16::to_string).collect();
        line.push_str(&format!(" -RemotePort {}", ports.join(",")));
    }
    if !rule.remote_addresses.is_empty() {
        let addresses: Vec<String> = rule.remote_addresses.iter().map(|text| quote(text)).collect();
        line.push_str(&format!(" -RemoteAddress {}", addresses.join(",")));
    }
    if let Some(program) = &rule.program {
        line.push_str(&format!(" -Program {}", quote(program)));
    }
    line.push_str(" | Out-Null");
    line
}

fn removal() -> String {
    format!("Get-NetFirewallRule -Group {} -ErrorAction SilentlyContinue | Remove-NetFirewallRule", quote(GROUP))
}

pub fn apply_script(settings: &Settings) -> Result<String, String> {
    let mut lines = vec!["$ErrorActionPreference = 'Stop'".to_string(), removal()];
    lines.extend(rules(settings)?.iter().map(command));
    Ok(lines.join("\r\n") + "\r\n")
}

pub fn remove_script() -> String {
    format!("$ErrorActionPreference = 'Stop'\r\n{}\r\n", removal())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filters() -> Vec<IpAddr> {
        ["185.228.168.168", "185.228.169.168", "208.67.222.123", "208.67.220.123", "2a0d:2a00:1::", "2a0d:2a00:2::", "2620:119:35::123", "2620:119:53::123"]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect()
    }

    fn settings(features: &[Feature]) -> Settings {
        Settings {
            allowed_dns: filters(),
            allow_private_dns: true,
            features: features.iter().copied().collect(),
            tor_programs: Vec::new(),
            vpn_programs: Vec::new(),
        }
    }

    fn parse_ranges(texts: &[String]) -> Vec<(IpAddr, IpAddr)> {
        texts
            .iter()
            .map(|text| match text.split_once('-') {
                Some((a, b)) => (a.parse().unwrap(), b.parse().unwrap()),
                None => (text.parse().unwrap(), text.parse().unwrap()),
            })
            .collect()
    }

    fn blocked(ranges: &[(IpAddr, IpAddr)], address: &str) -> bool {
        let address: IpAddr = address.parse().unwrap();
        ranges.iter().any(|(start, end)| match (start, end, address) {
            (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(a)) => u32::from(*s) <= u32::from(a) && u32::from(a) <= u32::from(*e),
            (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(a)) => u128::from(*s) <= u128::from(a) && u128::from(a) <= u128::from(*e),
            _ => false,
        })
    }

    fn dns_ranges(settings: &Settings) -> Vec<(IpAddr, IpAddr)> {
        let rules = plain_dns_rules(settings);
        parse_ranges(&rules[0].remote_addresses)
    }

    #[test]
    fn ranges_are_merged_and_complemented_exactly() {
        assert_eq!(merge(vec![(5, 9), (1, 3), (4, 4), (20, 30), (25, 40)]), vec![(1, 9), (20, 40)]);
        assert_eq!(complement(vec![(5, 9)], 20), vec![(0, 4), (10, 20)]);
        assert_eq!(complement(vec![], 20), vec![(0, 20)]);
        assert_eq!(complement(vec![(0, 20)], 20), Vec::<(u128, u128)>::new());
        assert_eq!(complement(vec![(0, 3), (4, 10)], 20), vec![(11, 20)]);
        assert_eq!(complement(vec![(10, 20)], 20), vec![(0, 9)]);
        assert_eq!(complement(vec![(0, 0), (20, 20)], 20), vec![(1, 19)]);
        assert_eq!(complement(vec![(0, u128::MAX)], u128::MAX), Vec::<(u128, u128)>::new());
    }

    #[test]
    fn plain_dns_is_blocked_everywhere_except_the_allowed_servers() {
        let ranges = dns_ranges(&settings(&[Feature::PlainDns]));
        for address in ["8.8.8.8", "1.1.1.1", "208.67.222.222", "185.228.168.167", "185.228.168.169", "0.0.0.0", "255.255.255.255", "126.255.255.255", "128.0.0.0", "9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0", "169.253.255.255", "169.255.0.0"] {
            assert!(blocked(&ranges, address), "{address} should be blocked");
        }
        for address in ["127.0.0.1", "127.255.255.255", "127.0.0.0", "185.228.168.168", "185.228.169.168", "208.67.222.123", "208.67.220.123", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.1.1"] {
            assert!(!blocked(&ranges, address), "{address} should be allowed");
        }
        for address in ["2001:4860:4860::8888", "2606:4700:4700::1111", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2a0d:2a00:3::", "2a0d:2a00::"] {
            assert!(blocked(&ranges, address), "{address} should be blocked");
        }
        for address in ["::1", "2a0d:2a00:1::", "2a0d:2a00:2::", "2620:119:35::123", "2620:119:53::123", "fe80::1", "fd00::1", "fbff::1"] {
            let expected_blocked = address == "fbff::1";
            assert_eq!(blocked(&ranges, address), expected_blocked, "{address}");
        }
    }

    #[test]
    fn private_dns_servers_are_blocked_when_not_allowed() {
        let mut strict = settings(&[Feature::PlainDns]);
        strict.allow_private_dns = false;
        let ranges = dns_ranges(&strict);
        for address in ["192.168.1.1", "10.0.0.1", "172.16.0.1", "169.254.1.1", "fe80::1", "fd00::1"] {
            assert!(blocked(&ranges, address), "{address}");
        }
        assert!(!blocked(&ranges, "127.0.0.1"));
        assert!(!blocked(&ranges, "::1"));
        assert!(!blocked(&ranges, "185.228.168.168"));
    }

    #[test]
    fn random_addresses_are_blocked_exactly_when_they_are_not_allowed() {
        let settings = settings(&[Feature::PlainDns]);
        let ranges = dns_ranges(&settings);
        let allowed_v4: Vec<u32> = filters().iter().filter_map(|a| if let IpAddr::V4(v) = a { Some(u32::from(*v)) } else { None }).collect();
        let mut seed = 20240607u32;
        for _ in 0..20_000 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let value = seed;
            let address = Ipv4Addr::from(value);
            let private = address.is_loopback() || address.is_private() || address.is_link_local();
            let allowed = private || allowed_v4.contains(&value);
            assert_eq!(blocked(&ranges, &address.to_string()), !allowed, "{address}");
        }
    }

    #[test]
    fn dns_rules_cover_udp_and_tcp_port_53_only() {
        let rules = plain_dns_rules(&settings(&[Feature::PlainDns]));
        assert_eq!(rules.len(), 2);
        assert_eq!((rules[0].protocol.clone(), rules[0].remote_ports.clone()), (Protocol::Udp, vec![53]));
        assert_eq!((rules[1].protocol.clone(), rules[1].remote_ports.clone()), (Protocol::Tcp, vec![53]));
        assert_eq!(rules[0].remote_addresses, rules[1].remote_addresses);
        assert!(rules.iter().all(|rule| rule.program.is_none()));
    }

    #[test]
    fn encrypted_dns_rules_never_block_the_allowed_servers() {
        let mut with_overlap = settings(&[Feature::EncryptedDns]);
        with_overlap.allowed_dns.push("1.1.1.1".parse().unwrap());
        with_overlap.allowed_dns.push("2606:4700:4700::1111".parse().unwrap());
        let rules = encrypted_dns_rules(&with_overlap);
        assert_eq!(rules.len(), 4);
        for rule in &rules[2..] {
            assert!(!rule.remote_addresses.iter().any(|a| a == "1.1.1.1" || a == "2606:4700:4700::1111"));
            assert!(rule.remote_addresses.iter().any(|a| a == "8.8.8.8"));
            assert!(rule.remote_addresses.iter().any(|a| a == "2001:4860:4860::8888"));
        }
        assert_eq!(rules[0].remote_ports, vec![853]);
        assert!(rules[0].remote_addresses.is_empty());
        assert_eq!((rules[2].protocol.clone(), rules[2].remote_ports.clone()), (Protocol::Tcp, vec![443]));
        assert_eq!((rules[3].protocol.clone(), rules[3].remote_ports.clone()), (Protocol::Udp, vec![443]));
    }

    #[test]
    fn provider_lists_are_valid_addresses_and_do_not_include_the_filters() {
        for text in DOH_V4.iter().chain(DOH_V6.iter()) {
            assert!(text.parse::<IpAddr>().is_ok(), "{text}");
        }
        let providers = provider_addresses(&settings(&[Feature::EncryptedDns]));
        assert_eq!(providers.len(), DOH_V4.len() + DOH_V6.len());
        for allowed in filters() {
            assert!(!providers.contains(&allowed.to_string()), "{allowed}");
        }
    }

    #[test]
    fn every_published_variant_of_the_big_resolvers_is_listed() {
        let published = [
            "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
            "1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002",
            "1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003",
            "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
            "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
            "9.9.9.10", "149.112.112.10", "2620:fe::10", "2620:fe::fe:10",
            "9.9.9.11", "149.112.112.11", "2620:fe::11", "2620:fe::fe:11",
            "9.9.9.12", "149.112.112.12", "2620:fe::12", "2620:fe::fe:12",
            "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
            "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
            "94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff", "2a10:50c0::2:ff",
            "94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff",
        ];
        let providers = provider_addresses(&settings(&[Feature::EncryptedDns]));
        for address in published {
            assert!(providers.iter().any(|listed| listed.parse::<IpAddr>().ok() == address.parse::<IpAddr>().ok()), "{address}");
        }
        let mut unique = BTreeSet::new();
        for text in DOH_V4.iter().chain(DOH_V6.iter()) {
            assert!(unique.insert(text.parse::<IpAddr>().unwrap()), "repeated: {text}");
        }
        assert_eq!(providers.len(), published.len());
    }

    #[test]
    fn the_family_filters_the_app_uses_stay_reachable_whatever_the_provider_list_holds() {
        let mut adapter = settings(&[Feature::EncryptedDns]);
        for text in ["185.228.168.168", "185.228.169.168", "208.67.222.123", "208.67.220.123", "127.0.0.1"] {
            adapter.allowed_dns.push(text.parse().unwrap());
        }
        let providers = provider_addresses(&adapter);
        for text in ["185.228.168.168", "185.228.169.168", "208.67.222.123", "208.67.220.123"] {
            assert!(!providers.contains(&text.to_string()), "{text}");
        }
    }

    #[test]
    fn program_paths_are_checked_before_they_reach_a_script() {
        for good in [r"C:\Program Files\Tor Browser\Browser\TorBrowser\Tor\tor.exe", r"D:\x\a.exe", r"C:\Program Files (x86)\Vpn\vpn.exe"] {
            assert!(valid_program(good), "{good}");
        }
        for bad in ["", "tor.exe", r"\\server\share\tor.exe", r"C:tor.exe", r"C:\x\a'; calc; '.exe", "C:\\x\\a\"b.exe", r"C:\x\a$b.exe", r"C:\x\..\a.exe", "C:\\x\\a\nb.exe", r"C:\x\a&b.exe", r"C:\x\a|b.exe", r"C:\x\%PATH%.exe", r"C:\x\dir\", r"C:\", r"C:\x\a`b.exe"] {
            assert!(!valid_program(bad), "{bad:?}");
        }
        assert!(!valid_program(&format!(r"C:\{}", "a".repeat(300))));
    }

    #[test]
    fn program_rules_have_unique_names_and_skip_duplicates() {
        let mut tor = settings(&[Feature::Tor]);
        tor.tor_programs = vec![r"C:\A\tor.exe".into(), r"C:\B\tor.exe".into(), r"c:\a\TOR.exe".into()];
        let rules = tor_rules(&tor).unwrap();
        assert_eq!(rules.len(), 3);
        let names: BTreeSet<&String> = rules.iter().map(|rule| &rule.name).collect();
        assert_eq!(names.len(), 3);
        assert_eq!(rules[0].remote_ports, vec![9001, 9030]);
        assert_eq!(rules[1].program.as_deref(), Some(r"C:\A\tor.exe"));
    }

    #[test]
    fn an_unusable_program_path_fails_the_whole_build() {
        let mut vpn = settings(&[Feature::Vpn]);
        vpn.vpn_programs = vec![r"C:\ok\vpn.exe".into(), "vpn.exe".into()];
        assert!(rules(&vpn).is_err());
        assert!(apply_script(&vpn).is_err());
    }

    #[test]
    fn vpn_rules_cover_the_standard_ports_and_gre() {
        let rules = vpn_rules(&settings(&[Feature::Vpn])).unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!((rules[0].protocol.clone(), rules[0].remote_ports.clone()), (Protocol::Udp, vec![500, 1194, 1701, 4500, 51820]));
        assert_eq!((rules[1].protocol.clone(), rules[1].remote_ports.clone()), (Protocol::Tcp, vec![1194, 1723]));
        assert_eq!((rules[2].protocol.clone(), rules[2].remote_ports.is_empty()), (Protocol::Number(47), true));
    }

    #[test]
    fn only_the_chosen_features_make_rules() {
        assert!(rules(&settings(&[])).unwrap().is_empty());
        let dns_only = rules(&settings(&[Feature::PlainDns])).unwrap();
        assert!(dns_only.iter().all(|rule| rule.name.contains(" dns ")));
        let all = rules(&settings(&[Feature::PlainDns, Feature::EncryptedDns, Feature::Tor, Feature::Vpn])).unwrap();
        assert_eq!(all.len(), 2 + 4 + 1 + 3);
        let names: BTreeSet<&String> = all.iter().map(|rule| &rule.name).collect();
        assert_eq!(names.len(), all.len());
        assert!(all.iter().all(|rule| rule.name.starts_with(GROUP)));
    }

    #[test]
    fn the_apply_script_removes_old_rules_first_then_adds_each_one() {
        let mut all = settings(&[Feature::PlainDns, Feature::EncryptedDns, Feature::Tor, Feature::Vpn]);
        all.tor_programs = vec![r"C:\Program Files\Tor Browser\Browser\TorBrowser\Tor\tor.exe".into()];
        let script = apply_script(&all).unwrap();
        let lines: Vec<&str> = script.lines().collect();
        assert_eq!(lines[0], "$ErrorActionPreference = 'Stop'");
        assert!(lines[1].starts_with("Get-NetFirewallRule -Group 'EagleBlocker Firewall'"));
        assert!(lines[1].ends_with("Remove-NetFirewallRule"));
        let adds: Vec<&&str> = lines[2..].iter().collect();
        assert_eq!(adds.len(), rules(&all).unwrap().len());
        for line in adds {
            assert!(line.starts_with("New-NetFirewallRule -DisplayName 'EagleBlocker Firewall "));
            assert!(line.contains("-Direction Outbound -Action Block -Profile Any -Enabled True"));
            assert!(line.ends_with("| Out-Null"));
        }
        assert!(script.contains("-Protocol UDP -RemotePort 53 -RemoteAddress '0.0.0.0-9.255.255.255'"));
        assert!(script.contains("-Protocol 47"));
        assert!(script.contains("-Program 'C:\\Program Files\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe'"));
        assert!(!script.contains("-Protocol TCP -Program"));
    }

    #[test]
    fn with_no_features_the_script_only_removes() {
        let script = apply_script(&settings(&[])).unwrap();
        assert_eq!(script.lines().count(), 2);
        assert_eq!(script, remove_script());
        assert!(remove_script().contains("Remove-NetFirewallRule"));
        assert!(!remove_script().contains("New-NetFirewallRule"));
    }

    #[test]
    #[ignore]
    fn live_write_the_scripts_for_a_manual_run() {
        let folder = std::path::PathBuf::from(std::env::var("EAGLE_FW_OUT").expect("set EAGLE_FW_OUT to a folder"));
        let extra_allowed: Vec<IpAddr> = std::env::var("EAGLE_FW_ALLOW")
            .unwrap_or_default()
            .split(',')
            .filter(|text| !text.trim().is_empty())
            .map(|text| text.trim().parse().unwrap())
            .collect();
        let programs: Vec<String> = std::env::var("EAGLE_FW_PROGRAMS")
            .unwrap_or_default()
            .split(',')
            .filter(|text| !text.trim().is_empty())
            .map(|text| text.trim().to_string())
            .collect();
        let mut live = settings(&[Feature::PlainDns, Feature::EncryptedDns, Feature::Tor, Feature::Vpn]);
        live.allowed_dns.extend(extra_allowed);
        live.tor_programs = programs.iter().filter(|path| path.to_lowercase().ends_with("tor.exe")).cloned().collect();
        live.vpn_programs = programs.iter().filter(|path| path.to_lowercase().ends_with("vpn.exe")).cloned().collect();
        std::fs::write(folder.join("apply.ps1"), apply_script(&live).unwrap()).unwrap();
        std::fs::write(folder.join("remove.ps1"), remove_script()).unwrap();
        println!("wrote {} rules", rules(&live).unwrap().len());
    }

    #[test]
    fn quoting_doubles_single_quotes() {
        assert_eq!(quote("a'b"), "'a''b'");
        assert_eq!(quote("plain"), "'plain'");
    }
}
