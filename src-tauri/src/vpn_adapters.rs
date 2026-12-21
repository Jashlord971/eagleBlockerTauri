#[derive(Debug, Clone, PartialEq)]
pub struct Adapter {
    pub name: String,
    pub description: String,
    pub up: bool,
}

pub trait AdapterSource {
    fn adapters(&self) -> Vec<Adapter>;
}

pub struct RealAdapterSource;

impl AdapterSource for RealAdapterSource {
    fn adapters(&self) -> Vec<Adapter> {
        list_adapters()
    }
}

const VPN_WORDS: &[&str] = &[
    "vpn",
    "tap-windows",
    "wintun",
    "wireguard",
    "nordlynx",
    "openvpn",
    "mullvad",
    "surfshark",
    "windscribe",
    "cyberghost",
    "private internet access",
    "tunnelbear",
    "hotspot shield",
    "anyconnect",
    "forticlient",
    "globalprotect",
    "softether",
    "zerotier",
    "tailscale",
    "hamachi",
    "cloudflare warp",
    "outline-tap",
    "sing-tun",
    "psiphon",
    "wan miniport (ikev2)",
    "wan miniport (l2tp)",
    "wan miniport (pptp)",
    "wan miniport (sstp)",
];

pub fn is_vpn_adapter(adapter: &Adapter) -> bool {
    let text = format!("{} {}", adapter.name, adapter.description).to_lowercase();
    VPN_WORDS.iter().any(|word| text.contains(word))
}

pub fn active_vpn_adapters(source: &dyn AdapterSource) -> Vec<Adapter> {
    source
        .adapters()
        .into_iter()
        .filter(|adapter| adapter.up && is_vpn_adapter(adapter))
        .collect()
}

fn list_adapters() -> Vec<Adapter> {
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_ALL_INTERFACES, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        let result = unsafe {
            GetAdaptersAddresses(AF_UNSPEC.0 as u32, GAA_FLAG_INCLUDE_ALL_INTERFACES, None, Some(first), &mut size)
        };
        if result == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if result != 0 {
            return Vec::new();
        }
        let mut adapters = Vec::new();
        let mut current = first as *const IP_ADAPTER_ADDRESSES_LH;
        while !current.is_null() {
            let entry = unsafe { &*current };
            adapters.push(Adapter {
                name: unsafe { entry.FriendlyName.to_string() }.unwrap_or_default(),
                description: unsafe { entry.Description.to_string() }.unwrap_or_default(),
                up: entry.OperStatus == IfOperStatusUp,
            });
            current = entry.Next;
        }
        return adapters;
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, description: &str, up: bool) -> Adapter {
        Adapter { name: name.into(), description: description.into(), up }
    }

    struct FakeSource(Vec<Adapter>);

    impl AdapterSource for FakeSource {
        fn adapters(&self) -> Vec<Adapter> {
            self.0.clone()
        }
    }

    #[test]
    fn known_vpn_drivers_are_recognised() {
        for description in [
            "TAP-Windows Adapter V9",
            "Wintun Userspace Tunnel",
            "NordLynx Tunnel",
            "WireGuard Tunnel",
            "Mullvad Tunnel",
            "Surfshark Tunnel",
            "Tailscale Tunnel",
            "Cloudflare WARP Interface Tunnel",
            "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64",
            "WAN Miniport (IKEv2)",
            "WAN Miniport (L2TP)",
            "WAN Miniport (SSTP)",
            "WAN Miniport (PPTP)",
        ] {
            assert!(is_vpn_adapter(&adapter("Ethernet 3", description, true)), "{description}");
        }
    }

    #[test]
    fn a_vpn_in_the_connection_name_is_recognised() {
        assert!(is_vpn_adapter(&adapter("Work VPN", "WAN Miniport (IP)", true)));
    }

    #[test]
    fn ordinary_adapters_are_not_recognised() {
        for (name, description) in [
            ("Ethernet", "Intel(R) Ethernet Connection I219-V"),
            ("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz"),
            ("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"),
            ("Bluetooth Network Connection", "Bluetooth Device (Personal Area Network)"),
            ("Local Area Connection* 1", "Microsoft Wi-Fi Direct Virtual Adapter"),
            ("Ethernet 2", "spacedesk Graphics Adapter"),
            ("Teredo Tunneling Pseudo-Interface", "Teredo Tunneling Pseudo-Interface"),
            ("Broadband", "WAN Miniport (PPPOE)"),
            ("Loopback Pseudo-Interface 1", "Software Loopback Interface 1"),
        ] {
            assert!(!is_vpn_adapter(&adapter(name, description, true)), "{name} / {description}");
        }
    }

    #[test]
    fn only_adapters_that_are_up_count() {
        let source = FakeSource(vec![
            adapter("OpenVPN TAP", "TAP-Windows Adapter V9", false),
            adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", true),
        ]);
        assert!(active_vpn_adapters(&source).is_empty());
    }

    #[test]
    fn an_active_vpn_adapter_is_found_among_others() {
        let source = FakeSource(vec![
            adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", true),
            adapter("NordLynx", "NordLynx Tunnel", true),
        ]);
        let found = active_vpn_adapters(&source);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "NordLynx");
    }

    #[test]
    fn no_adapters_finds_nothing() {
        assert!(active_vpn_adapters(&FakeSource(Vec::new())).is_empty());
    }

    #[test]
    fn every_listed_word_is_lowercase() {
        for word in VPN_WORDS {
            assert_eq!(*word, word.to_lowercase());
        }
    }
}
