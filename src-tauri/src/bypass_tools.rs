use std::collections::HashSet;

pub const BYPASS_TOOLS: &[(&str, &[&str])] = &[
    (
        "Tor",
        &[
            "tor.exe",
            "obfs4proxy.exe",
            "lyrebird.exe",
            "snowflake-client.exe",
            "meek-client.exe",
            "conjure-client.exe",
        ],
    ),
    ("OpenVPN", &["openvpn-gui.exe"]),
    ("NordVPN", &["nordvpn.exe"]),
    ("ExpressVPN", &["expressvpn.exe"]),
    ("Proton VPN", &["protonvpn.exe", "protonvpn.client.exe"]),
    ("Mullvad VPN", &["mullvad vpn.exe", "mullvad.exe"]),
    ("Surfshark", &["surfshark.exe"]),
    ("Windscribe", &["windscribe.exe"]),
    ("CyberGhost", &["cyberghost.exe"]),
    ("IPVanish", &["ipvanish.exe"]),
    ("Private Internet Access", &["pia-client.exe"]),
    ("TunnelBear", &["tunnelbear.exe"]),
    ("Hotspot Shield", &["hotspotshield.exe"]),
    ("Psiphon", &["psiphon3.exe"]),
    ("Lantern", &["lantern.exe"]),
    ("Cloudflare WARP", &["warp-cli.exe", "cloudflare warp.exe"]),
    ("Outline", &["outline.exe"]),
    ("Tailscale", &["tailscale.exe", "tailscale-ipn.exe"]),
    ("ZeroTier", &["zerotier_desktop_ui.exe"]),
    ("Hamachi", &["hamachi-2-ui.exe"]),
    ("Cisco AnyConnect", &["vpnui.exe"]),
    ("SoftEther VPN", &["vpncmgr.exe", "vpnclient.exe"]),
    ("Shadowsocks", &["shadowsocks.exe"]),
    ("V2Ray", &["v2rayn.exe", "v2ray.exe", "xray.exe"]),
    ("Clash", &["clash.exe", "clash-verge.exe"]),
    ("sing-box", &["sing-box.exe"]),
];

pub fn find_bypass_tool(running: &HashSet<String>) -> Option<(&'static str, &'static str)> {
    BYPASS_TOOLS.iter().find_map(|(display, processes)| {
        processes
            .iter()
            .find(|process| running.contains(**process))
            .map(|process| (*display, *process))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn running(names: &[&str]) -> HashSet<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_running_tor_program_is_found() {
        assert_eq!(find_bypass_tool(&running(&["explorer.exe", "tor.exe"])), Some(("Tor", "tor.exe")));
    }

    #[test]
    fn a_running_vpn_client_is_found_with_its_name() {
        assert_eq!(find_bypass_tool(&running(&["nordvpn.exe"])), Some(("NordVPN", "nordvpn.exe")));
    }

    #[test]
    fn ordinary_programs_are_not_found() {
        assert_eq!(find_bypass_tool(&running(&["chrome.exe", "explorer.exe", "notepad.exe"])), None);
    }

    #[test]
    fn an_empty_process_list_finds_nothing() {
        assert_eq!(find_bypass_tool(&HashSet::new()), None);
    }

    #[test]
    fn programs_that_also_run_as_system_services_are_not_listed() {
        for name in ["wireguard.exe", "wg.exe", "openvpn.exe", "tailscaled.exe", "nordvpn-service.exe"] {
            assert_eq!(find_bypass_tool(&running(&[name])), None, "{name}");
        }
    }

    #[test]
    fn every_listed_name_is_lowercase_and_unique() {
        let mut seen = HashSet::new();
        for (_, processes) in BYPASS_TOOLS {
            for process in processes.iter() {
                assert_eq!(*process, process.to_lowercase());
                assert!(seen.insert(*process), "{process} is listed twice");
            }
        }
    }

    #[test]
    fn every_listed_name_is_found_when_it_is_running() {
        for (display, processes) in BYPASS_TOOLS {
            for process in processes.iter() {
                assert_eq!(find_bypass_tool(&running(&[process])), Some((*display, *process)));
            }
        }
    }
}
