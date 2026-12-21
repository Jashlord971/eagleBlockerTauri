pub const DOMAINS: [&str; 33] = [
    "torproject.org",
    "tor.eff.org",
    "nordvpn.com",
    "expressvpn.com",
    "protonvpn.com",
    "surfshark.com",
    "mullvad.net",
    "windscribe.com",
    "cyberghostvpn.com",
    "ipvanish.com",
    "privateinternetaccess.com",
    "tunnelbear.com",
    "hotspotshield.com",
    "psiphon.ca",
    "getlantern.org",
    "lantern.io",
    "wireguard.com",
    "openvpn.net",
    "tailscale.com",
    "zerotier.com",
    "vyprvpn.com",
    "hide.me",
    "purevpn.com",
    "torguard.net",
    "strongvpn.com",
    "ivpn.net",
    "airvpn.org",
    "vpnunlimited.com",
    "hola.org",
    "betternet.co",
    "vpnbook.com",
    "ultrasurf.us",
    "freegate-download.com",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_rules::rules_from_block_data;
    use crate::dns_runtime::{rules_for, snapshot};
    use crate::dns_sinkhole::Verdict;
    use serde_json::{json, Map, Value};
    use std::collections::HashSet;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn every_entry_is_a_clean_lowercase_host_name_and_none_repeat() {
        let mut seen = HashSet::new();
        for domain in DOMAINS {
            assert!(crate::is_valid_hostname(domain), "{domain}");
            assert_eq!(domain, domain.to_lowercase());
            assert!(seen.insert(domain), "repeated: {domain}");
        }
    }

    #[test]
    fn the_main_download_sites_are_on_the_list() {
        for expected in [
            "torproject.org", "nordvpn.com", "expressvpn.com", "protonvpn.com", "surfshark.com", "mullvad.net",
            "windscribe.com", "cyberghostvpn.com", "ipvanish.com", "privateinternetaccess.com", "tunnelbear.com",
            "hotspotshield.com", "psiphon.ca", "wireguard.com", "openvpn.net", "tailscale.com", "zerotier.com",
        ] {
            assert!(DOMAINS.contains(&expected), "{expected}");
        }
    }

    #[test]
    fn the_sites_and_all_their_subdomains_are_blocked_even_with_an_empty_block_list() {
        let rules = rules_for(&snapshot(&map(json!({ "blockedWebsites": [] })), &Map::new()));
        for name in ["torproject.org", "dist.torproject.org", "bridges.torproject.org", "download.nordvpn.com", "api.mullvad.net"] {
            assert_eq!(rules.verdict(name), Verdict::Block, "{name}");
        }
    }

    #[test]
    fn look_alike_and_unrelated_names_are_not_blocked() {
        let rules = rules_for(&snapshot(&Map::new(), &Map::new()));
        for name in ["mynordvpn.com", "nordvpn.com.example.net", "notorproject.org", "example.org", "wikipedia.org", "torproject.org.evil.example"] {
            assert_eq!(rules.verdict(name), Verdict::Forward, "{name}");
        }
    }

    #[test]
    fn the_users_own_list_adds_to_the_built_in_one_and_cannot_remove_from_it() {
        let data = map(json!({ "blockedWebsites": ["example.com"] }));
        let rules = rules_for(&snapshot(&data, &Map::new()));
        assert_eq!(rules.verdict("example.com"), Verdict::Block);
        assert_eq!(rules.verdict("nordvpn.com"), Verdict::Block);

        let without_built_in = rules_from_block_data(&data);
        assert_eq!(without_built_in.verdict("nordvpn.com"), Verdict::Forward);
    }

    #[test]
    fn the_list_is_still_applied_when_safe_search_is_on_or_off() {
        for safe_search in [true, false] {
            let rules = rules_for(&snapshot(&Map::new(), &map(json!({ "enforceSafeSearch": safe_search }))));
            assert_eq!(rules.verdict("openvpn.net"), Verdict::Block);
        }
    }
}
