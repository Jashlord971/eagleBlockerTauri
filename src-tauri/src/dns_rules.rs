use serde_json::{Map, Value};

use crate::dns_sinkhole::{Resolver, Rules};

const BLOCKED_WEBSITES: &str = "blockedWebsites";

pub fn blocked_websites(data: &Map<String, Value>) -> Vec<String> {
    data.get(BLOCKED_WEBSITES)
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(Value::as_str)
                .map(Rules::normalise)
                .filter(|name| crate::is_valid_hostname(name))
                .collect()
        })
        .unwrap_or_default()
}

pub fn rules_from_block_data(data: &Map<String, Value>) -> Rules {
    let mut rules = Rules::default();
    for site in blocked_websites(data) {
        rules.block(&site);
    }
    rules
}

pub fn reload(resolver: &Resolver, read: impl FnOnce() -> Result<Map<String, Value>, String>) -> Result<usize, String> {
    let data = read()?;
    let count = blocked_websites(&data).len();
    resolver.set_rules(rules_from_block_data(&data));
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_sinkhole::{build_query, parse_answers, Upstream};
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    const LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);

    fn data(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn verdict(rules: &Rules, name: &str) -> crate::dns_sinkhole::Verdict {
        rules.verdict(name)
    }

    struct NoUpstream;

    impl Upstream for NoUpstream {
        fn exchange(&self, _: &SocketAddr, _: &[u8], _: bool, _: Duration) -> Option<Vec<u8>> {
            None
        }
    }

    fn resolver() -> Resolver {
        Resolver::with_transport(vec!["192.0.2.1:53".parse().unwrap()], Box::new(NoUpstream), LOOPBACK, Ipv6Addr::LOCALHOST, Duration::from_millis(50))
    }

    fn is_blocked(resolver: &Resolver, name: &str) -> bool {
        resolver
            .handle(&build_query(1, name, 1), false)
            .is_some_and(|reply| parse_answers(&reply) == vec![IpAddr::V4(LOOPBACK)])
    }

    #[test]
    fn listed_sites_block_their_subdomains_and_nothing_else() {
        let rules = rules_from_block_data(&data(json!({ "blockedWebsites": ["example.com", "news.site.org"] })));
        for name in ["example.com", "www.example.com", "a.b.example.com", "news.site.org", "live.news.site.org"] {
            assert_eq!(verdict(&rules, name), crate::dns_sinkhole::Verdict::Block, "{name}");
        }
        for name in ["site.org", "other.site.org", "notexample.com", "example.org"] {
            assert_eq!(verdict(&rules, name), crate::dns_sinkhole::Verdict::Forward, "{name}");
        }
    }

    #[test]
    fn entries_are_cleaned_and_unusable_ones_are_skipped() {
        let blocked = blocked_websites(&data(json!({
            "blockedWebsites": ["Example.COM.", "ok.net", "com", "", "  ", "http://bad.com/x", "a b.com", 7, null, {"site": "obj.com"}, "-bad-.com", "x..com"]
        })));
        assert_eq!(blocked, vec!["example.com".to_string(), "ok.net".to_string()]);
    }

    #[test]
    fn a_top_level_name_never_blocks_everything() {
        let rules = rules_from_block_data(&data(json!({ "blockedWebsites": ["com", "org", "co.uk"] })));
        assert_eq!(verdict(&rules, "anything.com"), crate::dns_sinkhole::Verdict::Forward);
        assert_eq!(verdict(&rules, "bbc.co.uk"), crate::dns_sinkhole::Verdict::Block);
    }

    #[test]
    fn missing_or_wrong_typed_lists_block_nothing() {
        for value in [json!({}), json!({ "blockedWebsites": "example.com" }), json!({ "blockedWebsites": null }), json!({ "blockedApps": ["example.com"] })] {
            let rules = rules_from_block_data(&data(value));
            assert_eq!(verdict(&rules, "example.com"), crate::dns_sinkhole::Verdict::Forward);
        }
    }

    #[test]
    fn a_big_list_is_matched_correctly() {
        let sites: Vec<String> = (0..50_000).map(|i| format!("site{i}.example.net")).collect();
        let rules = rules_from_block_data(&data(json!({ "blockedWebsites": sites })));
        assert_eq!(verdict(&rules, "deep.site49999.example.net"), crate::dns_sinkhole::Verdict::Block);
        assert_eq!(verdict(&rules, "site50000.example.net"), crate::dns_sinkhole::Verdict::Forward);
    }

    #[test]
    fn a_reload_replaces_the_rules_and_reports_the_count() {
        let resolver = resolver();
        assert!(!is_blocked(&resolver, "example.com"));
        let count = reload(&resolver, || Ok(data(json!({ "blockedWebsites": ["example.com", "bad host"] })))).unwrap();
        assert_eq!(count, 1);
        assert!(is_blocked(&resolver, "deep.example.com"));
        reload(&resolver, || Ok(data(json!({ "blockedWebsites": ["other.org"] })))).unwrap();
        assert!(!is_blocked(&resolver, "example.com"));
        assert!(is_blocked(&resolver, "www.other.org"));
    }

    #[test]
    fn a_failed_read_keeps_the_blocks_already_in_place() {
        let resolver = resolver();
        reload(&resolver, || Ok(data(json!({ "blockedWebsites": ["example.com"] })))).unwrap();
        let failed = reload(&resolver, || Err("could not read".to_string()));
        assert_eq!(failed, Err("could not read".to_string()));
        assert!(is_blocked(&resolver, "www.example.com"));
    }

    #[test]
    #[ignore]
    fn live_the_resolver_follows_the_block_data_file() {
        use crate::dns_sinkhole::Server;
        use std::sync::Arc;

        let file = std::env::var("EAGLE_DNS_RULES_FILE").expect("set EAGLE_DNS_RULES_FILE to a blockData.json path");
        let bind: SocketAddr = std::env::var("EAGLE_DNS_LIVE_BIND").unwrap_or_else(|_| "127.0.0.1:0".to_string()).parse().unwrap();
        let seconds: u64 = std::env::var("EAGLE_DNS_LIVE_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(10);
        let upstream: Vec<SocketAddr> = vec!["185.228.168.168:53".parse().unwrap(), "185.228.169.168:53".parse().unwrap()];
        let resolver = Arc::new(Resolver::new(upstream, LOOPBACK, Ipv6Addr::LOCALHOST, Duration::from_secs(2)));
        let path = std::path::PathBuf::from(&file);
        let server = Server::start(Arc::clone(&resolver), bind, bind).unwrap();
        println!("listening on udp {} tcp {}", server.udp_addr, server.tcp_addr);
        for _ in 0..seconds {
            match reload(&resolver, || crate::read_json_map(&path)) {
                Ok(count) => println!("rules loaded: {count} sites"),
                Err(error) => println!("reload failed, keeping old rules: {error}"),
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        server.stop();
    }

    #[test]
    fn an_empty_list_clears_the_blocks() {
        let resolver = resolver();
        reload(&resolver, || Ok(data(json!({ "blockedWebsites": ["example.com"] })))).unwrap();
        assert_eq!(reload(&resolver, || Ok(data(json!({ "blockedWebsites": [] })))), Ok(0));
        assert!(!is_blocked(&resolver, "example.com"));
    }
}
