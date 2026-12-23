use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use once_cell::sync::Lazy;
use serde_json::{Map, Value};

use crate::block_page::BlockPageServer;
use crate::dns_rules::blocked_websites;
use crate::dns_sinkhole::{Resolver, Rules, Server};

const SAFE_SEARCH_PREFERENCE: &str = "enforceSafeSearch";
const POLL_INTERVAL: Duration = Duration::from_secs(3);
const STEP: Duration = Duration::from_millis(100);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

const LOCAL_V4: Ipv4Addr = Ipv4Addr::LOCALHOST;
const LOCAL_V6: Ipv6Addr = Ipv6Addr::LOCALHOST;

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Local {
    pub v4: bool,
    pub v6: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    sites: Vec<String>,
    allowed: Vec<String>,
    safe_search: bool,
}

pub fn snapshot(block_data: &Map<String, Value>, preferences: &Map<String, Value>) -> Snapshot {
    let mut sites = blocked_websites(block_data);
    sites.sort();
    sites.dedup();
    let mut allowed = crate::site_rules::effective_whitelist(block_data);
    allowed.sort();
    allowed.dedup();
    let safe_search = preferences.get(SAFE_SEARCH_PREFERENCE).and_then(Value::as_bool).unwrap_or(false);
    Snapshot { sites, allowed, safe_search }
}

pub fn rules_for(snapshot: &Snapshot) -> Rules {
    let mut rules = Rules::default();
    for domain in crate::tor_vpn_domains::DOMAINS {
        rules.block(domain);
    }
    rules.use_lists(crate::bundled_lists::bundled());
    for domain in crate::bundled_lists::mixed_sites() {
        rules.block(domain);
    }
    for site in &snapshot.sites {
        rules.block(site);
    }
    for site in &snapshot.allowed {
        rules.allow(site);
    }
    if snapshot.safe_search {
        for (safe_host, domains) in crate::SAFE_SEARCH {
            for name in domains.iter().flat_map(|domain| crate::with_www(domain)) {
                rules.safe_search(&name, safe_host);
            }
        }
        for domain in crate::BLOCKED_SEARCH {
            rules.block(domain);
        }
    }
    rules
}

pub fn upstream(is_strict: bool) -> Vec<SocketAddr> {
    let servers = if is_strict { crate::STRICT_DNS } else { crate::LENIENT_DNS };
    servers.iter().filter_map(|server| server.parse().ok()).map(|address| SocketAddr::new(address, 53)).collect()
}

pub fn dns_servers(is_strict: bool, local: Local) -> (Vec<String>, Vec<String>) {
    let (v4, v6) = if is_strict {
        (crate::STRICT_DNS, crate::STRICT_DNS_V6)
    } else {
        (crate::LENIENT_DNS, crate::LENIENT_DNS_V6)
    };
    let mut first_family = Vec::new();
    if local.v4 {
        first_family.push(LOCAL_V4.to_string());
    }
    first_family.extend(v4.iter().map(|server| server.to_string()));
    let mut second_family = Vec::new();
    if local.v6 {
        second_family.push(LOCAL_V6.to_string());
    }
    second_family.extend(v6.iter().map(|server| server.to_string()));
    (first_family, second_family)
}

pub trait Source: Send + Sync {
    fn read(&self) -> Result<(Map<String, Value>, Map<String, Value>), String>;
}

pub struct FileSource {
    pub block_data: std::path::PathBuf,
    pub preferences: std::path::PathBuf,
}

impl Source for FileSource {
    fn read(&self) -> Result<(Map<String, Value>, Map<String, Value>), String> {
        Ok((crate::read_json_map(&self.block_data)?, crate::read_json_map(&self.preferences)?))
    }
}

pub fn refresh(resolver: &Resolver, source: &dyn Source, last: &mut Option<Snapshot>) -> Result<bool, String> {
    let (block_data, preferences) = source.read()?;
    let current = snapshot(&block_data, &preferences);
    if last.as_ref() == Some(&current) {
        return Ok(false);
    }
    resolver.set_rules(rules_for(&current));
    *last = Some(current);
    Ok(true)
}

pub trait Stop: Send {
    fn stop(self: Box<Self>);
    fn alive(&self) -> bool;
    #[cfg(test)]
    fn crash(&self) {}
}

impl Stop for Server {
    fn stop(self: Box<Self>) {
        Server::stop(*self);
    }

    #[cfg(test)]
    fn crash(&self) {
        Server::crash(self)
    }

    fn alive(&self) -> bool {
        Server::alive(self)
    }
}

impl Stop for BlockPageServer {
    fn stop(self: Box<Self>) {
        BlockPageServer::stop(*self);
    }

    fn alive(&self) -> bool {
        BlockPageServer::alive(self)
    }
}

pub trait Listeners: Send {
    fn dns(&self, resolver: Arc<Resolver>, address: SocketAddr) -> Result<Box<dyn Stop>, String>;
    fn page(&self, addresses: &[SocketAddr]) -> Result<Box<dyn Stop>, String>;
}

struct RealListeners;

impl Listeners for RealListeners {
    fn dns(&self, resolver: Arc<Resolver>, address: SocketAddr) -> Result<Box<dyn Stop>, String> {
        Server::start(resolver, address, address).map(|server| Box::new(server) as Box<dyn Stop>)
    }

    fn page(&self, addresses: &[SocketAddr]) -> Result<Box<dyn Stop>, String> {
        BlockPageServer::start(addresses).map(|server| Box::new(server) as Box<dyn Stop>)
    }
}

struct Running {
    servers: Vec<Box<dyn Stop>>,
    stop: Arc<AtomicBool>,
    reloader: Option<JoinHandle<()>>,
    local: Local,
}

pub struct Runtime {
    listeners: Box<dyn Listeners>,
    running: Option<Running>,
    interval: Duration,
    wanted: Option<(bool, Arc<dyn Source>)>,
    off: bool,
}

impl Runtime {
    pub fn new(listeners: Box<dyn Listeners>, interval: Duration) -> Runtime {
        Runtime { listeners, running: None, interval, wanted: None, off: false }
    }

    pub fn local(&self) -> Option<Local> {
        self.running.as_ref().map(|running| running.local)
    }

    pub fn is_off(&self) -> bool {
        self.off
    }

    #[cfg(test)]
    pub fn crash_resolver(&self) {
        if let Some(running) = self.running.as_ref() {
            if let Some(server) = running.servers.first() {
                server.crash();
            }
        }
    }

    pub fn start(&mut self, is_strict: bool, source: Arc<dyn Source>) -> Local {
        self.wanted = Some((is_strict, Arc::clone(&source)));
        self.launch(is_strict, source)
    }

    pub fn tick(&mut self) {
        let Some((is_strict, source)) = self.wanted.clone() else { return };
        let healthy = self.running.as_ref().map_or(false, |running| running.servers.iter().all(|server| server.alive()));
        if healthy {
            self.off = false;
            return;
        }
        self.launch(is_strict, source);
    }

    fn launch(&mut self, is_strict: bool, source: Arc<dyn Source>) -> Local {
        self.halt();
        let resolver = Arc::new(Resolver::new(upstream(is_strict), LOCAL_V4, LOCAL_V6, UPSTREAM_TIMEOUT));
        let mut last = None;
        if let Err(error) = refresh(&resolver, source.as_ref(), &mut last) {
            eprintln!("dns_runtime: first read of the block list failed: {error}");
        }

        let mut servers = Vec::new();
        let mut local = Local::default();
        match self.listeners.dns(Arc::clone(&resolver), SocketAddr::new(LOCAL_V4.into(), 53)) {
            Ok(server) => {
                servers.push(server);
                local.v4 = true;
            }
            Err(error) => {
                eprintln!("dns_runtime: no local resolver on IPv4: {error}");
                self.off = true;
                return Local::default();
            }
        }
        match self.listeners.dns(Arc::clone(&resolver), SocketAddr::new(LOCAL_V6.into(), 53)) {
            Ok(server) => {
                servers.push(server);
                local.v6 = true;
            }
            Err(error) => eprintln!("dns_runtime: no local resolver on IPv6: {error}"),
        }
        match self.listeners.page(&[SocketAddr::new(LOCAL_V4.into(), 80), SocketAddr::new(LOCAL_V6.into(), 80)]) {
            Ok(server) => servers.push(server),
            Err(error) => eprintln!("dns_runtime: no block page: {error}"),
        }

        let stop = Arc::new(AtomicBool::new(false));
        let reloader = {
            let (stop, interval) = (Arc::clone(&stop), self.interval);
            thread::spawn(move || {
                let mut waited = Duration::ZERO;
                while !stop.load(Ordering::SeqCst) {
                    thread::sleep(STEP.min(interval));
                    waited += STEP.min(interval);
                    if waited < interval {
                        continue;
                    }
                    waited = Duration::ZERO;
                    if let Err(error) = refresh(&resolver, source.as_ref(), &mut last) {
                        eprintln!("dns_runtime: reload failed, keeping the earlier rules: {error}");
                    }
                }
            })
        };
        self.running = Some(Running { servers, stop, reloader: Some(reloader), local });
        self.off = false;
        local
    }

    pub fn stop(&mut self) {
        self.wanted = None;
        self.off = false;
        self.halt();
    }

    fn halt(&mut self) {
        let Some(mut running) = self.running.take() else { return };
        running.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = running.reloader.take() {
            let _ = handle.join();
        }
        for server in running.servers.drain(..) {
            server.stop();
        }
    }
}

static RUNTIME: Lazy<Mutex<Runtime>> = Lazy::new(|| Mutex::new(Runtime::new(Box::new(RealListeners), POLL_INTERVAL)));

static SUPERVISOR: Once = Once::new();

fn supervise() {
    SUPERVISOR.call_once(|| {
        thread::spawn(|| loop {
            thread::sleep(POLL_INTERVAL);
            if let Ok(mut runtime) = RUNTIME.lock() {
                runtime.tick();
            }
        });
    });
}

pub fn start(is_strict: bool, source: Arc<dyn Source>) -> Local {
    supervise();
    RUNTIME.lock().map(|mut runtime| runtime.start(is_strict, source)).unwrap_or_default()
}

pub fn is_off() -> bool {
    RUNTIME.lock().map(|runtime| runtime.is_off()).unwrap_or(false)
}

pub fn stop() {
    if let Ok(mut runtime) = RUNTIME.lock() {
        runtime.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_sinkhole::Verdict;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    struct FakeSource {
        data: Mutex<Result<(Map<String, Value>, Map<String, Value>), String>>,
        reads: AtomicUsize,
    }

    impl FakeSource {
        fn new(sites: Value, safe_search: bool) -> Arc<FakeSource> {
            Arc::new(FakeSource {
                data: Mutex::new(Ok((map(json!({ "blockedWebsites": sites })), map(json!({ "enforceSafeSearch": safe_search }))))),
                reads: AtomicUsize::new(0),
            })
        }

        fn set(&self, sites: Value, safe_search: bool) {
            *self.data.lock().unwrap() =
                Ok((map(json!({ "blockedWebsites": sites })), map(json!({ "enforceSafeSearch": safe_search }))));
        }

        fn fail(&self) {
            *self.data.lock().unwrap() = Err("unreadable".to_string());
        }
    }

    impl Source for FakeSource {
        fn read(&self) -> Result<(Map<String, Value>, Map<String, Value>), String> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.data.lock().unwrap().clone()
        }
    }

    #[derive(Default)]
    struct Log {
        started: Mutex<Vec<String>>,
        stopped: Mutex<Vec<String>>,
        dead: Mutex<Vec<String>>,
        v4_busy: AtomicBool,
    }

    struct FakeListeners {
        log: Arc<Log>,
        fail_v4: bool,
        fail_v6: bool,
        fail_page: bool,
    }

    struct FakeStop {
        name: String,
        log: Arc<Log>,
    }

    impl Stop for FakeStop {
        fn stop(self: Box<Self>) {
            self.log.stopped.lock().unwrap().push(self.name.clone());
        }

        fn alive(&self) -> bool {
            !self.log.dead.lock().unwrap().contains(&self.name)
        }
    }

    impl Listeners for FakeListeners {
        fn dns(&self, _: Arc<Resolver>, address: SocketAddr) -> Result<Box<dyn Stop>, String> {
            if (address.is_ipv4() && (self.fail_v4 || self.log.v4_busy.load(Ordering::SeqCst))) || (address.is_ipv6() && self.fail_v6) {
                return Err("in use".to_string());
            }
            let name = format!("dns {address}");
            self.log.started.lock().unwrap().push(name.clone());
            Ok(Box::new(FakeStop { name, log: Arc::clone(&self.log) }))
        }

        fn page(&self, _: &[SocketAddr]) -> Result<Box<dyn Stop>, String> {
            if self.fail_page {
                return Err("in use".to_string());
            }
            self.log.started.lock().unwrap().push("page".to_string());
            Ok(Box::new(FakeStop { name: "page".to_string(), log: Arc::clone(&self.log) }))
        }
    }

    fn fresh_runtime(fail_v4: bool, fail_v6: bool, fail_page: bool) -> (Runtime, Arc<Log>) {
        let log = Arc::new(Log::default());
        let listeners = FakeListeners { log: Arc::clone(&log), fail_v4, fail_v6, fail_page };
        (Runtime::new(Box::new(listeners), Duration::from_millis(10)), log)
    }

    fn resolver() -> Resolver {
        Resolver::new(upstream(true), LOCAL_V4, LOCAL_V6, Duration::from_millis(10))
    }

    #[test]
    fn listed_sites_and_their_subdomains_are_blocked() {
        let rules = rules_for(&snapshot(&map(json!({ "blockedWebsites": ["example.com", "bad.net"] })), &Map::new()));
        assert_eq!(rules.verdict("example.com"), Verdict::Block);
        assert_eq!(rules.verdict("deep.sub.example.com"), Verdict::Block);
        assert_eq!(rules.verdict("example.org"), Verdict::Forward);
    }

    #[test]
    fn the_bundled_lists_block_known_sites_in_every_category_with_no_user_sites_at_all() {
        let rules = rules_for(&snapshot(&map(json!({ "blockedWebsites": [] })), &Map::new()));
        for name in ["pornhub.com", "www.xvideos.com", "bet365.com", "www.draftkings.com", "pokerstars.com", "doubleclick.net", "adservice.google.com"] {
            assert_eq!(rules.verdict(name), Verdict::Block, "{name}");
        }
    }

    #[test]
    fn a_whitelisted_site_is_forwarded_even_when_a_bundled_list_blocks_it() {
        let rules = rules_for(&snapshot(&map(json!({ "whitelistedWebsites": ["reddit.com", "bet365.com"] })), &Map::new()));
        for name in ["reddit.com", "www.reddit.com", "old.reddit.com", "bet365.com", "www.bet365.com"] {
            assert_eq!(rules.verdict(name), Verdict::Forward, "{name}");
        }
        assert_eq!(rules.verdict("x.com"), Verdict::Block);
        assert_eq!(rules.verdict("pornhub.com"), Verdict::Block);
    }

    #[test]
    fn whitelisting_never_opens_the_tor_vpn_or_search_engine_blocks() {
        let data = map(json!({ "whitelistedWebsites": ["torproject.org", "nordvpn.com", "yandex.com"] }));
        let rules = rules_for(&snapshot(&data, &map(json!({ "enforceSafeSearch": true }))));
        for name in ["torproject.org", "www.nordvpn.com", "yandex.com"] {
            assert_eq!(rules.verdict(name), Verdict::Block, "{name}");
        }
    }

    #[test]
    fn a_site_in_both_lists_by_hand_editing_stays_blocked() {
        let rules = rules_for(&snapshot(&map(json!({ "whitelistedWebsites": ["mine.example"], "blockedWebsites": ["mine.example"] })), &Map::new()));
        assert_eq!(rules.verdict("mine.example"), Verdict::Block);
    }

    #[test]
    fn changing_only_the_whitelist_makes_a_different_snapshot() {
        let without = snapshot(&map(json!({ "blockedWebsites": [] })), &Map::new());
        let with = snapshot(&map(json!({ "whitelistedWebsites": ["reddit.com"] })), &Map::new());
        assert_ne!(without, with);
    }

    #[test]
    fn the_mixed_content_sites_and_their_subdomains_are_blocked() {
        let rules = rules_for(&snapshot(&map(json!({ "blockedWebsites": [] })), &Map::new()));
        for name in ["x.com", "twitter.com", "www.reddit.com", "old.reddit.com", "i.redd.it", "pbs.twimg.com", "mastodon.social", "tumblr.com"] {
            assert_eq!(rules.verdict(name), Verdict::Block, "{name}");
        }
    }

    #[test]
    fn ordinary_sites_are_still_forwarded_with_the_bundled_lists_loaded() {
        let rules = rules_for(&snapshot(&map(json!({ "blockedWebsites": [] })), &Map::new()));
        for name in ["wikipedia.org", "en.wikipedia.org", "example.com", "github.com", "www.microsoft.com", "update.microsoft.com", "www.bbc.co.uk", "fonts.googleapis.com", "x.org", "reddit.org", "notx.com"] {
            assert_eq!(rules.verdict(name), Verdict::Forward, "{name}");
        }
    }

    #[test]
    fn removing_a_site_the_user_added_never_unblocks_a_bundled_one() {
        let with = rules_for(&snapshot(&map(json!({ "blockedWebsites": ["bet365.com", "mine.example"] })), &Map::new()));
        let without = rules_for(&snapshot(&map(json!({ "blockedWebsites": [] })), &Map::new()));
        assert_eq!(with.verdict("bet365.com"), Verdict::Block);
        assert_eq!(without.verdict("bet365.com"), Verdict::Block);
        assert_eq!(with.verdict("mine.example"), Verdict::Block);
        assert_eq!(without.verdict("mine.example"), Verdict::Forward);
    }

    #[test]
    fn search_engines_follow_the_safe_search_setting() {
        let data = map(json!({ "blockedWebsites": [] }));
        let off = rules_for(&snapshot(&data, &map(json!({ "enforceSafeSearch": false }))));
        assert_eq!(off.verdict("www.google.com"), Verdict::Forward);
        assert_eq!(off.verdict("search.yahoo.com"), Verdict::Forward);

        let on = rules_for(&snapshot(&data, &map(json!({ "enforceSafeSearch": true }))));
        assert_eq!(on.verdict("www.google.com"), Verdict::SafeSearch("forcesafesearch.google.com".to_string()));
        assert_eq!(on.verdict("google.co.uk"), Verdict::SafeSearch("forcesafesearch.google.com".to_string()));
        assert_eq!(on.verdict("bing.com"), Verdict::SafeSearch("strict.bing.com".to_string()));
        assert_eq!(on.verdict("duckduckgo.com"), Verdict::SafeSearch("safe.duckduckgo.com".to_string()));
        assert_eq!(on.verdict("search.brave.com"), Verdict::SafeSearch("forcesafe.search.brave.com".to_string()));
    }

    #[test]
    fn other_google_services_are_not_forced_to_safe_search() {
        let on = rules_for(&snapshot(&Map::new(), &map(json!({ "enforceSafeSearch": true }))));
        assert_eq!(on.verdict("accounts.google.com"), Verdict::Forward);
        assert_eq!(on.verdict("mail.google.com"), Verdict::Forward);
        assert_eq!(on.verdict("maps.google.com"), Verdict::Forward);
    }

    #[test]
    fn blocked_search_engines_are_blocked_with_subdomains() {
        let on = rules_for(&snapshot(&Map::new(), &map(json!({ "enforceSafeSearch": true }))));
        assert_eq!(on.verdict("yandex.com"), Verdict::Block);
        assert_eq!(on.verdict("images.yandex.com"), Verdict::Block);
        assert_eq!(on.verdict("search.yahoo.com"), Verdict::Block);
        assert_eq!(on.verdict("html.duckduckgo.com"), Verdict::Block);
        assert_eq!(on.verdict("mail.yahoo.com"), Verdict::Forward);
    }

    #[test]
    fn safe_search_defaults_to_off_when_the_setting_is_missing_or_wrong() {
        for preferences in [json!({}), json!({ "enforceSafeSearch": "yes" }), json!({ "enforceSafeSearch": null })] {
            let rules = rules_for(&snapshot(&Map::new(), &map(preferences)));
            assert_eq!(rules.verdict("bing.com"), Verdict::Forward);
        }
    }

    #[test]
    fn the_same_sites_in_another_order_or_with_repeats_are_one_snapshot() {
        let a = snapshot(&map(json!({ "blockedWebsites": ["b.com", "a.com", "b.com"] })), &Map::new());
        let b = snapshot(&map(json!({ "blockedWebsites": ["a.com", "b.com"] })), &Map::new());
        assert_eq!(a, b);
    }

    #[test]
    fn refresh_applies_changes_and_skips_when_nothing_changed() {
        let resolver = resolver();
        let source = FakeSource::new(json!(["example.com"]), false);
        let mut last = None;
        assert_eq!(refresh(&resolver, source.as_ref(), &mut last), Ok(true));
        assert_eq!(refresh(&resolver, source.as_ref(), &mut last), Ok(false));

        source.set(json!(["example.com", "other.org"]), false);
        assert_eq!(refresh(&resolver, source.as_ref(), &mut last), Ok(true));
        source.set(json!([]), false);
        assert_eq!(refresh(&resolver, source.as_ref(), &mut last), Ok(true));
        assert_eq!(last.unwrap().sites.len(), 0);
    }

    #[test]
    fn a_failed_read_keeps_the_earlier_rules_and_the_next_good_read_applies() {
        let resolver = resolver();
        let source = FakeSource::new(json!(["example.com"]), false);
        let mut last = None;
        refresh(&resolver, source.as_ref(), &mut last).unwrap();
        let before = last.clone();

        source.fail();
        assert!(refresh(&resolver, source.as_ref(), &mut last).is_err());
        assert_eq!(last, before);

        source.set(json!(["example.com", "new.org"]), false);
        assert_eq!(refresh(&resolver, source.as_ref(), &mut last), Ok(true));
    }

    #[test]
    fn windows_is_pointed_at_the_local_resolver_first_and_the_family_filter_second() {
        let (v4, v6) = dns_servers(true, Local { v4: true, v6: true });
        assert_eq!(v4, vec!["127.0.0.1", "185.228.168.168", "185.228.169.168"]);
        assert_eq!(v6, vec!["::1", "2a0d:2a00:1::", "2a0d:2a00:2::"]);

        let (v4, v6) = dns_servers(false, Local { v4: true, v6: true });
        assert_eq!(v4, vec!["127.0.0.1", "208.67.222.123", "208.67.220.123"]);
        assert_eq!(v6, vec!["::1", "2620:119:35::123", "2620:119:53::123"]);
    }

    #[test]
    fn without_a_local_resolver_windows_uses_only_the_family_filter() {
        for local in [Local::default(), Local { v4: false, v6: true }] {
            let (v4, _) = dns_servers(true, local);
            assert_eq!(v4, vec!["185.228.168.168", "185.228.169.168"]);
        }
        let (_, v6) = dns_servers(true, Local { v4: true, v6: false });
        assert!(!v6.contains(&"::1".to_string()));
        assert_eq!(v6.len(), 2);
    }

    #[test]
    fn the_resolver_forwards_to_the_family_filter_for_the_chosen_level() {
        let strict: Vec<String> = upstream(true).iter().map(|address| address.to_string()).collect();
        assert_eq!(strict, vec!["185.228.168.168:53", "185.228.169.168:53"]);
        let lenient: Vec<String> = upstream(false).iter().map(|address| address.to_string()).collect();
        assert_eq!(lenient, vec!["208.67.222.123:53", "208.67.220.123:53"]);
    }

    #[test]
    fn starting_runs_the_resolver_on_both_families_and_the_block_page() {
        let (mut runtime, log) = fresh_runtime(false, false, false);
        let local = runtime.start(true, FakeSource::new(json!([]), false));
        assert_eq!(local, Local { v4: true, v6: true });
        assert_eq!(runtime.local(), Some(local));
        assert_eq!(log.started.lock().unwrap().len(), 3);
        runtime.stop();
    }

    #[test]
    fn stopping_stops_everything_and_is_safe_to_repeat() {
        let (mut runtime, log) = fresh_runtime(false, false, false);
        runtime.start(true, FakeSource::new(json!([]), false));
        runtime.stop();
        runtime.stop();
        assert_eq!(log.stopped.lock().unwrap().len(), 3);
        assert_eq!(runtime.local(), None);
    }

    #[test]
    fn starting_again_stops_the_earlier_run_first() {
        let (mut runtime, log) = fresh_runtime(false, false, false);
        runtime.start(true, FakeSource::new(json!([]), false));
        runtime.start(false, FakeSource::new(json!([]), false));
        assert_eq!(log.stopped.lock().unwrap().len(), 3);
        assert_eq!(log.started.lock().unwrap().len(), 6);
        runtime.stop();
    }

    #[test]
    fn a_busy_ipv4_port_means_no_local_resolver_and_nothing_left_running() {
        let (mut runtime, log) = fresh_runtime(true, false, false);
        let local = runtime.start(true, FakeSource::new(json!([]), false));
        assert_eq!(local, Local::default());
        assert_eq!(runtime.local(), None);
        assert!(log.started.lock().unwrap().is_empty());
    }

    #[test]
    fn a_busy_ipv4_port_flags_dns_as_off_and_a_later_free_port_clears_it() {
        let (mut runtime, log) = fresh_runtime(false, false, false);
        log.v4_busy.store(true, Ordering::SeqCst);
        runtime.start(true, FakeSource::new(json!([]), false));
        assert!(runtime.is_off());
        runtime.tick();
        assert!(runtime.is_off());
        assert_eq!(runtime.local(), None);

        log.v4_busy.store(false, Ordering::SeqCst);
        runtime.tick();
        assert!(!runtime.is_off());
        assert_eq!(runtime.local(), Some(Local { v4: true, v6: true }));
        runtime.stop();
    }

    #[test]
    fn a_resolver_that_dies_is_restarted_and_the_flag_stays_clear() {
        let (mut runtime, log) = fresh_runtime(false, false, false);
        runtime.start(true, FakeSource::new(json!([]), false));
        log.dead.lock().unwrap().push("dns 127.0.0.1:53".to_string());
        log.dead.lock().unwrap().push("page".to_string());
        runtime.tick();
        assert!(!runtime.is_off());
        assert_eq!(log.started.lock().unwrap().len(), 6);
        assert_eq!(log.stopped.lock().unwrap().len(), 3);
        runtime.stop();
    }

    #[test]
    fn a_healthy_resolver_is_left_alone_by_the_check() {
        let (mut runtime, log) = fresh_runtime(false, false, false);
        runtime.start(true, FakeSource::new(json!([]), false));
        runtime.tick();
        runtime.tick();
        assert_eq!(log.started.lock().unwrap().len(), 3);
        assert!(log.stopped.lock().unwrap().is_empty());
        runtime.stop();
    }

    #[test]
    fn after_a_deliberate_stop_the_check_does_not_bring_it_back() {
        let (mut runtime, log) = fresh_runtime(false, false, false);
        runtime.start(true, FakeSource::new(json!([]), false));
        runtime.stop();
        runtime.tick();
        assert_eq!(log.started.lock().unwrap().len(), 3);
        assert_eq!(runtime.local(), None);
        assert!(!runtime.is_off());
    }

    #[test]
    fn a_busy_ipv6_port_or_block_page_port_is_tolerated() {
        let (mut runtime, _) = fresh_runtime(false, true, false);
        assert_eq!(runtime.start(true, FakeSource::new(json!([]), false)), Local { v4: true, v6: false });
        runtime.stop();

        let (mut runtime, log) = fresh_runtime(false, false, true);
        assert_eq!(runtime.start(true, FakeSource::new(json!([]), false)), Local { v4: true, v6: true });
        assert_eq!(log.started.lock().unwrap().len(), 2);
        runtime.stop();
    }

    #[test]
    fn the_running_resolver_keeps_reading_the_source_until_stopped() {
        let (mut runtime, _) = fresh_runtime(false, false, false);
        let source = FakeSource::new(json!(["example.com"]), false);
        runtime.start(true, source.clone());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while source.reads.load(Ordering::SeqCst) < 4 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(source.reads.load(Ordering::SeqCst) >= 4);
        runtime.stop();
        let after = source.reads.load(Ordering::SeqCst);
        thread::sleep(Duration::from_millis(60));
        assert_eq!(source.reads.load(Ordering::SeqCst), after);
    }

    #[test]
    fn an_unreadable_source_at_start_still_starts_the_resolver() {
        let (mut runtime, _) = fresh_runtime(false, false, false);
        let source = FakeSource::new(json!([]), false);
        source.fail();
        assert_eq!(runtime.start(true, source), Local { v4: true, v6: true });
        runtime.stop();
    }
}

#[cfg(test)]
mod live {
    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    #[ignore]
    fn live_run_the_runtime_on_the_real_ports() {
        let dir = std::path::PathBuf::from(std::env::var("EAGLE_RT_DIR").expect("EAGLE_RT_DIR"));
        let seconds: u64 = std::env::var("EAGLE_RT_SECONDS").ok().and_then(|value| value.parse().ok()).unwrap_or(60);
        let source: Arc<dyn Source> = Arc::new(FileSource {
            block_data: dir.join("blockData.json"),
            preferences: dir.join("savedPreferences.json"),
        });
        let local = start(true, source);
        println!("local resolver: {:?}", local);
        let change = |sites: Value, safe_search: bool| {
            crate::write_json_map(&dir.join("blockData.json"), &map(serde_json::json!({ "blockedWebsites": sites }))).unwrap();
            crate::write_json_map(&dir.join("savedPreferences.json"), &map(serde_json::json!({ "enforceSafeSearch": safe_search })))
                .unwrap();
        };
        change(serde_json::json!(["wikipedia.org"]), true);
        thread::sleep(Duration::from_secs(seconds / 3));
        change(serde_json::json!(["wikipedia.org", "example.org"]), false);
        println!("phase 2 written");
        thread::sleep(Duration::from_secs(seconds / 3));
        change(serde_json::json!(["example.org"]), false);
        println!("phase 3 written");
        thread::sleep(Duration::from_secs(seconds / 3));
        stop();
    }

    #[test]
    #[ignore]
    fn live_flag_while_another_program_holds_port_53() {
        let dir = std::path::PathBuf::from(std::env::var("EAGLE_RT_DIR").expect("EAGLE_RT_DIR"));
        let source: Arc<dyn Source> = Arc::new(FileSource {
            block_data: dir.join("blockData.json"),
            preferences: dir.join("savedPreferences.json"),
        });
        let local = start(true, source);
        println!("first start: {:?}, off = {}", local, is_off());
        assert_eq!(local, Local::default());
        assert!(is_off());
        let began = std::time::Instant::now();
        while is_off() && began.elapsed() < Duration::from_secs(40) {
            thread::sleep(Duration::from_millis(500));
        }
        println!("flag cleared after {:?}, off = {}", began.elapsed(), is_off());
        assert!(!is_off());
        stop();
    }

    #[test]
    #[ignore]
    fn live_a_crashed_resolver_is_restarted_and_answers_again() {
        use crate::dns_sinkhole::build_query;
        let dir = std::path::PathBuf::from(std::env::var("EAGLE_RT_DIR").expect("EAGLE_RT_DIR"));
        let source: Arc<dyn Source> = Arc::new(FileSource {
            block_data: dir.join("blockData.json"),
            preferences: dir.join("savedPreferences.json"),
        });
        let ask = || -> bool {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
            if socket.send_to(&build_query(0x1234, "wikipedia.org", 1), "127.0.0.1:53").is_err() {
                return false;
            }
            let mut buffer = [0u8; 512];
            socket.recv_from(&mut buffer).is_ok()
        };
        let local = start(true, source);
        println!("started: {:?}, answers: {}", local, ask());
        assert!(ask());

        RUNTIME.lock().unwrap().crash_resolver();
        let crashed_at = std::time::Instant::now();
        let mut down_seen = false;
        while crashed_at.elapsed() < Duration::from_secs(2) {
            if !ask() {
                down_seen = true;
                break;
            }
        }
        println!("resolver seen down after the crash: {down_seen} ({:?})", crashed_at.elapsed());
        assert!(down_seen);

        let mut back_after = None;
        while crashed_at.elapsed() < Duration::from_secs(20) {
            if ask() {
                back_after = Some(crashed_at.elapsed());
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        println!("answering again after {:?}, flag off = {}", back_after, is_off());
        assert!(back_after.is_some());
        assert!(!is_off());
        stop();
    }

    #[test]
    #[ignore]
    fn live_write_the_windows_dns_scripts() {
        let dir = std::path::PathBuf::from(std::env::var("EAGLE_RT_DIR").expect("EAGLE_RT_DIR"));
        let interface = crate::get_active_interface_name().expect("interface");
        let local = Local { v4: true, v6: true };
        let (v4, v6) = dns_servers(true, local);
        let servers: Vec<&str> = v4.iter().chain(v6.iter()).map(String::as_str).collect();
        let apply = format!("{} && {}", crate::safe_dns_command(&interface, true, local), crate::nrpt_command(&servers));
        std::fs::write(dir.join("apply.cmd"), apply).unwrap();
        std::fs::write(dir.join("interface.txt"), interface).unwrap();
    }
}
