use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::dns_sinkhole::{Resolver, Upstream};
use crate::{dns_runtime, firewall_sync, service};

fn map(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

fn everything_on(signed_out: bool) -> Map<String, Value> {
    map(json!({
        crate::PROTECTIVE_DNS_KEY: true, crate::CONTENT_KEY: true, crate::WATCHDOG_KEY: true,
        crate::SCREEN_KEY: true, crate::SIGNED_OUT_KEY: signed_out
    }))
}

#[test]
fn nothing_is_enforced_while_signed_out() {
    let preferences = everything_on(true);
    for key in [crate::WATCHDOG_KEY, crate::SCREEN_KEY, crate::CONTENT_KEY] {
        assert!(!crate::enforced(&preferences, key));
    }
    assert!(!crate::tamper_protection_on(&preferences));
    assert!(!crate::content_protection_on(&preferences));
    assert!(!crate::requires_supported_browser(&preferences));
    assert!(firewall_sync::wanted_features(&preferences).is_empty());
    assert!(!service::relaunch_wanted(Some(&Value::Object(preferences).to_string())));
}

#[test]
fn the_same_settings_are_enforced_while_signed_in() {
    let preferences = everything_on(false);
    assert!(crate::enforced(&preferences, crate::SCREEN_KEY));
    assert!(crate::tamper_protection_on(&preferences));
    assert!(crate::content_protection_on(&preferences));
    assert!(crate::requires_supported_browser(&preferences));
    assert!(!firewall_sync::wanted_features(&preferences).is_empty());
    assert!(service::relaunch_wanted(Some(&Value::Object(preferences).to_string())));
}

#[test]
fn enforcement_only_stops_through_a_logout_or_at_no_delay() {
    let signed_in = everything_on(false);
    let signed_out = everything_on(true);
    assert!(service::rejects_weakening(&signed_in, &signed_out).is_some());

    for (key, value) in [(crate::LOGOUT_UNLOCKED, json!(true)), ("delayTimeOut", json!(0))] {
        let mut old = signed_in.clone();
        old.insert(key.to_string(), value);
        let mut new = old.clone();
        new.insert(crate::SIGNED_OUT_KEY.to_string(), json!(true));
        assert!(service::rejects_weakening(&old, &new).is_none(), "{key}");
    }
    assert!(service::rejects_weakening(&signed_out, &signed_in).is_none());
}

#[test]
fn only_an_automatic_start_stays_closed_while_signed_out() {
    let started = |arguments: &[&str], signed_out| {
        crate::stays_closed(arguments.iter().map(|argument| argument.to_string()), &everything_on(signed_out))
    };
    assert!(started(&["app.exe", crate::AUTOSTART_ARG], true));
    assert!(!started(&["app.exe", crate::AUTOSTART_ARG], false));
    assert!(!started(&["app.exe"], true));
}

#[test]
fn every_automatic_start_says_it_is_automatic() {
    let exe = r"C:\Program Files\EagleBlocker\eagleblocker.exe";
    let entry = crate::autostart_entry(&format!("\"{exe}\""));
    assert_eq!(entry, format!("\"{exe}\" --autostart"));
    assert_eq!(crate::startup_target(&entry), exe);
    assert_eq!(crate::startup_target(&format!("\"{exe}\"")), exe);

    let setup = crate::startup_setup_command(&format!("\"{exe}\""));
    let escaped = format!(r#""\"{exe}\" --autostart""#);
    assert_eq!(setup.matches(&escaped).count(), 2);
}

struct Lists(Mutex<bool>);

impl dns_runtime::Source for Lists {
    fn read(&self) -> Result<(Map<String, Value>, Map<String, Value>), String> {
        let signed_out = *self.0.lock().unwrap();
        Ok((map(json!({ "blockedWebsites": ["blocked.example"] })), everything_on(signed_out)))
    }
}

struct Asked(Arc<Mutex<Vec<SocketAddr>>>);

impl Upstream for Asked {
    fn exchange(&self, server: &SocketAddr, _: &[u8], _: bool, _: Duration) -> Option<Vec<u8>> {
        self.0.lock().unwrap().push(*server);
        Some(Vec::new())
    }
}

fn query(name: &str) -> Vec<u8> {
    let mut packet = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    packet
}

#[test]
fn lookups_go_unfiltered_while_signed_out_and_are_filtered_again_after() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let resolver = Resolver::with_transport(
        dns_runtime::upstream(true),
        Box::new(Asked(Arc::clone(&asked))),
        Ipv4Addr::LOCALHOST,
        Ipv6Addr::LOCALHOST,
        Duration::from_millis(10),
    );
    let source = Lists(Mutex::new(false));
    let mut last = None;
    let blocked = query("blocked.example");
    let mut ask = |signed_out: bool| {
        *source.0.lock().unwrap() = signed_out;
        dns_runtime::refresh(&resolver, &source, &mut last).unwrap();
        asked.lock().unwrap().clear();
        resolver.handle(&blocked, false);
        asked.lock().unwrap().first().map(|server| server.ip().to_string())
    };

    assert_eq!(ask(false), None);
    assert_eq!(ask(true), Some("1.1.1.1".to_string()));
    assert_eq!(ask(false), None);
}
