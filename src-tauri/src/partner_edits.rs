use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::{app_rules, overlay_guard, overlay_message, site_rules};

pub const MAX_EDITS: usize = 100;
const MAX_SUMMARY_LINES: usize = 20;
const MAX_SUMMARY_CHARS: usize = 1900;
const MAX_DELAY_MS: u64 = 365 * 24 * 60 * 60 * 1000;
const APPS: (&str, &str) = ("blockedApps", "allowedForUnblockApps");
const SITES: (&str, &str) = ("blockedWebsites", "allowedForUnblockWebsites");
const TURN_ON_ORDER: [&str; 4] = [crate::WATCHDOG_KEY, crate::CONTENT_KEY, crate::SCREEN_KEY, crate::NEW_INSTALLS_KEY];
const TURN_OFF_ORDER: [&str; 4] = [crate::CONTENT_KEY, crate::WATCHDOG_KEY, crate::SCREEN_KEY, crate::NEW_INSTALLS_KEY];

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Edit {
    Switch { key: String, on: bool },
    StrictDns { strict: bool },
    Delay { ms: u64 },
    OverlayTimeout { ms: u64 },
    OverlayMessage { message: String },
    Website { site: String, allowed: bool, add: bool },
    App { process_name: String, display_name: String, path: String, add: bool },
    Limit { process_name: String, display_name: String, minutes: u64, days: String },
    RemoveLimit { process_name: String },
}

fn switch_name(key: &str) -> Option<&'static str> {
    match key {
        crate::WATCHDOG_KEY => Some("Settings and App Protection"),
        crate::CONTENT_KEY => Some("Content Protection"),
        crate::SCREEN_KEY => Some("Protection via screen capture"),
        crate::NEW_INSTALLS_KEY => Some("Block new installations"),
        _ => None,
    }
}

fn named(display: &str, process: &str) -> String {
    let display = display.trim();
    if display.is_empty() { process.trim().to_string() } else { display.to_string() }
}

pub fn check(edit: &Edit) -> Result<Edit, String> {
    let site_of = |site: &str| crate::normalize_host(site).ok_or_else(|| format!("'{site}' is not a website"));
    let app_of = |process: &str| match process.trim() {
        "" => Err("no app was given".to_string()),
        process if process.len() > 260 => Err("that app name is too long".to_string()),
        process => Ok(process.to_string()),
    };
    Ok(match edit {
        Edit::Switch { key, .. } => {
            switch_name(key).ok_or("this setting cannot be changed by a partner")?;
            edit.clone()
        }
        Edit::Delay { ms } if *ms > MAX_DELAY_MS => return Err("that delay is too long".to_string()),
        Edit::OverlayTimeout { ms } => {
            overlay_guard::option_of(&Value::from(*ms)).ok_or("that block screen time is not one of the choices")?;
            edit.clone()
        }
        Edit::OverlayMessage { message } => Edit::OverlayMessage { message: overlay_message::check(message)? },
        Edit::Website { site, allowed, add } => Edit::Website { site: site_of(site)?, allowed: *allowed, add: *add },
        Edit::App { process_name, display_name, path, add } => Edit::App {
            process_name: app_of(process_name)?,
            display_name: named(display_name, process_name),
            path: path.clone(),
            add: *add,
        },
        Edit::Limit { process_name, display_name, minutes, days } => {
            let process_name = app_of(process_name)?;
            app_rules::set_limit(&mut Map::new(), &process_name, display_name, *minutes, days, 0)?;
            Edit::Limit { display_name: named(display_name, &process_name), process_name, minutes: *minutes, days: days.clone() }
        }
        Edit::RemoveLimit { process_name } => Edit::RemoveLimit { process_name: app_of(process_name)? },
        _ => edit.clone(),
    })
}

fn duration(ms: u64) -> String {
    let units = [(86_400_000, "day"), (3_600_000, "hour"), (60_000, "minute"), (1_000, "second")];
    let (size, name) = units.into_iter().find(|(size, _)| ms >= *size).unwrap_or(units[3]);
    let count = (ms as f64 / size as f64 * 10.0).round() / 10.0;
    format!("{count} {name}{}", if count == 1.0 { "" } else { "s" })
}

pub fn describe(edit: &Edit) -> String {
    match edit {
        Edit::Switch { key, on } => {
            format!("{} turned {}", switch_name(key).unwrap_or(key), if *on { "on" } else { "off" })
        }
        Edit::StrictDns { strict } => format!("DNS filtering set to {}", if *strict { "Strict" } else { "Standard" }),
        Edit::Delay { ms } => format!("Delay set to {}", duration(*ms)),
        Edit::OverlayTimeout { ms } => format!("Block screen time set to {}", duration(*ms)),
        Edit::OverlayMessage { .. } => "Block screen message changed".to_string(),
        Edit::Website { site, allowed, add } => format!(
            "{site} {} {} websites",
            if *add { "added to" } else { "removed from" },
            if *allowed { "allowed" } else { "blocked" }
        ),
        Edit::App { display_name, add, .. } => {
            format!("{display_name} {} blocked apps", if *add { "added to" } else { "removed from" })
        }
        Edit::Limit { display_name, minutes, .. } => {
            format!("Limit for {display_name} set to {} a day", duration(minutes * 60_000))
        }
        Edit::RemoveLimit { process_name } => format!("Limit for {process_name} removed"),
    }
}

pub fn summary(edits: &[Edit]) -> String {
    let mut lines: Vec<String> = edits.iter().take(MAX_SUMMARY_LINES).map(describe).collect();
    if edits.len() > MAX_SUMMARY_LINES {
        lines.push(format!("and {} more", edits.len() - MAX_SUMMARY_LINES));
    }
    lines.join("\n").chars().take(MAX_SUMMARY_CHARS).collect()
}

fn name_of(entry: &Value) -> String {
    entry
        .as_str()
        .or_else(|| entry.get("processName").and_then(Value::as_str))
        .unwrap_or_default()
        .trim()
        .to_lowercase()
}

fn take(data: &mut Map<String, Value>, key: &str, name: &str) -> Vec<Value> {
    let name = name.trim().to_lowercase();
    let list = crate::list_mut(data, key);
    let (taken, kept): (Vec<Value>, Vec<Value>) = list.drain(..).partition(|entry| name_of(entry) == name);
    *list = kept;
    taken
}

fn add_entry(data: &mut Map<String, Value>, key: &str, entry: Value) {
    let list = crate::list_mut(data, key);
    if !list.iter().any(|existing| name_of(existing) == name_of(&entry)) {
        list.push(entry);
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Failure {
    pub edit: Option<Edit>,
    pub message: String,
}

impl Failure {
    fn of(edit: &Edit, reason: String) -> Failure {
        Failure { edit: Some(edit.clone()), message: format!("{}: {reason}", describe(edit)) }
    }
}

pub fn edit_key(edit: &Edit) -> String {
    match edit {
        Edit::Switch { key, .. } => format!("switch:{key}"),
        Edit::StrictDns { .. } => "strictDns".to_string(),
        Edit::Delay { .. } => "delay".to_string(),
        Edit::OverlayTimeout { .. } => "overlayTimeout".to_string(),
        Edit::OverlayMessage { .. } => "overlayMessage".to_string(),
        Edit::Website { site, allowed, .. } => format!("website:{allowed}:{site}"),
        Edit::App { process_name, .. } => format!("app:{}", process_name.to_lowercase()),
        Edit::Limit { process_name, .. } | Edit::RemoveLimit { process_name } => {
            format!("limit:{}", process_name.to_lowercase())
        }
    }
}

pub struct ListChange {
    pub releasing: Map<String, Value>,
    pub next: Map<String, Value>,
    pub failures: Vec<Failure>,
}

pub fn change_lists(current: &Map<String, Value>, edits: &[Edit]) -> ListChange {
    let mut next = current.clone();
    let mut released: Vec<((&str, &str), Value)> = Vec::new();
    let mut failures = Vec::new();
    for edit in edits {
        let done = match edit {
            Edit::Website { site, allowed: false, add: true } => site_rules::may_block(&next, site)
                .map(|_| add_entry(&mut next, SITES.0, Value::from(site.as_str()))),
            Edit::Website { site, allowed: false, add: false } => {
                released.extend(take(&mut next, SITES.0, site).into_iter().map(|entry| (SITES, entry)));
                Ok(())
            }
            Edit::Website { site, allowed: true, add: true } => site_rules::whitelist_add(&mut next, site, 0).map(|_| ()),
            Edit::Website { site, allowed: true, add: false } => {
                site_rules::whitelist_remove(&mut next, site);
                Ok(())
            }
            Edit::App { process_name, display_name, path, add: true } => {
                let app = json!({ "processName": process_name, "displayName": display_name, "path": path });
                add_entry(&mut next, APPS.0, app);
                Ok(())
            }
            Edit::App { process_name, add: false, .. } => {
                released.extend(take(&mut next, APPS.0, process_name).into_iter().map(|entry| (APPS, entry)));
                Ok(())
            }
            Edit::Limit { process_name, display_name, minutes, days } => {
                app_rules::set_limit(&mut next, process_name, display_name, *minutes, days, 0)
            }
            Edit::RemoveLimit { process_name } => app_rules::remove_limit(&mut next, process_name, 0),
            _ => Ok(()),
        };
        if let Err(e) = done {
            failures.push(Failure::of(edit, e));
        }
    }
    let mut releasing = current.clone();
    for ((_, allowed), entry) in released {
        take(&mut next, allowed, &name_of(&entry));
        add_entry(&mut releasing, allowed, entry);
    }
    ListChange { releasing, next, failures }
}

pub trait Target {
    fn preferences(&self) -> Result<Map<String, Value>, String>;
    fn blocks(&self) -> Result<Map<String, Value>, String>;
    fn write_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String>;
    fn turn_on(&self, key: &str) -> Result<(), String>;
    fn turn_off(&self, key: &str) -> Result<(), String>;
    fn set_delay(&self, ms: u64) -> Result<(), String>;
    fn set_overlay_timeout(&self, ms: u64) -> Result<(), String>;
    fn set_overlay_message(&self, message: &str) -> Result<(), String>;
    fn set_strict_dns(&self, strict: bool) -> Result<(), String>;
}

fn apply_lists(target: &dyn Target, edits: &[Edit]) -> Result<Vec<Failure>, String> {
    let current = target.blocks()?;
    let change = change_lists(&current, edits);
    if change.next != current {
        if change.releasing != current {
            target.write_blocks(&change.releasing)?;
        }
        target.write_blocks(&change.next)?;
    }
    Ok(change.failures)
}

fn switches<'a>(edits: &'a [Edit], order: [&'a str; 4], wanted: bool) -> impl Iterator<Item = &'a Edit> {
    order.into_iter().filter_map(move |key| {
        let last = edits.iter().rev().find(|edit| matches!(edit, Edit::Switch { key: found, .. } if found == key));
        last.filter(|edit| matches!(edit, Edit::Switch { on, .. } if *on == wanted))
    })
}

pub fn apply(edits: &[Edit], target: &dyn Target) -> Vec<Failure> {
    let mut failures = Vec::new();
    let mut checked = Vec::new();
    for edit in edits.iter().take(MAX_EDITS) {
        match check(edit) {
            Ok(edit) => checked.push(edit),
            Err(e) => failures.push(Failure::of(edit, e)),
        }
    }
    match apply_lists(target, &checked) {
        Ok(found) => failures.extend(found),
        Err(e) => failures.extend(
            checked
                .iter()
                .filter(|edit| matches!(edit, Edit::Website { .. } | Edit::App { .. } | Edit::Limit { .. } | Edit::RemoveLimit { .. }))
                .map(|edit| Failure::of(edit, e.clone())),
        ),
    }
    let values = checked.iter().filter(|edit| {
        matches!(edit, Edit::StrictDns { .. } | Edit::Delay { .. } | Edit::OverlayTimeout { .. } | Edit::OverlayMessage { .. })
    });
    let ordered = switches(&checked, TURN_ON_ORDER, true)
        .chain(values)
        .chain(switches(&checked, TURN_OFF_ORDER, false));
    for edit in ordered {
        let done = match edit {
            Edit::Switch { key, on } => target.preferences().and_then(|preferences| {
                let is_on = preferences.get(key).and_then(Value::as_bool).unwrap_or(false);
                match (is_on, *on) {
                    (false, true) => target.turn_on(key),
                    (true, false) => target.turn_off(key),
                    _ => Ok(()),
                }
            }),
            Edit::StrictDns { strict } => target.set_strict_dns(*strict),
            Edit::Delay { ms } => target.set_delay(*ms),
            Edit::OverlayTimeout { ms } => target.set_overlay_timeout(*ms),
            Edit::OverlayMessage { message } => target.set_overlay_message(message),
            _ => Ok(()),
        };
        if let Err(e) = done {
            failures.push(Failure::of(edit, e));
        }
    }
    failures
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    pub(crate) struct FakeTarget {
        pub(crate) preferences: Map<String, Value>,
        pub(crate) blocks: RefCell<Map<String, Value>>,
        pub(crate) writes: RefCell<Vec<Map<String, Value>>>,
        pub(crate) done: RefCell<Vec<String>>,
        pub(crate) failing: &'static str,
    }

    impl FakeTarget {
        fn did(&self, what: String) -> Result<(), String> {
            if !self.failing.is_empty() && what.contains(self.failing) {
                return Err("denied".to_string());
            }
            self.done.borrow_mut().push(what);
            Ok(())
        }
    }

    impl Target for FakeTarget {
        fn preferences(&self) -> Result<Map<String, Value>, String> {
            Ok(self.preferences.clone())
        }

        fn blocks(&self) -> Result<Map<String, Value>, String> {
            Ok(self.blocks.borrow().clone())
        }

        fn write_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String> {
            let old = self.blocks.borrow().clone();
            if let Some(reason) = crate::service::rejects_unblocking(&old, blocks, 180_000) {
                return Err(reason.to_string());
            }
            self.writes.borrow_mut().push(blocks.clone());
            *self.blocks.borrow_mut() = blocks.clone();
            Ok(())
        }

        fn turn_on(&self, key: &str) -> Result<(), String> {
            self.did(format!("on {key}"))
        }

        fn turn_off(&self, key: &str) -> Result<(), String> {
            self.did(format!("off {key}"))
        }

        fn set_delay(&self, ms: u64) -> Result<(), String> {
            self.did(format!("delay {ms}"))
        }

        fn set_overlay_timeout(&self, ms: u64) -> Result<(), String> {
            self.did(format!("overlay {ms}"))
        }

        fn set_overlay_message(&self, message: &str) -> Result<(), String> {
            self.did(format!("message {message}"))
        }

        fn set_strict_dns(&self, strict: bool) -> Result<(), String> {
            self.did(format!("strict {strict}"))
        }
    }

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn switch(key: &str, on: bool) -> Edit {
        Edit::Switch { key: key.to_string(), on }
    }

    fn site(site: &str, allowed: bool, add: bool) -> Edit {
        Edit::Website { site: site.to_string(), allowed, add }
    }

    fn app(name: &str, add: bool) -> Edit {
        Edit::App { process_name: name.to_string(), display_name: "Game".to_string(), path: String::new(), add }
    }

    #[test]
    fn edits_travel_as_tagged_camel_case_json() {
        let edit = app("game.exe", true);
        let sent = serde_json::to_value(&edit).unwrap();
        assert_eq!(sent, json!({ "type": "app", "processName": "game.exe", "displayName": "Game", "path": "", "add": true }));
        assert_eq!(serde_json::from_value::<Edit>(sent).unwrap(), edit);
    }

    #[test]
    fn only_known_settings_and_values_are_accepted() {
        assert!(check(&switch(crate::CONTENT_KEY, false)).is_ok());
        assert!(check(&switch(crate::SERVICE_KEY, false)).is_err());
        assert!(check(&switch(crate::SIGNED_OUT_KEY, true)).is_err());
        assert!(check(&Edit::OverlayTimeout { ms: 1234 }).is_err());
        assert!(check(&Edit::Delay { ms: u64::MAX }).is_err());
        assert!(check(&site("not a website", false, true)).is_err());
        assert!(check(&app("  ", true)).is_err());
        let limit = Edit::Limit { process_name: "a.exe".into(), display_name: String::new(), minutes: 0, days: "TTTTTTT".into() };
        assert!(check(&limit).is_err());
        assert_eq!(check(&site("HTTPS://www.Example.com/page", false, true)).unwrap(), site("example.com", false, true));
    }

    #[test]
    fn a_blocked_entry_is_released_before_it_is_removed() {
        let target = FakeTarget {
            blocks: RefCell::new(map(json!({
                "blockedWebsites": ["a.com", "b.com"],
                "blockedApps": [{ "processName": "Game.exe" }]
            }))),
            ..FakeTarget::default()
        };
        assert!(apply(&[site("a.com", false, false), app("game.exe", false)], &target).is_empty());
        let end = target.blocks.borrow().clone();
        assert_eq!(end["blockedWebsites"], json!(["b.com"]));
        assert_eq!(end["blockedApps"], json!([]));
        assert_eq!(end["allowedForUnblockWebsites"], json!([]));
        assert_eq!(end["allowedForUnblockApps"], json!([]));
        assert_eq!(target.writes.borrow().len(), 2);
    }

    #[test]
    fn adding_writes_once_and_limits_and_allowed_sites_are_changed() {
        let target = FakeTarget::default();
        let limit = Edit::Limit { process_name: "game.exe".into(), display_name: "Game".into(), minutes: 30, days: "TTTTTTT".into() };
        let edits = [site("bad.com", false, true), site("good.com", true, true), app("game.exe", true), limit];
        assert!(apply(&edits, &target).is_empty());
        let end = target.blocks.borrow().clone();
        assert_eq!(end["blockedWebsites"], json!(["bad.com"]));
        assert_eq!(end["whitelistedWebsites"], json!(["good.com"]));
        assert_eq!(end["blockedApps"][0]["processName"], "game.exe");
        assert_eq!(end["appUsageLimits"][0]["minutes"], 30);
        assert_eq!(target.writes.borrow().len(), 1);
        assert!(apply(&[Edit::RemoveLimit { process_name: "game.exe".into() }], &target).is_empty());
        assert_eq!(target.blocks.borrow()["appUsageLimits"], json!([]));
    }

    #[test]
    fn protections_turn_on_in_order_and_off_in_reverse_and_only_when_they_differ() {
        let target = FakeTarget::default();
        apply(&[switch(crate::CONTENT_KEY, true), switch(crate::WATCHDOG_KEY, true)], &target);
        assert_eq!(*target.done.borrow(), [format!("on {}", crate::WATCHDOG_KEY), format!("on {}", crate::CONTENT_KEY)]);

        let target = FakeTarget {
            preferences: map(json!({ crate::WATCHDOG_KEY: true, crate::CONTENT_KEY: true })),
            ..FakeTarget::default()
        };
        apply(&[switch(crate::WATCHDOG_KEY, false), switch(crate::CONTENT_KEY, false), switch(crate::SCREEN_KEY, false)], &target);
        assert_eq!(*target.done.borrow(), [format!("off {}", crate::CONTENT_KEY), format!("off {}", crate::WATCHDOG_KEY)]);
    }

    #[test]
    fn a_change_that_fails_is_reported_and_the_rest_still_apply() {
        let target = FakeTarget { failing: "delay", ..FakeTarget::default() };
        let failures = apply(&[Edit::Delay { ms: 60_000 }, Edit::StrictDns { strict: true }], &target);
        let failed = Edit::Delay { ms: 60_000 };
        assert_eq!(edit_key(&failed), "delay");
        assert_eq!(failures, [Failure { edit: Some(failed), message: "Delay set to 1 minute: denied".to_string() }]);
        assert_eq!(*target.done.borrow(), ["strict true"]);
    }

    #[test]
    fn the_summary_lists_each_change_and_stays_short() {
        assert_eq!(
            summary(&[switch(crate::SCREEN_KEY, true), site("a.com", false, false)]),
            "Protection via screen capture turned on\na.com removed from blocked websites"
        );
        let many: Vec<Edit> = (0..25).map(|index| site(&format!("site{index}.com"), false, true)).collect();
        assert!(summary(&many).ends_with("and 5 more"));
    }
}
