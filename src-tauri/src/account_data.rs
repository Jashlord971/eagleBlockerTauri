use serde_json::{json, Map, Value};

use crate::{app_rules, live_sync, overlay_guard, site_rules};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Protection {
    Dns,
    Watchdog,
    Content,
    Screen,
}

impl Protection {
    const TURN_ON: [Protection; 4] = [Self::Dns, Self::Watchdog, Self::Content, Self::Screen];

    fn key(self) -> &'static str {
        match self {
            Self::Dns => crate::PROTECTIVE_DNS_KEY,
            Self::Watchdog => crate::WATCHDOG_KEY,
            Self::Content => crate::CONTENT_KEY,
            Self::Screen => crate::SCREEN_KEY,
        }
    }
}

const KEPT_AT_SIGN_OUT: [&str; 8] = [
    crate::SERVICE_KEY,
    crate::PROTECTIVE_DNS_KEY,
    crate::WATCHDOG_KEY,
    crate::CONTENT_KEY,
    crate::SCREEN_KEY,
    crate::DNS_STRICT,
    crate::DNS_BEFORE,
    crate::SIGNED_OUT_KEY,
];

const COUNTDOWN_FLAGS: [&str; 2] = [crate::DELAY_UNLOCKED, overlay_guard::UNLOCKED_KEY];
const ACCOUNT_DATA: [&str; 5] =
    ["appUsage.json", "accountability.json", "live_sync.json", "overview_cache.json", crate::accountability::MENTEE_APPS_FILE];
const ALLOWED: [(&str, &str); 2] = [
    ("blockedApps", "allowedForUnblockApps"),
    ("blockedWebsites", "allowedForUnblockWebsites"),
];
const LISTS: [&str; 4] = ["blockedWebsites", "blockedApps", site_rules::WHITELIST, app_rules::LIMITS];

pub trait Device {
    fn preferences(&self) -> Result<Map<String, Value>, String>;
    fn blocks(&self) -> Result<Map<String, Value>, String>;
    fn write_preferences(&self, preferences: &Map<String, Value>) -> Result<(), String>;
    fn write_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String>;
    fn turn_on(&self, protection: Protection, strict_dns: bool) -> Result<(), String>;
    fn remove(&self, file: &str) -> Result<(), String>;
    fn release_dns(&self) -> Result<(), String>;
    fn restore_dns(&self, strict_dns: bool);
    fn stop_blocking(&self);
    fn start_blocking(&self);
}

fn on(preferences: &Map<String, Value>, key: &str) -> bool {
    preferences.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn set(device: &dyn Device, changes: &[(&str, Value)]) -> Result<(), String> {
    let mut preferences = device.preferences()?;
    for (key, value) in changes {
        preferences.insert(key.to_string(), value.clone());
    }
    device.write_preferences(&preferences)
}

fn replace_blocks(device: &dyn Device, next: &Map<String, Value>) -> Result<(), String> {
    let mut releasing = device.blocks()?;
    for (blocked, allowed) in ALLOWED {
        let entries = releasing.get(blocked).cloned().unwrap_or_else(|| json!([]));
        releasing.insert(allowed.to_string(), entries);
    }
    device.write_blocks(&releasing)?;
    device.write_blocks(next)
}

pub fn sign_out(device: &dyn Device) -> Result<(), String> {
    set(device, &COUNTDOWN_FLAGS.map(|flag| (flag, json!(true))))?;
    set(device, &[(crate::LOGOUT_UNLOCKED, json!(true))])?;
    set(device, &[(crate::SIGNED_OUT_KEY, json!(true))])?;
    device.stop_blocking();
    replace_blocks(device, &Map::new())?;
    if on(&device.preferences()?, crate::PROTECTIVE_DNS_KEY) {
        set(device, &[(crate::DNS_UNLOCKED, json!(true))])?;
        if let Err(e) = device.release_dns() {
            eprintln!("logout: could not put the DNS back to automatic: {e}");
        }
    }
    let mut kept = device.preferences()?;
    kept.retain(|key, _| KEPT_AT_SIGN_OUT.contains(&key.as_str()));
    device.write_preferences(&kept)?;
    for file in ACCOUNT_DATA {
        device.remove(file)?;
    }
    device.start_blocking();
    Ok(())
}

pub fn resume(device: &dyn Device) -> Result<(), String> {
    let before = device.preferences()?;
    set(device, &[(crate::SIGNED_OUT_KEY, json!(false)), (crate::LOGOUT_UNLOCKED, json!(false))])?;
    if crate::signed_out(&before) && on(&before, crate::PROTECTIVE_DNS_KEY) {
        device.restore_dns(before.get(crate::DNS_STRICT).and_then(Value::as_bool).unwrap_or(false));
    }
    device.start_blocking();
    Ok(())
}

fn adopt_lists(device: &dyn Device, lists: &Value) -> Result<(), String> {
    let mut next = device.blocks()?;
    for list in LISTS {
        next.insert(list.to_string(), Value::Array(live_sync::entries(lists.get(list))));
    }
    for (_, allowed) in ALLOWED {
        next.insert(allowed.to_string(), json!([]));
    }
    replace_blocks(device, &next)
}

pub fn adopt(device: &dyn Device, account: &Value) -> Result<(), String> {
    if let Some(lists) = account.get("lists") {
        adopt_lists(device, lists)?;
    }
    let settings = &account["settings"];
    let wanted = |protection: Protection| settings.get(protection.key()).and_then(Value::as_bool);

    let values: Vec<(&str, Value)> = [(live_sync::DELAY, "delayTimeOut"), (live_sync::OVERLAY, overlay_guard::KEY)]
        .into_iter()
        .filter_map(|(there, here)| live_sync::cloud_setting(settings, there).map(|value| (here, value)))
        .collect();
    set(device, &COUNTDOWN_FLAGS.map(|flag| (flag, json!(true))))?;
    set(device, &values)?;
    set(device, &COUNTDOWN_FLAGS.map(|flag| (flag, json!(false))))?;

    let strict = settings.get(crate::DNS_STRICT).and_then(Value::as_bool);
    for protection in Protection::TURN_ON {
        if wanted(protection) != Some(true) {
            continue;
        }
        if !on(&device.preferences()?, protection.key()) {
            if let Err(e) = device.turn_on(protection, strict.unwrap_or(false)) {
                eprintln!("account settings: could not turn on {}: {e}", protection.key());
            }
        }
    }
    device.start_blocking();
    Ok(())
}

pub struct RealDevice {
    pub app_handle: tauri::AppHandle,
}

impl RealDevice {
    fn path(&self, name: &str) -> Result<std::path::PathBuf, String> {
        crate::get_app_file_path(&self.app_handle, name)
    }

    fn switch_on(&self, key: &str) -> Result<(), String> {
        crate::store_preference(key.to_string(), json!(true), self.app_handle.clone())
    }
}

impl Device for RealDevice {
    fn preferences(&self) -> Result<Map<String, Value>, String> {
        crate::read_json_map(&self.path("savedPreferences.json")?)
    }

    fn blocks(&self) -> Result<Map<String, Value>, String> {
        crate::read_json_map(&self.path("blockData.json")?)
    }

    fn write_preferences(&self, preferences: &Map<String, Value>) -> Result<(), String> {
        crate::write_json_map(&self.path("savedPreferences.json")?, preferences)
    }

    fn write_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String> {
        crate::write_json_map(&self.path("blockData.json")?, blocks)
    }

    fn turn_on(&self, protection: Protection, strict_dns: bool) -> Result<(), String> {
        let app_handle = self.app_handle.clone();
        if std::env::current_exe().is_ok_and(|exe| crate::service::protected_install_path(&exe)) {
            tauri::async_runtime::block_on(crate::protective_service::start_protective_service(app_handle.clone()))?;
        }
        match protection {
            Protection::Dns => tauri::async_runtime::block_on(crate::turn_on_dns(strict_dns, app_handle)),
            Protection::Watchdog => tauri::async_runtime::block_on(crate::start_watchdog(app_handle)).map(|_| ()),
            Protection::Content | Protection::Screen => self.switch_on(protection.key()),
        }
    }

    fn remove(&self, file: &str) -> Result<(), String> {
        match std::fs::remove_file(self.path(file)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }

    fn release_dns(&self) -> Result<(), String> {
        tauri::async_runtime::block_on(crate::release_system_dns(self.app_handle.clone()))
    }

    fn restore_dns(&self, strict_dns: bool) {
        let device = RealDevice { app_handle: self.app_handle.clone() };
        std::thread::spawn(move || {
            if let Err(e) = device.turn_on(Protection::Dns, strict_dns) {
                eprintln!("sign in: could not turn the protective DNS back on: {e}");
            }
        });
    }

    fn stop_blocking(&self) {
        crate::stop_settings_protection_worker();
        crate::stop_vpn_detector_worker();
    }

    fn start_blocking(&self) {
        if let Err(e) = crate::turn_on_settings_and_app_protection(self.app_handle.clone()) {
            eprintln!("account settings: {e}");
        }
        for event in ["preferences-updated", "block-data-updated"] {
            let _ = tauri::Manager::emit_all(&self.app_handle, event, json!({}));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeDevice {
        preferences: RefCell<Map<String, Value>>,
        blocks: RefCell<Map<String, Value>>,
        calls: RefCell<Vec<String>>,
        dns_fails: bool,
    }

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    impl Device for FakeDevice {
        fn preferences(&self) -> Result<Map<String, Value>, String> {
            Ok(self.preferences.borrow().clone())
        }

        fn blocks(&self) -> Result<Map<String, Value>, String> {
            Ok(self.blocks.borrow().clone())
        }

        fn write_preferences(&self, preferences: &Map<String, Value>) -> Result<(), String> {
            let old = self.preferences.borrow().clone();
            if let Some(reason) = crate::service::rejects_weakening(&old, preferences) {
                return Err(reason.to_string());
            }
            *self.preferences.borrow_mut() = preferences.clone();
            Ok(())
        }

        fn write_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String> {
            let old = self.blocks.borrow().clone();
            if let Some(reason) = crate::service::rejects_unblocking(&old, blocks, 180_000) {
                return Err(reason.to_string());
            }
            *self.blocks.borrow_mut() = blocks.clone();
            Ok(())
        }

        fn turn_on(&self, protection: Protection, strict_dns: bool) -> Result<(), String> {
            self.preferences.borrow_mut().insert(protection.key().to_string(), json!(true));
            self.calls.borrow_mut().push(format!("on {protection:?} {strict_dns}"));
            Ok(())
        }

        fn remove(&self, file: &str) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("remove {file}"));
            Ok(())
        }

        fn release_dns(&self) -> Result<(), String> {
            let preferences = self.preferences.borrow();
            let ready = crate::signed_out(&preferences) && on(&preferences, crate::DNS_UNLOCKED);
            self.calls.borrow_mut().push(format!("release dns {ready}"));
            if self.dns_fails {
                Err("declined".to_string())
            } else {
                Ok(())
            }
        }

        fn restore_dns(&self, strict_dns: bool) {
            self.calls.borrow_mut().push(format!("restore dns {strict_dns}"));
        }

        fn stop_blocking(&self) {}

        fn start_blocking(&self) {}
    }

    fn protected() -> FakeDevice {
        FakeDevice {
            preferences: RefCell::new(map(json!({
                crate::PROTECTIVE_DNS_KEY: true, crate::CONTENT_KEY: true, crate::WATCHDOG_KEY: true,
                "delayTimeOut": 600000, "autoStart": true
            }))),
            blocks: RefCell::new(map(json!({
                "blockedWebsites": ["a.com"], "blockedApps": ["game.exe"], "whitelistedWebsites": ["w.com"]
            }))),
            ..Default::default()
        }
    }

    #[test]
    fn logging_out_keeps_the_main_settings_and_discards_the_rest() {
        let device = protected();
        sign_out(&device).unwrap();
        assert_eq!(
            Value::Object(device.preferences.borrow().clone()),
            json!({
                crate::PROTECTIVE_DNS_KEY: true, crate::CONTENT_KEY: true, crate::WATCHDOG_KEY: true,
                crate::SIGNED_OUT_KEY: true
            })
        );
        assert!(device.blocks.borrow().is_empty());
        assert_eq!(
            *device.calls.borrow(),
            ["release dns true", "remove appUsage.json", "remove accountability.json", "remove live_sync.json", "remove overview_cache.json", "remove mentee_apps.json"]
        );
    }

    #[test]
    fn logging_out_without_protective_dns_leaves_the_dns_alone() {
        let device = protected();
        device.preferences.borrow_mut().remove(crate::PROTECTIVE_DNS_KEY);
        sign_out(&device).unwrap();
        assert!(!device.calls.borrow().iter().any(|call| call.contains("dns")));
    }

    #[test]
    fn a_dns_that_cannot_be_released_does_not_stop_the_logout() {
        let device = FakeDevice { dns_fails: true, ..protected() };
        sign_out(&device).unwrap();
        assert!(crate::signed_out(&device.preferences.borrow()));
        assert!(!device.preferences.borrow().contains_key(crate::DNS_UNLOCKED));
        assert!(device.calls.borrow().contains(&"remove overview_cache.json".to_string()));
    }

    #[test]
    fn signing_in_again_turns_the_protective_dns_back_on_at_the_same_level() {
        let device = protected();
        device.preferences.borrow_mut().insert(crate::DNS_STRICT.to_string(), json!(false));
        sign_out(&device).unwrap();
        device.calls.borrow_mut().clear();
        resume(&device).unwrap();
        resume(&device).unwrap();
        assert_eq!(*device.calls.borrow(), ["restore dns false"]);
    }

    #[test]
    fn signing_in_without_protective_dns_does_not_turn_it_on() {
        let device = protected();
        device.preferences.borrow_mut().remove(crate::PROTECTIVE_DNS_KEY);
        sign_out(&device).unwrap();
        resume(&device).unwrap();
        assert!(!device.calls.borrow().iter().any(|call| call.contains("dns")));
    }

    #[test]
    fn signing_in_again_resumes_enforcement_with_the_main_settings() {
        let device = protected();
        sign_out(&device).unwrap();
        resume(&device).unwrap();
        let preferences = device.preferences.borrow();
        assert!(!crate::signed_out(&preferences));
        assert_eq!(preferences[crate::LOGOUT_UNLOCKED], json!(false));
        assert!(on(&preferences, crate::CONTENT_KEY));
    }

    #[test]
    fn a_main_setting_that_is_on_stays_on_when_the_account_has_it_off() {
        let device = protected();
        device.preferences.borrow_mut().insert(crate::DNS_STRICT.to_string(), json!(true));
        let account = json!({ "settings": {
            crate::PROTECTIVE_DNS_KEY: true, crate::DNS_STRICT: false, crate::WATCHDOG_KEY: false
        } });
        adopt(&device, &account).unwrap();
        assert!(on(&device.preferences.borrow(), crate::WATCHDOG_KEY));
        assert!(on(&device.preferences.borrow(), crate::DNS_STRICT));
        assert!(device.calls.borrow().is_empty());
    }

    #[test]
    fn the_saved_account_replaces_what_is_on_the_pc() {
        let device = protected();
        let account = json!({
            "settings": { crate::CONTENT_KEY: false, "enforceSafeSearch": true, "delayTimeOutMs": 60000 },
            "lists": { "blockedWebsites": ["b.com"] }
        });
        adopt(&device, &account).unwrap();
        assert_eq!(device.blocks.borrow()["blockedWebsites"], json!(["b.com"]));
        assert_eq!(device.blocks.borrow()["blockedApps"], json!([]));
        assert_eq!(device.blocks.borrow()["whitelistedWebsites"], json!([]));
        assert_eq!(device.preferences.borrow()["delayTimeOut"], json!(60000));
        assert_eq!(device.preferences.borrow()["delayUnlocked"], json!(false));
        assert!(on(&device.preferences.borrow(), crate::CONTENT_KEY));
        assert!(device.calls.borrow().is_empty());
    }

    #[test]
    fn an_account_that_never_saved_lists_keeps_the_ones_on_the_pc() {
        let device = protected();
        adopt(&device, &json!({ "settings": {} })).unwrap();
        assert_eq!(device.blocks.borrow()["blockedWebsites"], json!(["a.com"]));
        assert!(device.calls.borrow().is_empty());
    }
}
