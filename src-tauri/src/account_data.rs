use serde_json::{json, Map, Value};

use crate::{app_rules, live_sync, overlay_guard, site_rules};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Protection {
    Dns,
    SafeSearch,
    Watchdog,
    Content,
    Screen,
}

impl Protection {
    const TURN_OFF: [Protection; 5] = [Self::Dns, Self::SafeSearch, Self::Content, Self::Watchdog, Self::Screen];
    const TURN_ON: [Protection; 5] = [Self::Dns, Self::SafeSearch, Self::Watchdog, Self::Content, Self::Screen];

    fn key(self) -> &'static str {
        match self {
            Self::Dns => "enableProtectiveDNS",
            Self::SafeSearch => "enforceSafeSearch",
            Self::Watchdog => crate::WATCHDOG_KEY,
            Self::Content => "blockSettingsSwitch",
            Self::Screen => crate::SCREEN_KEY,
        }
    }

    fn unlock_flag(self) -> &'static str {
        match self {
            Self::Dns => crate::DNS_UNLOCKED,
            Self::SafeSearch => crate::SAFE_SEARCH_UNLOCKED,
            Self::Watchdog => crate::WATCHDOG_UNLOCKED,
            Self::Content => crate::SETTINGS_UNLOCKED,
            Self::Screen => crate::SCREEN_UNLOCKED,
        }
    }
}

const COUNTDOWN_FLAGS: [&str; 2] = [crate::DELAY_UNLOCKED, overlay_guard::UNLOCKED_KEY];
const ACCOUNT_DATA: [&str; 4] = ["appUsage.json", "accountability.json", "live_sync.json", crate::overview_cache::FILE];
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
    fn turn_off(&self, protection: Protection) -> Result<(), String>;
    fn turn_on(&self, protection: Protection, strict_dns: bool) -> Result<(), String>;
    fn remove(&self, file: &str) -> Result<(), String>;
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

fn switch_off(device: &dyn Device, protection: Protection) -> Result<(), String> {
    set(device, &[(protection.unlock_flag(), json!(true))])?;
    device.turn_off(protection)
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

pub fn wipe(device: &dyn Device) -> Result<(), String> {
    for protection in Protection::TURN_OFF {
        if on(&device.preferences()?, protection.key()) {
            switch_off(device, protection)?;
        }
    }
    device.stop_blocking();
    replace_blocks(device, &Map::new())?;
    set(device, &COUNTDOWN_FLAGS.map(|flag| (flag, json!(true))))?;
    device.write_preferences(&Map::new())?;
    for file in ACCOUNT_DATA {
        device.remove(file)?;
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

    for protection in Protection::TURN_OFF {
        if wanted(protection) == Some(false) && on(&device.preferences()?, protection.key()) {
            switch_off(device, protection)?;
        }
    }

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
        let preferences = device.preferences()?;
        let restrict = protection == Protection::Dns
            && strict.is_some_and(|strict| strict != preferences.get(crate::DNS_STRICT).and_then(Value::as_bool).unwrap_or(true));
        if !on(&preferences, protection.key()) || restrict {
            if let Err(e) = device.turn_on(protection, strict.unwrap_or(true)) {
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

    fn turn_off(&self, protection: Protection) -> Result<(), String> {
        let app_handle = self.app_handle.clone();
        tauri::async_runtime::block_on(async move {
            match protection {
                Protection::Dns => crate::turn_off_dns(app_handle).await,
                Protection::SafeSearch => crate::turn_off_safe_search(app_handle).await,
                Protection::Watchdog => crate::stop_watchdog(app_handle).await.map(|_| ()),
                Protection::Content => crate::stop_settings_and_app_protection(app_handle).await.map(|_| ()),
                Protection::Screen => crate::turn_off_screen_protection(app_handle),
            }
        })
    }

    fn turn_on(&self, protection: Protection, strict_dns: bool) -> Result<(), String> {
        let app_handle = self.app_handle.clone();
        match protection {
            Protection::Dns => tauri::async_runtime::block_on(crate::turn_on_dns(strict_dns, app_handle)),
            Protection::SafeSearch => tauri::async_runtime::block_on(crate::enable_safe_search(app_handle)).map(|_| ()),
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

    fn stop_blocking(&self) {
        crate::stop_settings_protection_worker();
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
        refuses: Option<Protection>,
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

        fn turn_off(&self, protection: Protection) -> Result<(), String> {
            if self.refuses == Some(protection) {
                return Err("elevation canceled by user".to_string());
            }
            assert!(on(&self.preferences.borrow(), protection.unlock_flag()));
            self.preferences.borrow_mut().insert(protection.key().to_string(), json!(false));
            self.calls.borrow_mut().push(format!("off {protection:?}"));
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

        fn stop_blocking(&self) {}

        fn start_blocking(&self) {}
    }

    fn protected() -> FakeDevice {
        FakeDevice {
            preferences: RefCell::new(map(json!({
                "enableProtectiveDNS": true, "blockSettingsSwitch": true, "watchdogService": true,
                "delayTimeOut": 600000, "autoStart": true
            }))),
            blocks: RefCell::new(map(json!({
                "blockedWebsites": ["a.com"], "blockedApps": ["game.exe"], "whitelistedWebsites": ["w.com"]
            }))),
            ..Default::default()
        }
    }

    #[test]
    fn logging_out_turns_protection_off_and_leaves_nothing_behind() {
        let device = protected();
        wipe(&device).unwrap();
        assert!(device.preferences.borrow().is_empty());
        assert!(device.blocks.borrow().is_empty());
        assert_eq!(
            *device.calls.borrow(),
            ["off Dns", "off Content", "off Watchdog", "remove appUsage.json", "remove accountability.json", "remove live_sync.json", "remove overview_cache.json"]
        );
    }

    #[test]
    fn a_refused_prompt_stops_the_logout_before_anything_is_cleared() {
        let device = FakeDevice { refuses: Some(Protection::Dns), ..protected() };
        assert!(wipe(&device).is_err());
        assert_eq!(device.blocks.borrow()["blockedWebsites"], json!(["a.com"]));
        assert!(device.calls.borrow().is_empty());
    }

    #[test]
    fn the_saved_account_replaces_what_is_on_the_pc() {
        let device = protected();
        let account = json!({
            "settings": { "blockSettingsSwitch": false, "enforceSafeSearch": true, "delayTimeOutMs": 60000 },
            "lists": { "blockedWebsites": ["b.com"] }
        });
        adopt(&device, &account).unwrap();
        assert_eq!(device.blocks.borrow()["blockedWebsites"], json!(["b.com"]));
        assert_eq!(device.blocks.borrow()["blockedApps"], json!([]));
        assert_eq!(device.blocks.borrow()["whitelistedWebsites"], json!([]));
        assert_eq!(device.preferences.borrow()["delayTimeOut"], json!(60000));
        assert_eq!(device.preferences.borrow()["delayUnlocked"], json!(false));
        assert_eq!(*device.calls.borrow(), ["off Content", "on SafeSearch true"]);
    }

    #[test]
    fn an_account_that_never_saved_lists_keeps_the_ones_on_the_pc() {
        let device = protected();
        adopt(&device, &json!({ "settings": {} })).unwrap();
        assert_eq!(device.blocks.borrow()["blockedWebsites"], json!(["a.com"]));
        assert!(device.calls.borrow().is_empty());
    }
}
