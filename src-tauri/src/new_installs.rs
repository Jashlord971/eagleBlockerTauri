use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use crate::installed_apps::InstalledApp;

pub const SWITCH: &str = crate::NEW_INSTALLS_KEY;
pub const KNOWN: &str = "knownInstalledApps";

fn key_of(app: &InstalledApp) -> String {
    app.process_name.trim().to_lowercase()
}

fn known_apps(data: &Map<String, Value>) -> Option<BTreeSet<String>> {
    data.get(KNOWN).and_then(Value::as_array).map(|items| {
        items.iter().filter_map(Value::as_str).map(|name| name.trim().to_lowercase()).collect()
    })
}

fn store_known(data: &mut Map<String, Value>, known: &BTreeSet<String>) {
    data.insert(KNOWN.to_string(), Value::Array(known.iter().map(|name| json!(name)).collect()));
}

pub fn reconcile(enabled: bool, installed: &[InstalledApp], data: &mut Map<String, Value>) -> bool {
    let present: Vec<&InstalledApp> = installed.iter().filter(|app| !key_of(app).is_empty()).collect();
    if present.is_empty() {
        return false;
    }
    let Some(mut known) = known_apps(data) else {
        store_known(data, &present.iter().map(|app| key_of(app)).collect());
        return true;
    };
    let fresh: Vec<&InstalledApp> = present.into_iter().filter(|app| !known.contains(&key_of(app))).collect();
    if fresh.is_empty() {
        return false;
    }
    if enabled {
        let entries = fresh
            .iter()
            .map(|app| json!({ "displayName": app.display_name, "processName": app.process_name }))
            .collect();
        crate::add_apps(data, entries);
    }
    known.extend(fresh.iter().map(|app| key_of(app)));
    store_known(data, &known);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(display: &str, process: &str) -> InstalledApp {
        InstalledApp {
            display_name: display.to_string(),
            process_name: process.to_string(),
            path: format!(r"C:\Apps\{process}"),
            icon: None,
        }
    }

    fn blocked(data: &Map<String, Value>) -> Vec<String> {
        data.get("blockedApps")
            .and_then(Value::as_array)
            .map(|items| items.iter().map(|item| item["processName"].as_str().unwrap().to_string()).collect())
            .unwrap_or_default()
    }

    fn known(data: &Map<String, Value>) -> Vec<String> {
        known_apps(data).unwrap().into_iter().collect()
    }

    #[test]
    fn the_first_look_only_records_what_is_already_installed() {
        let mut data = Map::new();
        assert!(reconcile(true, &[app("Brave", "brave.exe"), app("Steam", "Steam.exe")], &mut data));
        assert_eq!(known(&data), ["brave.exe", "steam.exe"]);
        assert!(blocked(&data).is_empty());
    }

    #[test]
    fn a_new_app_is_blacklisted_when_the_switch_is_on() {
        let mut data = Map::new();
        reconcile(true, &[app("Brave", "brave.exe")], &mut data);
        assert!(reconcile(true, &[app("Brave", "brave.exe"), app("Game", "game.exe")], &mut data));
        assert_eq!(blocked(&data), ["game.exe"]);
        assert_eq!(data["blockedApps"][0]["displayName"], json!("Game"));
        assert_eq!(known(&data), ["brave.exe", "game.exe"]);
    }

    #[test]
    fn a_new_app_is_only_remembered_when_the_switch_is_off() {
        let mut data = Map::new();
        reconcile(false, &[app("Brave", "brave.exe")], &mut data);
        assert!(reconcile(false, &[app("Brave", "brave.exe"), app("Game", "game.exe")], &mut data));
        assert!(blocked(&data).is_empty());
        assert_eq!(known(&data), ["brave.exe", "game.exe"]);
        assert!(!reconcile(true, &[app("Brave", "brave.exe"), app("Game", "game.exe")], &mut data));
        assert!(blocked(&data).is_empty());
    }

    #[test]
    fn an_app_taken_off_the_blacklist_is_not_added_again() {
        let mut data = Map::new();
        reconcile(true, &[app("Brave", "brave.exe")], &mut data);
        let installed = [app("Brave", "brave.exe"), app("Game", "game.exe")];
        reconcile(true, &installed, &mut data);
        data.insert("blockedApps".to_string(), json!([]));
        assert!(!reconcile(true, &installed, &mut data));
        assert!(blocked(&data).is_empty());
    }

    #[test]
    fn nothing_changes_when_there_is_nothing_new() {
        let mut data = Map::new();
        let installed = [app("Brave", "brave.exe")];
        reconcile(true, &installed, &mut data);
        let before = data.clone();
        assert!(!reconcile(true, &installed, &mut data));
        assert_eq!(data, before);
    }

    #[test]
    fn an_empty_listing_changes_nothing() {
        let mut data = Map::new();
        reconcile(true, &[app("Brave", "brave.exe")], &mut data);
        let before = data.clone();
        assert!(!reconcile(true, &[], &mut data));
        assert!(!reconcile(true, &[app("Blank", "  ")], &mut data));
        assert_eq!(data, before);
    }

    #[test]
    fn process_names_are_compared_without_regard_to_case() {
        let mut data = Map::new();
        reconcile(true, &[app("Brave", "Brave.exe")], &mut data);
        assert!(!reconcile(true, &[app("Brave", "BRAVE.EXE")], &mut data));
        assert!(blocked(&data).is_empty());
    }

    #[test]
    fn apps_already_on_the_blacklist_are_kept_and_not_doubled() {
        let mut data = Map::new();
        data.insert("blockedApps".to_string(), json!([{ "displayName": "Game", "processName": "game.exe" }, "old.exe"]));
        reconcile(true, &[app("Brave", "brave.exe")], &mut data);
        assert!(reconcile(true, &[app("Brave", "brave.exe"), app("Game", "Game.exe")], &mut data));
        assert_eq!(data["blockedApps"].as_array().unwrap().len(), 2);
    }
}
