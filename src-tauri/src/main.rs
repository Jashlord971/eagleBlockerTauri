// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account;
mod account_deletion;
mod accountability;
mod actions;
use actions::unlock_flag;
mod app_rules;
mod approval;
mod site_rules;
#[allow(dead_code)]
mod block_page;
mod bundled_lists;
mod firebase_ops;
mod live_cache;
mod live_sync;
mod account_data;
mod partner_edits;
mod account_release;
mod dpapi;
#[cfg(test)]
mod client_keys;
mod bypass_tools;
mod system_proxy;
mod vpn_adapters;
mod tor_listeners;
mod tor_vpn_domains;
#[allow(dead_code)]
mod dns_rules;
mod dns_runtime;
mod port_claim;
#[allow(dead_code)]
mod dns_sinkhole;
#[allow(dead_code)]
mod firewall_rules;
mod firewall_sync;
mod change_approval;
mod installed_apps;
mod new_installs;
mod virtual_machines;
mod overlay_guard;
mod overlay_message;
mod override_code;
mod screen_guard;
mod picture_finder;
mod safe_mode;
mod service;
mod setting_keys;
mod admin;
mod protective_service;
mod service_parachute;
#[cfg(test)]
mod signed_out_tests;
#[cfg(test)]
mod partner_emulator_tests;
mod trusted_clock;
mod uninstall_listing;
mod vpn_extensions;
mod guardian;
mod guardian_app;
mod guardian_windows;
mod pc_account;
mod uninstall_gate;

use setting_keys::{signed_out, BLOCK_VMS_KEY, CONTENT_KEY,DNS_STRICT, LOGOUT_UNLOCKED, NEW_INSTALLS_KEY, OVERLAY_KEY, PROTECTIVE_DNS_KEY, SCREEN_KEY, SERVICE_KEY, SERVICE_UNLOCKED, SIGNED_OUT_KEY, WATCHDOG_KEY};

use tauri::WindowEvent;
use std::net::{IpAddr, TcpListener};
use std::fs;
use std::path::PathBuf;
use tauri::api::path::app_data_dir;
use serde_json::{Map, Value}; 
use std::process::Command;
use std::str;
use regex::Regex;
use std::io::Write;
use std::env;
use std::sync::{Mutex, Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};
use std::thread;
use std::time::Duration;
use std::collections::HashSet;
use tauri::Manager;
use tauri::{CustomMenuItem, Menu, WindowMenuEvent};
use std::path::Path;
use serde_json::json;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::RegKey;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use once_cell::sync::Lazy;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowTextW};

static OVERLAY_OPEN: Lazy<std::sync::atomic::AtomicBool> = Lazy::new(|| std::sync::atomic::AtomicBool::new(false));
static SCREEN_CLOSING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const CREATE_NO_WINDOW: u32 = 0x08000000;
const OVERLAY_LABEL: &str = "overlay_window";
const CONFIRM_DIALOG_LABEL: &str = "confirmDialog";
const CLOSE_NOTICE_LABEL: &str = "closeNoticeDialog";
static DIALOG_SEQUENCE: AtomicUsize = AtomicUsize::new(0);
static OVERLAY_PROCESSES: Lazy<Mutex<HashSet<String>>> = Lazy::new(|| Mutex::new(HashSet::new()));
static SHOWN_OVERLAY: Lazy<Mutex<Option<String>>> = Lazy::new(|| Mutex::new(None));
static PINNED_FLAG: Lazy<Mutex<Option<(String, String, String)>>> = Lazy::new(|| Mutex::new(None));
static OVERLAY_CLOCK: Lazy<Mutex<overlay_guard::Clock>> = Lazy::new(|| Mutex::new(overlay_guard::Clock::default()));
static STARTED_AT: Lazy<std::time::Instant> = Lazy::new(std::time::Instant::now);

fn monotonic_ms() -> u64 {
    STARTED_AT.elapsed().as_millis() as u64
}

fn overlay_action_allowed() -> Result<(), String> {
    OVERLAY_CLOCK.lock().map_err(|e| e.to_string())?.check(monotonic_ms())
}

fn overlay_timeout_now(app_handle: &tauri::AppHandle) -> u64 {
    get_app_file_path(app_handle, "savedPreferences.json")
        .and_then(|path| read_json_map(&path))
        .map(|prefs| overlay_guard::timeout_from(&prefs))
        .unwrap_or(overlay_guard::DEFAULT_MS)
}

#[tauri::command]
fn get_overlay_message(app_handle: tauri::AppHandle) -> String {
    get_app_file_path(&app_handle, "savedPreferences.json")
        .and_then(|path| read_json_map(&path))
        .map(|prefs| overlay_message::message_from(&prefs))
        .unwrap_or_else(|_| overlay_message::DEFAULT.to_string())
}

#[tauri::command]
fn default_overlay_message() -> String {
    overlay_message::DEFAULT.to_string()
}

#[tauri::command]
fn set_overlay_message(message: String, app_handle: tauri::AppHandle) -> Result<String, String> {
    let clean = overlay_message::check(&message)?;
    store_preference(overlay_message::KEY.to_string(), Value::String(clean.clone()), app_handle)?;
    Ok(clean)
}

#[tauri::command]
fn get_overlay_timeout(app_handle: tauri::AppHandle) -> u64 {
    overlay_timeout_now(&app_handle)
}

#[tauri::command]
fn overlay_wait_left() -> u64 {
    OVERLAY_CLOCK.lock().ok().and_then(|clock| clock.wait_left(monotonic_ms())).unwrap_or(0)
}
const DEBUG_PORT_VARIABLE: &str = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS";
const DELAY_TIMEOUT_KEY: &str = "delayTimeOutAtTimeOfChange";

static DNS_SAFE_CACHE: Lazy<Mutex<Option<(bool, std::time::Instant)>>> =Lazy::new(|| Mutex::new(None));
const DNS_SAFE_TTL: std::time::Duration = std::time::Duration::from_secs(120);

pub(crate) fn run_hidden_output(program: &str, args: &[&str]) -> Result<std::process::Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output().map_err(|e| format!("failed to spawn {}: {}", program, e))
}

static FILE_IO_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
static ACTIVE_TIMERS: Lazy<Mutex<HashMap<String, (Arc<AtomicBool>, std::thread::JoinHandle<()>, u64)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static PROTECTION_HANDLE: Lazy<Mutex<Option<thread::JoinHandle<()>>>> = Lazy::new(|| Mutex::new(None));
static PROTECTION_STOP: Lazy<Mutex<Option<Arc<AtomicBool>>>> = Lazy::new(|| Mutex::new(None));
static CURRENT_PAGE: Lazy<Mutex<String>> = Lazy::new(|| Mutex::new(String::new()));
static STORE: Lazy<Mutex<HashMap<PathBuf, Map<String, Value>>>> = Lazy::new(|| Mutex::new(HashMap::new()));
const BACKUP_KEY: &str = r"Software\EagleBlocker\Backup";
static KNOWN_BROWSERS: Lazy<HashSet<String>> = Lazy::new(|| {
    [
        "chrome.exe",
        "firefox.exe",
        "msedge.exe",
        "iexplore.exe",
        "opera.exe",
        "brave.exe",
        "vivaldi.exe",
        "safari.exe",
        "tor.exe",
        "waterfox.exe",
        "palemoon.exe",
        "seamonkey.exe",
        "yandex.exe",
        "maxthon.exe",
        "ucbrowser.exe",
        "360chrome.exe",
        "duckduckgo.exe",
        "chromium.exe",
        "edge.exe",
        "arc.exe",
        "avgbrowser.exe",
        "chrome_proxy.exe",
        "opera_gx.exe",
        "shift.exe",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect::<HashSet<String>>()
});
const ALLOWED_BROWSER_PROCS: [&str; 3] = ["chrome.exe", "msedge.exe", "brave.exe"];

static UNSUPPORTED_BROWSER_PROCS: Lazy<HashSet<String>> = Lazy::new(|| {
    KNOWN_BROWSERS
        .iter()
        .map(|b| b.to_lowercase())
        .filter(|p| !ALLOWED_BROWSER_PROCS.contains(&p.as_str()))
        .collect::<HashSet<String>>()
});

static VPN_EXT_CACHE: Lazy<Mutex<Option<Vec<serde_json::Value>>>> = Lazy::new(|| Mutex::new(None));
const VPN_SCAN_EVERY: std::time::Duration = std::time::Duration::from_secs(8);
const VPN_SCAN_STEP: std::time::Duration = std::time::Duration::from_millis(100);

static VPN_WORKER_HANDLE: Lazy<Mutex<Option<std::thread::JoinHandle<()>>>> = Lazy::new(|| Mutex::new(None));
static VPN_WORKER_STOP: Lazy<Mutex<Option<Arc<AtomicBool>>>> = Lazy::new(|| Mutex::new(None));

const SAFE_SEARCH: [(&str, &[&str]); 4] = [
    (
        "forcesafesearch.google.com",
        &[
            "google.com", "google.ca", "google.co.uk", "google.ie", "google.com.au", "google.co.nz",
            "google.co.in", "google.com.pk", "google.co.za", "google.com.ng", "google.com.gh", "google.co.ke",
            "google.com.eg", "google.de", "google.fr", "google.es", "google.it", "google.nl",
            "google.be", "google.ch", "google.at", "google.pl", "google.pt", "google.se",
            "google.no", "google.dk", "google.fi", "google.ru", "google.com.tr", "google.com.br",
            "google.com.mx", "google.com.ar", "google.com.jm", "google.co.jp", "google.co.kr", "google.com.hk",
            "google.com.sg", "google.com.my", "google.co.id", "google.co.th", "google.com.vn", "google.com.ph",
            "google.ae", "google.com.sa",
        ],
    ),
    ("strict.bing.com", &["bing.com"]),
    ("safe.duckduckgo.com", &["duckduckgo.com"]),
    ("forcesafe.search.brave.com", &["search.brave.com"]),
];

const BLOCKED_SEARCH: [&str; 13] = [
    "search.yahoo.com",
    "ca.search.yahoo.com",
    "uk.search.yahoo.com",
    "yandex.com",
    "yandex.ru",
    "ya.ru",
    "ecosia.org",
    "startpage.com",
    "qwant.com",
    "html.duckduckgo.com",
    "lite.duckduckgo.com",
    "swisscows.com",
    "search.aol.com",
];

const RETIRED_SEARCH_ENTRY: &str = "yandex.com/images";
const DNS_UNLOCKED: &str = "dnsUnlocked";
const DNS_LENIENT_UNLOCKED: &str = "dnsLenientUnlocked";
const SETTINGS_UNLOCKED: &str = "settingsUnlocked";
const WATCHDOG_UNLOCKED: &str = "watchdogUnlocked";
const SCREEN_UNLOCKED: &str = "screenCaptureUnlocked";
const SCREEN_SCAN_INTERVAL: Duration = Duration::ZERO;
const SCREEN_RECHECK_INTERVAL: Duration = Duration::ZERO;
const DNS_LENIENT_REQUEST: &str = "dnsLenient";
const DNS_BEFORE: &str = "dnsBefore";
const CLOCK_JUMP_TOLERANCE_MS: u64 = 120_000;
const STRICT_DNS: [&str; 2] = ["185.228.168.168", "185.228.169.168"];
const LENIENT_DNS: [&str; 2] = ["208.67.222.123", "208.67.220.123"];
const STRICT_DNS_V6: [&str; 2] = ["2a0d:2a00:1::", "2a0d:2a00:2::"];
const LENIENT_DNS_V6: [&str; 2] = ["2620:119:35::123", "2620:119:53::123"];
const BROWSER_REGISTRY_KEYS: [&str; 2] = [
    r"SOFTWARE\Clients\StartMenuInternet",
    r"SOFTWARE\WOW6432Node\Clients\StartMenuInternet",
];

const PROTECTED_SYSTEM_APPS : [(&str, &[&str]); 3] = [
    ("Task Manager", &["taskmgr.exe"]),
    ("Task Scheduler", &["mmc.exe"]),
    ("Control Panel", &["control.exe"])
];

const TASK_NAME: &str = "Eagle Task Schedule";
const AUTOSTART_ARG: &str = "--autostart";

fn autostart_entry(exe: &str) -> String {
    format!(r#""{}" {AUTOSTART_ARG}"#, exe.trim_matches('"'))
}

fn startup_target(entry: &str) -> &str {
    let entry = entry.trim();
    entry.strip_suffix(AUTOSTART_ARG).unwrap_or(entry).trim().trim_matches('"')
}

fn stays_closed(mut arguments: impl Iterator<Item = String>, preferences: &Map<String, Value>) -> bool {
    signed_out(preferences) && arguments.any(|argument| argument == AUTOSTART_ARG)
}
const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";
const DELAY_SETTINGS: &str = "delayTimeOut";
const DELAY_UNLOCKED: &str = "delayUnlocked";
const UNINSTALL_OVERLAY_DISPLAY: &str = "Uninstaller";
const DISABLE_OVERLAY_FOR_TESTING: bool = false;

const RUN_VALUE_NAME: &str = "EagleBlocker";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_KEY_ALL_USERS: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run";

fn data_dir(app_handle: &tauri::AppHandle) -> Result<PathBuf, String> {
    app_data_dir(&app_handle.config()).ok_or_else(|| "No app data dir".to_string())
}

fn get_preferences_path(app_handle: &tauri::AppHandle) -> Result<PathBuf, String> {
    let mut path = data_dir(app_handle)?;
    path.push("savedPreferences.json");
    return Ok(path);
}

fn read_preferences_file(path: &PathBuf) -> Result<Map<String, Value>, String> {
    read_json_map(path)
}

fn write_preferences_file(path: &PathBuf, preferences: &Map<String, Value>) -> Result<(), String> {
    write_json_map(path, preferences)
}

fn apply_preference(preferences: &mut Map<String, Value>, key: &str, value: Value) {
    if key == PROTECTIVE_DNS_KEY && value == Value::Bool(true) {
        preferences.insert(DNS_UNLOCKED.to_string(), Value::Bool(false));
        preferences.insert(DNS_LENIENT_UNLOCKED.to_string(), Value::Bool(false));
    }
    if key == CONTENT_KEY && value == Value::Bool(true) {
        preferences.insert(SETTINGS_UNLOCKED.to_string(), Value::Bool(false));
    }
    if key == WATCHDOG_KEY && value == Value::Bool(true) {
        preferences.insert(WATCHDOG_UNLOCKED.to_string(), Value::Bool(false));
    }
    if key == SCREEN_KEY && value == Value::Bool(true) {
        preferences.insert(SCREEN_UNLOCKED.to_string(), Value::Bool(false));
    }
    preferences.insert(key.to_string(), value);
}

fn ui_may_save(current_delay: u64, key: &str, value: &Value) -> bool {
    match key {
        PROTECTIVE_DNS_KEY | CONTENT_KEY | OVERLAY_KEY | new_installs::SWITCH | BLOCK_VMS_KEY | WATCHDOG_KEY | SCREEN_KEY => {
            *value == Value::Bool(true)
        }
        DELAY_SETTINGS => value.as_u64().is_some_and(|delay| delay > current_delay),
        _ => false,
    }
}

#[tauri::command]
fn save_preference(key: String, value: serde_json::Value, app_handle: tauri::AppHandle) -> Result<(), String> {
    if key == overlay_guard::KEY {
        if !overlay_guard::may_raise(overlay_timeout_now(&app_handle), &value) {
            return Err("the overlay timeout cannot be shortened without waiting for the delay".to_string());
        }
        return store_preference(key, value, app_handle);
    }
    if !ui_may_save(get_delay_time_out(app_handle.clone())?, &key, &value) {
        return Err(format!("'{}' cannot be changed without waiting for the delay", key));
    }
    if key == SERVICE_KEY {
        return Err("Protective Service has its own switch".to_string());
    }
    if key == SCREEN_KEY {
        require_protective_service(&app_handle)?;
    }
    let blocks_vms = key == BLOCK_VMS_KEY;
    store_preference(key, value, app_handle.clone())?;
    if blocks_vms {
        turn_on_settings_and_app_protection(app_handle)?;
    }
    Ok(())
}

fn store_preference(key: String, value: serde_json::Value, app_handle: tauri::AppHandle) -> Result<(), String> {
    println!("save_preference: adding/updating key = '{}'", &key);

    let path = get_preferences_path(&app_handle)?;
    let mut preferences = read_preferences_file(&path)?;

    match serde_json::to_string_pretty(&preferences) {
        Ok(s) => println!("Preferences before insert:\n{}", s),
        Err(_) => println!("Preferences before insert: <failed to serialize>"),
    }

    apply_preference(&mut preferences, &key, value);

    write_preferences_file(&path, &preferences)?;

    match read_preferences_file(&path) {
        Ok(verify) => match serde_json::to_string_pretty(&verify) {
            Ok(s) => println!("Preferences after write:\n{}", s),
            Err(_) => println!("Preferences after write: <failed to serialize>"),
        },
        Err(e) => println!("Failed to read back preferences after write: {}", e),
    }

    if key == DELAY_SETTINGS {
        account::report_delay_now(&app_handle);
    }

    close_confirmation_dialog(app_handle);

    Ok(())
}

fn get_app_file_path(app_handle: &tauri::AppHandle, filename: &str) -> Result<PathBuf, String> {
    let mut path = data_dir(app_handle)?;
    if !path.exists() {
        std::fs::create_dir_all(&path).map_err(|e| e.to_string())?;
    }
    path.push(filename);
    Ok(path)
}

fn read_backup(path: &PathBuf) -> Option<Map<String, Value>> {
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey(BACKUP_KEY).ok()?;
    let content: String = key.get_value(path.to_string_lossy().as_ref()).ok()?;
    serde_json::from_str(&content).ok()
}

fn write_backup(path: &PathBuf, content: &str) -> Result<(), String> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(BACKUP_KEY).map_err(|e| e.to_string())?;
    key.set_value(path.to_string_lossy().as_ref(), &content.to_string()).map_err(|e| e.to_string())
}

fn settings_for_damaged_file(path: &PathBuf) -> Map<String, Value> {
    let mut map = Map::new();
    if path.file_name().and_then(|n| n.to_str()) == Some("savedPreferences.json") {
        map.insert(CONTENT_KEY.to_string(), Value::Bool(true));
        map.insert(WATCHDOG_KEY.to_string(), Value::Bool(true));
    }
    map
}

static SERVICE_LOAD_FAILED: AtomicBool = AtomicBool::new(false);

fn settings_while_service_is_down(path: &PathBuf, mut local: Map<String, Value>) -> Map<String, Value> {
    if path.file_name().and_then(|n| n.to_str()) == Some("savedPreferences.json") {
        local.insert(CONTENT_KEY.to_string(), Value::Bool(true));
        local.insert(WATCHDOG_KEY.to_string(), Value::Bool(true));
        local.insert(DELAY_UNLOCKED.to_string(), Value::Bool(false));
        for key in [PROTECTIVE_DNS_KEY, DNS_LENIENT_REQUEST, CONTENT_KEY, WATCHDOG_KEY, SCREEN_KEY] {
            if let Some(flag) = unlock_flag(key) {
                local.insert(flag.to_string(), Value::Bool(false));
            }
        }
    }
    local
}

fn forget_service_state(store: &mut HashMap<PathBuf, Map<String, Value>>) {
    store.retain(|path, _| !path.file_name().and_then(|n| n.to_str()).map(service::tracks).unwrap_or(false));
}

fn reload_from_service() {
    let Ok(_guard) = FILE_IO_LOCK.lock() else { return };
    if let Ok(mut store) = STORE.lock() {
        forget_service_state(&mut store);
    }
    SERVICE_LOAD_FAILED.store(false, Ordering::SeqCst);
}

fn get_from_service_with_retries(name: &str) -> Result<Option<String>, service::ServiceError> {
    let mut attempt = 0;
    loop {
        match service::get(name) {
            Err(service::ServiceError::Unreachable(_)) if attempt < 8 => {
                attempt += 1;
                thread::sleep(Duration::from_millis(500));
            }
            other => return other,
        }
    }
}

fn service_file_name(path: &PathBuf) -> Option<&str> {
    let name = path.file_name().and_then(|n| n.to_str())?;
    (service::tracks(name) && service::installed()).then_some(name)
}

trait Machine {
    fn service_file<'a>(&self, path: &'a PathBuf) -> Option<&'a str>;
    fn service_get(&self, name: &str) -> Result<Option<String>, service::ServiceError>;
    fn service_put(&self, name: &str, content: &str) -> Result<(), service::ServiceError>;
    fn read_backup(&self, path: &PathBuf) -> Option<Map<String, Value>>;
    fn write_backup(&self, path: &PathBuf, content: &str) -> Result<(), String>;
    fn read_file(&self, path: &PathBuf) -> std::io::Result<String>;
    fn write_file(&self, path: &PathBuf, content: &str) -> Result<(), String>;
}

struct RealMachine;

impl Machine for RealMachine {
    fn service_file<'a>(&self, path: &'a PathBuf) -> Option<&'a str> {
        service_file_name(path)
    }

    fn service_get(&self, name: &str) -> Result<Option<String>, service::ServiceError> {
        get_from_service_with_retries(name)
    }

    fn service_put(&self, name: &str, content: &str) -> Result<(), service::ServiceError> {
        service::put(name, content)
    }

    fn read_backup(&self, path: &PathBuf) -> Option<Map<String, Value>> {
        read_backup(path)
    }

    fn write_backup(&self, path: &PathBuf, content: &str) -> Result<(), String> {
        write_backup(path, content)
    }

    fn read_file(&self, path: &PathBuf) -> std::io::Result<String> {
        fs::read_to_string(path)
    }

    fn write_file(&self, path: &PathBuf, content: &str) -> Result<(), String> {
        let mut tmp = path.clone();
        tmp.set_extension("tmp");

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("failed to create parent dir: {}", e))?;
        }

        {
            let mut f = fs::File::create(&tmp).map_err(|e| format!("failed to create temp file: {}", e))?;
            f.write_all(content.as_bytes()).map_err(|e| format!("failed to write temp file: {}", e))?;
            f.sync_all().map_err(|e| format!("failed to sync temp file: {}", e))?;
        }

        fs::rename(&tmp, path).map_err(|e| format!("failed to rename temp to target: {}", e))
    }
}

fn local_copy(machine: &dyn Machine, path: &PathBuf) -> Map<String, Value> {
    machine
        .read_backup(path)
        .or_else(|| machine.read_file(path).ok().and_then(|content| serde_json::from_str(&content).ok()))
        .unwrap_or_default()
}

fn load_from_disk(machine: &dyn Machine, path: &PathBuf) -> Result<Map<String, Value>, String> {
    if let Some(name) = machine.service_file(path) {
        match machine.service_get(name) {
            Ok(Some(text)) => {
                if let Ok(map) = serde_json::from_str(&text) {
                    return Ok(map);
                }
                SERVICE_LOAD_FAILED.store(true, Ordering::SeqCst);
                return Ok(settings_for_damaged_file(path));
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("load_from_disk: service did not give {}: {}", name, e);
                SERVICE_LOAD_FAILED.store(true, Ordering::SeqCst);
                return Ok(settings_while_service_is_down(path, local_copy(machine, path)));
            }
        }
    }
    if let Some(backup) = machine.read_backup(path) {
        return Ok(backup);
    }
    match machine.read_file(path) {
        Ok(content) => Ok(serde_json::from_str(&content).unwrap_or_else(|_| settings_for_damaged_file(path))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Ok(settings_for_damaged_file(path)),
        Err(e) => Err(format!("failed to read {}: {}", path.display(), e)),
    }
}

fn read_json_map(path: &PathBuf) -> Result<Map<String, Value>, String> {
    read_json_map_on(&RealMachine, path)
}

fn read_json_map_on(machine: &dyn Machine, path: &PathBuf) -> Result<Map<String, Value>, String> {
    let _guard = FILE_IO_LOCK.lock().map_err(|e| e.to_string())?;
    let mut store = STORE.lock().map_err(|e| e.to_string())?;

    if let Some(map) = store.get(path) {
        return Ok(map.clone());
    }
    let map = load_from_disk(machine, path)?;
    store.insert(path.clone(), map.clone());
    Ok(map)
}

fn write_json_map(path: &PathBuf, map: &Map<String, Value>) -> Result<(), String> {
    let carried = live_sync::carries(path);
    let before = carried.then(|| read_json_map(path).ok()).flatten();
    write_json_map_on(&RealMachine, path, map)?;
    if carried && before.as_ref() != Some(map) {
        live_sync::local_write();
    }
    Ok(())
}

fn write_json_map_on(machine: &dyn Machine, path: &PathBuf, map: &Map<String, Value>) -> Result<(), String> {
    let _guard = FILE_IO_LOCK.lock().map_err(|e| e.to_string())?;

    let content = serde_json::to_string_pretty(map).map_err(|e| format!("write_json_map serialize error: {}", e))?;
    let service_name = machine.service_file(path).filter(|_| !SERVICE_LOAD_FAILED.load(Ordering::SeqCst));
    if let Some(name) = service_name {
        match machine.service_put(name, &content) {
            Ok(()) => {}
            Err(service::ServiceError::Rejected(reason)) => return Err(reason),
            Err(e) => eprintln!("write_json_map: service did not take {}: {}", name, e),
        }
    }

    println!("write_json_map: writing to path: {}", path.display());
    println!("write_json_map: content:\n{}", content);

    machine.write_file(path, &content)?;

    STORE.lock().map_err(|e| e.to_string())?.insert(path.clone(), map.clone());
    if let Err(e) = machine.write_backup(path, &content) {
        eprintln!("write_json_map: failed to back up {}: {}", path.display(), e);
    }

    Ok(())
}

#[tauri::command]
fn read_preference(key: String, app_handle: tauri::AppHandle) -> Result<bool, String> {
    let path = get_app_file_path(&app_handle, "savedPreferences.json")?;
    let prefs = read_json_map(&path)?;
    Ok(prefs.get(&key).and_then(|v| v.as_bool()).unwrap_or(false))
}

#[tauri::command]
fn get_delay_time_out(app_handle: tauri::AppHandle) -> Result<u64, String> {
    let path = get_app_file_path(&app_handle, "savedPreferences.json")?;
    let prefs = read_json_map(&path)?;

    let value = prefs.get(DELAY_SETTINGS)
        .and_then(|v| v.as_u64())
        .or_else(|| prefs.get(DELAY_SETTINGS).and_then(|v| v.as_str()).and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(180_000u64);

    Ok(value)
}

#[tauri::command]
fn get_block_data(app_handle: tauri::AppHandle) -> Result<Map<String, Value>, String> {
    let path = get_app_file_path(&app_handle, "blockData.json")?;
    read_json_map(&path)
}

fn process_key(entry: &Value) -> String {
    entry
        .as_str()
        .or_else(|| entry.get("processName").and_then(Value::as_str))
        .unwrap_or_default()
        .trim()
        .to_lowercase()
}

fn list_mut<'a>(data: &'a mut Map<String, Value>, key: &str) -> &'a mut Vec<Value> {
    let entry = data.entry(key.to_string()).or_insert_with(|| Value::Array(Vec::new()));
    if !entry.is_array() {
        *entry = Value::Array(Vec::new());
    }
    entry.as_array_mut().expect("entry was just made an array")
}

fn may_remove(data: &Map<String, Value>, allowed_key: &str, name: &str, delay: u64) -> bool {
    let name = name.trim().to_lowercase();
    delay == 0
        || data
            .get(allowed_key)
            .and_then(Value::as_array)
            .is_some_and(|allowed| allowed.iter().any(|entry| process_key(entry) == name))
}

fn add_apps(data: &mut Map<String, Value>, apps: Vec<Value>) {
    let blocked = list_mut(data, "blockedApps");
    for app in apps {
        let key = process_key(&app);
        if !key.is_empty() && !blocked.iter().any(|entry| process_key(entry) == key) {
            blocked.push(app);
        }
    }
}

fn remove_app(data: &mut Map<String, Value>, process_name: &str, delay: u64) -> Result<(), String> {
    if !may_remove(data, "allowedForUnblockApps", process_name, delay) {
        return Err("this app cannot be removed without waiting for the delay".into());
    }
    let name = process_name.trim().to_lowercase();
    for key in ["blockedApps", "allowedForUnblockApps"] {
        list_mut(data, key).retain(|entry| process_key(entry) != name);
    }
    Ok(())
}

fn change_block_data(
    app_handle: &tauri::AppHandle,
    change: impl FnOnce(&mut Map<String, Value>) -> Result<(), String>,
) -> Result<(), String> {
    let path = get_app_file_path(app_handle, "blockData.json")?;
    let mut data = read_json_map(&path)?;
    change(&mut data)?;
    write_json_map(&path, &data)
}

#[tauri::command]
fn add_blocked_apps(apps: Vec<Value>, app_handle: tauri::AppHandle) -> Result<(), String> {
    change_block_data(&app_handle, |data| {
        add_apps(data, apps);
        Ok(())
    })
}

#[tauri::command]
fn remove_blocked_app(process_name: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    let delay = get_delay_time_out(app_handle.clone())?;
    change_block_data(&app_handle, |data| remove_app(data, &process_name, delay))
}

#[tauri::command]
fn check_whitelist_website(site: String, app_handle: tauri::AppHandle) -> Result<String, String> {
    let site = normalize_host(&site).ok_or("invalid website")?;
    let data = read_json_map(&get_app_file_path(&app_handle, "blockData.json")?)?;
    site_rules::may_whitelist(&data, &site)?;
    Ok(site)
}

#[tauri::command]
fn add_whitelisted_website(site: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    let site = normalize_host(&site).ok_or("invalid website")?;
    let delay = get_delay_time_out(app_handle.clone())?;
    change_block_data(&app_handle, |data| site_rules::whitelist_add(data, &site, delay).map(|_| ()))
}

#[tauri::command]
fn remove_whitelisted_website(site: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    change_block_data(&app_handle, |data| {
        site_rules::whitelist_remove(data, &site);
        Ok(())
    })
}

#[tauri::command]
fn set_app_limit(process_name: String, display_name: String, minutes: u64, days: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    let delay = get_delay_time_out(app_handle.clone())?;
    change_block_data(&app_handle, |data| app_rules::set_limit(data, &process_name, &display_name, minutes, &days, delay))
}

#[tauri::command]
fn remove_app_limit(process_name: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    let delay = get_delay_time_out(app_handle.clone())?;
    change_block_data(&app_handle, |data| app_rules::remove_limit(data, &process_name, delay))
}

#[tauri::command]
fn get_app_usage(app_handle: tauri::AppHandle) -> Result<Map<String, Value>, String> {
    let path = get_app_file_path(&app_handle, "appUsage.json")?;
    let usage = app_rules::Usage::from_map(&read_json_map(&path).unwrap_or_default());
    let today = app_rules::today();
    let seconds: Map<String, Value> = if usage.day == today {
        usage.seconds.iter().map(|(name, used)| (name.clone(), json!(used))).collect()
    } else {
        Map::new()
    };
    Ok(Map::from_iter([("day".to_string(), json!(today)), ("seconds".to_string(), Value::Object(seconds))]))
}

#[tauri::command]
fn revoke_instant_delete(list_key: String, name: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    if !["allowedForUnblockApps", "allowedForUnblockWebsites"].contains(&list_key.as_str()) {
        return Err("unknown list".into());
    }
    let name = name.trim().to_lowercase();
    change_block_data(&app_handle, |data| {
        list_mut(data, &list_key).retain(|entry| process_key(entry) != name);
        Ok(())
    })
}

#[tauri::command]
async fn is_dns_made_safe() -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(is_dns_made_safe_cached)
        .await
        .map_err(|e| e.to_string())?
}

fn dns_cache_set(value: bool) {
    if let Ok(mut g) = DNS_SAFE_CACHE.lock() {
        *g = Some((value, std::time::Instant::now()));
    }
}

fn is_dns_made_safe_cached() -> Result<bool, String> {
    let now = std::time::Instant::now();
    if let Ok(mut g) = DNS_SAFE_CACHE.lock() {
        if let Some((val, ts)) = g.as_ref().copied() {
            if now.duration_since(ts) < DNS_SAFE_TTL {
                return Ok(val);
            }
        }
        let interface_name = get_active_interface_name()?;
        let fresh = is_safe_dns(&interface_name)?;
        *g = Some((fresh, now));
        return Ok(fresh);
    }
    let interface_name = get_active_interface_name()?;
    is_safe_dns(&interface_name)
}

#[tauri::command]
fn is_local_dns_off() -> bool {
    dns_runtime::is_off()
}

async fn turn_on_dns(is_strict: bool, app_handle: tauri::AppHandle) -> Result<(), String> {
    turn_on_dns_with(is_strict, Vec::new(), app_handle).await
}

async fn turn_on_dns_with(is_strict: bool, also: Vec<admin::Task>, app_handle: tauri::AppHandle) -> Result<(), String> {
    require_protective_service(&app_handle)?;
    let interface_name = get_active_interface_name()?;
    let preferences = read_json_map(&get_preferences_path(&app_handle)?)?;
    let shown = show_dns_servers("ipv4", &interface_name)?;

    let delay = get_delay_time_out(app_handle.clone())?;
    if !is_strict && lenient_needs_delay(&preferences, &shown, delay) {
        return Err("switching to the less strict level needs the delay first".into());
    }

    if !uses_safe_dns(&shown) {
        let shown_v6 = show_dns_servers("ipv6", &interface_name)?;
        let before = json!({
            "interface": interface_name,
            "servers": static_dns_servers(&shown),
            "servers6": static_dns_servers(&shown_v6)
        });
        store_preference(DNS_BEFORE.to_string(), before, app_handle.clone())?;
    }

    let local = dns_runtime::start(is_strict, dns_source(&app_handle)?);
    let task = admin::Task::DnsOn { strict: is_strict, local_v4: local.v4, local_v6: local.v6 };
    let tasks = std::iter::once(task).chain(also).collect();
    admin::run_together(tasks, &app_handle).await.map_err(|e| {
        dns_runtime::stop();
        eprintln!("turn_on_dns: {}", e);
        e
    })?;

    dns_cache_set(true);

    store_preference(DNS_STRICT.to_string(), Value::Bool(is_strict), app_handle.clone())?;
    store_preference(
        PROTECTIVE_DNS_KEY.to_string(),
        serde_json::Value::Bool(true),
        app_handle.clone(),
    )?;
    let _ = turn_on_settings_and_app_protection(app_handle.clone());

    let _ = tauri::Manager::emit_all(
        &app_handle,
        "preferences-updated",
        serde_json::json!({}),
    );

    Ok(())
}

fn get_active_interface_name() -> Result<String, String> {
    let output = run_hidden_output("netsh", &["interface", "show", "interface"]) 
        .map_err(|e| format!("Failed to execute netsh command: {}", e))?;

    if !output.status.success() {
        return Err("Failed to retrieve active interfaces".to_string());
    }

    let stdout = str::from_utf8(&output.stdout).map_err(|e| format!("Invalid UTF-8 output: {}", e))?;
    let re = Regex::new(r"\s{2,}").map_err(|e| e.to_string())?;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("Connected") && trimmed.contains("Enabled") {
            let parts: Vec<&str> = re.split(trimmed).map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            if let Some(interface_name) = parts.last() {
                return Ok(interface_name.to_string());
            }
        }
    }

    Err("No active interface found".to_string())
}

fn is_safe_dns(interface_name: &str) -> Result<bool, String> {
    Ok(uses_safe_dns(&show_dns_servers("ipv4", interface_name)?))
}

fn uses_safe_dns(shown: &str) -> bool {
    [STRICT_DNS, LENIENT_DNS]
        .iter()
        .any(|pair| pair.iter().all(|server| shown.contains(server)))
}

fn static_dns_servers(shown: &str) -> Vec<String> {
    if !shown.contains("Statically Configured") {
        return Vec::new();
    }
    shown
        .split_whitespace()
        .filter(|word| word.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect()
}

fn strict_in_use(preferences: &Map<String, Value>, shown: &str) -> bool {
    preferences
        .get(DNS_STRICT)
        .and_then(Value::as_bool)
        .unwrap_or_else(|| STRICT_DNS.iter().all(|server| shown.contains(server)))
}

fn lenient_needs_delay(preferences: &Map<String, Value>, shown: &str, delay: u64) -> bool {
    let is_set = |key: &str| preferences.get(key).and_then(Value::as_bool).unwrap_or(false);
    delay != 0
        && is_set(PROTECTIVE_DNS_KEY)
        && strict_in_use(preferences, shown)
        && !is_set(DNS_LENIENT_UNLOCKED)
        && !is_set(DNS_UNLOCKED)
}

fn chosen_strict(preferences: &Map<String, Value>) -> bool {
    preferences.get(DNS_STRICT).and_then(Value::as_bool).unwrap_or(false)
}

#[derive(Debug, PartialEq)]
enum LevelChange {
    Remember,
    Switch,
    Wait,
}

fn level_change(preferences: &Map<String, Value>, shown: &str, delay: u64, is_strict: bool) -> LevelChange {
    if !dns_is_on(preferences) {
        LevelChange::Remember
    } else if !is_strict && lenient_needs_delay(preferences, shown, delay) {
        LevelChange::Wait
    } else {
        LevelChange::Switch
    }
}

fn shown_dns_if_on(preferences: &Map<String, Value>) -> Result<String, String> {
    if !dns_is_on(preferences) {
        return Ok(String::new());
    }
    show_dns_servers("ipv4", &get_active_interface_name()?)
}

#[tauri::command]
async fn is_dns_strict(app_handle: tauri::AppHandle) -> Result<bool, String> {
    let preferences = read_json_map(&get_preferences_path(&app_handle)?)?;
    if !dns_is_on(&preferences) {
        return Ok(chosen_strict(&preferences));
    }
    Ok(strict_in_use(&preferences, &shown_dns_if_on(&preferences)?))
}

#[tauri::command]
async fn set_dns_level(is_strict: bool, app_handle: tauri::AppHandle) -> Result<bool, String> {
    let preferences = read_json_map(&get_preferences_path(&app_handle)?)?;
    let shown = shown_dns_if_on(&preferences)?;
    let delay = get_delay_time_out(app_handle.clone())?;
    match level_change(&preferences, &shown, delay, is_strict) {
        LevelChange::Wait => return Ok(false),
        LevelChange::Switch => turn_on_dns(is_strict, app_handle.clone()).await?,
        LevelChange::Remember => store_preference(DNS_STRICT.to_string(), Value::Bool(is_strict), app_handle.clone())?,
    }
    let _ = app_handle.emit_all("preferences-updated", json!({}));
    Ok(true)
}

fn dns_command(family: &str, interface_name: &str, servers: &[String]) -> String {
    let name = interface_name.replace('"', "");
    let Some((primary, others)) = servers.split_first() else {
        return format!("netsh interface {family} set dns name=\"{name}\" dhcp");
    };
    let mut commands = vec![format!(
        "netsh interface {family} set dns name=\"{name}\" static {primary} primary validate=no"
    )];
    for (index, server) in others.iter().enumerate() {
        commands.push(format!(
            "netsh interface {family} add dns name=\"{name}\" {server} index={} validate=no",
            index + 2
        ));
    }
    commands.join(" && ")
}

fn safe_dns_command(interface_name: &str, is_strict: bool, local: dns_runtime::Local) -> String {
    let (v4, v6) = dns_runtime::dns_servers(is_strict, local);
    format!(
        "{} && {}",
        dns_command("ipv4", interface_name, &v4),
        dns_command("ipv6", interface_name, &v6)
    )
}

fn dns_source(app_handle: &tauri::AppHandle) -> Result<Arc<dyn dns_runtime::Source>, String> {
    Ok(Arc::new(dns_runtime::FileSource {
        block_data: get_app_file_path(app_handle, "blockData.json")?,
        preferences: get_preferences_path(app_handle)?,
    }))
}

fn start_local_dns_if_on(app_handle: tauri::AppHandle) {
    thread::spawn(move || {
        let Ok(path) = get_preferences_path(&app_handle) else { return };
        let preferences = read_preferences_file(&path).unwrap_or_default();
        if !preferences.get(PROTECTIVE_DNS_KEY).and_then(Value::as_bool).unwrap_or(false) {
            return;
        }
        let is_strict = chosen_strict(&preferences);
        match dns_source(&app_handle) {
            Ok(source) => {
                let local = dns_runtime::start(is_strict, source);
                println!("start_local_dns_if_on: local resolver {:?}", local);
            }
            Err(e) => eprintln!("start_local_dns_if_on: {}", e),
        }
    });
}

fn filter_servers() -> impl Iterator<Item = &'static str> {
    STRICT_DNS.into_iter().chain(LENIENT_DNS).chain(STRICT_DNS_V6).chain(LENIENT_DNS_V6)
}

fn filter_sweep_command() -> String {
    let ours = filter_servers().map(|server| format!("'{server}'")).collect::<Vec<_>>().join(",");
    format!(
        "powershell -NoProfile -NonInteractive -Command \"$ErrorActionPreference = 'Stop'; $ours = {ours}; Get-DnsClientServerAddress | Where-Object {{ $_.ServerAddresses | Where-Object {{ $ours -contains $_ }} }} | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses }}\""
    )
}

fn without_our_servers(servers: Vec<String>) -> Vec<String> {
    if servers.iter().any(|server| filter_servers().any(|ours| ours == server.as_str())) {
        return Vec::new();
    }
    servers
}

fn recorded_servers(before: Option<&Value>, key: &str) -> Vec<String> {
    let recorded = before
        .and_then(|b| b.get(key))
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .filter(|server| server.parse::<IpAddr>().is_ok())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    without_our_servers(recorded)
}

fn startup_setup_command(exe_quoted: &str) -> String {
    format!(
        r#"reg add "{runkey}" /v "{valname}" /t REG_SZ /d {tr} /f && icacls "{hosts}" /reset"#,
        tr = format!(r#""{}""#, autostart_entry(exe_quoted).replace('"', r#"\""#)),
        runkey = RUN_KEY_ALL_USERS,
        valname = RUN_VALUE_NAME,
        hosts = HOSTS_PATH
    )
}

fn content_may_turn_on(prefs: &Map<String, Value>, dev_build: bool) -> bool {
    dev_build || watchdog_is_on(prefs)
}

fn watchdog_may_turn_off(prefs: &Map<String, Value>, dev_build: bool) -> bool {
    dev_build || !protection_is_on(prefs)
}

fn old_protection_needs_the_watchdog(prefs: &Map<String, Value>) -> bool {
    protection_is_on(prefs) && !watchdog_is_on(prefs)
}

fn bring_old_protection_under_the_watchdog(app_handle: &tauri::AppHandle) {
    if cfg!(debug_assertions) {
        return;
    }
    let prefs = get_preferences_path(app_handle).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
    if old_protection_needs_the_watchdog(&prefs) {
        if let Err(e) = store_preference(WATCHDOG_KEY.to_string(), Value::Bool(true), app_handle.clone()) {
            eprintln!("could not carry the old protection over to the watchdog: {}", e);
        }
    }
}

fn tor_off_command(policies: &str) -> String {
    format!(r"reg add {policies}\BraveSoftware\Brave /v TorDisabled /t REG_DWORD /d 1 /f")
}

fn tor_restore_command(policies: &str) -> String {
    format!(r"(reg delete {policies}\BraveSoftware\Brave /v TorDisabled /f & ver >nul)")
}

fn tor_policy_is_set() -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Policies\BraveSoftware\Brave")
        .and_then(|key| key.get_value::<u32, _>("TorDisabled"))
        .is_ok_and(|value| value == 1)
}

fn secure_dns_restore_command(policies: &str) -> String {
    let mut commands: Vec<String> = [r"Google\Chrome", r"Microsoft\Edge", r"BraveSoftware\Brave"]
        .iter()
        .map(|browser| format!(r"reg delete {policies}\{browser} /v DnsOverHttpsMode /f"))
        .collect();
    for name in ["Enabled", "Locked"] {
        commands.push(format!(r"reg delete {policies}\Mozilla\Firefox\DNSOverHTTPS /v {name} /f"));
    }
    format!("({} & ver >nul)", commands.join(" & "))
}

#[tauri::command]
async fn turn_off_dns(app_handle: tauri::AppHandle) -> Result<(), String> {
    if !read_preference(DNS_UNLOCKED.to_string(), app_handle.clone())? {
        return Err("protective DNS is locked".into());
    }

    remove_dns(app_handle).await
}

fn dns_is_on(prefs: &Map<String, Value>) -> bool {
    prefs.get(PROTECTIVE_DNS_KEY).and_then(Value::as_bool).unwrap_or(false)
}

fn dns_goes_with_content(prefs: &Map<String, Value>) -> bool {
    dns_is_on(prefs) && prefs.get(DNS_UNLOCKED).and_then(Value::as_bool).unwrap_or(false)
}

async fn release_system_dns(app_handle: tauri::AppHandle) -> Result<(), String> {
    admin::run(admin::Task::DnsOff, &app_handle).await?;

    dns_runtime::stop();
    dns_cache_set(false);
    Ok(())
}

async fn remove_dns(app_handle: tauri::AppHandle) -> Result<(), String> {
    release_system_dns(app_handle.clone()).await?;

    store_preference(PROTECTIVE_DNS_KEY.to_string(), Value::Bool(false), app_handle.clone())?;
    store_preference(DNS_UNLOCKED.to_string(), Value::Bool(false), app_handle.clone())?;
    store_preference(DNS_STRICT.to_string(), Value::Bool(false), app_handle)
}

fn show_dns_servers(family: &str, interface_name: &str) -> Result<String, String> {
    let output = run_hidden_output(
        "netsh",
        &["interface", family, "show", "dnsservers", "name=", interface_name],
    )
    .map_err(|e| format!("Failed to execute netsh command: {}", e))?;

    if !output.status.success() {
        return Err("Failed to retrieve DNS settings".to_string());
    }

    str::from_utf8(&output.stdout)
        .map(str::to_string)
        .map_err(|e| format!("Invalid UTF-8 output: {}", e))
}

fn replace_file_command(source: &str, target: &str) -> String {
    let source = source.replace('"', "");
    format!("copy /Y \"{source}\" \"{target}\" && icacls \"{target}\" /reset")
}

fn normalize_host(input: &str) -> Option<String> {
    let input = input.trim();
    if input.contains(['\r', '\n']) {
        return None;
    }
    let lower = input.to_ascii_lowercase();
    let address = if lower.starts_with("http://") || lower.starts_with("https://") {
        input.to_string()
    } else {
        format!("http://{input}")
    };
    let url = url::Url::parse(&address).ok()?;
    let host = url.domain()?.trim_end_matches('.');
    let host = host.strip_prefix("www.").unwrap_or(host);
    is_valid_hostname(host).then(|| host.to_string())
}

fn is_valid_hostname(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let is_label = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let is_top_level = |label: &&str| {
        label.len() >= 2 && (label.bytes().all(|b| b.is_ascii_alphabetic()) || label.starts_with("xn--"))
    };
    host.len() <= 253 && labels.len() >= 2 && labels.iter().all(is_label) && labels.last().is_some_and(is_top_level)
}

fn command_script(cmd: &str, elevate: bool) -> String {
    let verb = if elevate { " -Verb RunAs" } else { "" };
    format!(
        "$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/C','{}'{verb} -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode",
        cmd.replace('\'', "''")
    )
}

async fn run_elevated_command(cmd: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let ps = command_script(&cmd, true);

        let output = run_hidden_output(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &ps,
            ],
        )
        .map_err(|e| format!("failed to spawn powershell: {}", e))?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let code = output.status.code().unwrap_or(-1);

        if output.status.success() {
            return Ok(());
        }

        if code == 1223
            || stderr.to_lowercase().contains("canceled by the user")
            || stderr.to_lowercase().contains("operation was canceled")
        {
            println!("Action was canceled by the user");
            return Err("elevation canceled by user".into());
        }

        Err(format!(
            "elevated command failed: code={:?}, stdout={}, stderr={}",
            code, stdout, stderr
        ))
    })
    .await
    .map_err(|e| format!("spawn_blocking join error: {}", e))?
}

fn secure_dns_off_command(policies: &str) -> String {
    let mut commands: Vec<String> = [r"Google\Chrome", r"Microsoft\Edge", r"BraveSoftware\Brave"]
        .iter()
        .map(|browser| format!(r"reg add {policies}\{browser} /v DnsOverHttpsMode /t REG_SZ /d off /f"))
        .collect();
    for (name, value) in [("Enabled", 0), ("Locked", 1)] {
        commands.push(format!(
            r"reg add {policies}\Mozilla\Firefox\DNSOverHTTPS /v {name} /t REG_DWORD /d {value} /f"
        ));
    }
    commands.join(" && ")
}

fn nrpt_command(servers: &[&str]) -> String {
    let mut script = String::from(
        "$ErrorActionPreference = 'Stop'; Get-DnsClientNrptRule | Where-Object Comment -eq 'EagleBlocker' | Remove-DnsClientNrptRule -Force",
    );
    if !servers.is_empty() {
        let list = servers.iter().map(|server| format!("'{server}'")).collect::<Vec<_>>().join(",");
        script.push_str(&format!(
            "; Add-DnsClientNrptRule -Namespace '.' -NameServers {list} -Comment 'EagleBlocker'"
        ));
    }
    format!("powershell -NoProfile -NonInteractive -Command \"{script}\" && ipconfig /flushdns >nul")
}

fn with_www(domain: &str) -> [String; 2] {
    [domain.to_string(), format!("www.{domain}")]
}

fn host_line(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.split_whitespace();
    let address = parts.next().filter(|address| !address.starts_with('#'))?;
    parts.next().map(|name| (address, name))
}

fn remove_search_hosts(current: &str, user_blocked: &HashSet<String>) -> String {
    let safe: HashSet<String> = SAFE_SEARCH
        .iter()
        .flat_map(|(_, domains)| domains.iter())
        .flat_map(|domain| with_www(domain))
        .collect();
    let blocked: HashSet<String> = BLOCKED_SEARCH.iter().flat_map(|domain| with_www(domain)).collect();

    let lines: Vec<&str> = current
        .lines()
        .filter(|line| {
            host_line(line).map_or(true, |(address, name)| {
                if name == RETIRED_SEARCH_ENTRY {
                    false
                } else if address != "127.0.0.1" {
                    !safe.contains(name)
                } else {
                    !blocked.contains(name) || user_blocked.contains(name.strip_prefix("www.").unwrap_or(name))
                }
            })
        })
        .collect();
    lines.join("\r\n") + "\r\n"
}

fn with_hosts_cleanup(command: String, cleaned: Option<&Path>) -> String {
    match cleaned {
        Some(path) => format!("{command} && ({} || ver >nul)", replace_file_command(&path.to_string_lossy(), HOSTS_PATH)),
        None => command,
    }
}

fn get_active_window_title_fast() -> Result<String, String> {
    #[cfg(windows)]
    {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.0.is_null() {
                return Ok(String::new());
            }

            let mut buf = [0u16; 512];
            let len = GetWindowTextW(hwnd, &mut buf);
            if len <= 0 {
                return Ok(String::new());
            }

            let title = String::from_utf16_lossy(&buf[..len as usize]).trim().to_string();
            return Ok(title);
        }
    }
    #[cfg(not(windows))]
    {
        Err("Active window title check is only supported on Windows".into())
    }
}

const TOOL_TITLES: [&str; 2] = ["task manager", "task scheduler"];
const UNINSTALL_TITLES: [&str; 5] = [
    "eagleblocker uninstall",
    "apps & features",
    "installed apps",
    "programs and features",
    "add or remove programs",
];

fn flagged_title(title: &str, uninstall_allowed: bool) -> Option<&'static str> {
    let title = title.to_lowercase();
    let uninstalling: &[&str] = if uninstall_allowed { &[] } else { &UNINSTALL_TITLES };
    TOOL_TITLES.iter().chain(uninstalling).copied().find(|flagged| title.contains(flagged))
}

fn uninstall_allowed_now(app_handle: &tauri::AppHandle) -> bool {
    get_preferences_path(app_handle)
        .ok()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .is_some_and(|saved| uninstall_gate::may_uninstall(Some(&saved), accountability::now_ms()).is_ok())
}

#[tauri::command]
fn open_uninstall_page(app_handle: tauri::AppHandle) -> Result<bool, String> {
    if !uninstall_allowed_now(&app_handle) {
        return Ok(false);
    }
    Command::new("explorer.exe")
        .arg("ms-settings:appsfeatures")
        .spawn()
        .map_err(|e| format!("could not open Windows Settings: {e}"))?;
    Ok(true)
}

fn check_active_window_for_flags(uninstall_allowed: bool) -> Result<bool, String> {
    let start_time = std::time::Instant::now();

    let title = get_active_window_title_fast()?;

    if let Some(flagged) = flagged_title(&title, uninstall_allowed) {
        let duration = start_time.elapsed();
        println!("check_active_window_for_flags: found flagged title '{}' contains '{}' in {:?}", title, flagged, duration);
        return Ok(true);
    }

    let duration = start_time.elapsed();
    println!("check_active_window_for_flags: completed in {:?} (no flagged titles found)", duration);
    Ok(false)
}

fn get_running_process_names() -> Result<HashSet<String>, String> {
    let start_time = std::time::Instant::now();

    #[cfg(windows)]
    let set = {
        let snapshot = unsafe {
            CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .map_err(|e| format!("CreateToolhelp32Snapshot failed: {}", e))?
        };

        if snapshot == INVALID_HANDLE_VALUE {
            return Err("CreateToolhelp32Snapshot returned invalid handle".into());
        }

        let mut set = HashSet::new();
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        let mut has_entry = false;
        unsafe {
            if Process32FirstW(snapshot, &mut entry).is_ok() {
                has_entry = true;
                loop {
                    let raw_name = &entry.szExeFile;
                    let end = raw_name.iter().position(|&c| c == 0).unwrap_or(raw_name.len());
                    let proc_name = String::from_utf16_lossy(&raw_name[..end]).trim().to_lowercase();
                    if !proc_name.is_empty() {
                        set.insert(proc_name);
                    }

                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }

            let _ = CloseHandle(snapshot);
        }

        if !has_entry {
            return Err("Process32FirstW failed".into());
        }

        set
    };

    #[cfg(not(windows))]
    let set = {
        HashSet::new()
    };

    let duration = start_time.elapsed();
    println!("get_running_process_names: completed in {:?} ({} processes)", duration, set.len());
    Ok(set)
}

fn load_block_data(app_handle: &tauri::AppHandle) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let path = get_app_file_path(app_handle, "blockData.json")?;
    read_json_map(&path)
}

fn collect_blocked_apps(map: &serde_json::Map<String, serde_json::Value>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(serde_json::Value::Array(arr)) = map.get("blockedApps") {
        for (_i, item) in arr.iter().enumerate() {
            let proc_opt = item.as_str().map(|s| s.to_string()).or_else(|| {
                item.get("processName").and_then(|v| v.as_str()).map(|s| s.to_string())
            });
            let disp_opt = item.get("displayName").and_then(|v| v.as_str()).map(|s| s.to_string())
                .or_else(|| proc_opt.clone());

            match proc_opt {
                Some(proc_name) => {
                    let display = disp_opt.unwrap_or_else(|| proc_name.clone());
                    out.push((proc_name, display));
                }
                None => {
                    println!("collect_blocked_apps: skipping entry (no processName): {}", item);
                }
            }
        }
    }
    out
}

fn process_matches_running(proc_name: &str, running: &std::collections::HashSet<String>) -> bool {
    let norm = proc_name.to_lowercase();
    let norm_exe = if norm.ends_with(".exe") { norm.clone() } else { format!("{}.exe", norm) };
    running.iter().any(|r| {
        let rnorm = r.to_lowercase();
        rnorm == norm || rnorm == norm_exe
    })
}

fn is_embedded_webview(process_name: &str) -> bool {
    let p = process_name.to_lowercase();
    p.contains("msedgewebview2") || p.contains("webview2") || p.contains("bravecrashhandler")
}

fn flag_protected_apps(app_handle: tauri::AppHandle, running: HashSet<String>) -> Result<bool, String> {
    for (display, procs) in PROTECTED_SYSTEM_APPS.iter() {
        if procs.iter().any(|p| running.contains(*p)) {
            println!(
                "flag path: protected-system-app (display='{}', process='{}')",
                display,
                procs[0]
            );
            let arguments = serde_json::json!({
                "displayName": display,
                "processName": procs[0],
                "code" : "protected-system-app"
            });

            let _ = show_overlay(&app_handle, arguments);
            return Ok(true);
        }
    }
    
    Ok(false)
}

fn flag_blocked_apps(app_clone: tauri::AppHandle, running: HashSet<String>) -> Result<bool, String> {
    if let Ok(block_map) = load_block_data(&app_clone) {
        let blocked_apps = collect_blocked_apps(&block_map);
        for (proc_name, display_name) in blocked_apps.iter() {
            if process_matches_running(proc_name, &running) {
                println!(
                    "flag path: blocked-app (display='{}', process='{}')",
                    display_name,
                    proc_name
                );
                let arguments = serde_json::json!({
                    "displayName": display_name,
                    "processName": proc_name,
                    "code" : "blocked-app"
                });
                let _ = show_overlay(&app_clone, arguments);
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn flag_app_limit(app_handle: &tauri::AppHandle, reached: Option<app_rules::Limit>) -> bool {
    let Some(limit) = reached else { return false };
    println!("flag path: app-limit-reached (display='{}', process='{}')", limit.display, limit.process);
    let arguments = serde_json::json!({
        "displayName": limit.display,
        "processName": limit.process,
        "code" : "app-limit-reached"
    });
    let _ = show_overlay(app_handle, arguments);
    true
}

fn save_app_usage(app_handle: &tauri::AppHandle, usage: &Map<String, Value>) {
    match get_app_file_path(app_handle, "appUsage.json") {
        Ok(path) => {
            if let Err(e) = write_json_map(&path, usage) {
                eprintln!("protection thread: saving app usage failed: {}", e);
            }
        }
        Err(e) => eprintln!("protection thread: app usage path failed: {}", e),
    }
}

fn flag_virtual_machines(app_handle: &tauri::AppHandle, running: &HashSet<String>) -> bool {
    let Some((display, process)) = virtual_machines::find(running) else { return false };
    println!("flag path: virtual-machine (display='{}', process='{}')", display, process);
    let arguments = serde_json::json!({
        "displayName": display,
        "processName": process,
        "code" : "virtual-machine"
    });
    let _ = show_overlay(app_handle, arguments);
    true
}

fn flag_bypass_tools(app_clone: tauri::AppHandle, running: HashSet<String>) -> Result<bool, String> {
    if let Some((display_name, process_name)) = bypass_tools::find_bypass_tool(&running) {
        println!(
            "flag path: vpn-or-tor-app (display='{}', process='{}')",
            display_name,
            process_name
        );
        let arguments = serde_json::json!({
            "displayName": display_name,
            "processName": process_name,
            "code" : "vpn-or-tor-app"
        });
        let _ = show_overlay(&app_clone, arguments);
        return Ok(true);
    }
    Ok(false)
}

fn flag_system_proxy(app_clone: tauri::AppHandle) -> Result<bool, String> {
    use system_proxy::ProxyRegistry;
    if system_proxy::proxy_in_use(&system_proxy::RealProxyRegistry.read()) {
        println!("flag path: system-proxy");
        let arguments = serde_json::json!({
            "displayName": "System proxy",
            "processName": "",
            "code" : "system-proxy"
        });
        let _ = show_overlay(&app_clone, arguments);
        return Ok(true);
    }
    Ok(false)
}

fn flag_tor_listener(app_clone: tauri::AppHandle) -> Result<bool, String> {
    let own_exe = env::current_exe()
        .ok()
        .and_then(|path| path.file_name().map(|name| name.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let Some((program, port)) = tor_listeners::find_tor_listener(&tor_listeners::RealListenerSource, &own_exe) else {
        return Ok(false);
    };
    println!("flag path: tor-listener (process='{}', port={})", program, port);
    let arguments = serde_json::json!({
        "displayName": program,
        "processName": program,
        "code" : "vpn-or-tor-app"
    });
    let _ = show_overlay(&app_clone, arguments);
    Ok(true)
}

fn flag_vpn_adapters(app_clone: tauri::AppHandle) -> Result<bool, String> {
    let active = vpn_adapters::active_vpn_adapters(&vpn_adapters::RealAdapterSource);
    let Some(adapter) = active.first() else {
        return Ok(false);
    };
    if !service::installed() {
        return Ok(false);
    }
    println!("flag path: vpn-adapter (name='{}', description='{}')", adapter.name, adapter.description);
    let arguments = serde_json::json!({
        "displayName": adapter.name,
        "processName": "",
        "code" : "vpn-adapter"
    });
    let _ = show_overlay(&app_clone, arguments);
    Ok(true)
}

#[tauri::command]
fn disconnect_vpn(window: tauri::Window) -> Result<usize, String> {
    if !is_overlay_label(window.label()) {
        return Err("only the overlay can disconnect a VPN".to_string());
    }
    overlay_action_allowed()?;
    service::disable_vpn_adapters().map_err(|e| e.to_string())
}

fn is_overlay_label(window_label: &str) -> bool {
    window_label.starts_with(OVERLAY_LABEL)
}

#[tauri::command]
fn can_remove_vpn_extensions(window: tauri::Window) -> bool {
    is_overlay_label(window.label()) && vpn_extensions::current_user_is_admin()
}

#[tauri::command]
async fn remove_vpn_extensions(window: tauri::Window, process_name: String) -> Result<usize, String> {
    overlay_action_allowed()?;
    let exe = {
        let allowed = OVERLAY_PROCESSES.lock().map_err(|e| e.to_string())?;
        closable_process(window.label(), &process_name, &allowed, &own_exe_name())?
    };
    if !vpn_extensions::current_user_is_admin() {
        return Err("only an administrator can remove VPN extensions".to_string());
    }
    let browser = vpn_extensions::browser_for_process(&exe).ok_or("that browser is not supported")?;
    let plan = vpn_extensions::plan_removal(
        &get_vpn_extensions_cached(),
        browser,
        &vpn_extensions::RealSettingsRegistry,
    )?;
    if plan.extensions == 0 {
        return Err("no VPN extensions were found to remove".to_string());
    }
    if plan.command.is_some() {
        let ids = vpn_extensions::vpn_extension_ids(&get_vpn_extensions_cached(), browser);
        let task = admin::Task::RemoveExtensions { browser: browser.to_string(), ids };
        admin::run(task, &window.app_handle()).await?;
    }
    Ok(plan.extensions)
}

#[tauri::command]
fn remove_system_proxy(window: tauri::Window) -> Result<bool, String> {
    if !is_overlay_label(window.label()) {
        return Err("only the overlay can remove the proxy".to_string());
    }
    overlay_action_allowed()?;
    system_proxy::remove_proxy(&system_proxy::RealProxyRegistry)
}

fn requires_supported_browser(prefs: &Map<String, Value>) -> bool {
    !signed_out(prefs) && prefs.get(PROTECTIVE_DNS_KEY).and_then(Value::as_bool).unwrap_or(false)
}

fn exe_from_browser_command(command: &str) -> Option<String> {
    let command = command.trim();
    let exe_path = match command.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?,
        None => &command[..command.to_ascii_lowercase().find(".exe")? + 4],
    };
    let file_name = std::path::Path::new(exe_path).file_name()?.to_str()?.to_lowercase();
    file_name.ends_with(".exe").then_some(file_name)
}

fn browser_registry_entries(keys: impl IntoIterator<Item = RegKey>) -> Vec<(String, Option<String>)> {
    let mut entries = Vec::new();
    for key in keys {
        for name in key.enum_keys().filter_map(Result::ok) {
            let Ok(browser) = key.open_subkey(&name) else { continue };
            let Ok(command) = browser
                .open_subkey(r"shell\open\command")
                .and_then(|open| open.get_value::<String, _>(""))
            else {
                continue;
            };
            entries.push((command, browser.get_value::<String, _>("").ok()));
        }
    }
    entries
}

fn registered_browsers(entries: impl IntoIterator<Item = (String, Option<String>)>) -> Vec<(String, String)> {
    entries
        .into_iter()
        .filter_map(|(command, name)| {
            let exe = exe_from_browser_command(&command)?;
            let display_name = name.unwrap_or_else(|| exe.clone());
            Some((exe, display_name))
        })
        .collect()
}

fn unsupported_browsers(registered: Vec<(String, String)>) -> HashMap<String, String> {
    let mut browsers: HashMap<String, String> = registered.into_iter().collect();
    for name in UNSUPPORTED_BROWSER_PROCS.iter() {
        browsers.entry(name.clone()).or_insert_with(|| name.clone());
    }
    for allowed_or_generic in ALLOWED_BROWSER_PROCS.iter().copied().chain(["launcher.exe"]) {
        browsers.remove(allowed_or_generic);
    }
    browsers
}

fn flag_proxies_and_dns_bypassers(app_clone: tauri::AppHandle, running: HashSet<String>) -> Result<bool, String> {
    let registry = [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER]
        .into_iter()
        .flat_map(|hive| BROWSER_REGISTRY_KEYS.map(|key| RegKey::predef(hive).open_subkey(key)))
        .filter_map(Result::ok);

    for (process_name, display_name) in unsupported_browsers(registered_browsers(browser_registry_entries(registry))).iter() {
        if running.contains(process_name) && !is_embedded_webview(process_name) {
            println!(
                "flag path: unsupported_browser (process='{}')",
                process_name
            );
            let arguments = serde_json::json!({
                "displayName": display_name,
                "processName": process_name,
                "code" : "unsupported_browser"
            });

            let _ = show_overlay(&app_clone, arguments);
            return Ok(true);
        }
    }

    Ok(false)
}

fn is_supported_browser_running(running: HashSet<String>) -> Result<bool, String> {
    let result = running.contains(&"brave.exe".to_string()) || running.contains(&"chrome.exe".to_string()) || running.contains(&"msedge.exe".to_string());
    Ok(result)
}

fn flag_supported_browser_with_vpn_extension(app_clone: tauri::AppHandle, running: HashSet<String>, extensions: Vec<serde_json::Value>) -> Result<bool, String> {
    let mut browsers: HashSet<String> = HashSet::new();

    for ext in extensions.iter() {
        let is_vpn = ext.get("is_vpn").and_then(|v| v.as_bool()).unwrap_or(false);
        let has_proxy = ext.get("has_proxy_permission").and_then(|v| v.as_bool()).unwrap_or(false);
        if is_vpn && has_proxy {
            if let Some(bname) = ext.get("browser").and_then(|v| v.as_str()) {
                browsers.insert(bname.to_string());
            }
        }
    }

    let map_proc = |b: &str| -> Option<(&'static str, &'static str)> {
        match b {
            "Chrome" => Some(("Google Chrome", "chrome.exe")),
            "Edge" => Some(("Microsoft Edge", "msedge.exe")),
            "Brave" => Some(("Brave", "brave.exe")),
            _ => None,
        }
    };

    for b in browsers {
        if let Some((display, exe)) = map_proc(&b) {
            if running.contains(&exe.to_lowercase()) {
                println!(
                    "flag path: browser-with-vpn (browser='{}', process='{}')",
                    display,
                    exe
                );
                let _ = show_overlay(
                    &app_clone,
                    serde_json::json!({
                        "displayName": display,
                        "processName": exe,
                        "code": "browser-with-vpn"
                    }),
                );
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn vpn_cache_set(items: Vec<serde_json::Value>) {
    if let Ok(mut g) = VPN_EXT_CACHE.lock() {
        *g = Some(items);
    }
}

fn get_vpn_extensions_cached() -> Vec<serde_json::Value> {
    VPN_EXT_CACHE.lock().ok().and_then(|g| g.clone()).unwrap_or_default()
}

fn run_vpn_scans(
    stop: &AtomicBool,
    every: std::time::Duration,
    scan: impl Fn() -> Result<Vec<serde_json::Value>, String>,
    publish: impl Fn(Vec<serde_json::Value>),
) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(items) = scan() {
            publish(items);
        }
        let mut waited = std::time::Duration::ZERO;
        while waited < every {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(VPN_SCAN_STEP);
            waited += VPN_SCAN_STEP;
        }
    }
}

fn start_vpn_detector_worker() {
    if let Ok(g) = VPN_WORKER_HANDLE.lock() {
        if g.is_some() {
            return;
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut gs) = VPN_WORKER_STOP.lock() {
        *gs = Some(stop.clone());
    }

    let handle = std::thread::spawn(move || {
        run_vpn_scans(&stop, VPN_SCAN_EVERY, detect_vpn_proxy_all_browsers, vpn_cache_set);
    });

    if let Ok(mut gh) = VPN_WORKER_HANDLE.lock() {
        *gh = Some(handle);
    }
}

fn stop_vpn_detector_worker() {
    if let Ok(mut gs) = VPN_WORKER_STOP.lock() {
        if let Some(flag) = gs.take() {
            flag.store(true, Ordering::SeqCst);
        }
    }
    
    if let Ok(mut gh) = VPN_WORKER_HANDLE.lock() {
        gh.take();
    }
}

fn confirmed_vpn_extensions(
    cached: Vec<serde_json::Value>,
    scan: impl FnOnce() -> Result<Vec<serde_json::Value>, String>,
) -> Vec<serde_json::Value> {
    if cached.is_empty() {
        return cached;
    }
    scan().unwrap_or(cached)
}

fn flag_vpn_proxy(app_clone: tauri::AppHandle, running: HashSet<String>) -> Result<bool, String> {
    let extensions = confirmed_vpn_extensions(get_vpn_extensions_cached(), detect_vpn_proxy_all_browsers);
    vpn_cache_set(extensions.clone());
    if extensions.is_empty() {
        return Ok(false);
    }

    let result = flag_supported_browser_with_vpn_extension(app_clone.clone(), 
        running.clone(), extensions).unwrap_or(false);
    Ok(result)
}

#[tauri::command]
fn turn_on_settings_and_app_protection(app_handle: tauri::AppHandle) -> Result<bool, String> {
    println!("turn_on_settings_and_app_protection: invoked");
    let prefs = get_preferences_path(&app_handle).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
    let tamper_is_on = tamper_protection_on(&prefs);
    let content_is_on = content_protection_on(&prefs);
    println!("turn_on_settings_and_app_protection: app protection={}, content protection={}", tamper_is_on, content_is_on);
    if content_is_on {
        start_vpn_detector_worker();
    }

    let mut guard = PROTECTION_HANDLE.lock().map_err(|e| e.to_string())?;
    if guard.is_some() {
        println!("turn_on_settings_and_app_protection: protection thread already running");
        return Ok(true);
    }

    if !tamper_is_on && !content_is_on && !requires_supported_browser(&prefs) && !enforced(&prefs, BLOCK_VMS_KEY) {
        println!("turn_on_settings_and_app_protection: exiting because nothing needs checking");
        return Ok(false);
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    *PROTECTION_STOP.lock().map_err(|e| e.to_string())? = Some(stop_flag.clone());

    let app_clone = app_handle.clone();
    let handle = std::thread::spawn(move || {
        println!("turn_on_settings_and_app_protection: protection thread started");
        let interval = Duration::from_secs(4);
        let process_refresh_interval = Duration::from_secs(4);
        let title_refresh_interval = Duration::from_secs(20);
        let dns_pref_refresh_interval = Duration::from_secs(10);
        let sync_interval = Duration::from_secs(90);
        let mut last_sync = std::time::Instant::now();
        let mut last_process_refresh = std::time::Instant::now() - process_refresh_interval;
        let mut last_title_refresh = std::time::Instant::now() - title_refresh_interval;
        let mut last_dns_pref_refresh = std::time::Instant::now() - dns_pref_refresh_interval;
        let mut running_snapshot: HashSet<String> = HashSet::new();
        let mut title_flagged_snapshot = false;
        let mut block_unsupported_browsers = false;
        let mut tamper_on = tamper_is_on;
        let mut content_on = content_is_on;
        let mut vms_blocked = enforced(&prefs, BLOCK_VMS_KEY);
        let mut protection_on = tamper_is_on || content_is_on || vms_blocked;
        let mut usage_tracker = get_app_file_path(&app_clone, "appUsage.json")
            .and_then(|path| read_json_map(&path))
            .map(|saved| app_rules::Tracker::new(app_rules::Usage::from_map(&saved)))
            .unwrap_or_else(|_| app_rules::Tracker::new(app_rules::Usage::default()));
        let mut last_usage_save = std::time::Instant::now();

        loop {
            let loop_start_time = std::time::Instant::now();

            if stop_flag.load(Ordering::SeqCst) {
                println!("turn_on_settings_and_app_protection: stop flag received");
                break;
            }

            if tamper_on && last_sync.elapsed() >= sync_interval {
                if let Err(e) = perform_sync_recovery(&app_clone) {
                    eprintln!("protection thread: sync/recovery failed: {}", e);
                }
                last_sync = std::time::Instant::now();
            }

            if last_dns_pref_refresh.elapsed() >= dns_pref_refresh_interval {
                let prefs = get_preferences_path(&app_clone)
                    .and_then(|path| read_preferences_file(&path))
                    .unwrap_or_default();
                block_unsupported_browsers = requires_supported_browser(&prefs);
                tamper_on = tamper_protection_on(&prefs);
                content_on = content_protection_on(&prefs);
                vms_blocked = enforced(&prefs, BLOCK_VMS_KEY);
                protection_on = tamper_on || content_on || vms_blocked;
                last_dns_pref_refresh = std::time::Instant::now();
            }

            if !protection_on && !block_unsupported_browsers {
                std::thread::sleep(interval);
                continue;
            }

            if tamper_on && last_title_refresh.elapsed() >= title_refresh_interval {
                title_flagged_snapshot = check_active_window_for_flags(uninstall_allowed_now(&app_clone)).unwrap_or(false);
                last_title_refresh = std::time::Instant::now();
            }

            if last_process_refresh.elapsed() >= process_refresh_interval {
                println!("turn_on_settings_and_app_protection: refreshing running process snapshot");
                match get_running_process_names() {
                    Ok(running) => {
                        println!("turn_on_settings_and_app_protection: process snapshot refreshed ({} entries)", running.len());
                        running_snapshot = running;
                    }
                    Err(e) => eprintln!("protection thread: getting running processes failed: {}", e),
                }
                last_process_refresh = std::time::Instant::now();
            }

            let mut has_flagged = false;

            let block_data_snapshot = load_block_data(&app_clone).unwrap_or_default();
            let reached_app_limit = if content_on {
                usage_tracker.tick(app_rules::today(), std::time::Instant::now(), &app_rules::limits(&block_data_snapshot), &running_snapshot, &app_rules::front_app())
            } else {
                None
            };
            if last_usage_save.elapsed() >= Duration::from_secs(20) {
                if let Some(unsaved) = usage_tracker.take_unsaved() {
                    save_app_usage(&app_clone, &unsaved);
                }
                last_usage_save = std::time::Instant::now();
            }

            if title_flagged_snapshot {
                println!("flag path: uninstaller-window-detected");
                let arguments = serde_json::json!({
                    "displayName": UNINSTALL_OVERLAY_DISPLAY,
                    "processName": "uninstaller",
                    "code" : "uninstaller-window-detected"
                });
                let _ = show_overlay(&app_clone, arguments);
                has_flagged = true;
            }

            if !has_flagged {
                if content_on {
                    has_flagged = keep_pinned_flag(&app_clone, &running_snapshot);
                }

                if !has_flagged && tamper_on {
                    has_flagged = flag_protected_apps(app_clone.clone(), running_snapshot.clone()).unwrap_or(false);
                }

                if !has_flagged && content_on {
                    has_flagged = flag_blocked_apps(app_clone.clone(), running_snapshot.clone()).unwrap_or(false);
                }

                if !has_flagged && vms_blocked {
                    has_flagged = flag_virtual_machines(&app_clone, &running_snapshot);
                }

                if !has_flagged && content_on {
                    has_flagged = flag_app_limit(&app_clone, reached_app_limit.clone());
                }

                if !has_flagged && content_on {
                    has_flagged = flag_bypass_tools(app_clone.clone(), running_snapshot.clone()).unwrap_or(false);
                }

                if !has_flagged && content_on {
                    has_flagged = flag_tor_listener(app_clone.clone()).unwrap_or(false);
                }

                if !has_flagged && content_on {
                    has_flagged = flag_system_proxy(app_clone.clone()).unwrap_or(false);
                }

                if !has_flagged && content_on {
                    has_flagged = flag_vpn_adapters(app_clone.clone()).unwrap_or(false);
                }

                if !has_flagged && block_unsupported_browsers {
                    has_flagged = flag_proxies_and_dns_bypassers(app_clone.clone(), running_snapshot.clone()).unwrap_or(false);
                }

                if !has_flagged && content_on && is_supported_browser_running(running_snapshot.clone()).unwrap_or(false) {
                    has_flagged = flag_vpn_proxy(app_clone.clone(), running_snapshot.clone()).unwrap_or(false);
                }
            }

            if has_flagged == false && !screen_guard::flagged() {
                close_overlay_window(app_clone.clone());
            }

            let loop_duration = loop_start_time.elapsed();
            if loop_duration > Duration::from_millis(500) {
                println!("turn_on_settings_and_app_protection: protection loop iteration took {:?}", loop_duration);
            }

            std::thread::sleep(interval);
        }
    });

    *guard = Some(handle);
    if tamper_is_on {
        let _ = create_eagle_recurring_task();
    }

    Ok(true)
}

fn show_screen_overlay(app_handle: &tauri::AppHandle) {
    let arguments = serde_json::json!({
        "displayName": "",
        "processName": screen_guard::offender().unwrap_or_default(),
        "code": screen_guard::OVERLAY_CODE
    });
    let _ = show_overlay(app_handle, arguments);
    overlay_hidden_from_capture(app_handle);
}

fn overlay_hidden_from_capture(app_handle: &tauri::AppHandle) -> bool {
    let overlays = overlay_windows(app_handle);
    !overlays.is_empty()
        && overlays
            .iter()
            .all(|overlay| overlay.hwnd().is_ok_and(|window| screen_guard::desktop::hide_from_capture(window.0 as isize)))
}

fn start_screen_guard(app_handle: tauri::AppHandle) {
    thread::spawn(move || {
        let mut judge: Option<screen_guard::ModelJudge> = None;
        let mut watcher = screen_guard::Watcher::default();
        let mut frames: Vec<screen_guard::Frame> = Vec::new();
        loop {
            let soon = watcher.suspects() || screen_guard::flagged();
            thread::sleep(if soon { SCREEN_RECHECK_INTERVAL } else { SCREEN_SCAN_INTERVAL });

            if !read_preferences_for_key(&app_handle, SCREEN_KEY).unwrap_or(false) {
                if screen_guard::flagged() {
                    screen_guard::clear();
                    close_overlay_window(app_handle.clone());
                }
                judge = None;
                watcher = screen_guard::Watcher::default();
                frames = Vec::new();
                continue;
            }

            if screen_guard::flagged() {
                if SCREEN_CLOSING.load(Ordering::SeqCst) {
                    continue;
                }
                if !OVERLAY_OPEN.load(Ordering::SeqCst) {
                    show_screen_overlay(&app_handle);
                    watcher = screen_guard::Watcher::default();
                    continue;
                }
                if !overlay_hidden_from_capture(&app_handle) {
                    continue;
                }
                let Some(judge) = judge.as_mut() else { continue };
                screen_guard::desktop::refresh(&mut frames);
                match watcher.gone(judge, &frames) {
                    Ok(true) => {
                        screen_guard::clear();
                        close_overlay_window(app_handle.clone());
                        watcher = screen_guard::Watcher::default();
                    }
                    Ok(false) => {}
                    Err(e) => eprintln!("screen guard: recheck failed: {}", e),
                }
                continue;
            }

            if judge.is_none() {
                match screen_guard::ModelJudge::load() {
                    Ok(loaded) => judge = Some(loaded),
                    Err(e) => eprintln!("screen guard: the model could not be loaded: {}", e),
                }
            }
            let Some(judge) = judge.as_mut() else { continue };

            let started = std::time::Instant::now();
            screen_guard::desktop::refresh(&mut frames);
            let captured = started.elapsed();
            let outcome = watcher.check(judge, &frames);
            screen_guard::debug_note(format!(
                "capture took {} ms, check took {} ms",
                captured.as_millis(),
                (started.elapsed() - captured).as_millis()
            ));
            match outcome {
                Ok(Some(hit)) => {
                    let found = screen_guard::desktop::program_showing(&frames[hit.monitor], hit.area);
                    screen_guard::remember_picture(&frames[hit.monitor], hit.area);
                    screen_guard::remember_window(screen_guard::desktop::window_showing(&frames[hit.monitor], hit.area));
                    screen_guard::flag(screen_guard::closable_app(found, &own_exe_name()));
                    watcher = screen_guard::Watcher::default();
                    show_screen_overlay(&app_handle);
                }
                Ok(None) => {}
                Err(e) => eprintln!("screen guard: scan failed: {}", e),
            }
        }
    });
}

#[tauri::command]
fn get_flagged_picture(window: tauri::Window) -> Option<String> {
    if !is_overlay_label(window.label()) {
        return None;
    }
    screen_guard::picture()
}

#[tauri::command]
fn close_flagged_app(window: tauri::Window, app_handle: tauri::AppHandle) -> Result<(), String> {
    if !is_overlay_label(window.label()) {
        return Err("only the overlay can close the flagged app".to_string());
    }
    overlay_action_allowed()?;
    let target = screen_guard::offender().unwrap_or_default();
    let tab_window = if screen_guard::supports_tab_close(&target) { screen_guard::window() } else { None };
    SCREEN_CLOSING.store(true, Ordering::SeqCst);
    thread::spawn(move || {
        let closed = tab_window.is_some_and(screen_guard::desktop::close_tab_in)
            || (!target.is_empty()
                && run_hidden_output("taskkill", &["/F", "/IM", &target]).is_ok_and(|output| output.status.success()));
        close_overlay_window(app_handle);
        thread::sleep(Duration::from_millis(500));
        if !closed {
            screen_guard::desktop::minimize_all_windows();
        }
        thread::sleep(Duration::from_secs(1));
        screen_guard::clear();
        SCREEN_CLOSING.store(false, Ordering::SeqCst);
    });
    Ok(())
}

#[tauri::command]
fn turn_off_screen_protection(app_handle: tauri::AppHandle) -> Result<(), String> {
    if !read_preference(SCREEN_UNLOCKED.to_string(), app_handle.clone())? {
        return Err("Protection via screen capture is locked".to_string());
    }
    store_preference(SCREEN_KEY.to_string(), Value::Bool(false), app_handle.clone())?;
    store_preference(SCREEN_UNLOCKED.to_string(), Value::Bool(false), app_handle)
}

fn protection_is_on(prefs: &Map<String, Value>) -> bool {
    prefs.get(CONTENT_KEY).and_then(Value::as_bool).unwrap_or(false)
}

fn tamper_protection_on(prefs: &Map<String, Value>) -> bool {
    !signed_out(prefs) && watchdog_is_on(prefs)
}

fn content_protection_on(prefs: &Map<String, Value>) -> bool {
    !signed_out(prefs) && protection_is_on(prefs)
}

fn enforced(prefs: &Map<String, Value>, key: &str) -> bool {
    !signed_out(prefs) && prefs.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn extract_vpn_extension(manifest: &serde_json::Value, manifest_text: &str, manifest_path: &PathBuf, browser_name: &str) -> Option<serde_json::Value> {
    let has_proxy = manifest.get("permissions")
        .and_then(|p| p.as_array())
        .map(|a| {
            a.iter().any(|v| {
                v.as_str().map(|s| s == "proxy").unwrap_or(false)
            })
        })
        .unwrap_or(false);

    if !has_proxy {
        return None;
    }

    let ext_id = manifest_path.parent()
        .and_then(|version_folder| version_folder.parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("Unknown")
        .to_string();

    let name = manifest.get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();

    let version = manifest.get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();

    let homepage = manifest.get("homepage_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let description = manifest.get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let manifest_lower = manifest_text.to_lowercase();
    
    let is_vpn = manifest_lower.contains("veepn") 
        || manifest_lower.contains("vpn")
        || homepage.to_lowercase().contains("veepn")
        || homepage.to_lowercase().contains("vpn")
        || name.to_lowercase().contains("vpn")
        || description.to_lowercase().contains("vpn");

    if !is_vpn {
        return None;
    }

    let permissions = manifest.get("permissions")
        .and_then(|p| p.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).map(|s| s.to_string()).collect::<Vec<_>>())
        .unwrap_or_default();

    Some(json!({
        "id": ext_id,
        "name": name,
        "version": version,
        "homepage_url": homepage,
        "description": description,
        "browser": browser_name,
        "has_proxy_permission": has_proxy,
        "is_vpn": true,
        "permissions": permissions,
        "manifest_path": manifest_path.to_string_lossy().to_string()
    }))
}

trait ProfileFiles {
    fn subfolders(&self, path: &Path) -> Vec<PathBuf>;
    fn read_text(&self, path: &Path) -> Option<String>;
}

struct RealProfileFiles;

impl ProfileFiles for RealProfileFiles {
    fn subfolders(&self, path: &Path) -> Vec<PathBuf> {
        fs::read_dir(path)
            .map(|entries| entries.flatten().map(|entry| entry.path()).filter(|path| path.is_dir()).collect())
            .unwrap_or_default()
    }

    fn read_text(&self, path: &Path) -> Option<String> {
        fs::read_to_string(path).ok()
    }
}

fn vpn_extensions_in(files: &dyn ProfileFiles, user_data: &Path, browser_name: &str) -> Vec<serde_json::Value> {
    files
        .subfolders(user_data)
        .iter()
        .flat_map(|profile| files.subfolders(&profile.join("Extensions")))
        .flat_map(|extension| files.subfolders(&extension))
        .filter_map(|version| {
            let manifest_path = version.join("manifest.json");
            let text = files.read_text(&manifest_path)?;
            let text = text.trim_start_matches('\u{feff}');
            let manifest = serde_json::from_str(text).ok()?;
            extract_vpn_extension(&manifest, text, &manifest_path, browser_name)
        })
        .collect()
}

fn detect_vpn_proxy_all_browsers() -> Result<Vec<serde_json::Value>, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or("LOCALAPPDATA not found")?;

    Ok([
        ("Chrome", r"Google\Chrome\User Data"),
        ("Edge", r"Microsoft\Edge\User Data"),
        ("Brave", r"BraveSoftware\Brave-Browser\User Data"),
    ]
        .iter()
        .flat_map(|(browser_name, folder)| vpn_extensions_in(&RealProfileFiles, &base.join(folder), browser_name))
        .collect())
}

const NEW_INSTALL_SCAN_SECS: u64 = 30;

fn scan_new_installs(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let enabled = read_preferences_for_key(app_handle, new_installs::SWITCH).unwrap_or(false);
    let installed = installed_apps::names();
    let path = get_app_file_path(app_handle, "blockData.json")?;
    let mut data = read_json_map(&path)?;
    if new_installs::reconcile(enabled, &installed, &mut data) {
        write_json_map(&path, &data)?;
    }
    Ok(())
}

fn watch_new_installs(app_handle: tauri::AppHandle) {
    std::thread::spawn(move || loop {
        if let Err(e) = scan_new_installs(&app_handle) {
            eprintln!("new installs scan failed: {}", e);
        }
        std::thread::sleep(std::time::Duration::from_secs(NEW_INSTALL_SCAN_SECS));
    });
}

fn perform_sync_recovery(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let app_handle = app_handle.clone();
    std::thread::spawn(move || {
        println!("perform_sync_recovery: starting sync/recovery check");
        let res: Result<(), String> = (|| {
            let _= create_eagle_recurring_task();

            restore_from_memory(&get_app_file_path(&app_handle, "blockData.json")?)?;
            restore_from_memory(&get_app_file_path(&app_handle, "savedPreferences.json")?)?;

            Ok(())
        })();

        if let Err(e) = res {
            eprintln!("perform_sync_recovery worker failed: {}", e);
        }
    });

    Ok(())
}

fn restore_from_memory(path: &PathBuf) -> Result<(), String> {
    restore_from_memory_on(&RealMachine, path)
}

fn restore_from_memory_on(machine: &dyn Machine, path: &PathBuf) -> Result<(), String> {
    let kept = read_json_map_on(machine, path)?;
    let on_disk = machine
        .read_file(path)
        .ok()
        .and_then(|content| serde_json::from_str::<Map<String, Value>>(&content).ok());
    if on_disk.as_ref() != Some(&kept) {
        write_json_map_on(machine, path, &kept)?;
    }
    Ok(())
}

fn resolve_prod_exe_path() -> Result<String, String> {
    let candidates = [
        r"C:\Program Files\EagleBlocker\eagleblocker.exe",
        r"C:\Program Files\EagleBlocker\EagleBlocker.exe",
        r"C:\Program Files (x86)\EagleBlocker\eagleblocker.exe",
        r"C:\Program Files (x86)\EagleBlocker\EagleBlocker.exe",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Ok(p.to_string_lossy().into_owned());
        }
    }
    resolve_app_exe_path()
}

fn startup_entry_needs_writing(existing: Option<&str>, exe: &str, exists: impl Fn(&str) -> bool) -> bool {
    match existing {
        None => true,
        Some(value) => {
            let target = startup_target(value);
            target.eq_ignore_ascii_case(exe) || !exists(target)
        }
    }
}

fn enable_autostart(app_handle: tauri::AppHandle) -> Result<bool, String> {
    let exe = resolve_app_exe_path()?;
    let quoted = autostart_entry(&exe);

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(RUN_KEY).map_err(|e| e.to_string())?;
    let existing = key.get_value::<String, _>(RUN_VALUE_NAME).ok();
    if startup_entry_needs_writing(existing.as_deref(), &exe, |target| Path::new(target).exists()) {
        key.set_value(RUN_VALUE_NAME, &quoted).map_err(|e| e.to_string())?;
    }

    let _ = store_preference("autoStart".to_string(), serde_json::Value::Bool(true), app_handle);
    Ok(true)
}

fn stop_settings_protection_worker() {
    if let Ok(mut gs) = PROTECTION_STOP.lock() {
        if let Some(flag) = gs.take() {
            flag.store(true, Ordering::SeqCst);
        }
    }
    
    let handle = PROTECTION_HANDLE.lock().ok().and_then(|mut gh| gh.take());
    if let Some(h) = handle {
        let _ = h.join();
    }
}

#[tauri::command]
async fn stop_settings_and_app_protection(app_handle: tauri::AppHandle) -> Result<bool, String> {
    if !read_preference(SETTINGS_UNLOCKED.to_string(), app_handle.clone())? {
        return Err("content protection is locked".into());
    }
    let prefs = get_preferences_path(&app_handle).and_then(|path| read_preferences_file(&path))?;
    if dns_goes_with_content(&prefs) {
        remove_dns(app_handle.clone()).await?;
    } else if !dns_is_on(&prefs) {
        if let Err(e) = admin::run(admin::Task::DnsSweep, &app_handle).await {
            eprintln!("could not clear a leftover DNS filter: {e}");
        }
        store_preference(DNS_UNLOCKED.to_string(), Value::Bool(false), app_handle.clone())?;
    }
    if cfg!(debug_assertions) && tor_policy_is_set() {
        admin::run(admin::Task::TorRestore, &app_handle).await?;
    }
    store_preference(CONTENT_KEY.to_string(), Value::Bool(false), app_handle.clone())?;
    store_preference(SETTINGS_UNLOCKED.to_string(), Value::Bool(false), app_handle.clone())?;
    let stopped = tauri::async_runtime::spawn_blocking(|| {
        stop_vpn_detector_worker();
        stop_settings_protection_worker();
        true
    })
    .await
    .map_err(|e| e.to_string())?;
    let _ = turn_on_settings_and_app_protection(app_handle);
    Ok(stopped)
}

fn startup_cleanup_command(has_entry: bool, has_task: bool) -> Option<String> {
    let mut commands = Vec::new();
    if has_entry {
        commands.push(format!(r#"reg delete "{RUN_KEY_ALL_USERS}" /v "{RUN_VALUE_NAME}" /f"#));
    }
    if has_task {
        commands.push(format!(r#"schtasks /Delete /TN "{TASK_NAME}" /F"#));
    }
    (!commands.is_empty()).then(|| commands.join(" && "))
}

fn read_preferences_for_key(app_handle: &tauri::AppHandle, key: &str) -> Result<bool, String> {
    let path = get_preferences_path(app_handle)?;
    let prefs = read_preferences_file(&path)?;
    Ok(enforced(&prefs, key))
}

fn resolve_effective_delay_for_timer(
    remaining_time: Option<u64>,
    app_handle: &tauri::AppHandle,
) -> Result<u64, String> {
    if let Some(rem) = remaining_time {
        return Ok(rem);
    }

    get_delay_time_out(app_handle.clone())
}

fn process_base_name(name: &str) -> String {
    let lowered = name.trim().to_lowercase();
    lowered.strip_suffix(".exe").unwrap_or(&lowered).to_string()
}

fn close_refused(window_label: &str, preferences: &Map<String, Value>) -> bool {
    window_label == "main" && tamper_protection_on(preferences)
}

fn show_close_notice(app_handle: tauri::AppHandle) {
    let open = app_handle.windows().into_iter().find(|(label, _)| label.starts_with(CLOSE_NOTICE_LABEL));
    if let Some((_, notice)) = open {
        let _ = notice.set_focus();
        return;
    }
    tauri::async_runtime::spawn(async move {
        let label = format!("{}-{}", CLOSE_NOTICE_LABEL, DIALOG_SEQUENCE.fetch_add(1, Ordering::SeqCst));
        let built = tauri::WindowBuilder::new(&app_handle, label, tauri::WindowUrl::App("closeNotice.html".into()))
            .title("App protection")
            .inner_size(450.0, 250.0)
            .resizable(false)
            .maximizable(false)
            .minimizable(false)
            .always_on_top(true)
            .focused(true)
            .build();
        if let Err(e) = built {
            eprintln!("the close notice could not be shown: {e}");
        }
    });
}

fn closable_process(window_label: &str, process: &str, allowed: &HashSet<String>, own_exe: &str) -> Result<String, String> {
    if !window_label.starts_with(OVERLAY_LABEL) {
        return Err("only the overlay can close programs".to_string());
    }
    let base = process_base_name(process);
    if base.is_empty() || base.contains(['\\', '/', ':', '"']) {
        return Err("not a program name".to_string());
    }
    if base == process_base_name(own_exe) {
        return Err("the app cannot close itself".to_string());
    }
    if !allowed.contains(&base) {
        return Err("that is not the program the overlay is about".to_string());
    }
    Ok(format!("{}.exe", base))
}

fn own_exe_name() -> String {
    env::current_exe()
        .ok()
        .and_then(|path| path.file_name().map(|name| name.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

#[tauri::command]
fn close_app(window: tauri::Window, process_name: String) -> Result<bool, String> {
    overlay_action_allowed()?;
    let target_exe = {
        let allowed = OVERLAY_PROCESSES.lock().map_err(|e| e.to_string())?;
        closable_process(window.label(), &process_name, &allowed, &own_exe_name())?
    };
    std::thread::spawn(move || {
        let _ = run_hidden_output("taskkill", &["/F", "/IM", &target_exe]);
    });
    Ok(true)
}

#[tauri::command]
fn close_invoking_window(window: tauri::Window) -> Result<(), String> {
    if window.label().starts_with(OVERLAY_LABEL) {
        return Err("the overlay cannot be closed from the page".to_string());
    }
    window.close().map_err(|e| e.to_string())
}

fn is_dialog_label(label: &str) -> bool {
    [CONFIRM_DIALOG_LABEL, CLOSE_NOTICE_LABEL].iter().any(|prefix| label.starts_with(prefix))
}

fn starts_without_a_dialog(key: &str, preference: &str, waiting: bool) -> bool {
    preference == "delay" && !waiting && !matches!(key, "changeApproval" | "uninstallPermit")
}

fn dialog_page(
    kind: &str,
    key: Option<&str>,
    display_name: Option<&str>,
    target: Option<u64>,
) -> Result<(String, &'static str), String> {
    match kind {
        "confirm" => {
            let key = key.map(str::trim).filter(|k| !k.is_empty()).ok_or("a confirm dialog needs a setting key")?;
            let mut query = url::form_urlencoded::Serializer::new(String::new());
            query.append_pair("key", key);
            query.append_pair("displayName", display_name.unwrap_or("").trim());
            if let Some(target) = target {
                query.append_pair("target", &target.to_string());
            }
            Ok((format!("confirmDialog.html?{}", query.finish()), CONFIRM_DIALOG_LABEL))
        }
        other => Err(format!("unknown dialog: {}", other)),
    }
}

fn close_dialogs(app_handle: &tauri::AppHandle) {
    for (label, win) in app_handle.windows() {
        if is_dialog_label(&label) {
            let _ = win.close();
        }
    }
}

#[tauri::command]
async fn open_dialog(
    window: tauri::Window,
    app_handle: tauri::AppHandle,
    kind: String,
    key: Option<String>,
    display_name: Option<String>,
    title: String,
    target: Option<u64>,
) -> Result<(), String> {
    if window.label().starts_with(OVERLAY_LABEL) || is_dialog_label(window.label()) {
        return Err("dialogs cannot be opened from here".to_string());
    }

    let (url, prefix) = dialog_page(&kind, key.as_deref(), display_name.as_deref(), target)?;
    close_dialogs(&app_handle);

    if let Some(key) = key.as_deref().map(str::trim) {
        let preference = get_change_approval(app_handle.clone()).unwrap_or_default();
        let waiting = get_change_status(key.to_string(), app_handle.clone())
            .map_or(true, |status| status.get("isChanging").and_then(Value::as_bool).unwrap_or(false));
        if starts_without_a_dialog(key, &preference, waiting)
            && request_change(key.to_string(), target, "delay".to_string(), app_handle.clone()).await.is_ok()
        {
            return Ok(());
        }
    }

    let label = format!("{}-{}", prefix, DIALOG_SEQUENCE.fetch_add(1, Ordering::SeqCst));
    let mut builder = tauri::WindowBuilder::new(&app_handle, label, tauri::WindowUrl::App(url.into()))
        .title(title.chars().take(120).collect::<String>())
        .inner_size(450.0, 300.0)
        .always_on_top(true)
        .focused(true);
    if prefix == CONFIRM_DIALOG_LABEL {
        builder = builder.resizable(false).maximizable(false).minimizable(false);
    }
    builder.build().map(|_| ()).map_err(|e| e.to_string())
}

fn close_overlay_window(app_handle: tauri::AppHandle){
    if protective_service::DOWN.load(Ordering::SeqCst) {
        return;
    }
    for overlay in overlay_windows(&app_handle) {
        let _ = overlay.close();
    }
    if let Ok(mut processes) = OVERLAY_PROCESSES.lock() {
        processes.clear();
    }
    if let Ok(mut shown) = SHOWN_OVERLAY.lock() {
        *shown = None;
    }
    if let Ok(mut pinned) = PINNED_FLAG.lock() {
        *pinned = None;
    }
    if let Ok(mut clock) = OVERLAY_CLOCK.lock() {
        clock.closed();
    }
    OVERLAY_OPEN.store(false, Ordering::SeqCst);
}

fn overlay_page_changed(shown: Option<&str>, next: &str) -> bool {
    shown != Some(next)
}

fn pinned_flag_still_offending(
    code: &str,
    process: &str,
    running: &HashSet<String>,
    proxy_on: impl Fn() -> bool,
    vpn_up: impl Fn() -> bool,
) -> Option<bool> {
    match code {
        "protected-system-app" | "blocked-app" | "vpn-or-tor-app" | "virtual-machine" => {
            Some(process_matches_running(process, running))
        }
        "system-proxy" => Some(proxy_on()),
        "vpn-adapter" => Some(vpn_up()),
        _ => None,
    }
}

fn keep_pinned_flag(app_handle: &tauri::AppHandle, running: &HashSet<String>) -> bool {
    use system_proxy::ProxyRegistry;
    let Some((code, display, process)) = PINNED_FLAG.lock().ok().and_then(|pinned| pinned.clone()) else {
        return false;
    };
    let still_offending = pinned_flag_still_offending(
        &code,
        &process,
        running,
        || system_proxy::proxy_in_use(&system_proxy::RealProxyRegistry.read()),
        || service::installed() && !vpn_adapters::active_vpn_adapters(&vpn_adapters::RealAdapterSource).is_empty(),
    );
    if still_offending != Some(true) {
        return false;
    }
    let arguments = serde_json::json!({
        "displayName": display,
        "processName": process,
        "code": code
    });
    let _ = show_overlay(app_handle, arguments);
    true
}

#[tauri::command]
fn close_confirmation_dialog(app_handle: tauri::AppHandle){
    for (label, win) in app_handle.windows() {
        if label.starts_with(CONFIRM_DIALOG_LABEL) {
            let _ = win.close();
        }
    }
}

#[tauri::command]
fn show_delay_for_priming_deletion(setting_id: String, app_handle: tauri::AppHandle) {
    let _ = tauri::Manager::emit_all(
        &app_handle,
        "show_delay_for_prime_deletion",
        serde_json::json!({ "settingId": setting_id }),
    );
}

fn menu_shown_on(url: &str, has_account: bool) -> bool {
    !url.contains("signIn.html") || has_account
}

fn menu_visibility(label: &str, url: &str, has_account: bool) -> Option<bool> {
    if is_dialog_label(label) {
        return Some(false);
    }
    (label == "main").then(|| menu_shown_on(url, has_account))
}

fn build_menu() -> Menu {
    let home = CustomMenuItem::new("menu-home".to_string(), "Home");
    let block_apps = CustomMenuItem::new("menu-block-apps".to_string(), "Block Apps");
    let block_websites = CustomMenuItem::new("menu-block-websites".to_string(), "Block Websites");
    let whitelist_websites = CustomMenuItem::new("menu-whitelist-websites".to_string(), "Whitelist Websites");
    let app_limits = CustomMenuItem::new("menu-app-limits".to_string(), "App Limits");
    let settings = CustomMenuItem::new("menu-settings".to_string(), "Settings");
    let dashboard = CustomMenuItem::new("menu-dashboard".to_string(), "Dashboard");

    Menu::new()
        .add_item(home)
        .add_item(block_apps)
        .add_item(block_websites)
        .add_item(whitelist_websites)
        .add_item(app_limits)
        .add_item(dashboard)
        .add_item(settings)
}

#[tauri::command]
async fn get_all_installed_apps() -> Result<Vec<installed_apps::InstalledApp>, String> {
    tauri::async_runtime::spawn_blocking(installed_apps::list)
        .await
        .map_err(|e| format!("spawn_blocking join error: {}", e))
}

fn delay_change_steps(target: Value) -> [(&'static str, Value); 3] {
    [(DELAY_UNLOCKED, Value::Bool(true)), (DELAY_SETTINGS, target), (DELAY_UNLOCKED, Value::Bool(false))]
}

fn handle_delay_changes(setting_id: String, value: Option<serde_json::Value>,app_handle: tauri::AppHandle) -> Result<(), String> {
    println!("handle_delay_changes: setting_id='{}', value={:?}", setting_id, value);

    let target = value.as_ref().and_then(Value::as_u64);
    let action = actions::of(&setting_id, target).ok_or("that change is not one that can be asked for")?;
    actions::perform(&action, &mut AppEffects { app_handle: &app_handle })?;
    if matches!(action, actions::Action::Unlock { .. } | actions::Action::TurnOff { .. } | actions::Action::SetApproval(_)) {
        let _ = app_handle.emit_all("preferences-updated", json!({}));
    }

    if turns_off_by_itself(&setting_id, cfg!(debug_assertions) && tor_policy_is_set()) {
        turn_off_without_lock(setting_id.clone(), app_handle.clone());
    }

    let _ = tauri::Manager::emit_all(
        &app_handle,
        "turn-off-setting",
        serde_json::json!({ "settingId": setting_id }),
    );

    Ok(())
}

fn turns_off_by_itself(setting_id: &str, tor_prompt_needed: bool) -> bool {
    setting_id == SCREEN_KEY || setting_id == SERVICE_KEY || (setting_id == CONTENT_KEY && !tor_prompt_needed)
}

fn turn_off_without_lock(setting_id: String, app_handle: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        if let Err(e) = turn_off_switch(&setting_id, app_handle.clone()).await {
            eprintln!("turn_off_without_lock {}: {}", setting_id, e);
        }
        let _ = app_handle.emit_all("preferences-updated", json!({}));
    });
}

async fn turn_off_switch(setting_id: &str, app_handle: tauri::AppHandle) -> Result<(), String> {
    match setting_id {
        PROTECTIVE_DNS_KEY => turn_off_dns(app_handle).await,
        CONTENT_KEY => stop_settings_and_app_protection(app_handle).await.map(|_| ()),
        WATCHDOG_KEY => stop_watchdog(app_handle).await.map(|_| ()),
        SCREEN_KEY => turn_off_screen_protection(app_handle),
        SERVICE_KEY => protective_service::stop(app_handle),
        _ => Err(format!("{setting_id} has no switch to turn off")),
    }
}

fn may_turn_off_at_once(setting_id: &str, delay: u64) -> bool {
    let switches = [
        PROTECTIVE_DNS_KEY,
        CONTENT_KEY,
        WATCHDOG_KEY,
        SCREEN_KEY,
        OVERLAY_KEY,
        new_installs::SWITCH,
        BLOCK_VMS_KEY,
        SERVICE_KEY,
    ];
    delay == 0 && switches.contains(&setting_id)
}

#[tauri::command]
async fn turn_off_without_delay(setting_id: String, app_handle: tauri::AppHandle) -> Result<bool, String> {
    if !may_turn_off_at_once(&setting_id, get_delay_time_out(app_handle.clone())?) {
        return Ok(false);
    }
    let action = actions::of(&setting_id, None).ok_or("that change is not one that can be asked for")?;
    actions::perform(&action, &mut AppEffects { app_handle: &app_handle })?;
    if let Some(flag) = actions::unlock_flag(&setting_id) {
        if let Err(error) = turn_off_switch(&setting_id, app_handle.clone()).await {
            if setting_id == CONTENT_KEY {
                let _ = store_preference(DNS_UNLOCKED.to_string(), Value::Bool(false), app_handle.clone());
            }
            let _ = store_preference(flag.to_string(), Value::Bool(false), app_handle);
            return Err(error);
        }
    }
    Ok(true)
}

fn override_attempts_path(app_handle: &tauri::AppHandle) -> Result<PathBuf, String> {
    get_app_file_path(app_handle, override_code::STATE_FILE)
}

#[tauri::command]
fn override_attempts_left(app_handle: tauri::AppHandle) -> Result<u64, String> {
    let path = override_attempts_path(&app_handle)?;
    Ok(override_code::attempts_left(&RealMachine, &path, accountability::now_ms()))
}

#[tauri::command]
async fn use_override_code(code: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = override_attempts_path(&app_handle)?;
        accountability::with_cloud(&app_handle, |database, me, _| {
            override_code::redeem(database, &RealMachine, &path, &me.uid, &me.token, &code, accountability::now_ms(), || {
                let action = actions::of(DELAY_SETTINGS, Some(0)).ok_or("the delay could not be changed")?;
                actions::perform(&action, &mut AppEffects { app_handle: &app_handle })?;
                let _ = cancel_countdown_timer(DELAY_SETTINGS.to_string(), app_handle.clone());
                Ok(())
            })
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

struct AppEffects<'a> {
    app_handle: &'a tauri::AppHandle,
}

impl actions::Effects for AppEffects<'_> {
    fn preference(&mut self, key: &str, value: Value) -> Result<(), String> {
        store_preference(key.to_string(), value, self.app_handle.clone())
    }

    fn allow(&mut self, list: &str, item: &str) -> Result<(), String> {
        let path = get_app_file_path(self.app_handle, "blockData.json")?;
        let mut block_data = read_json_map(&path)?;
        if list == site_rules::WHITELIST {
            site_rules::may_whitelist(&block_data, item)?;
        }
        if add_to_block_list(&mut block_data, list, item) {
            write_json_map(&path, &block_data)?;
        }
        let _ = self.app_handle.emit_all("block-data-updated", json!({}));
        Ok(())
    }

    fn sign_out(&mut self) -> Result<(), String> {
        account::log_out(self.app_handle);
        Ok(())
    }
}

fn apply_approved_change(app_handle: &tauri::AppHandle, change: &accountability::Change) -> Result<(), String> {
    if actions::of(&change.setting_id, change.target).is_none() {
        return Err("this change cannot be approved by a partner".to_string());
    }
    cancel_countdown_timer(change.setting_id.clone(), app_handle.clone())?;
    handle_delay_changes(change.setting_id.clone(), change.target.map(Value::from), app_handle.clone())?;
    let _ = app_handle.emit_all("timer-expired", json!({ "settingId": change.setting_id, "targetTimeout": change.target }));
    Ok(())
}

fn remote_switch_allowed(setting_id: &str, prefs: &Map<String, Value>, dev_build: bool) -> Result<(), String> {
    if !accountability::REMOTE_SWITCHES.contains(&setting_id) {
        return Err("this setting cannot be turned on remotely".to_string());
    }
    if setting_id == CONTENT_KEY && !content_may_turn_on(prefs, dev_build) {
        return Err("turn on Settings and App Protection first".to_string());
    }
    Ok(())
}

fn apply_remote_switch(app_handle: &tauri::AppHandle, setting_id: &str) -> Result<(), String> {
    let prefs = get_preferences_path(app_handle).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
    remote_switch_allowed(setting_id, &prefs, cfg!(debug_assertions))?;
    cancel_countdown_timer(setting_id.to_string(), app_handle.clone())?;
    accountability::forget(app_handle, setting_id)?;
    store_preference(setting_id.to_string(), Value::Bool(true), app_handle.clone())?;
    if setting_id == CONTENT_KEY {
        turn_on_settings_and_app_protection(app_handle.clone())?;
    }
    let _ = app_handle.emit_all("preferences-updated", json!({}));
    Ok(())
}

struct PartnerTarget<'a> {
    app_handle: &'a tauri::AppHandle,
}

impl PartnerTarget<'_> {
    fn store(&self, key: &str, value: Value) -> Result<(), String> {
        store_preference(key.to_string(), value, self.app_handle.clone())
    }

    fn settle(&self, setting_id: &str) -> Result<(), String> {
        cancel_countdown_timer(setting_id.to_string(), self.app_handle.clone())?;
        accountability::forget(self.app_handle, setting_id).map(|_| ())
    }

    fn unlocked(&self, flags: &[&str], change: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        for flag in flags {
            self.store(flag, Value::Bool(true))?;
        }
        change().inspect_err(|_| {
            for flag in flags {
                let _ = self.store(flag, Value::Bool(false));
            }
        })
    }

    fn set_value(&self, setting_id: &str, ms: u64, current: u64) -> Result<(), String> {
        if ms < current {
            let change = accountability::Change { setting_id: setting_id.to_string(), target: Some(ms) };
            return apply_approved_change(self.app_handle, &change);
        }
        self.settle(setting_id)?;
        self.store(setting_id, Value::from(ms))
    }
}

impl partner_edits::Target for PartnerTarget<'_> {
    fn preferences(&self) -> Result<Map<String, Value>, String> {
        read_preferences_file(&get_preferences_path(self.app_handle)?)
    }

    fn blocks(&self) -> Result<Map<String, Value>, String> {
        read_json_map(&get_app_file_path(self.app_handle, "blockData.json")?)
    }

    fn write_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String> {
        write_json_map(&get_app_file_path(self.app_handle, "blockData.json")?, blocks)
    }

    fn turn_on(&self, key: &str) -> Result<(), String> {
        let app_handle = self.app_handle.clone();
        self.settle(key)?;
        match key {
            WATCHDOG_KEY => tauri::async_runtime::block_on(start_watchdog(app_handle)).map(|_| ()),
            CONTENT_KEY => {
                let prefs = self.preferences()?;
                if !content_may_turn_on(&prefs, cfg!(debug_assertions)) {
                    return Err("turn on Settings and App Protection first".to_string());
                }
                if !dns_is_on(&prefs) {
                    let strict = chosen_strict(&prefs);
                    tauri::async_runtime::block_on(turn_on_dns(strict, app_handle.clone()))?;
                }
                self.store(key, Value::Bool(true))?;
                turn_on_settings_and_app_protection(app_handle).map(|_| ())
            }
            _ => self.store(key, Value::Bool(true)),
        }
    }

    fn turn_off(&self, key: &str) -> Result<(), String> {
        let app_handle = self.app_handle.clone();
        self.settle(key)?;
        match key {
            CONTENT_KEY => self.unlocked(&[DNS_UNLOCKED, SETTINGS_UNLOCKED], || {
                tauri::async_runtime::block_on(stop_settings_and_app_protection(app_handle)).map(|_| ())
            }),
            WATCHDOG_KEY => self.unlocked(&[WATCHDOG_UNLOCKED], || {
                tauri::async_runtime::block_on(stop_watchdog(app_handle)).map(|_| ())
            }),
            SCREEN_KEY => self.unlocked(&[SCREEN_UNLOCKED], || turn_off_screen_protection(app_handle)),
            _ => self.store(key, Value::Bool(false)),
        }
    }

    fn set_delay(&self, ms: u64) -> Result<(), String> {
        let current = get_delay_time_out(self.app_handle.clone())?;
        self.set_value(DELAY_SETTINGS, ms, current)
    }

    fn set_overlay_timeout(&self, ms: u64) -> Result<(), String> {
        self.set_value(overlay_guard::KEY, ms, overlay_timeout_now(self.app_handle))
    }

    fn set_overlay_message(&self, message: &str) -> Result<(), String> {
        self.store(overlay_message::KEY, Value::from(message))
    }

    fn set_strict_dns(&self, strict: bool) -> Result<(), String> {
        if !dns_is_on(&self.preferences()?) {
            return Err("turn on Content Protection first".to_string());
        }
        let change = || tauri::async_runtime::block_on(turn_on_dns(strict, self.app_handle.clone()));
        if strict {
            return change();
        }
        self.unlocked(&[DNS_LENIENT_UNLOCKED], change)
    }
}

fn apply_partner_edits(app_handle: &tauri::AppHandle, edits: &[partner_edits::Edit]) -> Vec<partner_edits::Failure> {
    partner_edits::apply(edits, &PartnerTarget { app_handle })
}

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
}

fn milliseconds_since_boot() -> u64 {
    unsafe { GetTickCount64() }
}

fn clock_jump(clock_elapsed: u64, real_elapsed: u64) -> u64 {
    let jump = clock_elapsed.saturating_sub(real_elapsed);
    if jump > CLOCK_JUMP_TOLERANCE_MS { jump } else { 0 }
}

fn clock_moved_back(clock_now: u64, expected: u64) -> bool {
    clock_now.saturating_add(CLOCK_JUMP_TOLERANCE_MS) < expected
}

fn clock_now() -> trusted_clock::Mark {
    let wall_ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    trusted_clock::Mark { wall_ms, ticks_ms: milliseconds_since_boot() }
}

fn shift_timer_start(prefs: &mut Map<String, Value>, setting_id: &str, by: u64) {
    let Some(entry) = prefs.get_mut("timerInfo").and_then(|timers| timers.get_mut(setting_id)) else {
        return;
    };
    if let Some(start) = entry.get("startTimeStamp").and_then(Value::as_u64) {
        entry["startTimeStamp"] = Value::from(start.saturating_add(by));
    }
}

fn stop_timer(setting_id: &str) -> Result<(), String> {
    let existing = ACTIVE_TIMERS.lock().map_err(|e| e.to_string())?.remove(setting_id);
    if let Some((stop_flag, handle, _end_ts)) = existing {
        stop_flag.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }
    Ok(())
}

fn show_page(app_handle: &tauri::AppHandle, page: &str) {
    match app_handle.get_window("main") {
        Some(main_win) => {
            let safe_page = page.replace('"', "%22");
            let _ = main_win.eval(&format!("window.location.href = \"{}\";", safe_page));
            let _ = main_win.set_focus();
        }
        None => eprintln!("main window not found, cannot open '{}'", page),
    }
}

#[derive(Debug, PartialEq)]
enum Route {
    Timer,
    AskPartner,
    NeedsPartner,
}

fn route_request(method: &str, waiting: bool, has_partner: bool) -> Result<Route, String> {
    if waiting {
        return Err("This change is already waiting".to_string());
    }
    match method {
        "delay" => Ok(Route::Timer),
        "partner" if has_partner => Ok(Route::AskPartner),
        "partner" => Ok(Route::NeedsPartner),
        _ => Err("Choose a time delay or your accountability partner".to_string()),
    }
}

fn logs_out_at_once(delay: u64) -> bool {
    delay == 0
}

#[tauri::command]
fn log_out_without_delay(app_handle: tauri::AppHandle) -> Result<bool, String> {
    if !logs_out_at_once(get_delay_time_out(app_handle.clone())?) {
        return Ok(false);
    }
    account::log_out(&app_handle);
    Ok(true)
}

#[tauri::command]
async fn request_change(
    setting_id: String,
    target: Option<u64>,
    method: String,
    app_handle: tauri::AppHandle,
) -> Result<&'static str, String> {
    actions::of(&setting_id, target).ok_or("that change is not one that can be asked for")?;
    let status = get_change_status(setting_id.clone(), app_handle.clone())?;
    let waiting = status.get("isChanging").and_then(Value::as_bool).unwrap_or(false);
    let has_partner = accountability::partner_email(app_handle.clone())?.is_some();
    match route_request(&method, waiting, has_partner)? {
        Route::Timer => {
            start_timer(setting_id, None, target, app_handle)?;
            Ok("timer")
        }
        Route::AskPartner => {
            accountability::ask(app_handle.clone(), setting_id, target).await?;
            let _ = app_handle.emit_all("timer-updated", json!({}));
            Ok("sent")
        }
        Route::NeedsPartner => {
            show_page(&app_handle, "dashboard.html?view=partner");
            close_dialogs(&app_handle);
            Ok("needs_partner")
        }
    }
}

fn start_timer(setting_id: String, remaining_time: Option<u64>, target_timeout: Option<u64>, app_handle: tauri::AppHandle) -> Result<(), String> {
    stop_timer(&setting_id)?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .map_err(|e| e.to_string())?;

    let effective_delay = resolve_effective_delay_for_timer(remaining_time, &app_handle)?;

    let path = get_app_file_path(&app_handle, "savedPreferences.json")?;
    let mut prefs = read_json_map(&path)?;
    let existing_entry = prefs
        .get("timerInfo")
        .and_then(|v| v.as_object())
        .and_then(|obj| obj.get(&setting_id))
        .and_then(|v| v.as_object());

    let mut should_persist = remaining_time.is_none();
    let mut start_ts_to_use = now_ms;
    let mut start_ticks_to_use = milliseconds_since_boot();

    if let Some(rem) = remaining_time {
        if let Some(entry) = existing_entry {
            if let Some(ts) = entry
                .get("startTimeStamp")
                .and_then(|v| v.as_u64())
                .or_else(|| entry.get("startTimeStamp").and_then(|v| v.as_str()).and_then(|s| s.parse::<u64>().ok()))
            {
                start_ts_to_use = ts;
            }
            println!(
                "start_countdown_timer: resuming '{}' with {} ms remaining (preserving persisted startTimeStamp)",
                setting_id, rem
            );
        } 
        else {
            let saved_delay = get_delay_time_out(app_handle.clone()).unwrap_or(effective_delay);
            let begun = trusted_clock::start_at(clock_now(), saved_delay.saturating_sub(rem));
            start_ts_to_use = begun.wall_ms;
            start_ticks_to_use = begun.ticks_ms.unwrap_or(0);
            should_persist = true;
            println!(
                "start_countdown_timer: resuming '{}' without existing entry; reconstructing startTimeStamp={}",
                setting_id, start_ts_to_use
            );
        }
    } else {
        start_ts_to_use = now_ms;
    }

    if should_persist {
        let mut timer_info = prefs.get("timerInfo").cloned().unwrap_or(serde_json::Value::Object(serde_json::Map::new()));
        if let serde_json::Value::Object(ref mut obj) = timer_info {
            let mut m = serde_json::Map::new();
            m.insert(
                "startTimeStamp".to_string(),
                serde_json::Value::Number(serde_json::Number::from(start_ts_to_use)),
            );
            m.insert(
                trusted_clock::TICKS_KEY.to_string(),
                serde_json::Value::Number(serde_json::Number::from(start_ticks_to_use)),
            );
            if let Some(tn) = target_timeout {
                m.insert("targetTimeout".to_string(), serde_json::Value::Number(serde_json::Number::from(tn)));
            } else {
                m.insert("targetTimeout".to_string(), serde_json::Value::Null);
            }
            let configured_timeout_at_change = get_delay_time_out(app_handle.clone()).unwrap_or(effective_delay);
            m.insert(
                DELAY_TIMEOUT_KEY.to_string(),
                serde_json::Value::Number(serde_json::Number::from(configured_timeout_at_change)),
            );

            obj.insert(setting_id.clone(), serde_json::Value::Object(m));
            prefs.insert("timerInfo".to_string(), serde_json::Value::Object(obj.clone()));
        }
        write_json_map(&path, &prefs)?;
        println!("start_countdown_timer: persisted timerInfo for '{}'", setting_id);
    } else {
        println!("start_countdown_timer: skipping persistence for '{}' (resume)", setting_id);
    }

    let end_ts = match remaining_time {
        Some(rem) => now_ms.saturating_add(rem),
        None => start_ts_to_use.saturating_add(effective_delay),
    };

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_flag_clone = stop_flag.clone();
    let app_clone = app_handle.clone();
    let other_clone = app_handle.clone();
    let sid = setting_id.clone();
    let tt_clone = target_timeout;

    let handle = std::thread::spawn(move || {
        let mut end_ts = end_ts;
        let mut anchor_clock = now_ms;
        let mut anchor_ticks = milliseconds_since_boot();

        loop {
            if stop_flag_clone.load(Ordering::SeqCst) {
                println!("timer thread: '{}' received stop signal", sid);
                break;
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
            let ticks = milliseconds_since_boot();
            let real_elapsed = ticks.saturating_sub(anchor_ticks);
            if clock_moved_back(now, anchor_clock.saturating_add(real_elapsed)) {
                anchor_clock = now;
                anchor_ticks = ticks;
            }
            let jump = clock_jump(now.saturating_sub(anchor_clock), ticks.saturating_sub(anchor_ticks));
            if jump > 0 {
                println!("timer thread: '{}' clock moved forward by {}s, extending", sid, jump / 1000);
                end_ts = end_ts.saturating_add(jump);
                anchor_clock = now;
                anchor_ticks = ticks;

                if let Ok(mut timers) = ACTIVE_TIMERS.lock() {
                    if let Some(timer) = timers.get_mut(&sid) {
                        timer.2 = end_ts;
                    }
                }
                if let Ok(p) = get_app_file_path(&app_clone, "savedPreferences.json") {
                    if let Ok(mut saved) = read_json_map(&p) {
                        shift_timer_start(&mut saved, &sid, jump);
                        let _ = write_json_map(&p, &saved);
                    }
                }
            }
            if now >= end_ts {
                println!("timer thread: '{}' expired", sid);

                let persisted_target_opt: Option<u64> = get_app_file_path(&app_clone, "savedPreferences.json")
                    .ok()
                    .and_then(|p| read_json_map(&p).ok())
                    .and_then(|prefs_read| {
                        prefs_read.get("timerInfo")
                            .and_then(|ti| ti.as_object())
                            .and_then(|map| map.get(&sid))
                            .and_then(|entry| entry.get("targetTimeout"))
                            .and_then(|v| v.as_u64())
                    });

                if let Ok(p) = get_app_file_path(&app_clone, "savedPreferences.json") {
                    if let Ok(mut prefs2) = read_json_map(&p) {
                        if let Some(serde_json::Value::Object(ref mut ti)) = prefs2.get_mut("timerInfo") {
                            ti.remove(&sid);
                        }
                        let _ = write_json_map(&p, &prefs2);
                    }
                }

                if let Err(e) = handle_delay_changes(
                    sid.clone(),
                    persisted_target_opt.map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
                    app_clone.clone()
                ) {
                    eprintln!("timer thread: '{}' failed to handle changes: {}", sid, e);
                }

                let payload = match tt_clone {
                    Some(n) => serde_json::json!({ "settingId": sid, "targetTimeout": n }),
                    None => serde_json::json!({ "settingId": sid, "targetTimeout": serde_json::Value::Null }),
                };
                let _ = tauri::Manager::emit_all(&app_clone, "timer-expired", payload);

                let _ = ACTIVE_TIMERS.lock().map_err(|e| e.to_string()).and_then(|mut m| { m.remove(&sid); Ok(()) });
                break;
            }

            let remaining_ms = end_ts.saturating_sub(now);
            println!("timer thread: '{}' remaining {}s", sid, remaining_ms / 1000);
            std::thread::sleep(Duration::from_secs(1));
        }
    });

    if setting_id == DELAY_SETTINGS {
        account::report_delay_now(&other_clone);
    }
    ACTIVE_TIMERS.lock().map_err(|e| e.to_string())?.insert(setting_id, (stop_flag, handle, end_ts));
    let _ = tauri::Manager::emit_all(&other_clone, "timer-updated", serde_json::json!({}));
    Ok(())
}

#[tauri::command]
fn cancel_countdown_timer(setting_id: String, app_handle: tauri::AppHandle) -> Result<bool, String> {
    println!("ending countdown timer for {}", setting_id);
    stop_timer(&setting_id)?;

    let path = get_app_file_path(&app_handle, "savedPreferences.json")?;
    if let Ok(mut prefs) = read_json_map(&path) {
        if let Some(serde_json::Value::Object(ref mut ti)) = prefs.get_mut("timerInfo") {
            ti.remove(&setting_id);
        }
        let _ = write_json_map(&path, &prefs);
    }

    if setting_id == DELAY_SETTINGS {
        account::report_delay_now(&app_handle);
    }

    let app_clone = app_handle.clone();
    let _ = tauri::Manager::emit_all(&app_clone, "timer-updated", serde_json::json!({}));

    Ok(true)
}

fn delay_when_started(preferences: &Map<String, Value>, setting_id: &str) -> Value {
    preferences
        .get("timerInfo")
        .and_then(|timers| timers.get(setting_id))
        .and_then(|entry| entry.get(DELAY_TIMEOUT_KEY))
        .cloned()
        .unwrap_or(Value::Null)
}

#[tauri::command]
fn get_change_status(setting_id: String, app_handle: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let current_timeout = get_delay_time_out(app_handle.clone())?;
    if accountability::waiting(&app_handle, &setting_id) {
        return Ok(json!({ "currentTimeout": current_timeout, "isChanging": true, "awaitingPartner": true }));
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .map_err(|e| e.to_string())?;

    match ACTIVE_TIMERS.lock() {
        Ok(map) => {
            let _keys: Vec<String> = map.keys().cloned().collect();

            for (k, (_stop, _h, end_ts)) in map.iter() {
                if k.eq_ignore_ascii_case(&setting_id) {
                    let remaining = if *end_ts > now_ms { *end_ts - now_ms } else { 0u64 };

                    let delay_at_change = get_app_file_path(&app_handle, "savedPreferences.json")
                        .ok()
                        .and_then(|p| read_json_map(&p).ok())
                        .map(|saved| delay_when_started(&saved, k))
                        .unwrap_or(serde_json::Value::Null);

                    let payload = json!({
                        "currentTimeout": current_timeout,
                        "isChanging": true,
                        "timeRemaining": remaining,
                        "newValue": serde_json::Value::Null,
                        "delayTimeOutAtTimeOfChange": delay_at_change
                    });
                    return Ok(payload);
                }
            }
        }
        Err(e) => eprintln!("get_change_status: failed to lock ACTIVE_TIMERS: {}", e),
    }

    let path = get_app_file_path(&app_handle, "savedPreferences.json")?;
    let prefs = read_json_map(&path)?;

    if let Some(serde_json::Value::Object(timer_map)) = prefs.get("timerInfo") {
        let mut matched_key: Option<String> = None;
        if timer_map.contains_key(&setting_id) {
            matched_key = Some(setting_id.clone());
        } else {
            for k in timer_map.keys() {
                if k.eq_ignore_ascii_case(&setting_id) {
                    matched_key = Some(k.clone());
                    break;
                }
            }
        }

        if let Some(key) = matched_key {
            if let Some(entry) = timer_map.get(&key) {
                let start = entry
                    .as_object()
                    .and_then(trusted_clock::start_of)
                    .unwrap_or(trusted_clock::Start { wall_ms: now_ms, ticks_ms: None });

                 let delay_ms = entry
                    .get(DELAY_TIMEOUT_KEY)
                    .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok())))
                    .or_else(|| {
                        entry
                            .get("delayTimeoutAtTimeOfChange")
                            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok())))
                    })
                    .unwrap_or(current_timeout);

                let remaining = trusted_clock::remaining(start, delay_ms, clock_now());

                let new_value = entry
                    .get("targetTimeout")
                    .cloned()
                    .or_else(|| entry.get("newDelayValue").cloned())
                    .unwrap_or(serde_json::Value::Null);

                let delay_at_change = entry
                    .get("delayTimeOutAtTimeOfChange")
                    .cloned()
                    .or_else(|| entry.get("delayTimeoutAtTimeOfChange").cloned())
                    .unwrap_or(serde_json::Value::Null);

                let payload = json!({
                    "currentTimeout": current_timeout,
                    "isChanging": true,
                    "timeRemaining": remaining,
                    "newValue": new_value,
                    "delayTimeOutAtTimeOfChange": delay_at_change
                });

                return Ok(payload);
            }
        }
    }

    let payload = json!({
        "currentTimeout": current_timeout,
        "isChanging": false,
        "delayTimeOutAtTimeOfChange": serde_json::Value::Null
    });

    Ok(payload)
}

fn pending_entry(setting_id: &str, status: &Value, asked_target: Option<u64>) -> Option<Value> {
    if !status.get("isChanging").and_then(Value::as_bool).unwrap_or(false) {
        return None;
    }
    let target = asked_target.or_else(|| status.get("newValue").and_then(Value::as_u64));
    let summary = actions::of(setting_id, target)
        .map(|action| action.describe())
        .unwrap_or_else(|| setting_id.to_string());
    Some(json!({
        "settingId": setting_id,
        "summary": summary,
        "awaitingPartner": status.get("awaitingPartner").and_then(Value::as_bool).unwrap_or(false),
        "timeRemaining": status.get("timeRemaining").cloned().unwrap_or(Value::Null),
        "totalDelay": status
            .get("delayTimeOutAtTimeOfChange")
            .and_then(Value::as_u64)
            .or_else(|| status.get("currentTimeout").and_then(Value::as_u64))
            .map_or(Value::Null, Value::from),
    }))
}

#[tauri::command]
fn get_change_approval(app_handle: tauri::AppHandle) -> Result<String, String> {
    let prefs = read_preferences_file(&get_preferences_path(&app_handle)?)?;
    Ok(change_approval::choice_in(&prefs).to_string())
}

#[tauri::command]
fn set_change_approval(value: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    let prefs = read_preferences_file(&get_preferences_path(&app_handle)?)?;
    let signed_in = account::load(&RealMachine, &account::paths(&app_handle)?.account).is_some_and(|account| account.uid.is_some());
    let choice = change_approval::may_set(change_approval::choice_in(&prefs), &value, signed_in)?;
    store_preference(change_approval::KEY.to_string(), json!(choice), app_handle)
}

#[tauri::command]
fn pending_changes(app_handle: tauri::AppHandle) -> Result<Vec<Value>, String> {
    let prefs = read_json_map(&get_app_file_path(&app_handle, "savedPreferences.json")?)?;
    let mut asked: std::collections::BTreeMap<String, Option<u64>> = accountability::awaited(&app_handle)
        .into_iter()
        .map(|change| (change.setting_id, change.target))
        .collect();
    let timers: Vec<String> = prefs
        .get("timerInfo")
        .and_then(Value::as_object)
        .map(|timers| timers.keys().cloned().collect())
        .unwrap_or_default();
    for id in timers {
        asked.entry(id).or_insert(None);
    }
    let mut pending = Vec::new();
    for (id, target) in asked {
        let status = get_change_status(id.clone(), app_handle.clone())?;
        if let Some(entry) = pending_entry(&id, &status, target) {
            pending.push(entry);
        }
    }
    Ok(pending)
}

#[tauri::command]
fn get_delay_change_status(app_handle: tauri::AppHandle) -> Result<serde_json::Value, String> {
    get_change_status(DELAY_SETTINGS.to_string(), app_handle)
}

fn menu_id_to_page(id: &str) -> Option<&'static str> {
    match id {
      "menu-home" => Some("index.html"),
      "menu-block-apps" => Some("blockApps.html"),
      "menu-block-websites" => Some("blockWebsites.html"),
      "menu-whitelist-websites" => Some("whitelistWebsites.html"),
      "menu-app-limits" => Some("appLimits.html"),
      "menu-settings" => Some("delaySettings.html"),
      "menu-dashboard" => Some("dashboard.html"),
      _ => None,
    }
}

fn menu_page_for(id: &str, signed_in: bool) -> Option<&'static str> {
    menu_id_to_page(id).filter(|_| signed_in)
}

fn add_to_block_list(block_data: &mut Map<String, Value>, key: &str, site: &str) -> bool {
    let list = block_data.entry(key.to_string()).or_insert(Value::Array(Vec::new()));
    if !list.is_array() {
        *list = Value::Array(Vec::new());
    }
    match list {
        Value::Array(sites) if !sites.iter().any(|existing| existing.as_str() == Some(site)) => {
            sites.push(Value::String(site.to_string()));
            true
        }
        _ => false,
    }
}

#[tauri::command]
async fn add_block_website(site: String, app_handle: tauri::AppHandle) -> Result<bool, String> {
    let site = normalize_host(&site).ok_or("invalid website")?;
    let site = site.as_str();

    let path = get_app_file_path(&app_handle, "blockData.json")?;
    let mut block_data = read_json_map(&path)?;
    let key = "blockedWebsites";

    site_rules::may_block(&block_data, site)?;

    if add_to_block_list(&mut block_data, key, site) {
        write_json_map(&path, &block_data)?;
        println!("add_block_website: appended '{}' to {}", site, key);
    }

    let _ = tauri::Manager::emit_all(
        &app_handle,
        "block-data-updated",
        serde_json::json!({ "key": key, "item": site }),
    );

    Ok(true)
}

#[tauri::command]
async fn remove_block_website(site: String, app_handle: tauri::AppHandle) -> Result<bool, String> {
    let site = site.trim();
    if site.is_empty() {
        return Err("empty site".into());
    }

    let delay = get_delay_time_out(app_handle.clone())?;
    let block_data = read_json_map(&get_app_file_path(&app_handle, "blockData.json")?)?;
    if !may_remove(&block_data, "allowedForUnblockWebsites", site, delay) {
        return Err("this website cannot be removed without waiting for the delay".into());
    }

    println!("remove_block_website: removing {}", site);

    let path = get_app_file_path(&app_handle, "blockData.json")?;
    let mut block_data = read_json_map(&path)?;
    let mut changed = false;

    if let Some(serde_json::Value::Array(ref mut arr)) = block_data.get_mut("blockedWebsites") {
        let before = arr.len();
        arr.retain(|v| v.as_str().map(|s| s != site).unwrap_or(true));
        if arr.len() != before {
            println!("remove_block_website: removed '{}' from blockedWebsites", site);
            changed = true;
        } else {
            println!("remove_block_website: '{}' not found in blockedWebsites", site);
        }
    }

    if let Some(serde_json::Value::Array(ref mut arr)) = block_data.get_mut("allowedForUnblockWebsites") {
        let before = arr.len();
        arr.retain(|v| v.as_str().map(|s| s != site).unwrap_or(true));
        if arr.len() != before {
            println!("remove_block_website: removed '{}' from allowedForUnblockWebsites", site);
            changed = true;
        }
    }

    if changed {
        write_json_map(&path, &block_data)?;
        let _ = tauri::Manager::emit_all(
            &app_handle,
            "block-data-updated",
            serde_json::json!({ "key": "blockedWebsites", "item": site }),
        );
    }

    Ok(true)
}

fn reactivate_timers(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let path = get_app_file_path(app_handle, "savedPreferences.json")?;
    let prefs = read_json_map(&path)?;

    if let Some(Value::Object(timer_map)) = prefs.get("timerInfo") {
        for (setting_id, entry_val) in timer_map.iter() {
            if let Some(entry) = entry_val.as_object() {
                let start_ts = entry.get("startTimeStamp")
                    .and_then(|v| v.as_u64())
                    .or_else(|| entry.get("startTimeStamp").and_then(|v| v.as_str()).and_then(|s| s.parse::<u64>().ok()))
                    .unwrap_or(0);

                let delay_ms = entry.get("delayTimeOutAtTimeOfChange")
                    .and_then(|v| v.as_u64())
                    .or_else(|| entry.get("delayTimeOutAtTimeOfChange").and_then(|v| v.as_str()).and_then(|s| s.parse::<u64>().ok()))
                    .or_else(|| entry.get("delayTimeoutAtTimeOfChange")
                        .and_then(|v| v.as_u64())
                        .or_else(|| entry.get("delayTimeoutAtTimeOfChange").and_then(|v| v.as_str()).and_then(|s| s.parse::<u64>().ok())))
                    .unwrap_or_else(|| get_delay_time_out(app_handle.clone()).unwrap_or(0));

                if start_ts == 0 || delay_ms == 0 {
                    println!("reactivate_timers: skipping malformed timer '{}'", setting_id);
                    continue;
                }

                let start = trusted_clock::start_of(entry).unwrap_or(trusted_clock::Start { wall_ms: start_ts, ticks_ms: None });
                let remaining = trusted_clock::remaining(start, delay_ms, clock_now());
                if remaining > 0 {
                    println!("reactivate_timers: restarting timer '{}' with {} ms remaining", setting_id, remaining);

                    let target_opt_u64: Option<u64> = entry.get("targetTimeout")
                        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok())));

                    let _ = start_timer(
                        setting_id.clone(),
                        Some(remaining),
                        target_opt_u64,
                        app_handle.clone()
                    ).map_err(|e| eprintln!("reactivate_timers: failed to start timer '{}': {}", setting_id, e));
                } else {
                    println!("reactivate_timers: timer '{}' already expired; handling expiration", setting_id);
                    let target_val = entry.get("targetTimeout").cloned().or_else(|| entry.get("newDelayValue").cloned());
                    if let Err(e) = handle_delay_changes(setting_id.clone(), target_val, app_handle.clone()) {
                        eprintln!("reactivate_timers: handle_delay_changes failed for '{}': {}", setting_id, e);
                    } else {
                        let _ = (|| -> Result<(), String> {
                            let mut prefs2 = read_json_map(&path)?;
                            if let Some(Value::Object(ref mut ti)) = prefs2.get_mut("timerInfo") {
                                ti.remove(setting_id);
                            }
                            write_json_map(&path, &prefs2)?;
                            Ok(())
                        })().map_err(|e| eprintln!("reactivate_timers: failed to clear expired timer '{}': {}", setting_id, e));
                    }
                }
            } else {
                println!("reactivate_timers: skipping non-object timer entry '{}'", setting_id);
            }
        }
    }

    Ok(())
}

fn resolve_app_exe_path() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {}", e))?;
    Ok(exe.to_string_lossy().into_owned())
}

fn is_installed_prod_exe_path(exe_path: &str) -> bool {
    let p = exe_path.to_lowercase();
    p.starts_with(r"c:\program files\eagleblocker\") || p.starts_with(r"c:\program files (x86)\eagleblocker\")
}

fn create_eagle_recurring_task() -> Result<bool, String> {
    let task_name = "Eagle Recurring Start";

    let exe_path = resolve_prod_exe_path()?;
    if !is_installed_prod_exe_path(&exe_path) {
        println!(
            "create_eagle_recurring_task: skipping recurring task for non-installed exe path: {}",
            exe_path
        );
        let _ = delete_eagle_task_schedule(task_name);
        return Ok(true);
    }

    if let Ok(q) = run_hidden_output("schtasks", &["/Query", "/TN", &task_name, "/XML"]) {
        if q.status.success() && String::from_utf8_lossy(&q.stdout).contains(AUTOSTART_ARG) {
            return Ok(true);
        }
    }

    let tr_value = autostart_entry(&exe_path);

    let args = [
        "/Create", "/F",
        "/SC", "MINUTE",
        "/MO", "1",
        "/TN", task_name,
        "/TR", &tr_value,
    ];

    let output = run_hidden_output("schtasks", &args).map_err(|e| format!("failed to spawn schtasks: {}", e))?;
    
    if output.status.success() {
        Ok(true)
    } else {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("recurring task creation failed: code={:?}, stdout={}, stderr={}", output.status.code(), stdout, stderr))
    }
}

#[tauri::command]
async fn activate_app_and_settings_protection(app_handle: tauri::AppHandle) -> Result<bool, String> {
    require_protective_service(&app_handle)?;
    let prefs = get_preferences_path(&app_handle).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
    if !content_may_turn_on(&prefs, cfg!(debug_assertions)) {
        return Err("turn on Settings and App Protection first".into());
    }
    for task in content_protection_admin_tasks(cfg!(debug_assertions)) {
        admin::run(task, &app_handle).await?;
    }
    start_content_protection(app_handle)
}

fn content_protection_admin_tasks(dev_build: bool) -> Vec<admin::Task> {
    if dev_build { vec![admin::Task::TorOff] } else { Vec::new() }
}

fn start_content_protection(app_handle: tauri::AppHandle) -> Result<bool, String> {
    store_preference(CONTENT_KEY.to_string(), Value::Bool(true), app_handle.clone())?;
    turn_on_settings_and_app_protection(app_handle).map_err(|e| format!("failed to turn on protection: {}", e))
}

#[tauri::command]
fn may_turn_on_content_protection(app_handle: tauri::AppHandle) -> bool {
    let prefs = get_preferences_path(&app_handle).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
    content_may_turn_on(&prefs, cfg!(debug_assertions))
}

#[tauri::command]
async fn turn_on_content_protection(app_handle: tauri::AppHandle) -> Result<(), String> {
    if !may_turn_on_content_protection(app_handle.clone()) {
        return Err("turn on Settings and App Protection first".into());
    }
    let preferences = read_json_map(&get_preferences_path(&app_handle)?)?;
    let also = content_protection_admin_tasks(cfg!(debug_assertions));
    turn_on_dns_with(chosen_strict(&preferences), also, app_handle.clone()).await?;
    start_content_protection(app_handle.clone())?;
    let _ = app_handle.emit_all("preferences-updated", json!({}));
    Ok(())
}

fn delete_eagle_task_schedule(task_name: &str) -> Result<bool, String> {
    let args = ["/Delete", "/TN", task_name, "/F"];
    let output = run_hidden_output("schtasks", &args).map_err(|e| format!("failed to spawn schtasks delete: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if output.status.success() {
        Ok(true)
    } else {
        if stderr.to_lowercase().contains("cannot find") || stderr.to_lowercase().contains("not found") {
            Ok(true)
        } else {
            Err(format!("schtasks delete failed for '{}': code={:?}, stdout={}, stderr={}", task_name, output.status.code(), stdout, stderr))
        }
    }
}

fn delete_all_eagle_tasks() -> Result<bool, String> {
    let task_names = ["Eagle Task Schedule", "Eagle Recurring Start"];
    let mut count_deleted_success = 0;
    
    for task_name in &task_names {
        match delete_eagle_task_schedule(task_name) {
            Ok(_) => {
                count_deleted_success = count_deleted_success + 1
            },
            Err(e) => eprintln!("delete_all_eagle_tasks: failed to delete '{}': {}", task_name, e),
        }
    }
    
    Ok(count_deleted_success == task_names.len())
}

fn register_page_change_menu_handler(app: &tauri::App) {
    let app_handle = app.handle();
    let app_handle_clone = app_handle.clone();

    app.listen_global("page-changed", move |event| {
        if let Some(payload) = event.payload() {
            if let Ok(mut cp) = CURRENT_PAGE.lock() {
                *cp = payload.to_string();
                println!("register_page_change_menu_handler: current page = {}", payload);
            }
            let _ = app_handle_clone.emit_all("page-changed-ack", None::<()>);
        }
    });
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[tauri::command]
fn show_overlay(app_handle: &tauri::AppHandle, arguments: serde_json::Value) -> Result<(), String> {
    if DISABLE_OVERLAY_FOR_TESTING {
        close_overlay_window(app_handle.clone());
        return Ok(());
    }

    let obj = arguments.as_object();

    let display = obj
        .and_then(|m| m.get("displayName"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let process = obj
        .and_then(|m| m.get("processName"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let code = obj
        .and_then(|m| m.get("code"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if protective_service::DOWN.load(Ordering::SeqCst) && code != protective_service::OVERLAY_CODE {
        return Ok(());
    }

    if !process.is_empty() {
        if let Ok(mut processes) = OVERLAY_PROCESSES.lock() {
            processes.insert(process_base_name(&process));
        }
    }

    let url = format!(
        "overlayWindow.html?code={}&displayName={}&processName={}",
        percent_encode(&code),
        percent_encode(&display),
        percent_encode(&process)
    );

    if let Ok(mut pinned) = PINNED_FLAG.lock() {
        *pinned = Some((code.clone(), display.clone(), process.clone()));
    }

    let timeout = overlay_timeout_now(app_handle);
    if let Ok(mut clock) = OVERLAY_CLOCK.lock() {
        clock.opened(&url, monotonic_ms(), timeout);
    }

    let page_changed = match SHOWN_OVERLAY.lock() {
        Ok(mut shown) => {
            let changed = overlay_page_changed(shown.as_deref(), &url);
            *shown = Some(url.clone());
            changed
        }
        Err(_) => false,
    };

    let monitors = app_handle
        .get_window("main")
        .and_then(|main| main.available_monitors().ok())
        .unwrap_or_default();

    for index in 0..monitors.len().max(1) {
        let label = overlay_label(index);
        if let Some(win) = app_handle.get_window(&label) {
            if page_changed {
                if let Ok(target) = serde_json::to_string(&url) {
                    let _ = win.eval(&format!("window.location.replace({target})"));
                }
            }
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_always_on_top(true);
            if let Some(monitor) = monitors.get(index) {
                fit_overlay(&win, monitor);
            }
            if index == 0 {
                let _ = win.set_focus();
            }
            continue;
        }

        let built = tauri::WindowBuilder::new(app_handle, label, tauri::WindowUrl::App(url.clone().into()))
            .title("Overlay")
            .decorations(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .initialization_script("Object.defineProperty(window, 'close', { value: function () {}, writable: false, configurable: false });")
            .focused(index == 0)
            .visible(false)
            .build();

        match built {
            Ok(win) => {
                match monitors.get(index) {
                    Some(monitor) => fit_overlay(&win, monitor),
                    None => {
                        let _ = win.set_fullscreen(true);
                    }
                }
                let _ = win.show();
            }
            Err(e) => eprintln!("show_overlay: failed to create overlay window: {}", e),
        }
    }

    for index in monitors.len().max(1).. {
        match app_handle.get_window(&overlay_label(index)) {
            Some(extra) => {
                let _ = extra.close();
            }
            None => break,
        }
    }

    OVERLAY_OPEN.store(true, Ordering::SeqCst);
    Ok(())
}

fn overlay_label(index: usize) -> String {
    if index == 0 {
        OVERLAY_LABEL.to_string()
    } else {
        format!("{OVERLAY_LABEL}_{index}")
    }
}

fn fit_overlay(window: &tauri::Window, monitor: &tauri::Monitor) {
    let fits = window.outer_position().ok().as_ref() == Some(monitor.position())
        && window.outer_size().ok().as_ref() == Some(monitor.size());
    if !fits {
        let _ = window.set_fullscreen(false);
        let _ = window.set_position(*monitor.position());
        let _ = window.set_size(*monitor.size());
        let _ = window.set_fullscreen(true);
    }
}

fn overlay_windows(app_handle: &tauri::AppHandle) -> Vec<tauri::Window> {
    app_handle
        .windows()
        .into_values()
        .filter(|win| win.label().starts_with(OVERLAY_LABEL))
        .collect()
}

#[tauri::command]
fn get_block_data_for_block_websites(app_handle: tauri::AppHandle) -> Result<Map<String, Value>, String> {
    get_block_data(app_handle)
}

fn ensure_overlay_below_main(app_handle: &tauri::AppHandle) {
    let overlays = overlay_windows(app_handle);
    if let (Some(main), false) = (app_handle.get_window("main"), overlays.is_empty()) {
        for overlay in overlays {
            let _ = overlay.set_always_on_top(true);
        }
        let _ = main.set_always_on_top(true);
        let _ = main.set_focus();
    }
}

fn purge_old_powershell_task(task_name: &str) {
    if let Ok(output) = run_hidden_output("schtasks", &["/Query", "/TN", task_name, "/V", "/FO", "LIST"]) {
        if output.status.success() {
            let txt = String::from_utf8_lossy(&output.stdout).to_lowercase();
            if txt.contains("task to run:") && (txt.contains("powershell.exe") || txt.contains("wscript.exe")) {
                let _ = run_hidden_output("schtasks", &["/Delete", "/TN", task_name, "/F"]);
                println!("purged legacy task '{}' that launched powershell.exe/wscript.exe", task_name);
            }
        }
    }
}

fn get_user_specific_lock_port() -> Result<String, String> {
    let username = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "default".to_string());
    
    let mut hasher = DefaultHasher::new();
    username.hash(&mut hasher);
    let hash = hasher.finish();
    
    let port = 58860 + (hash % 1000);
    Ok(format!("127.0.0.1:{}", port))
}

fn run_elevated_exe(file: &str, argument: &str) -> Result<(), String> {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode",
        file.replace('\'', "''"),
        argument.replace('\'', "''")
    );
    let output = run_hidden_output("powershell", &["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script])
        .map_err(|e| format!("failed to spawn powershell: {}", e))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!("{} {} failed with code {:?}: {}", file, argument, output.status.code(), String::from_utf8_lossy(&output.stderr)))
}

fn watchdog_is_on(prefs: &Map<String, Value>) -> bool {
    prefs.get(WATCHDOG_KEY).and_then(Value::as_bool).unwrap_or(false)
}

fn service_wanted(prefs: &Map<String, Value>) -> bool {
    protective_service::is_on(prefs) || watchdog_is_on(prefs) || protection_is_on(prefs)
}

fn require_protective_service(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let installed = env::current_exe().is_ok_and(|exe| service::protected_install_path(&exe));
    let preferences = read_preferences_file(&get_preferences_path(app_handle)?)?;
    protective_service::gate(&preferences, installed)
}

#[tauri::command]
fn check_protective_service(app_handle: tauri::AppHandle) -> Result<(), String> {
    require_protective_service(&app_handle)
}

fn bring_old_protection_under_the_protective_service(app_handle: &tauri::AppHandle) {
    if !env::current_exe().is_ok_and(|exe| service::protected_install_path(&exe)) {
        return;
    }
    let prefs = get_preferences_path(app_handle).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
    if protective_service::needed_already(&prefs) {
        if let Err(e) = store_preference(SERVICE_KEY.to_string(), Value::Bool(true), app_handle.clone()) {
            eprintln!("could not turn on the Protective Service switch: {}", e);
        }
    }
}

fn program_files_roots() -> Vec<String> {
    ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().filter_map(|name| env::var(name).ok()).collect()
}

fn ensure_service_running(app_handle: tauri::AppHandle) {
    thread::spawn(move || {
        let Ok(exe) = env::current_exe() else { return };
        let prefs = get_preferences_path(&app_handle).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
        if signed_out(&prefs) {
            return;
        }
        if protective_service::is_on(&prefs) && service::protected_install_path(&exe) {
            return;
        }
        if service::state() == service::Condition::Stopped {
            if let Err(e) = bring_service_up(&exe) {
                eprintln!("ensure_service_running: {}", e);
            }
            return;
        }
        if !service_wanted(&prefs) {
            return;
        }
        if let Err(e) = bring_service_up(&exe) {
            eprintln!("ensure_service_running: {}", e);
        }
    });
}

fn bring_service_up(exe: &Path) -> Result<(), String> {
    let state = service::state();
    let Some((file, argument)) = service::action_for(exe, &state, &program_files_roots()) else { return Ok(()) };
    if state == service::Condition::Stopped {
        let (program, args) = service::start_command();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if run_hidden_output(&program, &args).map(|output| output.status.success()).unwrap_or(false) {
            reload_from_service();
            return Ok(());
        }
    }
    run_elevated_exe(&file, &argument)?;
    reload_from_service();
    Ok(())
}

fn may_run(installed: bool, dev_build: bool) -> bool {
    installed || dev_build
}

fn eagle_install_folders(entries: impl IntoIterator<Item = (String, String)>) -> Vec<String> {
    entries
        .into_iter()
        .filter(|(name, folder)| name.eq_ignore_ascii_case("eagleblocker") && !folder.trim().is_empty())
        .map(|(_, folder)| folder.trim().to_string())
        .collect()
}

fn recorded_install_folders() -> Vec<String> {
    let Ok(uninstall) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall") else {
        return Vec::new();
    };
    eagle_install_folders(uninstall.enum_keys().flatten().filter_map(|name| {
        let entry = uninstall.open_subkey(name).ok()?;
        Some((entry.get_value("DisplayName").ok()?, entry.get_value("InstallLocation").ok()?))
    }))
}

fn say_it_must_be_installed() {
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_OK};
    unsafe {
        MessageBoxW(
            windows::Win32::Foundation::HWND::default(),
            windows::core::w!("Eagle Blocker only runs once it is installed. Install it with its installer, then open it from the Start menu."),
            windows::core::w!("Eagle Blocker"),
            MB_OK | MB_ICONWARNING,
        );
    }
}

#[tauri::command]
async fn start_watchdog(app_handle: tauri::AppHandle) -> Result<bool, String> {
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    if service::protected_install_path(&exe) {
        purge_old_powershell_task(TASK_NAME);
        admin::run(admin::Task::StartupOn, &app_handle).await?;
        tauri::async_runtime::spawn_blocking(reload_from_service).await.map_err(|e| e.to_string())?;
    }
    store_preference(WATCHDOG_KEY.to_string(), Value::Bool(true), app_handle.clone())?;
    bring_old_protection_under_the_protective_service(&app_handle);
    let _ = turn_on_settings_and_app_protection(app_handle);
    Ok(true)
}

#[tauri::command]
async fn stop_watchdog(app_handle: tauri::AppHandle) -> Result<bool, String> {
    if !read_preference(WATCHDOG_UNLOCKED.to_string(), app_handle.clone())? {
        return Err("Settings and App Protection is locked".into());
    }
    let prefs = get_preferences_path(&app_handle).and_then(|path| read_preferences_file(&path))?;
    if !watchdog_may_turn_off(&prefs, cfg!(debug_assertions)) {
        return Err("turn off Content Protection first".into());
    }
    let (entry, logon_task) = admin::Pc::startup_leftovers(&admin::RealPc::for_app());
    if startup_cleanup_command(entry, logon_task).is_some() {
        admin::run(admin::Task::StartupOff, &app_handle).await?;
    }
    store_preference(WATCHDOG_KEY.to_string(), Value::Bool(false), app_handle.clone())?;
    store_preference(WATCHDOG_UNLOCKED.to_string(), Value::Bool(false), app_handle.clone())?;
    tauri::async_runtime::spawn_blocking(|| {
        stop_settings_protection_worker();
        let _ = delete_all_eagle_tasks();
    })
    .await
    .map_err(|e| e.to_string())?;
    let _ = turn_on_settings_and_app_protection(app_handle);
    Ok(true)
}

fn run_service_command(argument: &str) -> Option<i32> {
    let outcome = match argument {
        "--service" => service::run_as_service(),
        "--install-service" => env::current_exe().map_err(|e| e.to_string()).and_then(|exe| service::install_service(&exe)),
        "--update-service" => env::current_exe().map_err(|e| e.to_string()).and_then(|exe| service::update_service(&exe)),
        "--remove-service" => service::remove_service().map(|_| service::remove_trusted_data()),
        "--check-uninstall" => uninstall_gate::check(),
        "--report-removal" => account::report_removal(),
        _ => return None,
    };
    Some(match outcome {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{argument} failed: {e}");
            1
        }
    })
}

trait ProcessEnvironment {
    fn remove_var(&self, name: &str);
}

struct RealEnvironment;

impl ProcessEnvironment for RealEnvironment {
    fn remove_var(&self, name: &str) {
        env::remove_var(name);
    }
}

fn clear_debug_port_variable(environment: &dyn ProcessEnvironment) {
    environment.remove_var(DEBUG_PORT_VARIABLE);
}

fn main() {
    if let Some(code) = env::args().nth(1).and_then(|argument| run_service_command(&argument)) {
        std::process::exit(code);
    }

    let installed = env::current_exe().is_ok_and(|exe| {
        service::protected_install_path(&exe) || service::protected_install_path_in(&exe, &recorded_install_folders())
    });
    if !may_run(installed, cfg!(debug_assertions)) {
        say_it_must_be_installed();
        return;
    }

    clear_debug_port_variable(&RealEnvironment);

    let lock_addr = match get_user_specific_lock_port() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("Failed to get user-specific lock port: {}", e);
            return;
        }
    };
    
    println!("Using lock address: {}", lock_addr);
    
    let _lock = match TcpListener::bind(&lock_addr) {
        Ok(l) => l,
        Err(_) => {
            println!("Another instance is already running for this user; exiting.");
            return;
        }
    };

    tauri::Builder::default()
        .setup(|app| {
            let app_handle = app.app_handle();
            let saved = get_preferences_path(&app_handle).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
            if stays_closed(env::args(), &saved) {
                std::process::exit(0);
            }
            purge_old_powershell_task("EagleElevate");
            let app_clone = app_handle.clone();
            enable_autostart(app_clone)?;
            bring_old_protection_under_the_watchdog(&app_handle);
            bring_old_protection_under_the_protective_service(&app_handle);
            ensure_service_running(app_handle.clone());
            protective_service::watch(app_handle.clone());
            start_local_dns_if_on(app_handle.clone());
            start_screen_guard(app_handle.clone());
            watch_new_installs(app_handle.clone());
            account::watch_device(app_handle.clone());
            live_sync::start(app_handle.clone());
            if let Err(e) = turn_on_settings_and_app_protection(app_handle.clone()) {
                eprintln!("protection could not be started during setup: {}", e);
            }

            if let Err(e) = reactivate_timers(&app_handle) {
                eprintln!("reactivate_timers failed during setup: {}", e);
            }
            register_page_change_menu_handler(app);
            Ok(())
        })
        .menu(build_menu())
        .on_page_load(|window, payload| {
            let has_account = account::get_account(window.app_handle()).ok().flatten().is_some();
            let Some(shown) = menu_visibility(window.label(), payload.url(), has_account) else {
                return;
            };
            let menu = window.menu_handle();
            let done = if shown { menu.show() } else { menu.hide() };
            if let Err(e) = done {
                eprintln!("the menu could not be changed: {e}");
            }
        })
        .on_window_event(|event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event.event() {
                let label  = event.window().label();
                let app = event.window().app_handle();
                let preferences = get_preferences_path(&app).and_then(|path| read_preferences_file(&path)).unwrap_or_default();
                if close_refused(label, &preferences) {
                    api.prevent_close();
                    show_close_notice(app);
                }
                if label.starts_with(OVERLAY_LABEL) {
                    if protective_service::DOWN.load(Ordering::SeqCst) {
                        api.prevent_close();
                    }
                    let should_block = read_preferences_for_key(&event.window().app_handle(), WATCHDOG_KEY).unwrap_or(false);
                    if should_block {
                        api.prevent_close();
                        tauri::api::dialog::message(
                            Some(&event.window()),
                            "Action blocked",
                            "You can’t close the app while Settings and App Protection is ON. Turn it off in Settings to quit."
                        );
                    }
                }
            }

            if let WindowEvent::Focused(true) = event.event() {
                if event.window().label() == "main" {
                    let app = event.window().app_handle();
                    ensure_overlay_below_main(&app);
                }
            }
        })
        .on_menu_event(|event: WindowMenuEvent| {
            let id = event.menu_item_id();
            let _ = tauri::Manager::emit_all(&event.window().app_handle(), "menu-event", id.to_string());

            if let Some(page) = menu_page_for(id, account::signed_in(&event.window().app_handle())) {
                let app = event.window().app_handle();
                if let Some(main_win) = app.get_window("main") {
                    let safe_page = page.replace('"', "%22");
                    let js = format!("window.location.href = \"{}\";", safe_page);
                    let _ = main_win.eval(&js);
                } else {
                    eprintln!("menu: main window not found, renderer should handle navigation for '{}'", page);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            protective_service::start_protective_service,
            protective_service::restore_service,
            service_parachute::service_override_info,
            service_parachute::use_service_override,
            check_protective_service,
            save_preference,
            read_preference, 
            is_dns_made_safe,
            is_local_dns_off,
            may_turn_on_content_protection,
            turn_on_content_protection,
            set_dns_level,
            open_uninstall_page,
            turn_off_dns,
            is_dns_strict,
            turn_on_settings_and_app_protection,
            close_app,
            remove_system_proxy,
            disconnect_vpn,
            can_remove_vpn_extensions,
            remove_vpn_extensions,
            get_block_data,
            add_blocked_apps,
            remove_blocked_app,
            check_whitelist_website,
            add_whitelisted_website,
            remove_whitelisted_website,
            set_app_limit,
            remove_app_limit,
            get_app_usage,
            revoke_instant_delete,
            get_all_installed_apps,
            pending_changes,
            get_change_approval,
            set_change_approval,
            get_delay_time_out,
            request_change,
            log_out_without_delay,
            turn_off_without_delay,
            override_attempts_left,
            use_override_code,
            accountability::cancel_request,
            account_deletion::delete_account,
            guardian_app::guardian_switch,
            guardian_app::guardian_local,
            guardian_app::guardian_overview,
            guardian_app::guardian_server,
            guardian_app::guardian_computer,
            guardian_app::guardian_reveal,
            cancel_countdown_timer,
            get_delay_change_status,
            stop_settings_and_app_protection,
            start_watchdog,
            stop_watchdog,
            add_block_website,
            get_change_status,
            remove_block_website,
            show_delay_for_priming_deletion,
            close_invoking_window,
            close_confirmation_dialog,
            open_dialog,
            get_block_data_for_block_websites,
            activate_app_and_settings_protection,
            close_flagged_app,
            overlay_wait_left,
            get_overlay_timeout,
            get_overlay_message,
            set_overlay_message,
            default_overlay_message,
            get_flagged_picture,
            turn_off_screen_protection,
            account::get_account,
            account::continue_without_details,
            account::sign_in_with_google,
            account_release::account_release,
            accountability::accountability_overview,
            accountability::partner_email,
            accountability::invite_partner,
            accountability::ask_to_remove_partner,
            accountability::answer_request,
            accountability::read_notification,
            accountability::delete_notification,
            accountability::mentee_account,
            accountability::saved_mentee,
            live_sync::watch_mentee,
            accountability::stop_mentoring,
            accountability::change_for_mentee,
            accountability::cancel_mentee_change,
            accountability::turn_on_for_mentee
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn scan_with(
        results: Vec<Result<Vec<serde_json::Value>, String>>,
        every: Duration,
        run_for: Duration,
    ) -> (usize, Vec<Vec<serde_json::Value>>) {
        let stop = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let published = Arc::new(Mutex::new(Vec::new()));
        let results = Arc::new(Mutex::new(results));
        let worker = {
            let (stop, calls, published, results) = (stop.clone(), calls.clone(), published.clone(), results.clone());
            thread::spawn(move || {
                run_vpn_scans(
                    &stop,
                    every,
                    || {
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        let list = results.lock().unwrap();
                        list.get(n).or(list.last()).cloned().unwrap_or(Ok(Vec::new()))
                    },
                    |items| published.lock().unwrap().push(items),
                );
            })
        };
        thread::sleep(run_for);
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        let seen = published.lock().unwrap().clone();
        (calls.load(Ordering::SeqCst), seen)
    }

    #[test]
    fn a_new_vpn_extension_is_published_on_the_next_scan() {
        let vpn = json!({"name": "VPN"});
        let (calls, seen) = scan_with(
            vec![Ok(vec![]), Ok(vec![vpn.clone()])],
            Duration::from_millis(200),
            Duration::from_millis(700),
        );
        assert!(calls >= 3, "scanned {calls} times");
        assert_eq!(seen.first(), Some(&vec![]));
        assert_eq!(seen.get(1), Some(&vec![vpn]));
    }

    #[test]
    fn the_first_vpn_scan_runs_before_any_waiting() {
        let (calls, seen) = scan_with(vec![Ok(vec![json!({"name": "VPN"})])], Duration::from_secs(30), Duration::from_millis(300));
        assert_eq!(calls, 1);
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn a_failed_vpn_scan_publishes_nothing_so_the_last_result_stays() {
        let vpn = json!({"name": "VPN"});
        let (calls, seen) = scan_with(
            vec![Ok(vec![vpn.clone()]), Err("read failed".to_string())],
            Duration::from_millis(150),
            Duration::from_millis(600),
        );
        assert!(calls >= 3);
        assert_eq!(seen, vec![vec![vpn]]);
    }

    #[test]
    fn the_vpn_scan_loop_stops_quickly_even_with_a_long_interval() {
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let stop = stop.clone();
            thread::spawn(move || run_vpn_scans(&stop, Duration::from_secs(60), || Ok(Vec::new()), |_| {}))
        };
        thread::sleep(Duration::from_millis(250));
        let started = Instant::now();
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    #[ignore]
    fn live_a_new_vpn_extension_is_seen_within_seconds() {
        let base = env::temp_dir().join(format!("eagle-vpn-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let previous = env::var_os("LOCALAPPDATA");
        env::set_var("LOCALAPPDATA", &base);

        let stop = Arc::new(AtomicBool::new(false));
        let seen_at = Arc::new(Mutex::new(None::<Instant>));
        let worker = {
            let (stop, seen_at) = (stop.clone(), seen_at.clone());
            thread::spawn(move || {
                run_vpn_scans(&stop, VPN_SCAN_EVERY, detect_vpn_proxy_all_browsers, |items| {
                    if !items.is_empty() {
                        seen_at.lock().unwrap().get_or_insert_with(Instant::now);
                    }
                })
            })
        };

        thread::sleep(Duration::from_millis(1300));
        let folder = base.join(r"Microsoft\Edge\User Data\Default\Extensions\testvpnextension\1.0");
        fs::create_dir_all(&folder).unwrap();
        fs::write(
            folder.join("manifest.json"),
            r#"{"name":"VPN","version":"1.0","permissions":["proxy","storage"]}"#,
        )
        .unwrap();
        let written = Instant::now();

        let deadline = Instant::now() + Duration::from_secs(15);
        while seen_at.lock().unwrap().is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        match previous {
            Some(value) => env::set_var("LOCALAPPDATA", value),
            None => env::remove_var("LOCALAPPDATA"),
        }
        let _ = fs::remove_dir_all(&base);

        let seen = seen_at.lock().unwrap().expect("the extension was never seen");
        let latency = seen.duration_since(written);
        println!("detected {:.2}s after the extension appeared", latency.as_secs_f64());
        assert!(latency < VPN_SCAN_EVERY + Duration::from_secs(1));
    }

    #[test]
    fn a_published_vpn_scan_does_not_expire() {
        vpn_cache_set(vec![json!({"name": "VPN"})]);
        thread::sleep(Duration::from_millis(300));
        assert_eq!(get_vpn_extensions_cached().len(), 1);
        vpn_cache_set(Vec::new());
    }

    #[test]
    fn stopping_vpn_worker_does_not_wait_for_it() {
        let stop = Arc::new(AtomicBool::new(false));
        *VPN_WORKER_STOP.lock().unwrap() = Some(stop.clone());
        *VPN_WORKER_HANDLE.lock().unwrap() =
            Some(thread::spawn(|| thread::sleep(Duration::from_secs(10))));

        let started = Instant::now();
        stop_vpn_detector_worker();

        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(stop.load(Ordering::SeqCst));
        assert!(VPN_WORKER_HANDLE.lock().unwrap().is_none());
        assert!(VPN_WORKER_STOP.lock().unwrap().is_none());
    }

    #[test]
    fn dns_check_returns_cached_value_asynchronously() {
        for expected in [true, false] {
            dns_cache_set(expected);
            assert_eq!(tauri::async_runtime::block_on(is_dns_made_safe()), Ok(expected));
        }
    }

    #[derive(Default)]
    struct FakeMachine {
        files: Mutex<HashMap<PathBuf, String>>,
        backups: Mutex<HashMap<PathBuf, String>>,
        service_down: bool,
    }

    impl FakeMachine {
        fn put_file(&self, path: &PathBuf, content: &str) {
            self.files.lock().unwrap().insert(path.clone(), content.to_string());
        }

        fn file(&self, path: &PathBuf) -> Option<String> {
            self.files.lock().unwrap().get(path).cloned()
        }

        fn remove_file(&self, path: &PathBuf) {
            self.files.lock().unwrap().remove(path);
        }
    }

    impl Machine for FakeMachine {
        fn service_file<'a>(&self, path: &'a PathBuf) -> Option<&'a str> {
            self.service_down.then(|| path.file_name().and_then(|n| n.to_str())).flatten()
        }

        fn service_get(&self, _name: &str) -> Result<Option<String>, service::ServiceError> {
            if self.service_down {
                return Err(service::ServiceError::Unreachable("the service is stopped".to_string()));
            }
            Ok(None)
        }

        fn service_put(&self, _name: &str, _content: &str) -> Result<(), service::ServiceError> {
            Ok(())
        }

        fn read_backup(&self, path: &PathBuf) -> Option<Map<String, Value>> {
            serde_json::from_str(self.backups.lock().unwrap().get(path)?).ok()
        }

        fn write_backup(&self, path: &PathBuf, content: &str) -> Result<(), String> {
            self.backups.lock().unwrap().insert(path.clone(), content.to_string());
            Ok(())
        }

        fn read_file(&self, path: &PathBuf) -> std::io::Result<String> {
            self.file(path).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        }

        fn write_file(&self, path: &PathBuf, content: &str) -> Result<(), String> {
            self.put_file(path, content);
            Ok(())
        }
    }

    #[test]
    fn saved_preferences_survive_sync_without_deadlock() {
        let machine = Arc::new(FakeMachine::default());
        let path = PathBuf::from(r"C:\fake\sync\savedPreferences.json");

        let mut prefs = Map::new();
        prefs.insert(DELAY_SETTINGS.to_string(), json!(180000));
        write_json_map_on(&*machine, &path, &prefs).unwrap();
        prefs.insert(DELAY_SETTINGS.to_string(), json!(259200));
        write_json_map_on(&*machine, &path, &prefs).unwrap();

        machine.put_file(&path, "{}");
        let (done, finished) = std::sync::mpsc::channel();
        let target = path.clone();
        let worker = machine.clone();
        thread::spawn(move || done.send(restore_from_memory_on(&*worker, &target)));

        assert_eq!(finished.recv_timeout(Duration::from_secs(5)), Ok(Ok(())));
        assert_eq!(serde_json::from_str::<Map<String, Value>>(&machine.file(&path).unwrap()).unwrap(), prefs);
        forget(&path);
    }

    fn forget(path: &PathBuf) {
        STORE.lock().unwrap().remove(path);
    }

    fn test_file(name: &str) -> PathBuf {
        PathBuf::from(format!(r"C:\fake\{name}\savedPreferences.json"))
    }

    #[test]
    fn edits_and_deletion_do_not_change_settings() {
        let machine = FakeMachine::default();
        let path = test_file("tamper");
        let mut prefs = Map::new();
        prefs.insert(CONTENT_KEY.to_string(), json!(true));
        write_json_map_on(&machine, &path, &prefs).unwrap();

        machine.put_file(&path, r#"{"blockSettingsSwitch":false}"#);
        assert_eq!(read_json_map_on(&machine, &path).unwrap(), prefs);

        machine.remove_file(&path);
        assert_eq!(read_json_map_on(&machine, &path).unwrap(), prefs);
        restore_from_memory_on(&machine, &path).unwrap();
        assert!(machine.file(&path).is_some());

        machine.put_file(&path, r#"{"blockSettingsSwitch":false}"#);
        STORE.lock().unwrap().remove(&path);
        assert_eq!(read_json_map_on(&machine, &path).unwrap(), prefs);

        machine.remove_file(&path);
        STORE.lock().unwrap().remove(&path);
        assert_eq!(read_json_map_on(&machine, &path).unwrap(), prefs);

        forget(&path);
    }

    #[test]
    fn damaged_settings_without_a_backup_keep_protection_on() {
        let machine = FakeMachine::default();
        let path = test_file("damaged");
        assert_eq!(read_json_map_on(&machine, &path).unwrap(), Map::new());

        forget(&path);
        machine.put_file(&path, "not json");
        let damaged = read_json_map_on(&machine, &path).unwrap();
        assert_eq!(damaged.get(CONTENT_KEY), Some(&json!(true)));
        assert_eq!(damaged.get(WATCHDOG_KEY), Some(&json!(true)));

        forget(&path);
    }

    #[test]
    fn a_stopped_service_keeps_the_local_settings_with_protection_on_and_unlocks_cleared() {
        let machine = FakeMachine { service_down: true, ..FakeMachine::default() };
        let path = test_file("service-down");
        machine.put_file(
            &path,
            r#"{"blockSettingsSwitch":false,"settingsUnlocked":true,"watchdogService":false,"watchdogUnlocked":true,"enforceSafeSearch":true,"autoStart":false}"#,
        );
        let loaded = read_json_map_on(&machine, &path).unwrap();
        assert_eq!(loaded.get("autoStart"), Some(&json!(false)));
        assert_eq!(loaded.get("enforceSafeSearch"), Some(&json!(true)));
        assert_eq!(loaded.get(CONTENT_KEY), Some(&json!(true)));
        assert_eq!(loaded.get(WATCHDOG_KEY), Some(&json!(true)));
        assert_eq!(loaded.get("settingsUnlocked"), Some(&json!(false)));
        assert_eq!(loaded.get(WATCHDOG_UNLOCKED), Some(&json!(false)));

        let other = test_file("service-down-blocks").with_file_name("blockData.json");
        machine.put_file(&other, r#"{"blockedApps":["a.exe"]}"#);
        assert_eq!(read_json_map_on(&machine, &other).unwrap().get("blockedApps"), Some(&json!(["a.exe"])));

        forget(&path);
        forget(&other);
        SERVICE_LOAD_FAILED.store(false, Ordering::SeqCst);
    }

    #[test]
    fn reloading_from_the_service_forgets_only_the_files_the_service_holds() {
        let mut store = HashMap::new();
        let prefs = test_file("reload");
        let tracked_other = prefs.with_file_name("blockData.json");
        let untracked = prefs.with_file_name("other.json");
        for path in [&prefs, &tracked_other, &untracked] {
            store.insert(path.clone(), Map::new());
        }
        forget_service_state(&mut store);
        assert_eq!(store.keys().collect::<Vec<_>>(), vec![&untracked]);
    }

    #[test]
    fn the_app_shortens_the_delay_in_steps_the_service_accepts() {
        let mut prefs = Map::new();
        prefs.insert(DELAY_SETTINGS.to_string(), json!(259_200_000u64));
        prefs.insert(DELAY_UNLOCKED.to_string(), json!(false));

        let mut one_step = prefs.clone();
        one_step.insert(DELAY_SETTINGS.to_string(), json!(1000));
        assert!(service::rejects_weakening(&prefs, &one_step).is_some());

        let steps = delay_change_steps(json!(1000));
        assert_eq!(steps.each_ref().map(|(key, _)| *key), [DELAY_UNLOCKED, DELAY_SETTINGS, DELAY_UNLOCKED]);
        for (key, value) in steps {
            let before = prefs.clone();
            apply_preference(&mut prefs, key, value);
            assert_eq!(service::rejects_weakening(&before, &prefs), None, "{key}");
        }
        assert_eq!(prefs.get(DELAY_SETTINGS), Some(&json!(1000)));
        assert_eq!(prefs.get(DELAY_UNLOCKED), Some(&json!(false)));
        assert!(!ui_may_save(1000, DELAY_UNLOCKED, &json!(true)));
    }

    #[test]
    fn the_app_shortens_the_overlay_timeout_in_steps_the_service_accepts() {
        let mut prefs = Map::new();
        prefs.insert("overlayTimeout".to_string(), json!(300_000));
        prefs.insert("overlayUnlocked".to_string(), json!(false));

        let mut one_step = prefs.clone();
        one_step.insert("overlayTimeout".to_string(), json!(0));
        assert!(service::rejects_weakening(&prefs, &one_step).is_some());

        for (key, value) in overlay_guard::change_steps(json!(0)) {
            let before = prefs.clone();
            apply_preference(&mut prefs, key, value);
            assert_eq!(service::rejects_weakening(&before, &prefs), None, "{key}");
        }
        assert_eq!(prefs.get("overlayTimeout"), Some(&json!(0)));
        assert_eq!(prefs.get("overlayUnlocked"), Some(&json!(false)));
        assert!(!ui_may_save(180_000, "overlayUnlocked", &json!(true)));
        assert!(!ui_may_save(180_000, "overlayTimeout", &json!(0)));
    }

    #[test]
    fn a_setting_with_nothing_waiting_is_not_pending() {
        assert!(pending_entry("enforceSafeSearch", &json!({ "isChanging": false }), None).is_none());
        assert!(pending_entry("enforceSafeSearch", &json!({}), None).is_none());
    }

    #[test]
    fn a_delay_in_progress_is_listed_with_what_it_will_do_and_the_time_left() {
        let status = json!({ "isChanging": true, "timeRemaining": 90_000, "newValue": 3_600_000, "currentTimeout": 180_000 });
        let entry = pending_entry("delayTimeOut", &status, None).unwrap();
        assert_eq!(entry["totalDelay"], json!(180_000));
        assert_eq!(entry["summary"], json!("shorten the delay to 1 hour"));
        assert_eq!(entry["timeRemaining"], json!(90_000));
        assert_eq!(entry["awaitingPartner"], json!(false));
    }

    #[test]
    fn the_delay_the_change_started_under_is_preferred_for_the_total() {
        let status = json!({ "isChanging": true, "timeRemaining": 1, "delayTimeOutAtTimeOfChange": 600_000, "currentTimeout": 180_000 });
        assert_eq!(pending_entry("enforceSafeSearch", &status, None).unwrap()["totalDelay"], json!(600_000));
    }

    #[test]
    fn a_request_waiting_on_the_partner_is_marked_and_uses_the_asked_target() {
        let status = json!({ "isChanging": true, "awaitingPartner": true });
        let entry = pending_entry("overlayTimeout", &status, Some(30_000)).unwrap();
        assert_eq!(entry["summary"], json!("shorten the overlay timeout to 30 seconds"));
        assert_eq!(entry["awaitingPartner"], json!(true));
        assert_eq!(entry["timeRemaining"], Value::Null);
    }

    #[test]
    fn an_unrecognised_setting_is_listed_by_its_name() {
        let entry = pending_entry("mystery", &json!({ "isChanging": true }), None).unwrap();
        assert_eq!(entry["summary"], json!("mystery"));
    }

    #[test]
    fn ui_can_only_make_settings_stricter() {
        for switch in [PROTECTIVE_DNS_KEY,CONTENT_KEY, NEW_INSTALLS_KEY, WATCHDOG_KEY] {
            assert!(ui_may_save(1000, switch, &json!(true)));
            assert!(!ui_may_save(1000, switch, &json!(false)));
        }
        assert!(ui_may_save(1000, DELAY_SETTINGS, &json!(2000)));
        for delay in [json!(1000), json!(1), json!(null), json!("5000")] {
            assert!(!ui_may_save(1000, DELAY_SETTINGS, &delay));
        }
        for key in [DNS_UNLOCKED, "timerInfo"] {
            assert!(!ui_may_save(1000, key, &json!(true)));
        }
    }

    #[test]
    fn the_watchdog_follows_the_delay_rules() {
        let mut prefs = Map::new();
        assert!(!watchdog_is_on(&prefs));
        apply_preference(&mut prefs, WATCHDOG_KEY, json!(true));
        assert!(watchdog_is_on(&prefs));
        assert_eq!(prefs.get(WATCHDOG_UNLOCKED), Some(&json!(false)));
        apply_preference(&mut prefs, WATCHDOG_UNLOCKED, json!(true));
        assert_eq!(unlock_flag(WATCHDOG_KEY), Some(WATCHDOG_UNLOCKED));
        apply_preference(&mut prefs, WATCHDOG_KEY, json!(true));
        assert_eq!(prefs.get(WATCHDOG_UNLOCKED), Some(&json!(false)));
        assert!(!ui_may_save(1000, WATCHDOG_UNLOCKED, &json!(true)));
        assert!(!ui_may_save(1000, WATCHDOG_KEY, &json!(false)));
        prefs.insert(WATCHDOG_KEY.to_string(), json!("yes"));
        assert!(!watchdog_is_on(&prefs));
    }

    #[test]
    fn blocked_items_are_only_removed_after_the_delay() {
        let mut data = Map::new();
        add_apps(&mut data, vec![json!({"processName": "Game.exe"}), json!("game.exe")]);
        assert_eq!(data["blockedApps"], json!([{"processName": "Game.exe"}]));

        assert!(remove_app(&mut data, "game.exe", 1000).is_err());
        assert!(!may_remove(&data, "allowedForUnblockWebsites", "example.com", 1000));

        data.insert("allowedForUnblockApps".to_string(), json!(["Game.exe"]));
        remove_app(&mut data, "game.exe", 1000).unwrap();
        assert_eq!(data["blockedApps"], json!([]));
        assert_eq!(data["allowedForUnblockApps"], json!([]));
    }

    #[test]
    fn stopping_timer_does_not_deadlock_with_expiring_timer() {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = stop.clone();
        let handle = thread::spawn(move || {
            while !seen.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(10));
            }
            ACTIVE_TIMERS.lock().unwrap().remove("test-timer");
        });
        ACTIVE_TIMERS.lock().unwrap().insert("test-timer".to_string(), (stop, handle, 0));

        let (done, finished) = std::sync::mpsc::channel();
        thread::spawn(move || done.send(stop_timer("test-timer")));

        assert_eq!(finished.recv_timeout(Duration::from_secs(5)), Ok(Ok(())));
    }

    #[test]
    fn replacing_a_file_copies_it_then_repairs_its_permissions() {
        let command = replace_file_command(r"C:\fake\source", r"C:\fake\target");
        assert_eq!(command, r#"copy /Y "C:\fake\source" "C:\fake\target" && icacls "C:\fake\target" /reset"#);

        let quoted = replace_file_command(r#"C:\fake\"source"#, r"C:\fake\target");
        assert!(quoted.starts_with(r#"copy /Y "C:\fake\source" "#));
    }

    #[test]
    fn only_protective_dns_requires_a_supported_browser() {
        for dns in [false, true] {
            let mut prefs = Map::new();
            prefs.insert(PROTECTIVE_DNS_KEY.to_string(), json!(dns));
            prefs.insert("enforceSafeSearch".to_string(), json!(true));
            assert_eq!(requires_supported_browser(&prefs), dns);
        }
        assert!(!requires_supported_browser(&Map::new()));
    }

    #[test]
    fn protection_and_browser_checks_are_decided_separately() {
        let only_dns = json!({ PROTECTIVE_DNS_KEY: true, CONTENT_KEY: false }).as_object().unwrap().clone();
        assert!(requires_supported_browser(&only_dns));
        assert!(!protection_is_on(&only_dns));

        let only_protection = json!({ CONTENT_KEY: true }).as_object().unwrap().clone();
        assert!(protection_is_on(&only_protection));
        assert!(!requires_supported_browser(&only_protection));
        assert!(!protection_is_on(&Map::new()));
    }

    #[test]
    fn old_safe_search_hosts_entries_are_removed() {
        let old = "# hosts\r\n216.239.38.120 www.google.com\r\n10.0.0.1 bing.com\r\n127.0.0.1 search.yahoo.com\r\n127.0.0.1 yandex.com/images\r\n127.0.0.1 ecosia.org\r\n127.0.0.1 example.com\r\n";
        let user_blocked: HashSet<String> = ["ecosia.org"].map(String::from).into();

        let after = remove_search_hosts(old, &user_blocked);

        assert_eq!(after, "# hosts\r\n127.0.0.1 ecosia.org\r\n127.0.0.1 example.com\r\n");
    }

    #[test]
    fn the_hosts_cleanup_rides_on_the_dns_command_and_cannot_fail_it() {
        assert_eq!(with_hosts_cleanup("netsh".to_string(), None), "netsh");
        let command = with_hosts_cleanup("netsh".to_string(), Some(Path::new(r"C:\t\clean")));
        assert!(command.starts_with(r#"netsh && (copy /Y "C:\t\clean" "#), "{command}");
        assert!(command.ends_with("|| ver >nul)"), "{command}");
    }

    #[test]
    fn command_script_reports_the_commands_exit_code() {
        let script = command_script("exit 3", false);
        assert!(script.contains("'/C','exit 3'"));
        assert!(script.contains("-Wait -PassThru"));
        assert!(script.ends_with("exit $p.ExitCode"));
        assert!(script.contains("$ErrorActionPreference = 'Stop'"));
        assert!(!script.contains("RunAs"));
        assert!(command_script("exit 3", true).contains("-Verb RunAs"));
        assert!(command_script("echo 'hi'", false).contains("'/C','echo ''hi'''"));
    }

    type FakeRegistry = HashMap<(String, String), String>;

    fn fake_reg_step(step: &str, registry: &mut FakeRegistry) -> bool {
        let step = step.trim();
        if step.starts_with("ver") {
            return true;
        }
        let words: Vec<&str> = step.split_whitespace().collect();
        assert_eq!(words[0], "reg", "{step}");
        assert!(words.contains(&"/f"), "{step}");
        let after = |flag: &str| words[words.iter().position(|word| *word == flag).unwrap() + 1].to_string();
        let slot = (words[2].to_string(), after("/v"));
        match words[1] {
            "add" => {
                registry.insert(slot, format!("{}:{}", after("/t"), after("/d")));
                true
            }
            "delete" => registry.remove(&slot).is_some(),
            other => panic!("unexpected reg verb {other}"),
        }
    }

    fn fake_cmd(command: &str, registry: &mut FakeRegistry) -> bool {
        let command = command.trim();
        match command.strip_prefix('(').and_then(|inner| inner.strip_suffix(')')) {
            Some(group) => group.split(" & ").fold(true, |_, step| fake_reg_step(step, registry)),
            None => command.split(" && ").all(|step| fake_reg_step(step, registry)),
        }
    }

    fn policy(registry: &FakeRegistry, key: &str, name: &str) -> Option<String> {
        registry.get(&(format!(r"HKCU\Fake\{key}"), name.to_string())).cloned()
    }

    #[test]
    fn secure_dns_is_turned_off_in_browser_policies() {
        let mut registry = FakeRegistry::new();
        assert!(fake_cmd(&secure_dns_off_command(r"HKCU\Fake"), &mut registry));

        for browser in [r"Google\Chrome", r"Microsoft\Edge", r"BraveSoftware\Brave"] {
            assert_eq!(policy(&registry, browser, "DnsOverHttpsMode").as_deref(), Some("REG_SZ:off"));
        }
        assert_eq!(policy(&registry, r"Mozilla\Firefox\DNSOverHTTPS", "Enabled").as_deref(), Some("REG_DWORD:0"));
        assert_eq!(policy(&registry, r"Mozilla\Firefox\DNSOverHTTPS", "Locked").as_deref(), Some("REG_DWORD:1"));
        assert_eq!(registry.len(), 5);
    }

    #[test]
    fn the_welcome_page_has_no_menu_bar() {
        let welcome = "https://tauri.localhost/signIn.html";
        assert!(!menu_shown_on(welcome, false));
        assert!(menu_shown_on(welcome, true));
        assert!(menu_shown_on("https://tauri.localhost/index.html", false));
    }

    #[test]
    fn popups_have_no_menu_bar() {
        let page = "https://tauri.localhost/confirmDialog.html";
        assert_eq!(menu_visibility(&format!("{CONFIRM_DIALOG_LABEL}-1"), page, true), Some(false));
        assert_eq!(menu_visibility("main", "https://tauri.localhost/index.html", false), Some(true));
        assert_eq!(menu_visibility("overlay", page, true), None);
    }

    #[test]
    fn logging_out_is_instant_only_with_no_delay() {
        assert!(logs_out_at_once(0));
        assert!(!logs_out_at_once(1));
        let dashboard = include_str!("../../src/dashboard.js");
        assert!(dashboard.contains("invoke('log_out_without_delay')"));
    }

    #[test]
    fn a_blocked_website_is_deleted_at_once_with_no_delay() {
        let data = Map::new();
        assert!(may_remove(&data, "allowedForUnblockWebsites", "a.com", 0));
        assert!(!may_remove(&data, "allowedForUnblockWebsites", "a.com", 1000));
        let screen = include_str!("../../src/blockWebsites.js");
        let delete = &screen[screen.find("function createDeleteButton").unwrap()..];
        let asked = delete.find("invoke('get_delay_time_out')").unwrap();
        assert!(asked < delete.find("openConfirmationDialog(deletionKey ||").unwrap());
    }

    #[test]
    fn only_switches_with_no_admin_prompt_turn_off_without_a_lock() {
        assert!(turns_off_by_itself(SCREEN_KEY, false));
        assert!(turns_off_by_itself(SCREEN_KEY, true));
        assert!(turns_off_by_itself(CONTENT_KEY, false));
        assert!(!turns_off_by_itself(CONTENT_KEY, true));
        for locked in [PROTECTIVE_DNS_KEY, WATCHDOG_KEY, DNS_LENIENT_REQUEST, DELAY_SETTINGS, "logout"] {
            assert!(!turns_off_by_itself(locked, false), "{locked}");
        }
    }

    #[test]
    fn switches_turn_off_with_no_dialog_only_at_zero_delay() {
        for switch in [PROTECTIVE_DNS_KEY, CONTENT_KEY, WATCHDOG_KEY, SCREEN_KEY, OVERLAY_KEY, new_installs::SWITCH, BLOCK_VMS_KEY] {
            assert!(may_turn_off_at_once(switch, 0), "{switch}");
            assert!(!may_turn_off_at_once(switch, 1), "{switch}");
            assert!(actions::of(switch, None).is_some(), "{switch}");
        }
        assert!(!may_turn_off_at_once(DELAY_SETTINGS, 0));
        let main = include_str!("../../src/mainConfig.js");
        let asked = main.matches("openConfirmationDialog(key)").count() - main.matches("function openConfirmationDialog(key)").count();
        assert_eq!(asked, 1);
        assert!(main.contains("invoke('turn_off_without_delay', {settingId: key})"));
        let delay_screen = include_str!("../../src/delaySettings.js");
        assert!(delay_screen.contains("invoke('turn_off_without_delay', {settingId: key})"));
    }

    #[test]
    fn content_protection_knows_when_dns_has_to_go_with_it() {
        let mut prefs = Map::new();
        assert!(!dns_is_on(&prefs));
        apply_preference(&mut prefs, PROTECTIVE_DNS_KEY, json!(true));
        assert!(dns_is_on(&prefs));
        assert!(!dns_goes_with_content(&prefs));
        apply_preference(&mut prefs, DNS_UNLOCKED, json!(true));
        assert!(dns_goes_with_content(&prefs));
        apply_preference(&mut prefs, PROTECTIVE_DNS_KEY, json!(false));
        assert!(!dns_is_on(&prefs));
    }

    #[test]
    fn the_dns_level_is_less_strict_until_strict_is_chosen() {
        let mut prefs = Map::new();
        assert!(!chosen_strict(&prefs));
        apply_preference(&mut prefs, DNS_STRICT, json!(true));
        assert!(chosen_strict(&prefs));
    }

    #[test]
    fn a_level_is_remembered_while_off_and_only_loosening_waits_while_on() {
        let mut prefs = Map::new();
        for strict in [true, false] {
            assert_eq!(level_change(&prefs, "", 1000, strict), LevelChange::Remember);
        }
        apply_preference(&mut prefs, PROTECTIVE_DNS_KEY, json!(true));
        apply_preference(&mut prefs, DNS_STRICT, json!(true));
        assert_eq!(level_change(&prefs, "", 1000, true), LevelChange::Switch);
        assert_eq!(level_change(&prefs, "", 1000, false), LevelChange::Wait);
        assert_eq!(level_change(&prefs, "", 0, false), LevelChange::Switch);
        apply_preference(&mut prefs, DNS_LENIENT_UNLOCKED, json!(true));
        assert_eq!(level_change(&prefs, "", 1000, false), LevelChange::Switch);
    }

    #[test]
    fn going_from_strict_to_lenient_needs_the_delay() {
        let mut prefs = Map::new();
        assert!(!lenient_needs_delay(&prefs, "", 1000));
        apply_preference(&mut prefs, PROTECTIVE_DNS_KEY, json!(true));
        assert!(lenient_needs_delay(&prefs, "185.228.168.168 185.228.169.168", 1000));
        apply_preference(&mut prefs, DNS_STRICT, json!(true));
        assert!(lenient_needs_delay(&prefs, "", 1000));
        assert!(!lenient_needs_delay(&prefs, "", 0));
        apply_preference(&mut prefs, DNS_LENIENT_UNLOCKED, json!(true));
        assert!(!lenient_needs_delay(&prefs, "", 1000));
        apply_preference(&mut prefs, PROTECTIVE_DNS_KEY, json!(true));
        assert!(lenient_needs_delay(&prefs, "", 1000));
        for key in [DNS_STRICT, DNS_UNLOCKED, DNS_LENIENT_UNLOCKED, DNS_BEFORE] {
            assert!(!ui_may_save(1000, key, &json!(true)));
        }
        assert_eq!(unlock_flag(PROTECTIVE_DNS_KEY), Some(DNS_UNLOCKED));
        assert_eq!(unlock_flag(DNS_LENIENT_REQUEST), Some(DNS_LENIENT_UNLOCKED));
        assert_eq!(unlock_flag(CONTENT_KEY), Some(SETTINGS_UNLOCKED));
    }

    #[test]
    fn a_running_countdown_knows_how_long_it_was_to_begin_with() {
        let saved = prefs_of(json!({ "timerInfo": { DELAY_SETTINGS: { DELAY_TIMEOUT_KEY: 3_600_000u64 } } }));
        assert_eq!(delay_when_started(&saved, DELAY_SETTINGS), json!(3_600_000u64));
        assert_eq!(delay_when_started(&saved, "logout"), Value::Null);
    }

    #[test]
    fn our_own_filter_is_never_restored_as_the_previous_dns() {
        let before = json!({
            "servers": ["1.1.1.1"],
            "servers6": ["::1", "2620:119:35::123", "2620:119:53::123"],
        });
        assert_eq!(recorded_servers(Some(&before), "servers"), ["1.1.1.1"]);
        assert!(recorded_servers(Some(&before), "servers6").is_empty());
        let own_resolver = json!({ "servers": ["127.0.0.1"] });
        assert_eq!(recorded_servers(Some(&own_resolver), "servers"), ["127.0.0.1"]);
    }

    #[test]
    fn the_sweep_resets_only_adapters_that_still_point_at_the_filter() {
        let command = filter_sweep_command();
        for server in filter_servers() {
            assert!(command.contains(&format!("'{server}'")), "{server}");
        }
        assert!(!command.contains("'::1'") && !command.contains("'127.0.0.1'"));
        assert!(command.contains("Where-Object { $ours -contains $_ }"));
        assert!(command.contains("-InterfaceIndex $_.InterfaceIndex -ResetServerAddresses"));
    }

    #[test]
    fn previous_dns_is_remembered_and_restored() {
        let fixed = "Statically Configured DNS Servers:    1.1.1.1\r\n                                      8.8.8.8\r\n";
        assert_eq!(static_dns_servers(fixed), ["1.1.1.1", "8.8.8.8"]);
        assert!(static_dns_servers("DNS servers configured through DHCP:  192.168.1.1").is_empty());

        assert_eq!(dns_command("ipv4", "Wi-Fi", &[]), "netsh interface ipv4 set dns name=\"Wi-Fi\" dhcp");
        assert_eq!(
            dns_command("ipv4", "Wi-Fi", &static_dns_servers(fixed)),
            "netsh interface ipv4 set dns name=\"Wi-Fi\" static 1.1.1.1 primary validate=no && netsh interface ipv4 add dns name=\"Wi-Fi\" 8.8.8.8 index=2 validate=no"
        );
        let fixed_v6 = "Statically Configured DNS Servers:    2606:4700:4700::1111\r\n";
        assert_eq!(static_dns_servers(fixed_v6), ["2606:4700:4700::1111"]);
    }

    #[test]
    fn a_working_startup_entry_is_left_alone() {
        let exe = r"C:\Program Files\EagleBlocker\eagleblocker.exe";
        let other = r#""C:\Users\someone\build\eagleblocker.exe""#;
        let everything_exists = |_: &str| true;
        let nothing_exists = |_: &str| false;

        assert!(startup_entry_needs_writing(None, exe, everything_exists));
        assert!(startup_entry_needs_writing(Some(other), exe, nothing_exists));
        assert!(!startup_entry_needs_writing(Some(other), exe, everything_exists));
        assert!(startup_entry_needs_writing(Some(&format!("\"{}\"", exe)), exe, everything_exists));
        assert!(startup_entry_needs_writing(Some(&format!("\"{}\"", exe.to_uppercase())), exe, everything_exists));
        assert!(startup_entry_needs_writing(Some(""), exe, nothing_exists));
    }

    #[test]
    fn only_the_overlay_can_close_the_program_it_is_about() {
        let allowed: HashSet<String> = ["brave", "chess"].map(String::from).into();
        let own = "eagleblocker.exe";

        assert_eq!(closable_process("overlay_window", "Brave.exe", &allowed, own).unwrap(), "brave.exe");
        assert_eq!(closable_process("overlay_window_1", " chess ", &allowed, own).unwrap(), "chess.exe");

        assert!(closable_process("main", "brave.exe", &allowed, own).is_err());
        assert!(closable_process("confirmDialog-1", "brave.exe", &allowed, own).is_err());
        assert!(closable_process("overlay_window", "notepad.exe", &allowed, own).is_err());
        assert!(closable_process("overlay_window", "", &allowed, own).is_err());
        assert!(closable_process("overlay_window", r"..\brave.exe", &allowed, own).is_err());

        let with_own: HashSet<String> = ["eagleblocker"].map(String::from).into();
        assert!(closable_process("overlay_window", "eagleblocker.exe", &with_own, own).is_err());
        assert!(closable_process("overlay_window", "EagleBlocker", &with_own, own).is_err());
    }

    #[test]
    fn the_app_runs_only_when_installed_or_in_a_dev_build() {
        assert!(may_run(true, false));
        assert!(may_run(true, true));
        assert!(may_run(false, true));
        assert!(!may_run(false, false));
    }

    #[test]
    fn a_copy_the_installer_put_in_another_folder_counts_as_installed() {
        let entries = [("eagleblocker", r"D:\Apps\Eagle\ "), ("Other", r"D:\Other"), ("eagleblocker", "  ")]
            .map(|(name, folder)| (name.to_string(), folder.to_string()));
        let folders = eagle_install_folders(entries);
        assert_eq!(folders, [r"D:\Apps\Eagle\"]);
        let installed = std::path::Path::new(r"D:\Apps\Eagle\eagleblocker.exe");
        assert!(service::protected_install_path_in(installed, &folders));
        let copied = std::path::Path::new(r"D:\Downloads\eagleblocker.exe");
        assert!(!service::protected_install_path_in(copied, &folders));
    }

    #[test]
    fn content_protection_needs_the_tor_step_only_in_a_dev_build() {
        assert_eq!(content_protection_admin_tasks(true), [admin::Task::TorOff]);
        assert!(content_protection_admin_tasks(false).is_empty());
    }

    #[test]
    fn the_app_window_refuses_to_close_only_under_app_protection() {
        let on = prefs_with(Some(true), None);
        assert!(close_refused("main", &on));
        assert!(!close_refused("confirmDialog-1", &on));
        assert!(!close_refused("closeNoticeDialog-1", &on));
        assert!(!close_refused("overlay_window", &on));
        assert!(!close_refused("main", &prefs_with(Some(false), Some(true))));
        assert!(!close_refused("main", &Map::new()));

        let mut signed_out_of_it = on.clone();
        signed_out_of_it.insert(SIGNED_OUT_KEY.to_string(), Value::Bool(true));
        assert!(!close_refused("main", &signed_out_of_it));
        assert!(is_dialog_label("closeNoticeDialog-1"));
    }

    fn prefs_with(watchdog: Option<bool>, protection: Option<bool>) -> Map<String, Value> {
        let mut prefs = Map::new();
        if let Some(value) = watchdog {
            prefs.insert(WATCHDOG_KEY.to_string(), Value::Bool(value));
        }
        if let Some(value) = protection {
            prefs.insert(CONTENT_KEY.to_string(), Value::Bool(value));
        }
        prefs
    }

    #[test]
    fn the_service_is_wanted_when_either_protection_or_the_watchdog_is_on() {
        assert!(!service_wanted(&prefs_with(None, None)));
        assert!(!service_wanted(&prefs_with(Some(false), Some(false))));
        assert!(service_wanted(&prefs_with(Some(true), Some(false))));
        assert!(service_wanted(&prefs_with(Some(false), Some(true))));
        assert!(service_wanted(&prefs_with(Some(true), Some(true))));
        assert!(service_wanted(&prefs_with(None, Some(true))));
    }

    #[test]
    fn turning_the_watchdog_off_keeps_the_service_while_protection_is_on() {
        let mut with_protection = prefs_with(Some(true), Some(true));
        with_protection.insert(WATCHDOG_KEY.to_string(), Value::Bool(false));
        assert!(service_wanted(&with_protection));

        let mut without_protection = prefs_with(Some(true), Some(false));
        without_protection.insert(WATCHDOG_KEY.to_string(), Value::Bool(false));
        assert!(!service_wanted(&without_protection));
    }

    #[test]
    fn an_open_overlay_is_pointed_at_the_page_only_when_the_flag_changes() {
        let openvpn = "overlayWindow.html?code=vpn-or-tor-app&displayName=OpenVPN&processName=openvpn-gui.exe";
        let psiphon = "overlayWindow.html?code=vpn-or-tor-app&displayName=Psiphon&processName=psiphon3.exe";
        let proxy = "overlayWindow.html?code=system-proxy&displayName=&processName=";

        assert!(overlay_page_changed(None, openvpn));
        assert!(!overlay_page_changed(Some(openvpn), openvpn));
        assert!(overlay_page_changed(Some(openvpn), psiphon));
        assert!(overlay_page_changed(Some(psiphon), proxy));
        assert!(overlay_page_changed(Some(proxy), openvpn));
    }

    fn names(list: &[&str]) -> HashSet<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_program_flag_holds_while_its_program_runs() {
        let running = names(&["explorer.exe", "openvpn-gui.exe"]);
        for code in ["protected-system-app", "blocked-app", "vpn-or-tor-app", "virtual-machine"] {
            assert_eq!(pinned_flag_still_offending(code, "openvpn-gui.exe", &running, || false, || false), Some(true));
            assert_eq!(pinned_flag_still_offending(code, "OpenVPN-GUI", &running, || false, || false), Some(true));
            assert_eq!(pinned_flag_still_offending(code, "psiphon3.exe", &running, || false, || false), Some(false));
            assert_eq!(pinned_flag_still_offending(code, "", &running, || false, || false), Some(false));
        }
    }

    #[test]
    fn the_app_limit_flag_is_never_pinned() {
        let running = names(&["game.exe"]);
        assert_eq!(pinned_flag_still_offending("app-limit-reached", "game.exe", &running, || false, || false), None);
    }

    #[test]
    fn the_proxy_and_adapter_flags_hold_while_they_are_still_on() {
        let running = names(&[]);
        assert_eq!(pinned_flag_still_offending("system-proxy", "", &running, || true, || false), Some(true));
        assert_eq!(pinned_flag_still_offending("system-proxy", "", &running, || false, || true), Some(false));
        assert_eq!(pinned_flag_still_offending("vpn-adapter", "", &running, || false, || true), Some(true));
        assert_eq!(pinned_flag_still_offending("vpn-adapter", "", &running, || true, || false), Some(false));
    }

    #[test]
    fn flags_that_cannot_be_checked_again_are_never_held() {
        let running = names(&["explorer.exe"]);
        for code in ["uninstaller-window-detected", "dns-bypasser", "unsupported-browser", ""] {
            assert_eq!(pinned_flag_still_offending(code, "explorer.exe", &running, || true, || true), None);
        }
    }

    #[test]
    fn only_overlay_windows_have_an_overlay_label() {
        assert!(is_overlay_label(&overlay_label(0)));
        assert!(is_overlay_label(&overlay_label(2)));
        assert!(!is_overlay_label("main"));
        assert!(!is_overlay_label(&format!("{CONFIRM_DIALOG_LABEL}-1")));
    }

    #[test]
    fn the_debug_port_variable_is_cleared_unless_this_is_a_test_build() {
        struct FakeEnvironment(Mutex<HashMap<String, String>>);

        impl ProcessEnvironment for FakeEnvironment {
            fn remove_var(&self, name: &str) {
                self.0.lock().unwrap().remove(name);
            }
        }

        let environment = FakeEnvironment(Mutex::new(HashMap::from([(
            DEBUG_PORT_VARIABLE.to_string(),
            "--remote-debugging-port=9999".to_string(),
        )])));
        assert!(environment.0.lock().unwrap().contains_key(DEBUG_PORT_VARIABLE));
        clear_debug_port_variable(&environment);
        assert!(!environment.0.lock().unwrap().contains_key(DEBUG_PORT_VARIABLE));
    }

    #[test]
    fn dialogs_are_built_from_a_fixed_list_of_pages() {
        let (url, label) = dialog_page("confirm", Some("allowedForUnblockWebsites-->a b&c.com"), Some("A&B"), None).unwrap();
        assert_eq!(label, CONFIRM_DIALOG_LABEL);
        assert_eq!(url, "confirmDialog.html?key=allowedForUnblockWebsites--%3Ea+b%26c.com&displayName=A%26B");

        let (url, _) = dialog_page("confirm", Some("overlayTimeout"), None, Some(30_000)).unwrap();
        assert_eq!(url, "confirmDialog.html?key=overlayTimeout&displayName=&target=30000");

        assert!(dialog_page("dns", None, None, None).is_err());

        assert!(dialog_page("confirm", None, None, None).is_err());
        assert!(dialog_page("confirm", Some("  "), None, None).is_err());
        assert!(dialog_page("overlay_window", Some("x"), None, None).is_err());
        assert!(dialog_page("https://example.com", Some("x"), None, None).is_err());
    }

    #[test]
    fn a_request_goes_to_the_timer_the_partner_or_the_add_partner_page() {
        assert_eq!(route_request("delay", false, false), Ok(Route::Timer));
        assert_eq!(route_request("delay", false, true), Ok(Route::Timer));
        assert_eq!(route_request("partner", false, true), Ok(Route::AskPartner));
        assert_eq!(route_request("partner", false, false), Ok(Route::NeedsPartner));
        assert!(route_request("delay", true, true).is_err());
        assert!(route_request("partner", true, true).is_err());
        assert!(route_request("now", false, true).is_err());
        assert!(starts_without_a_dialog("overlayTimeout", "delay", false));
        assert!(starts_without_a_dialog("blockedWebsites-->example.com", "delay", false));
        assert!(!starts_without_a_dialog("overlayTimeout", "ask", false));
        assert!(!starts_without_a_dialog("overlayTimeout", "partner", false));
        assert!(!starts_without_a_dialog("overlayTimeout", "delay", true));
        assert!(!starts_without_a_dialog("changeApproval", "delay", false));
        assert!(!starts_without_a_dialog("uninstallPermit", "delay", false));
    }

    #[test]
    fn the_uninstall_pages_are_open_only_while_uninstalling_is_allowed() {
        assert_eq!(flagged_title("Settings - Installed apps", false), Some("installed apps"));
        assert_eq!(flagged_title("Programs and Features", false), Some("programs and features"));
        assert_eq!(flagged_title("Settings - Installed apps", true), None);
        assert_eq!(flagged_title("EagleBlocker Uninstall", true), None);
        assert_eq!(flagged_title("Task Manager", true), Some("task manager"));
        assert_eq!(flagged_title("Task Scheduler", true), Some("task scheduler"));
        assert_eq!(flagged_title("Notepad", false), None);
    }

    #[test]
    fn only_dialog_windows_count_as_dialogs() {
        assert!(is_dialog_label("confirmDialog"));
        assert!(is_dialog_label("confirmDialog-7"));
        assert!(!is_dialog_label("dnsDialog-2"));
        assert!(!is_dialog_label("main"));
        assert!(!is_dialog_label(OVERLAY_LABEL));
        assert!(!is_dialog_label(&overlay_label(1)));
    }

    struct FakeProfileFiles(HashMap<PathBuf, String>);

    impl ProfileFiles for FakeProfileFiles {
        fn subfolders(&self, path: &Path) -> Vec<PathBuf> {
            let mut found = std::collections::BTreeSet::new();
            for file in self.0.keys() {
                if let Ok(rest) = file.strip_prefix(path) {
                    let mut parts = rest.components();
                    if let (Some(first), Some(_)) = (parts.next(), parts.next()) {
                        found.insert(path.join(first));
                    }
                }
            }
            found.into_iter().collect()
        }

        fn read_text(&self, path: &Path) -> Option<String> {
            self.0.get(path).cloned()
        }
    }

    #[test]
    fn vpn_extensions_are_found_in_every_profile() {
        let root = PathBuf::from(r"C:\fake\User Data");
        let manifest = "\u{feff}{\"name\":\"Some VPN\",\"version\":\"1\",\"permissions\":[\"proxy\"]}";
        let mut files = HashMap::new();
        for profile in ["Default", "Profile 1", "Profile 2"] {
            let manifest_path = root.join(profile).join("Extensions").join("abc").join("1.0").join("manifest.json");
            files.insert(manifest_path, manifest.to_string());
        }
        files.insert(root.join("Default").join("Preferences"), "{}".to_string());

        let found = vpn_extensions_in(&FakeProfileFiles(files), &root, "Chrome");

        assert_eq!(found.len(), 3);
    }

    #[test]
    fn a_vpn_extension_that_is_already_gone_is_not_flagged_from_the_old_scan() {
        let cached = vec![json!({"name": "VPN"})];
        assert!(confirmed_vpn_extensions(cached, || Ok(Vec::new())).is_empty());
    }

    #[test]
    fn a_vpn_extension_that_is_still_there_stays_flagged() {
        let still_there = vec![json!({"name": "VPN"})];
        let confirmed = confirmed_vpn_extensions(still_there.clone(), || Ok(still_there.clone()));
        assert_eq!(confirmed, still_there);
    }

    #[test]
    fn nothing_is_rescanned_when_the_old_scan_found_nothing() {
        let confirmed = confirmed_vpn_extensions(Vec::new(), || panic!("scanned without a reason"));
        assert!(confirmed.is_empty());
    }

    #[test]
    fn a_failed_rescan_keeps_the_old_result() {
        let cached = vec![json!({"name": "VPN"})];
        let confirmed = confirmed_vpn_extensions(cached.clone(), || Err("read failed".to_string()));
        assert_eq!(confirmed, cached);
    }

    #[test]
    fn a_found_vpn_extension_reports_its_id_and_not_its_version_folder() {
        let manifest = json!({ "name": "VPN", "version": "4.3.1", "permissions": ["proxy"] });
        let path = PathBuf::from(r"User Data\Default\Extensions\dalhgafbhpdolibignjckpmiejgfddjp\4.3.1_0\manifest.json");

        let found = extract_vpn_extension(&manifest, &manifest.to_string(), &path, "Edge").unwrap();

        assert_eq!(found["id"], json!("dalhgafbhpdolibignjckpmiejgfddjp"));
    }

    #[test]
    fn an_ad_blocker_that_mentions_vpns_is_not_a_vpn() {
        let flagged = |permissions: Value| {
            let manifest = json!({ "name": "AdBlock", "description": "Also works with your VPN", "permissions": permissions });
            extract_vpn_extension(&manifest, &manifest.to_string(), &PathBuf::from("manifest.json"), "Edge").is_some()
        };

        assert!(!flagged(json!(["webRequest", "storage"])));
        assert!(flagged(json!(["proxy", "storage"])));
    }

    #[test]
    fn moving_the_clock_forward_extends_the_timer() {
        let day = 86_400_000;
        assert_eq!(clock_jump(1_000, 1_000), 0);
        assert_eq!(clock_jump(CLOCK_JUMP_TOLERANCE_MS, 0), 0);
        assert_eq!(clock_jump(4 * day + 1_000, 1_000), 4 * day);
        assert_eq!(clock_jump(0, 5_000), 0);
        assert!(clock_moved_back(day, 5 * day));
        assert!(!clock_moved_back(day, day + 1_000));

        let mut prefs = Map::new();
        prefs.insert("timerInfo".to_string(), json!({ CONTENT_KEY: { "startTimeStamp": 1_000 } }));
        shift_timer_start(&mut prefs, CONTENT_KEY, 4 * day);
        shift_timer_start(&mut prefs, "missing", day);
        assert_eq!(prefs["timerInfo"], json!({ CONTENT_KEY: { "startTimeStamp": 1_000 + 4 * day } }));
    }

    #[test]
    fn the_windows_wide_rule_is_replaced_and_removed() {
        let add = nrpt_command(&["208.67.222.123", "2620:119:35::123"]);
        assert!(add.find("Remove-DnsClientNrptRule").unwrap() < add.find("Add-DnsClientNrptRule").unwrap());
        assert!(add.contains("-Namespace '.' -NameServers '208.67.222.123','2620:119:35::123'"));

        let remove = nrpt_command(&[]);
        assert!(remove.contains("Remove-DnsClientNrptRule"));
        assert!(!remove.contains("Add-DnsClientNrptRule"));
    }

    #[test]
    fn both_address_families_are_filtered() {
        for (is_strict, v4, v6) in [(true, STRICT_DNS, STRICT_DNS_V6), (false, LENIENT_DNS, LENIENT_DNS_V6)] {
            let command = safe_dns_command("Wi-Fi", is_strict, dns_runtime::Local::default());
            for server in v4.iter().chain(v6.iter()) {
                assert!(server.parse::<IpAddr>().is_ok());
                assert!(command.contains(server));
            }
            assert!(command.contains("interface ipv6 set dns"));
            assert!(!command.contains("127.0.0.1"));
            assert!(!command.contains("::1 "));
        }
    }

    #[test]
    fn the_local_resolver_is_set_first_with_the_family_filter_after_it() {
        for (is_strict, v4, v6) in [(true, STRICT_DNS, STRICT_DNS_V6), (false, LENIENT_DNS, LENIENT_DNS_V6)] {
            let command = safe_dns_command("Wi-Fi", is_strict, dns_runtime::Local { v4: true, v6: true });
            assert!(command.contains("set dns name=\"Wi-Fi\" static 127.0.0.1 primary"));
            assert!(command.contains(&format!("add dns name=\"Wi-Fi\" {} index=2", v4[0])));
            assert!(command.contains(&format!("add dns name=\"Wi-Fi\" {} index=3", v4[1])));
            assert!(command.contains("static ::1 primary"));
            assert!(command.contains(&format!("add dns name=\"Wi-Fi\" {} index=2", v6[0])));
        }
    }

    #[test]
    fn browsers_registered_with_windows_are_unsupported() {
        let entries = [
            ("LibreWolf", r#""C:\Program Files\LibreWolf\librewolf.exe""#),
            ("Unquoted", r"C:\Program Files\Some Browser\Some.exe -osint"),
            ("Google Chrome", r#""C:\Program Files\Google\Chrome\Application\chrome.exe""#),
            ("Generic", r#""C:\Generic\launcher.exe""#),
            ("Brave", r#""C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe""#),
        ]
        .map(|(name, command)| (command.to_string(), Some(name.to_string())));

        let found = unsupported_browsers(registered_browsers(entries));

        assert_eq!(found.get("librewolf.exe").map(String::as_str), Some("LibreWolf"));
        assert!(found.contains_key("some.exe"));
        assert!(found.contains_key("firefox.exe"));
        assert!(!found.contains_key("chrome.exe"));
        assert!(!found.contains_key("launcher.exe"));
        assert!(!found.contains_key("brave.exe"));
        assert!(!UNSUPPORTED_BROWSER_PROCS.contains("brave.exe"));
    }

    #[test]
    fn browser_policies_are_removed_when_dns_is_turned_off() {
        let mut registry = FakeRegistry::new();
        let root = r"HKCU\Fake";

        assert!(fake_cmd(&secure_dns_off_command(root), &mut registry));
        assert!(fake_cmd(&secure_dns_restore_command(root), &mut registry));
        assert_eq!(policy(&registry, r"Google\Chrome", "DnsOverHttpsMode"), None);
        assert!(registry.is_empty());
        assert!(fake_cmd(&secure_dns_restore_command(root), &mut registry));
    }

    fn prefs_of(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn app_protection_follows_the_watchdog_and_content_protection_follows_its_own_switch() {
        let both = prefs_of(json!({ WATCHDOG_KEY: true, CONTENT_KEY: true }));
        assert!(tamper_protection_on(&both) && content_protection_on(&both));

        let app_only = prefs_of(json!({ WATCHDOG_KEY: true }));
        assert!(tamper_protection_on(&app_only) && !content_protection_on(&app_only));

        let content_only = prefs_of(json!({ CONTENT_KEY: true }));
        assert!(!tamper_protection_on(&content_only) && content_protection_on(&content_only));

        assert!(!tamper_protection_on(&Map::new()) && !content_protection_on(&Map::new()));
        assert!(!tamper_protection_on(&prefs_of(json!({ WATCHDOG_KEY: "true" }))));
    }

    #[test]
    fn content_protection_needs_the_watchdog_except_in_a_dev_build() {
        let off = prefs_of(json!({ CONTENT_KEY: false }));
        let on = prefs_of(json!({ WATCHDOG_KEY: true }));
        assert!(!content_may_turn_on(&off, false));
        assert!(content_may_turn_on(&on, false));
        assert!(content_may_turn_on(&off, true));
    }

    #[test]
    fn the_watchdog_cannot_be_turned_off_while_content_protection_is_on_except_in_a_dev_build() {
        let content = prefs_of(json!({ WATCHDOG_KEY: true, CONTENT_KEY: true }));
        let none = prefs_of(json!({ WATCHDOG_KEY: true }));
        assert!(!watchdog_may_turn_off(&content, false));
        assert!(watchdog_may_turn_off(&none, false));
        assert!(watchdog_may_turn_off(&content, true));
    }

    #[test]
    fn old_protection_is_carried_over_to_the_watchdog_once() {
        assert!(old_protection_needs_the_watchdog(&prefs_of(json!({ CONTENT_KEY: true }))));
        assert!(old_protection_needs_the_watchdog(&prefs_of(json!({ CONTENT_KEY: true, WATCHDOG_KEY: false }))));
        assert!(!old_protection_needs_the_watchdog(&prefs_of(json!({ CONTENT_KEY: true, WATCHDOG_KEY: true }))));
        assert!(!old_protection_needs_the_watchdog(&prefs_of(json!({ WATCHDOG_KEY: true }))));
        assert!(!old_protection_needs_the_watchdog(&Map::new()));
    }

    #[test]
    fn turning_on_app_protection_is_one_command_for_the_service() {
        let setup = startup_setup_command(r#""C:\Program Files\EagleBlocker\eagleblocker.exe""#);
        assert!(setup.starts_with("reg add"));
        assert!(setup.contains("icacls") && setup.contains("/reset"));
        assert!(!setup.contains("schtasks"));
        assert!(!setup.contains("TorDisabled"));
    }

    #[test]
    fn tor_is_turned_off_in_the_brave_policy_and_nothing_else_is_touched() {
        let mut registry = FakeRegistry::new();
        registry.insert(
            (r"HKCU\Fake\BraveSoftware\Brave".to_string(), "ExtensionSettings".to_string()),
            "REG_SZ:{}".to_string(),
        );
        assert!(fake_cmd(&tor_off_command(r"HKCU\Fake"), &mut registry));
        assert_eq!(policy(&registry, r"BraveSoftware\Brave", "TorDisabled").as_deref(), Some("REG_DWORD:1"));
        assert_eq!(policy(&registry, r"BraveSoftware\Brave", "ExtensionSettings").as_deref(), Some("REG_SZ:{}"));
        assert_eq!(registry.len(), 2);
        assert_eq!(policy(&registry, r"Google\Chrome", "TorDisabled"), None);
    }

    #[test]
    fn the_tor_policy_is_removed_and_a_second_removal_is_harmless() {
        let mut registry = FakeRegistry::new();
        registry.insert(
            (r"HKCU\Fake\BraveSoftware\Brave".to_string(), "ExtensionSettings".to_string()),
            "REG_SZ:{}".to_string(),
        );
        assert!(fake_cmd(&tor_off_command(r"HKCU\Fake"), &mut registry));
        assert!(fake_cmd(&tor_restore_command(r"HKCU\Fake"), &mut registry));
        assert_eq!(policy(&registry, r"BraveSoftware\Brave", "TorDisabled"), None);
        assert_eq!(policy(&registry, r"BraveSoftware\Brave", "ExtensionSettings").as_deref(), Some("REG_SZ:{}"));
        assert!(fake_cmd(&tor_restore_command(r"HKCU\Fake"), &mut registry));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn a_site_safe_search_already_blocks_is_still_added_to_the_list() {
        let on = "127.0.0.1 yandex.com\r\n127.0.0.1 www.yandex.com\r\n";

        let mut data = Map::new();
        assert!(add_to_block_list(&mut data, "blockedWebsites", "yandex.com"));
        assert!(!add_to_block_list(&mut data, "blockedWebsites", "yandex.com"));
        assert_eq!(data["blockedWebsites"], json!(["yandex.com"]));

        let off = remove_search_hosts(on, &HashSet::from(["yandex.com".to_string()]));
        assert!(off.lines().any(|line| line == "127.0.0.1 yandex.com"));
        assert!(off.lines().any(|line| line == "127.0.0.1 www.yandex.com"));
    }

    #[test]
    fn a_partner_cannot_turn_on_content_protection_before_settings_and_app_protection() {
        let mut prefs = Map::new();
        assert!(remote_switch_allowed(CONTENT_KEY, &prefs, false).is_err());
        assert!(remote_switch_allowed(SCREEN_KEY, &prefs, false).is_ok());
        assert!(remote_switch_allowed("enforceSafeSearch", &prefs, false).is_err());
        prefs.insert(WATCHDOG_KEY.to_string(), json!(true));
        assert!(remote_switch_allowed(CONTENT_KEY, &prefs, false).is_ok());
    }

    #[test]
    fn the_dashboard_has_its_own_menu_page() {
        assert_eq!(menu_id_to_page("menu-dashboard"), Some("dashboard.html"));
    }

    #[test]
    fn the_menu_cannot_skip_the_sign_in_screen() {
        for id in ["menu-home", "menu-block-apps", "menu-settings"] {
            assert_eq!(menu_page_for(id, false), None);
            assert!(menu_page_for(id, true).is_some());
        }
    }

    #[test]
    fn website_input_is_reduced_to_its_domain() {
        for input in [
            "pornhub.com",
            "PornHub.COM",
            "  pornhub.com  ",
            "www.pornhub.com",
            "pornhub.com/blah",
            "https://www.pornhub.com/view?x=1",
            "pornhub.com:443",
            "pornhub.com.",
            "www.pornhub.com.",
        ] {
            assert_eq!(normalize_host(input).as_deref(), Some("pornhub.com"), "{input}");
        }
        assert_eq!(normalize_host("m.pornhub.com").as_deref(), Some("m.pornhub.com"));
    }

    #[test]
    fn website_input_that_is_not_a_domain_is_rejected() {
        for input in [
            "",
            "pornhub",
            "porn hub.com",
            "pornhub,com",
            "http//pornhub.com",
            "*.pornhub.com",
            "93.184.216.34",
            "pornhub.com\r\n127.0.0.1 other.com",
        ] {
            assert_eq!(normalize_host(input), None, "{input}");
        }
    }

    #[test]
    fn stopping_protection_releases_the_lock_before_waiting() {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = stop.clone();
        *PROTECTION_STOP.lock().unwrap() = Some(stop);
        *PROTECTION_HANDLE.lock().unwrap() = Some(thread::spawn(move || {
            while !seen.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(10));
            }
            drop(PROTECTION_HANDLE.lock().unwrap());
        }));

        let (done, finished) = std::sync::mpsc::channel();
        thread::spawn(move || {
            stop_settings_protection_worker();
            done.send(())
        });

        assert_eq!(finished.recv_timeout(Duration::from_secs(5)), Ok(()));
    }
}
