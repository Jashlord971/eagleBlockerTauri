use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use tauri::Manager;

use crate::account::{self, Files};
use crate::cloud::{self, Database, Firebase, Vault, WindowsVault};
use crate::{overlay_guard, overview_cache, service, site_rules};

const DATABASE_URL: &str = "https://eagleblocker-for-pc-default-rtdb.firebaseio.com";
const BASE_FILE: &str = "live_sync.json";
const ROOTS: [&str; 4] = ["users", "partnerships", "mentees", "notifications"];
const IGNORED: [&str; 5] = ["device/lastSeenAt", "pendingChanges", "settings/approvalMode", "settings/updatedAt", "lists/updatedAt"];
const TICK: Duration = Duration::from_secs(2);
const QUIET: Duration = Duration::from_secs(2);
const LONGEST_WAIT: Duration = Duration::from_secs(10);
const RETRY_REFRESH: Duration = Duration::from_secs(30);
const FIRST_RECONNECT: Duration = Duration::from_secs(5);
const LAST_RECONNECT: Duration = Duration::from_secs(300);
const BLOCKED_LISTS: [&str; 2] = ["blockedWebsites", "blockedApps"];
const SWITCHES: [&str; 6] = [
    "blockSettingsSwitch",
    "enableProtectiveDNS",
    "dnsStrict",
    "enforceSafeSearch",
    "watchdogService",
    "screenCaptureProtection",
];
pub(crate) const DELAY: &str = "delayTimeOutMs";
pub(crate) const OVERLAY: &str = "overlayTimeoutMs";

trait Local {
    fn preferences(&self) -> Result<Map<String, Value>, String>;
    fn blocks(&self) -> Result<Map<String, Value>, String>;
    fn raise(&self, key: &str, value: Value) -> Result<(), String>;
    fn turn_on(&self, setting: &str) -> Result<(), String>;
    fn save_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String>;
    fn base(&self) -> Value;
    fn save_base(&self, base: &Value) -> Result<(), String>;
}

fn local_setting(preferences: &Map<String, Value>, key: &str) -> Value {
    match key {
        DELAY => json!(service::delay_of(Some(preferences))),
        OVERLAY => json!(overlay_guard::timeout_from(preferences)),
        _ => json!(preferences.get(key).and_then(Value::as_bool).unwrap_or(key == "dnsStrict")),
    }
}

pub(crate) fn cloud_setting(settings: &Value, key: &str) -> Option<Value> {
    let value = settings.get(key)?;
    match key {
        DELAY => value.as_u64().map(Value::from),
        OVERLAY => overlay_guard::option_of(value).map(Value::from),
        _ => value.as_bool().map(Value::from),
    }
}

fn strictness(value: &Value) -> u64 {
    value.as_u64().unwrap_or_else(|| u64::from(value.as_bool().unwrap_or(false)))
}

fn apply_setting(local: &dyn Local, key: &str, value: &Value) -> Result<(), String> {
    match key {
        "blockSettingsSwitch" | "screenCaptureProtection" => local.turn_on(key),
        "dnsStrict" => local.raise(key, value.clone()),
        DELAY => local.raise("delayTimeOut", value.clone()),
        OVERLAY => local.raise(overlay_guard::KEY, value.clone()),
        _ => Err(format!("'{key}' needs to be turned on from this PC")),
    }
}

fn reconcile_settings(
    local: &dyn Local,
    cloud: &Value,
    base: &Map<String, Value>,
) -> Result<(Map<String, Value>, Map<String, Value>), String> {
    let preferences = local.preferences()?;
    let mut synced = base.clone();
    let mut upload = Map::new();
    for key in SWITCHES.into_iter().chain([DELAY, OVERLAY]) {
        let here = local_setting(&preferences, key);
        let there = cloud_setting(cloud, key);
        let changed_there = there.as_ref().filter(|there| base.get(key) != Some(there));
        if let Some(stricter) = changed_there.filter(|there| strictness(there) > strictness(&here)) {
            if let Err(e) = apply_setting(local, key, stricter) {
                eprintln!("live sync: {e}");
                continue;
            }
            synced.insert(key.to_string(), stricter.clone());
            continue;
        }
        if there.as_ref() != Some(&here) {
            upload.insert(format!("settings/{key}"), here.clone());
        }
        synced.insert(key.to_string(), here);
    }
    Ok((synced, upload))
}

fn entry_key(list: &str, entry: &Value) -> String {
    if list == "blockedWebsites" || list == site_rules::WHITELIST {
        entry.as_str().map(site_rules::plain).unwrap_or_default()
    } else {
        crate::process_key(entry)
    }
}

pub(crate) fn entries(data: Option<&Value>) -> Vec<Value> {
    match data {
        Some(Value::Array(items)) => items.iter().filter(|item| !item.is_null()).cloned().collect(),
        Some(Value::Object(items)) => items.values().cloned().collect(),
        _ => Vec::new(),
    }
}

fn keyed(list: &str, data: Option<&Value>) -> BTreeMap<String, Value> {
    entries(data)
        .into_iter()
        .map(|entry| (entry_key(list, &entry), entry))
        .filter(|(key, _)| !key.is_empty())
        .collect()
}

fn minutes(entry: &Value) -> Option<u64> {
    entry.get("minutes").and_then(Value::as_u64).filter(|minutes| *minutes > 0)
}

fn merge_blocked(list: &str, here: &[Value], there: Option<&Value>, base: Option<&Value>) -> Vec<Value> {
    let seen = keyed(list, base);
    let mine = keyed(list, Some(&Value::Array(here.to_vec())));
    let mut merged = here.to_vec();
    for (key, entry) in keyed(list, there) {
        if !mine.contains_key(&key) && !seen.contains_key(&key) {
            merged.push(entry);
        }
    }
    merged
}

fn merge_whitelist(here: &[Value], there: Option<&Value>, base: Option<&Value>) -> Vec<Value> {
    let list = site_rules::WHITELIST;
    let theirs = keyed(list, there);
    let seen = base.map(|base| keyed(list, Some(base)));
    here.iter()
        .filter(|entry| {
            let key = entry_key(list, entry);
            theirs.contains_key(&key) || seen.as_ref().is_some_and(|seen| !seen.contains_key(&key))
        })
        .cloned()
        .collect()
}

fn allowance(entry: &Value) -> (Option<u64>, String) {
    (minutes(entry), crate::app_rules::days_of(entry))
}

fn tighter(here: &Value, there: &Value) -> Value {
    let mut next = if minutes(there) < minutes(here) { there.clone() } else { here.clone() };
    let days: String = crate::app_rules::days_of(here)
        .chars()
        .zip(crate::app_rules::days_of(there).chars())
        .map(|(mine, theirs)| if mine == 'T' || theirs == 'T' { 'T' } else { 'F' })
        .collect();
    if days != crate::app_rules::days_of(&next) {
        next["days"] = json!(days);
    }
    next
}

fn merge_limits(here: &[Value], there: Option<&Value>, base: Option<&Value>) -> Vec<Value> {
    let list = crate::app_rules::LIMITS;
    let seen = keyed(list, base);
    let mine = keyed(list, Some(&Value::Array(here.to_vec())));
    let mut theirs = keyed(list, there);
    theirs.retain(|_, entry| minutes(entry).is_some());
    let unchanged = |key: &str, entry: &Value| seen.get(key).map(allowance) == Some(allowance(entry));
    let mut merged: Vec<Value> = here
        .iter()
        .map(|entry| match theirs.get(&entry_key(list, entry)) {
            Some(other) if !unchanged(&entry_key(list, entry), other) => tighter(entry, other),
            _ => entry.clone(),
        })
        .collect();
    for (key, entry) in &theirs {
        if !mine.contains_key(key) && !unchanged(key, entry) {
            merged.push(entry.clone());
        }
    }
    merged
}

fn same_entries(list: &str, left: Option<&Value>, right: &[Value]) -> bool {
    let shape = |items: BTreeMap<String, Value>| items.into_iter().map(|(key, entry)| (key, allowance(&entry))).collect::<Vec<_>>();
    shape(keyed(list, left)) == shape(keyed(list, Some(&Value::Array(right.to_vec()))))
}

fn reconcile_lists(local: &dyn Local, cloud: Option<&Value>, base: Option<&Value>) -> Result<(Value, bool), String> {
    let mut blocks = local.blocks()?;
    let mut synced = Map::new();
    let mut tightened = false;
    let mut differs = cloud.is_none();
    let names = BLOCKED_LISTS.into_iter().chain([site_rules::WHITELIST, crate::app_rules::LIMITS]);
    for list in names {
        let here = entries(blocks.get(list));
        let there = cloud.and_then(|cloud| cloud.get(list));
        let before = base.map(|base| base.get(list).cloned().unwrap_or_else(|| json!([])));
        let merged = if cloud.is_none() {
            here.clone()
        } else if list == site_rules::WHITELIST {
            merge_whitelist(&here, there, before.as_ref())
        } else if list == crate::app_rules::LIMITS {
            merge_limits(&here, there, before.as_ref())
        } else {
            merge_blocked(list, &here, there, before.as_ref())
        };
        if merged != here {
            blocks.insert(list.to_string(), Value::Array(merged.clone()));
            tightened = true;
        }
        differs = differs || !same_entries(list, there, &merged);
        synced.insert(list.to_string(), Value::Array(merged));
    }
    if tightened {
        local.save_blocks(&blocks)?;
    }
    Ok((Value::Object(synced), differs))
}

fn reconcile(database: &dyn Database, local: &dyn Local, uid: &str, token: &str) -> Result<(), String> {
    let path = format!("users/{uid}");
    let user = database.get(&path, token)?;
    let base = Some(local.base()).filter(|base| base["uid"] == uid).unwrap_or_default();
    let base_settings = base["settings"].as_object().cloned().unwrap_or_default();
    let (settings, mut upload) = reconcile_settings(local, &user["settings"], &base_settings)?;
    let (lists, lists_differ) = reconcile_lists(local, user.get("lists"), base.get("lists"))?;
    if !upload.is_empty() {
        upload.insert("settings/updatedAt".to_string(), json!({ ".sv": "timestamp" }));
    }
    if lists_differ {
        let mut sent = lists.clone();
        sent["updatedAt"] = json!({ ".sv": "timestamp" });
        upload.insert("lists".to_string(), sent);
    }
    if !upload.is_empty() {
        database.update(&path, token, &Value::Object(upload))?;
    }
    local.save_base(&json!({ "uid": uid, "settings": settings, "lists": lists }))
}

fn local_changed(local: &dyn Local, uid: &str) -> Result<bool, String> {
    let base = local.base();
    if base["uid"] != uid {
        return Ok(true);
    }
    let preferences = local.preferences()?;
    let blocks = local.blocks()?;
    let setting_changed = SWITCHES
        .into_iter()
        .chain([DELAY, OVERLAY])
        .any(|key| base["settings"].get(key).is_some_and(|seen| *seen != local_setting(&preferences, key)));
    let list_changed = BLOCKED_LISTS
        .into_iter()
        .chain([site_rules::WHITELIST, crate::app_rules::LIMITS])
        .any(|list| !same_entries(list, base["lists"].get(list), &entries(blocks.get(list))));
    Ok(setting_changed || list_changed)
}

fn set_at(tree: &mut Value, path: &[&str], value: Value) {
    let Some((first, rest)) = path.split_first() else {
        *tree = value;
        return;
    };
    if !tree.is_object() {
        if value.is_null() {
            return;
        }
        *tree = Value::Object(tree.as_array().map(|items| {
            items.iter().enumerate().filter(|(_, item)| !item.is_null()).map(|(index, item)| (index.to_string(), item.clone())).collect()
        }).unwrap_or_default());
    }
    let Some(map) = tree.as_object_mut() else { return };
    if rest.is_empty() && value.is_null() {
        map.remove(*first);
    } else {
        set_at(map.entry(first.to_string()).or_insert(Value::Null), rest, value);
    }
    if map.get(*first).is_some_and(|child| child.is_null() || child.as_object().is_some_and(Map::is_empty)) {
        map.remove(*first);
    }
    if map.is_empty() {
        *tree = Value::Null;
    }
}

fn segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|part| !part.is_empty()).collect()
}

fn apply_event(tree: &mut Value, event: &str, data: &str) {
    let Ok(message) = serde_json::from_str::<Value>(data) else { return };
    let Some(path) = message["path"].as_str() else { return };
    let base = segments(path);
    if event == "put" {
        set_at(tree, &base, message["data"].clone());
    } else if let Some(changes) = message["data"].as_object() {
        for (key, value) in changes {
            let full: Vec<&str> = base.iter().copied().chain(segments(key)).collect();
            set_at(tree, &full, value.clone());
        }
    }
}

fn watched(root: &str, tree: &Value) -> Value {
    let mut kept = tree.clone();
    if root == "users" {
        for path in IGNORED {
            set_at(&mut kept, &segments(path), Value::Null);
        }
    }
    kept
}

#[derive(Debug, PartialEq)]
enum End {
    Dropped,
    Expired,
    Refused,
    Stale,
}

fn listen(root: &str, reader: &mut dyn BufRead, tree: &mut Option<Value>, alive: &dyn Fn() -> bool, received: &mut dyn FnMut(&Value, bool)) -> End {
    let mut event = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        if !matches!(reader.read_line(&mut line), Ok(read) if read > 0) {
            return End::Dropped;
        }
        if !alive() {
            return End::Stale;
        }
        let text = line.trim_end();
        if let Some(name) = text.strip_prefix("event:") {
            event = name.trim().to_string();
            match event.as_str() {
                "auth_revoked" => return End::Expired,
                "cancel" => return End::Refused,
                _ => {}
            }
        } else if let Some(data) = text.strip_prefix("data:") {
            if event == "put" || event == "patch" {
                let mut next = tree.clone().unwrap_or(Value::Null);
                apply_event(&mut next, &event, data.trim());
                let is_new = tree.as_ref().is_none_or(|old| watched(root, old) != watched(root, &next));
                received(&next, is_new);
                *tree = Some(next);
            }
        }
    }
}

fn reconnect_after(end: &End, last: Duration) -> Duration {
    match end {
        End::Expired => Duration::ZERO,
        End::Refused => LAST_RECONNECT,
        _ => (last * 2).clamp(FIRST_RECONNECT, LAST_RECONNECT),
    }
}

#[derive(Debug, PartialEq)]
enum Turn {
    Nothing,
    Stop,
    Start { uid: String, fresh: bool },
}

#[derive(Default)]
struct Watching {
    started: bool,
    uid: Option<String>,
}

impl Watching {
    fn turn(&mut self, signed_in: Option<String>) -> Turn {
        if self.started && self.uid == signed_in {
            return Turn::Nothing;
        }
        let first = !self.started;
        self.started = true;
        self.uid = signed_in.clone();
        match signed_in {
            Some(uid) => Turn::Start { uid, fresh: !first },
            None => Turn::Stop,
        }
    }
}

#[derive(Default)]
struct Pending {
    first: Option<Instant>,
    latest: Option<Instant>,
    not_before: Option<Instant>,
}

impl Pending {
    fn mark(&mut self, now: Instant) {
        self.first.get_or_insert(now);
        self.latest = Some(now);
    }

    fn due(&self, now: Instant) -> bool {
        let (Some(first), Some(latest)) = (self.first, self.latest) else { return false };
        let waited = now.saturating_duration_since(latest) >= QUIET || now.saturating_duration_since(first) >= LONGEST_WAIT;
        waited && self.not_before.is_none_or(|at| now >= at)
    }

    fn take(&mut self) {
        *self = Pending::default();
    }

    fn retry(&mut self, now: Instant) {
        self.mark(now);
        self.not_before = Some(now + RETRY_REFRESH);
    }
}

#[derive(Default)]
struct Signal {
    generation: AtomicU64,
    pending: Mutex<Pending>,
}

impl Signal {
    fn with<T: Default>(&self, action: impl FnOnce(&mut Pending) -> T) -> T {
        self.pending.lock().map(|mut pending| action(&mut pending)).unwrap_or_default()
    }
}

struct RealLocal {
    app_handle: tauri::AppHandle,
}

impl RealLocal {
    fn path(&self, name: &str) -> Result<PathBuf, String> {
        crate::get_app_file_path(&self.app_handle, name)
    }
}

impl Local for RealLocal {
    fn preferences(&self) -> Result<Map<String, Value>, String> {
        crate::read_json_map(&self.path("savedPreferences.json")?)
    }

    fn blocks(&self) -> Result<Map<String, Value>, String> {
        crate::read_json_map(&self.path("blockData.json")?)
    }

    fn raise(&self, key: &str, value: Value) -> Result<(), String> {
        crate::store_preference(key.to_string(), value, self.app_handle.clone())?;
        let _ = self.app_handle.emit_all("preferences-updated", json!({}));
        Ok(())
    }

    fn turn_on(&self, setting: &str) -> Result<(), String> {
        crate::apply_remote_switch(&self.app_handle, setting)
    }

    fn save_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String> {
        crate::write_json_map(&self.path("blockData.json")?, blocks)?;
        crate::turn_on_settings_and_app_protection(self.app_handle.clone())?;
        let _ = self.app_handle.emit_all("preferences-updated", json!({}));
        Ok(())
    }

    fn base(&self) -> Value {
        self.path(BASE_FILE)
            .ok()
            .and_then(|path| Files::read(&crate::RealMachine, &path))
            .and_then(|content| serde_json::from_str(&content).ok())
            .unwrap_or_default()
    }

    fn save_base(&self, base: &Value) -> Result<(), String> {
        Files::write(&crate::RealMachine, &self.path(BASE_FILE)?, &base.to_string())
    }
}

fn signed_in_uid(app_handle: &tauri::AppHandle) -> Option<String> {
    let paths = account::paths(app_handle).ok()?;
    account::load(&crate::RealMachine, &paths.account)?.uid
}

fn id_token(app_handle: &tauri::AppHandle) -> Result<String, String> {
    let _guard = crate::accountability::lock()?;
    let paths = account::paths(app_handle)?;
    let files = crate::RealMachine;
    let protected = Files::read(&files, &paths.session).ok_or("no saved session")?;
    let database = Firebase { api_key: account::FIREBASE_API_KEY };
    let session = database.refresh(&WindowsVault.reveal(&protected)?)?;
    cloud::save_session(&files, &WindowsVault, &paths.session, &session.refresh_token)?;
    Ok(session.id_token)
}

fn open_stream(path: &str, token: &str) -> Result<Box<dyn BufRead>, End> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(75))
        .build();
    let response = agent
        .get(&format!("{DATABASE_URL}/{path}.json"))
        .query("auth", token)
        .set("Accept", "text/event-stream")
        .call()
        .map_err(|error| match error {
            ureq::Error::Status(..) => End::Refused,
            ureq::Error::Transport(_) => End::Dropped,
        })?;
    Ok(Box::new(std::io::BufReader::new(response.into_reader())))
}

fn follow(app_handle: tauri::AppHandle, signal: Arc<Signal>, generation: u64, root: &'static str, uid: String) {
    let alive = || signal.generation.load(Ordering::SeqCst) == generation;
    let mut tree = None;
    let mut wait = Duration::ZERO;
    while alive() {
        let mut heard = false;
        let end = match id_token(&app_handle) {
            Err(e) if e == cloud::SIGN_IN_ENDED => {
                signal.with(|pending| pending.mark(Instant::now()));
                End::Refused
            }
            Err(_) => End::Dropped,
            Ok(token) => match open_stream(&format!("{root}/{uid}"), &token) {
                Err(end) => end,
                Ok(mut reader) => listen(root, reader.as_mut(), &mut tree, &alive, &mut |latest, is_new| {
                    if let Err(e) = crate::accountability::remember(&app_handle, &uid, root, latest) {
                        eprintln!("live sync: {e}");
                    }
                    if is_new {
                        heard = true;
                        signal.with(|pending| pending.mark(Instant::now()));
                        if overview_cache::ROOTS.contains(&root) {
                            let _ = app_handle.emit_all("accountability-updated", json!({}));
                        }
                    }
                }),
            },
        };
        if end == End::Stale {
            break;
        }
        wait = reconnect_after(&end, if heard { Duration::ZERO } else { wait });
        let until = Instant::now() + wait.max(Duration::from_secs(1));
        while alive() && Instant::now() < until {
            thread::sleep(TICK.min(until.saturating_duration_since(Instant::now())));
        }
    }
}

fn refresh(app_handle: &tauri::AppHandle, local: &dyn Local) -> Result<(), String> {
    let checked = account::check_now(app_handle);
    let Some(uid) = signed_in_uid(app_handle) else { return checked };
    let _sync = lock();
    if signed_in_uid(app_handle).as_deref() != Some(uid.as_str()) {
        return checked;
    }
    let token = id_token(app_handle)?;
    reconcile(&Firebase { api_key: account::FIREBASE_API_KEY }, local, &uid, &token)?;
    checked
}

static SYNCING: Mutex<()> = Mutex::new(());

pub fn lock() -> std::sync::MutexGuard<'static, ()> {
    SYNCING.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn start(app_handle: tauri::AppHandle) {
    thread::spawn(move || {
        let signal = Arc::new(Signal::default());
        let local = RealLocal { app_handle: app_handle.clone() };
        let mut watching = Watching::default();
        loop {
            match watching.turn(signed_in_uid(&app_handle)) {
                Turn::Nothing => {}
                Turn::Stop => {
                    signal.generation.fetch_add(1, Ordering::SeqCst);
                    signal.with(Pending::take);
                    if let Err(e) = local.save_base(&Value::Null) {
                        eprintln!("live sync: {e}");
                    }
                }
                Turn::Start { uid, fresh } => {
                    let generation = signal.generation.fetch_add(1, Ordering::SeqCst) + 1;
                    if fresh {
                        if let Err(e) = local.save_base(&Value::Null) {
                            eprintln!("live sync: {e}");
                        }
                    }
                    signal.with(|pending| {
                        pending.take();
                        pending.mark(Instant::now());
                    });
                    for root in ROOTS {
                        let (app_handle, signal, uid) = (app_handle.clone(), signal.clone(), uid.clone());
                        thread::spawn(move || follow(app_handle, signal, generation, root, uid));
                    }
                }
            }
            if let Some(uid) = watching.uid.as_deref() {
                if local_changed(&local, uid).unwrap_or(false) {
                    signal.with(|pending| {
                        if pending.first.is_none() {
                            pending.mark(Instant::now());
                        }
                    });
                }
                if signal.with(|pending| pending.due(Instant::now())) {
                    signal.with(Pending::take);
                    if let Err(e) = refresh(&app_handle, &local) {
                        eprintln!("live sync: {e}");
                        signal.with(|pending| pending.retry(Instant::now()));
                    }
                }
            }
            thread::sleep(TICK);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::Session;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeLocal {
        preferences: RefCell<Map<String, Value>>,
        blocks: RefCell<Map<String, Value>>,
        base: RefCell<Value>,
    }

    impl Local for FakeLocal {
        fn preferences(&self) -> Result<Map<String, Value>, String> {
            Ok(self.preferences.borrow().clone())
        }

        fn blocks(&self) -> Result<Map<String, Value>, String> {
            Ok(self.blocks.borrow().clone())
        }

        fn raise(&self, key: &str, value: Value) -> Result<(), String> {
            self.preferences.borrow_mut().insert(key.to_string(), value);
            Ok(())
        }

        fn turn_on(&self, setting: &str) -> Result<(), String> {
            self.raise(setting, json!(true))
        }

        fn save_blocks(&self, blocks: &Map<String, Value>) -> Result<(), String> {
            *self.blocks.borrow_mut() = blocks.clone();
            Ok(())
        }

        fn base(&self) -> Value {
            self.base.borrow().clone()
        }

        fn save_base(&self, base: &Value) -> Result<(), String> {
            *self.base.borrow_mut() = base.clone();
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeDatabase {
        user: RefCell<Value>,
        updates: RefCell<Vec<Value>>,
    }

    impl Database for FakeDatabase {
        fn get(&self, _path: &str, _id_token: &str) -> Result<Value, String> {
            Ok(self.user.borrow().clone())
        }

        fn update(&self, _path: &str, _id_token: &str, changes: &Value) -> Result<(), String> {
            let mut user = self.user.borrow_mut();
            for (key, value) in changes.as_object().into_iter().flatten() {
                set_at(&mut user, &segments(key), value.clone());
            }
            self.updates.borrow_mut().push(changes.clone());
            Ok(())
        }

        fn refresh(&self, _refresh_token: &str) -> Result<Session, String> {
            Err("not used".to_string())
        }
    }

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    fn setup(preferences: Value, blocks: Value, user: Value) -> (FakeLocal, FakeDatabase) {
        let local = FakeLocal::default();
        *local.preferences.borrow_mut() = map(preferences);
        *local.blocks.borrow_mut() = map(blocks);
        let database = FakeDatabase::default();
        *database.user.borrow_mut() = user;
        (local, database)
    }

    fn run(local: &FakeLocal, database: &FakeDatabase) {
        reconcile(database, local, "me", "token").unwrap();
    }

    #[test]
    fn signing_in_keeps_the_stricter_of_both_copies() {
        let (local, database) = setup(
            json!({ "delayTimeOut": 600000, "screenCaptureProtection": true, "dnsStrict": false }),
            json!({ "blockedWebsites": ["a.com"], "whitelistedWebsites": ["w.com", "x.com"],
                    "appUsageLimits": [{ "processName": "game.exe", "minutes": 30 }] }),
            json!({ "settings": { "delayTimeOutMs": 180000, "blockSettingsSwitch": true, "screenCaptureProtection": false, "dnsStrict": true },
                    "lists": { "blockedWebsites": ["b.com"], "blockedApps": ["bad.exe"], "whitelistedWebsites": ["w.com", "y.com"],
                               "appUsageLimits": [{ "processName": "game.exe", "minutes": 10 }] } }),
        );
        run(&local, &database);
        let preferences = local.preferences.borrow();
        assert_eq!(preferences["delayTimeOut"], json!(600000));
        assert_eq!(preferences["blockSettingsSwitch"], json!(true));
        assert_eq!(preferences["screenCaptureProtection"], json!(true));
        assert_eq!(preferences["dnsStrict"], json!(true));
        let blocks = local.blocks.borrow();
        assert_eq!(blocks["blockedWebsites"], json!(["a.com", "b.com"]));
        assert_eq!(blocks["blockedApps"], json!(["bad.exe"]));
        assert_eq!(blocks["whitelistedWebsites"], json!(["w.com"]));
        assert_eq!(blocks["appUsageLimits"][0]["minutes"], json!(10));
        let user = database.user.borrow();
        assert_eq!(user["settings"]["delayTimeOutMs"], json!(600000));
        assert_eq!(user["settings"]["screenCaptureProtection"], json!(true));
        assert_eq!(user["lists"]["blockedWebsites"], json!(["a.com", "b.com"]));
    }

    #[test]
    fn the_database_never_loosens_this_pc() {
        let (local, database) = setup(
            json!({ "delayTimeOut": 600000, "blockSettingsSwitch": true, "overlayTimeout": 60000 }),
            json!({ "blockedWebsites": ["a.com"], "blockedApps": ["bad.exe"], "appUsageLimits": [{ "processName": "game.exe", "minutes": 10 }] }),
            json!({}),
        );
        run(&local, &database);
        *database.user.borrow_mut() = json!({
            "settings": { "delayTimeOutMs": 0, "blockSettingsSwitch": false, "overlayTimeoutMs": 0 },
            "lists": { "whitelistedWebsites": ["porn.com"], "appUsageLimits": [{ "processName": "game.exe", "minutes": 500 }] }
        });
        let before = (local.preferences.borrow().clone(), local.blocks.borrow().clone());
        run(&local, &database);
        assert_eq!(local.preferences.borrow().clone(), before.0);
        assert_eq!(local.blocks.borrow()["blockedWebsites"], before.1["blockedWebsites"]);
        assert_eq!(local.blocks.borrow()["blockedApps"], before.1["blockedApps"]);
        assert_eq!(local.blocks.borrow()["appUsageLimits"], before.1["appUsageLimits"]);
        assert!(entries(local.blocks.borrow().get("whitelistedWebsites")).is_empty());
        assert_eq!(database.user.borrow()["settings"]["delayTimeOutMs"], json!(600000));
        assert_eq!(database.user.borrow()["lists"]["blockedWebsites"], json!(["a.com"]));
    }

    #[test]
    fn a_change_made_on_this_pc_is_uploaded_and_stays() {
        let (local, database) = setup(
            json!({ "delayTimeOut": 600000, "screenCaptureProtection": true }),
            json!({ "blockedWebsites": ["a.com", "b.com"] }),
            json!({}),
        );
        run(&local, &database);
        assert!(!local_changed(&local, "me").unwrap());
        local.raise("delayTimeOut", json!(0)).unwrap();
        local.raise("screenCaptureProtection", json!(false)).unwrap();
        local.blocks.borrow_mut().insert("blockedWebsites".to_string(), json!(["a.com"]));
        assert!(local_changed(&local, "me").unwrap());
        run(&local, &database);
        assert_eq!(local.preferences.borrow()["delayTimeOut"], json!(0));
        assert_eq!(local.preferences.borrow()["screenCaptureProtection"], json!(false));
        assert_eq!(local.blocks.borrow()["blockedWebsites"], json!(["a.com"]));
        assert_eq!(database.user.borrow()["settings"]["delayTimeOutMs"], json!(0));
        assert_eq!(database.user.borrow()["lists"]["blockedWebsites"], json!(["a.com"]));
    }

    #[test]
    fn nothing_new_writes_nothing() {
        let (local, database) = setup(json!({}), json!({ "blockedApps": [{ "processName": "bad.exe" }] }), json!({}));
        run(&local, &database);
        run(&local, &database);
        assert_eq!(database.updates.borrow().len(), 1);
    }

    #[test]
    fn a_switch_needing_admin_stays_waiting_in_the_database() {
        let (local, database) = setup(json!({}), json!({}), json!({ "settings": { "enableProtectiveDNS": true } }));
        run(&local, &database);
        run(&local, &database);
        assert!(!local.preferences.borrow().contains_key("enableProtectiveDNS"));
        assert_eq!(database.user.borrow()["settings"]["enableProtectiveDNS"], json!(true));
        assert!(!local_changed(&local, "me").unwrap());
    }

    fn heard(root: &str, stream: &str, tree: &mut Option<Value>) -> (End, u32) {
        let mut count = 0;
        let end = listen(root, &mut stream.as_bytes(), tree, &|| true, &mut |_, is_new| count += u32::from(is_new));
        (end, count)
    }

    #[test]
    fn its_own_heartbeat_is_not_a_change_but_a_new_device_is() {
        let mut tree = None;
        let first = "event: put\ndata: {\"path\":\"/\",\"data\":{\"device\":{\"id\":\"a\",\"lastSeenAt\":1}}}\n\n";
        assert_eq!(heard("users", first, &mut tree), (End::Dropped, 1));
        let own = "event: patch\ndata: {\"path\":\"/\",\"data\":{\"device/lastSeenAt\":2,\"pendingChanges\":[{\"a\":1}]}}\n\nevent: keep-alive\ndata: null\n\n";
        assert_eq!(heard("users", own, &mut tree).1, 0);
        assert_eq!(heard("users", first, &mut tree).1, 0);
        let other = "event: put\ndata: {\"path\":\"/device/id\",\"data\":\"b\"}\n\n";
        assert_eq!(heard("users", other, &mut tree).1, 1);
    }

    #[test]
    fn a_stream_ends_when_told_or_when_no_longer_wanted() {
        let mut tree = None;
        assert_eq!(heard("mentees", "event: auth_revoked\ndata: null\n", &mut tree).0, End::Expired);
        assert_eq!(heard("mentees", "event: cancel\ndata: null\n", &mut tree).0, End::Refused);
        let stream = "event: put\ndata: {\"path\":\"/\",\"data\":1}\n";
        let end = listen("mentees", &mut stream.as_bytes(), &mut tree, &|| false, &mut |_, _| panic!("stopped streams report nothing"));
        assert_eq!(end, End::Stale);
    }

    #[test]
    fn reconnecting_backs_off_but_an_expired_token_retries_at_once() {
        assert_eq!(reconnect_after(&End::Expired, LAST_RECONNECT), Duration::ZERO);
        assert_eq!(reconnect_after(&End::Dropped, Duration::ZERO), FIRST_RECONNECT);
        assert_eq!(reconnect_after(&End::Dropped, FIRST_RECONNECT), FIRST_RECONNECT * 2);
        assert_eq!(reconnect_after(&End::Dropped, LAST_RECONNECT), LAST_RECONNECT);
    }

    #[test]
    fn guests_are_ignored_and_streams_follow_the_account() {
        let mut watching = Watching::default();
        assert_eq!(watching.turn(None), Turn::Stop);
        assert_eq!(watching.turn(None), Turn::Nothing);
        assert_eq!(watching.turn(Some("a".into())), Turn::Start { uid: "a".into(), fresh: true });
        assert_eq!(watching.turn(Some("a".into())), Turn::Nothing);
        assert_eq!(watching.turn(Some("b".into())), Turn::Start { uid: "b".into(), fresh: true });
        assert_eq!(watching.turn(None), Turn::Stop);
        assert_eq!(Watching::default().turn(Some("a".into())), Turn::Start { uid: "a".into(), fresh: false });
    }

    #[test]
    fn a_burst_of_changes_refreshes_once() {
        let start = Instant::now();
        let mut pending = Pending::default();
        assert!(!pending.due(start));
        pending.mark(start);
        assert!(!pending.due(start));
        assert!(pending.due(start + QUIET));
        for second in 1..=10 {
            pending.mark(start + Duration::from_secs(second));
        }
        assert!(pending.due(start + LONGEST_WAIT));
        pending.take();
        pending.retry(start);
        assert!(!pending.due(start + QUIET));
        assert!(pending.due(start + RETRY_REFRESH));
    }

    #[test]
    fn merged_limits_keep_the_lower_time_and_every_limited_day() {
        let here = json!({ "processName": "game.exe", "minutes": 30, "days": "FTTTTTF" });
        let there = json!({ "processName": "game.exe", "minutes": 60, "days": "TFFFFFF" });
        let merged = tighter(&here, &there);
        assert_eq!(merged["minutes"], json!(30));
        assert_eq!(merged["days"], json!("TTTTTTF"));
        assert_eq!(tighter(&here, &here), here);
        assert!(!same_entries(crate::app_rules::LIMITS, Some(&json!([here])), &[merged]));
    }
}
