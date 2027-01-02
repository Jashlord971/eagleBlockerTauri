use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};
use tauri::Manager;

use crate::account::{self, Files};
use crate::firebase_ops::{self, Database, Firebase, Vault, WindowsVault};
use crate::{live_cache, overlay_guard, service, site_rules};

const DATABASE_URL: &str = "https://eagleblocker-for-pc-default-rtdb.firebaseio.com";
const BASE_FILE: &str = "live_sync.json";
const DOORBELL: &str = "notifications";
const TICK: Duration = Duration::from_secs(2);
const QUIET: Duration = Duration::from_secs(2);
const LONGEST_WAIT: Duration = Duration::from_secs(10);
const RETRY_REFRESH: Duration = Duration::from_secs(30);
const LONGEST_RETRY: Duration = Duration::from_secs(60 * 60);
const CONNECT_CHECK: Duration = Duration::from_secs(5);
const FIRST_RECONNECT: Duration = Duration::from_secs(5);
const LAST_RECONNECT: Duration = Duration::from_secs(300);
const BLOCKED_LISTS: [&str; 2] = ["blockedWebsites", "blockedApps"];
const SWITCHES: [&str; 5] = [
    crate::CONTENT_KEY,
    crate::PROTECTIVE_DNS_KEY,
    crate::DNS_STRICT,
    crate::WATCHDOG_KEY,
    crate::SCREEN_KEY,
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
        _ => json!(preferences.get(key).and_then(Value::as_bool).unwrap_or(false)),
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
        crate::CONTENT_KEY | crate::SCREEN_KEY => local.turn_on(key),
        crate::DNS_STRICT => local.raise(key, value.clone()),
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
        if firebase_ops::seen_due(user["device"]["lastSeenAt"].as_u64(), crate::accountability::now_ms()) {
            upload.insert("device/lastSeenAt".to_string(), json!({ ".sv": "timestamp" }));
        }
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

pub(crate) fn set_at(tree: &mut Value, path: &[&str], value: Value) {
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

pub(crate) fn segments(path: &str) -> Vec<&str> {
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


#[derive(Debug, PartialEq)]
enum End {
    Dropped,
    Expired,
    Refused,
    Stale,
}

fn listen(reader: &mut dyn BufRead, tree: &mut Option<Value>, alive: &dyn Fn() -> bool, received: &mut dyn FnMut(&Value, bool)) -> End {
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
                let is_new = tree.as_ref() != Some(&next);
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
    local: bool,
    account: bool,
    failures: u32,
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
        self.first = None;
        self.latest = None;
        self.not_before = None;
    }

    fn due_in(&self, now: Instant) -> Option<Duration> {
        let (first, latest) = (self.first?, self.latest?);
        let at = (latest + QUIET).min(first + LONGEST_WAIT);
        Some(self.not_before.map_or(at, |not_before| at.max(not_before)).saturating_duration_since(now))
    }

    fn retry(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.mark(now);
        self.not_before = Some(now + retry_after(self.failures));
    }

    fn postpone(&mut self, now: Instant) {
        self.mark(now);
        self.not_before = Some(now + RETRY_REFRESH);
    }

    fn succeeded(&mut self) {
        self.failures = 0;
    }

    fn start_attempt(&mut self, now: Instant, connected: bool) {
        self.take();
        if !connected {
            self.postpone(now);
        }
    }
}

fn retry_after(failures: u32) -> Duration {
    let doubled = 1u32.checked_shl(failures.saturating_sub(1)).unwrap_or(u32::MAX);
    RETRY_REFRESH.saturating_mul(doubled).min(LONGEST_RETRY)
}

fn reachable(address: &str) -> bool {
    address
        .to_socket_addrs()
        .into_iter()
        .flatten()
        .any(|found| TcpStream::connect_timeout(&found, CONNECT_CHECK).is_ok())
}

fn online() -> bool {
    reachable(&format!("{}:443", DATABASE_URL.trim_start_matches("https://")))
}

#[derive(Default)]
struct Signal {
    generation: AtomicU64,
    pending: Mutex<Pending>,
    woken: Condvar,
}

impl Signal {
    fn with<T: Default>(&self, action: impl FnOnce(&mut Pending) -> T) -> T {
        let done = self.pending.lock().map(|mut pending| action(&mut pending)).unwrap_or_default();
        self.woken.notify_all();
        done
    }

    fn wait(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let now = Instant::now();
            if pending.local || pending.account || pending.due(now) {
                return;
            }
            pending = match pending.due_in(now) {
                Some(left) => self.woken.wait_timeout(pending, left).unwrap_or_else(PoisonError::into_inner).0,
                None => self.woken.wait(pending).unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

static SIGNAL: Lazy<Arc<Signal>> = Lazy::new(Arc::default);

const CARRIED: [&str; 2] = ["savedPreferences.json", "blockData.json"];

pub fn carries(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()).is_some_and(|name| CARRIED.contains(&name))
}

pub fn local_write() {
    SIGNAL.with(|pending| pending.local = true);
}

pub fn account_changed() {
    SIGNAL.with(|pending| pending.account = true);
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
    firebase_ops::save_session(&files, &WindowsVault, &paths.session, &session.refresh_token)?;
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

fn stream(
    app_handle: &tauri::AppHandle,
    path: &str,
    alive: &dyn Fn() -> bool,
    sign_in_ended: &dyn Fn(),
    received: &mut dyn FnMut(&Value, bool),
    dropped: &dyn Fn(),
) {
    let mut tree = None;
    let mut wait = Duration::ZERO;
    while alive() {
        let mut heard = false;
        let end = match id_token(app_handle) {
            Err(e) if e == firebase_ops::SIGN_IN_ENDED => {
                sign_in_ended();
                End::Refused
            }
            Err(_) => End::Dropped,
            Ok(token) => match open_stream(path, &token) {
                Err(end) => end,
                Ok(mut reader) => listen(reader.as_mut(), &mut tree, alive, &mut |latest, is_new| {
                    live_cache::HEARD.keep(path, latest);
                    heard |= is_new;
                    received(latest, is_new);
                }),
            },
        };
        live_cache::HEARD.forget(path);
        dropped();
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

fn new_messages(known: &mut Option<BTreeSet<String>>, inbox: &Value) -> bool {
    let now: BTreeSet<String> = inbox.as_object().map(|messages| messages.keys().cloned().collect()).unwrap_or_default();
    let arrived = known.as_ref().is_none_or(|before| !now.is_subset(before));
    *known = Some(now);
    arrived
}

fn inbox_changed(known: &mut Option<BTreeSet<String>>, inbox: &Value, fetch_again: &dyn Fn(), redraw: &dyn Fn()) {
    if new_messages(known, inbox) {
        fetch_again();
    }
    redraw();
}

fn follow(app_handle: tauri::AppHandle, signal: Arc<Signal>, generation: u64, uid: String) {
    let path = format!("{DOORBELL}/{uid}");
    let mut known = None;
    stream(
        &app_handle,
        &path,
        &|| signal.generation.load(Ordering::SeqCst) == generation,
        &|| signal.with(|pending| pending.mark(Instant::now())),
        &mut |inbox, is_new| {
            if is_new {
                inbox_changed(
                    &mut known,
                    inbox,
                    &|| {
                        live_cache::HEARD.changed_by_others(&uid);
                        signal.with(|pending| pending.mark(Instant::now()));
                    },
                    &|| {
                        let _ = app_handle.emit_all("accountability-updated", json!({}));
                    },
                );
            }
        },
        &|| live_cache::HEARD.changed_by_others(&uid),
    );
}

static MENTEE_WATCH: AtomicU64 = AtomicU64::new(0);

fn stop_watching_mentee() -> u64 {
    MENTEE_WATCH.fetch_add(1, Ordering::SeqCst) + 1
}

#[tauri::command]
pub fn watch_mentee(app_handle: tauri::AppHandle, uid: Option<String>) -> Result<(), String> {
    let generation = stop_watching_mentee();
    let Some(uid) = uid else { return Ok(()) };
    if uid.is_empty() || uid.contains(['/', '.', '?']) {
        return Err("That account could not be found".to_string());
    }
    thread::spawn(move || {
        stream(
            &app_handle,
            &format!("shared/{uid}/view"),
            &|| MENTEE_WATCH.load(Ordering::SeqCst) == generation,
            &|| {},
            &mut |_, is_new| {
                if is_new {
                    let _ = app_handle.emit_all("mentee-updated", json!({ "uid": uid }));
                }
            },
            &|| {},
        );
    });
    Ok(())
}

fn refresh(app_handle: &tauri::AppHandle, local: &dyn Local) -> Result<(), String> {
    let checked = account::check_now(app_handle);
    let Some(uid) = signed_in_uid(app_handle) else { return checked };
    let _sync = lock();
    if signed_in_uid(app_handle).as_deref() != Some(uid.as_str()) {
        return checked;
    }
    let token = id_token(app_handle)?;
    let database = live_cache::Live { real: Firebase { api_key: account::FIREBASE_API_KEY }, heard: &live_cache::HEARD };
    reconcile(&database, local, &uid, &token)?;
    checked
}

static SYNCING: Mutex<()> = Mutex::new(());

pub fn lock() -> std::sync::MutexGuard<'static, ()> {
    SYNCING.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn start(app_handle: tauri::AppHandle) {
    thread::spawn(move || {
        let signal = SIGNAL.clone();
        let local = RealLocal { app_handle: app_handle.clone() };
        let mut watching = Watching::default();
        let mut sent = Value::Null;
        loop {
            signal.with(|pending| pending.account = false);
            match watching.turn(signed_in_uid(&app_handle)) {
                Turn::Nothing => {}
                Turn::Stop => {
                    signal.generation.fetch_add(1, Ordering::SeqCst);
                    stop_watching_mentee();
                    live_cache::HEARD.own(None);
                    signal.with(Pending::take);
                    if let Err(e) = local.save_base(&Value::Null) {
                        eprintln!("live sync: {e}");
                    }
                }
                Turn::Start { uid, fresh } => {
                    let generation = signal.generation.fetch_add(1, Ordering::SeqCst) + 1;
                    stop_watching_mentee();
                    live_cache::HEARD.own(Some(&uid));
                    if fresh {
                        if let Err(e) = local.save_base(&Value::Null) {
                            eprintln!("live sync: {e}");
                        }
                    }
                    signal.with(|pending| {
                        pending.take();
                        pending.mark(Instant::now());
                    });
                    let (app_handle, signal) = (app_handle.clone(), signal.clone());
                    thread::spawn(move || follow(app_handle, signal, generation, uid));
                }
            }
            let wrote = signal.with(|pending| std::mem::take(&mut pending.local));
            if let Some(uid) = watching.uid.as_deref() {
                if wrote {
                    let outgoing = crate::accountability::outgoing(&app_handle);
                    if outgoing != sent || local_changed(&local, uid).unwrap_or(false) {
                        sent = outgoing;
                        signal.with(|pending| pending.mark(Instant::now()));
                    }
                }
                if signal.with(|pending| pending.due(Instant::now())) {
                    let connected = !signal.with(|pending| pending.failures > 0) || online();
                    signal.with(|pending| pending.start_attempt(Instant::now(), connected));
                    if connected {
                        match refresh(&app_handle, &local) {
                            Ok(()) => signal.with(Pending::succeeded),
                            Err(e) => {
                                eprintln!("live sync: {e}");
                                signal.with(|pending| pending.retry(Instant::now()));
                            }
                        }
                    }
                }
            } else {
                signal.with(Pending::take);
                signal.with(Pending::succeeded);
            }
            signal.wait();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firebase_ops::Session;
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
            json!({ "delayTimeOut": 600000, crate::SCREEN_KEY: true, crate::DNS_STRICT: false }),
            json!({ "blockedWebsites": ["a.com"], "whitelistedWebsites": ["w.com", "x.com"],
                    "appUsageLimits": [{ "processName": "game.exe", "minutes": 30 }] }),
            json!({ "settings": { "delayTimeOutMs": 180000, crate::CONTENT_KEY: true, crate::SCREEN_KEY: false, crate::DNS_STRICT: true },
                    "lists": { "blockedWebsites": ["b.com"], "blockedApps": ["bad.exe"], "whitelistedWebsites": ["w.com", "y.com"],
                               "appUsageLimits": [{ "processName": "game.exe", "minutes": 10 }] } }),
        );
        run(&local, &database);
        let preferences = local.preferences.borrow();
        assert_eq!(preferences["delayTimeOut"], json!(600000));
        assert_eq!(preferences[crate::CONTENT_KEY], json!(true));
        assert_eq!(preferences[crate::SCREEN_KEY], json!(true));
        assert_eq!(preferences[crate::DNS_STRICT], json!(true));
        let blocks = local.blocks.borrow();
        assert_eq!(blocks["blockedWebsites"], json!(["a.com", "b.com"]));
        assert_eq!(blocks["blockedApps"], json!(["bad.exe"]));
        assert_eq!(blocks["whitelistedWebsites"], json!(["w.com"]));
        assert_eq!(blocks["appUsageLimits"][0]["minutes"], json!(10));
        let user = database.user.borrow();
        assert_eq!(user["settings"]["delayTimeOutMs"], json!(600000));
        assert_eq!(user["settings"][crate::SCREEN_KEY], json!(true));
        assert_eq!(user["lists"]["blockedWebsites"], json!(["a.com", "b.com"]));
    }

    #[test]
    fn the_database_never_loosens_this_pc() {
        let (local, database) = setup(
            json!({ "delayTimeOut": 600000, crate::CONTENT_KEY: true, "overlayTimeout": 60000 }),
            json!({ "blockedWebsites": ["a.com"], "blockedApps": ["bad.exe"], "appUsageLimits": [{ "processName": "game.exe", "minutes": 10 }] }),
            json!({}),
        );
        run(&local, &database);
        *database.user.borrow_mut() = json!({
            "settings": { "delayTimeOutMs": 0, crate::CONTENT_KEY: false, "overlayTimeoutMs": 0 },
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
    fn an_upload_carries_last_seen_only_if_it_was_not_sent_today() {
        let today = crate::accountability::now_ms();
        let (local, database) = setup(
            json!({}),
            json!({ "blockedWebsites": ["a.com"] }),
            json!({ "device": { "lastSeenAt": today } }),
        );
        run(&local, &database);
        assert!(database.updates.borrow()[0].get("device/lastSeenAt").is_none());

        database.user.borrow_mut()["device"]["lastSeenAt"] = json!(1);
        local.blocks.borrow_mut().insert("blockedWebsites".to_string(), json!(["a.com", "b.com"]));
        run(&local, &database);
        assert!(database.updates.borrow().last().unwrap().get("device/lastSeenAt").is_some());
    }

    #[test]
    fn only_the_settings_and_list_files_announce_a_change() {
        assert!(carries(Path::new("data/savedPreferences.json")));
        assert!(carries(Path::new("data/blockData.json")));
        assert!(!carries(Path::new("data/live_sync.json")));
    }

    #[test]
    fn the_sync_sleeps_until_something_wakes_it() {
        let signal = Arc::new(Signal::default());
        let woken = signal.clone();
        let sleeper = thread::spawn(move || woken.wait());
        thread::sleep(Duration::from_millis(100));
        assert!(!sleeper.is_finished());

        signal.with(|pending| pending.local = true);

        sleeper.join().unwrap();
    }

    #[test]
    fn each_failure_waits_twice_as_long_up_to_an_hour_and_a_success_starts_over() {
        let waits: Vec<u64> = [1, 2, 3, 7, 8, 99].iter().map(|failures| retry_after(*failures).as_secs()).collect();
        assert_eq!(waits, [30, 60, 120, 1920, 3600, 3600]);

        let start = Instant::now();
        let mut pending = Pending::default();
        pending.retry(start);
        pending.start_attempt(start, true);
        pending.retry(start);
        assert_eq!(pending.due_in(start), Some(RETRY_REFRESH * 2));

        pending.succeeded();
        pending.start_attempt(start, true);
        pending.retry(start);
        assert_eq!(pending.due_in(start), Some(RETRY_REFRESH));
    }

    #[test]
    fn with_no_connection_it_is_put_off_without_counting_as_a_failure() {
        let start = Instant::now();
        let mut pending = Pending::default();
        pending.retry(start);

        for _ in 0..3 {
            pending.start_attempt(start, false);
        }

        assert_eq!((pending.failures, pending.due_in(start)), (1, Some(RETRY_REFRESH)));
    }

    #[test]
    fn a_connection_is_only_there_if_something_answers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        assert!(reachable(&address));
        drop(listener);
        assert!(!reachable(&address));
        assert!(!reachable("no address"));
    }

    #[test]
    fn it_waits_out_the_quiet_time_and_then_any_retry() {
        let start = Instant::now();
        let mut pending = Pending::default();
        assert_eq!(pending.due_in(start), None);
        pending.mark(start);
        assert_eq!(pending.due_in(start), Some(QUIET));
        pending.retry(start);
        assert_eq!(pending.due_in(start), Some(RETRY_REFRESH));
    }

    #[test]
    fn a_change_made_on_this_pc_is_uploaded_and_stays() {
        let (local, database) = setup(
            json!({ "delayTimeOut": 600000, crate::SCREEN_KEY: true }),
            json!({ "blockedWebsites": ["a.com", "b.com"] }),
            json!({}),
        );
        run(&local, &database);
        assert!(!local_changed(&local, "me").unwrap());
        local.raise("delayTimeOut", json!(0)).unwrap();
        local.raise(crate::SCREEN_KEY, json!(false)).unwrap();
        local.blocks.borrow_mut().insert("blockedWebsites".to_string(), json!(["a.com"]));
        assert!(local_changed(&local, "me").unwrap());
        run(&local, &database);
        assert_eq!(local.preferences.borrow()["delayTimeOut"], json!(0));
        assert_eq!(local.preferences.borrow()[crate::SCREEN_KEY], json!(false));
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
        let (local, database) = setup(json!({}), json!({}), json!({ "settings": { crate::PROTECTIVE_DNS_KEY: true } }));
        run(&local, &database);
        run(&local, &database);
        assert!(!local.preferences.borrow().contains_key(crate::PROTECTIVE_DNS_KEY));
        assert_eq!(database.user.borrow()["settings"][crate::PROTECTIVE_DNS_KEY], json!(true));
        assert!(!local_changed(&local, "me").unwrap());
    }

    fn heard(stream: &str, tree: &mut Option<Value>) -> (End, u32) {
        let mut count = 0;
        let end = listen(&mut stream.as_bytes(), tree, &|| true, &mut |_, is_new| count += u32::from(is_new));
        (end, count)
    }

    #[test]
    fn only_a_real_change_counts_as_news() {
        let mut tree = None;
        let first = "event: put\ndata: {\"path\":\"/\",\"data\":{\"a\":{\"at\":1}}}\n\nevent: keep-alive\ndata: null\n\n";
        assert_eq!(heard(first, &mut tree), (End::Dropped, 1));
        assert_eq!(heard(first, &mut tree).1, 0);
        let other = "event: patch\ndata: {\"path\":\"/\",\"data\":{\"b\":{\"at\":2}}}\n\n";
        assert_eq!(heard(other, &mut tree).1, 1);
    }

    #[test]
    fn only_a_new_message_downloads_records_again_while_every_change_redraws() {
        let stream = concat!(
            "event: put\ndata: {\"path\":\"/\",\"data\":{\"a\":{\"at\":1},\"b\":{\"at\":2}}}\n\n",
            "event: patch\ndata: {\"path\":\"/a\",\"data\":{\"read\":true,\"handled\":true}}\n\n",
            "event: put\ndata: {\"path\":\"/b\",\"data\":null}\n\n",
            "event: put\ndata: {\"path\":\"/c\",\"data\":{\"at\":3}}\n\n",
            "event: put\ndata: {\"path\":\"/\",\"data\":null}\n\n",
        );
        let (fetched, redrawn) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
        let mut known = None;
        let mut fetched_after = Vec::new();
        listen(&mut stream.as_bytes(), &mut None, &|| true, &mut |inbox, _| {
            inbox_changed(&mut known, inbox, &|| fetched.set(fetched.get() + 1), &|| redrawn.set(redrawn.get() + 1));
            fetched_after.push(fetched.get());
        });
        assert_eq!(fetched_after, [1, 1, 1, 2, 2]);
        assert_eq!(redrawn.get(), 5);
    }

    #[test]
    fn the_first_look_at_an_empty_inbox_still_downloads_records() {
        let mut known = None;
        assert!(new_messages(&mut known, &Value::Null));
        assert!(!new_messages(&mut known, &json!({})));
        assert!(new_messages(&mut known, &json!({ "a": {} })));
    }

    #[test]
    fn a_stream_ends_when_told_or_when_no_longer_wanted() {
        let mut tree = None;
        assert_eq!(heard("event: auth_revoked\ndata: null\n", &mut tree).0, End::Expired);
        assert_eq!(heard("event: cancel\ndata: null\n", &mut tree).0, End::Refused);
        let stream = "event: put\ndata: {\"path\":\"/\",\"data\":1}\n";
        let end = listen(&mut stream.as_bytes(), &mut tree, &|| false, &mut |_, _| panic!("stopped streams report nothing"));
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
