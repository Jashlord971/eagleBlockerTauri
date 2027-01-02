use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tauri::Manager;

use crate::account::{self, Account, Files};
use crate::approval;
use crate::installed_apps::InstalledApp;
use crate::partner_edits::{self, Edit, Failure};
use crate::firebase_ops::{self, Database, Firebase, Paths, Vault, WindowsVault};

const ADD_PARTNER: &str = "add_partner";
const REMOVE_PARTNER: &str = "remove_partner";
const CHANGE: &str = "change";
const PARTNER_LEFT: &str = "partner_left";
const TURN_ON: &str = "turn_on";
const PARTNER_CHANGES: &str = "partner_changes";
const MAX_EDIT_BYTES: usize = 20_000;
const APPS_EVERY_MS: u64 = 60 * 60 * 1000;
pub const REMOTE_SWITCHES: [&str; 2] = [crate::CONTENT_KEY, crate::SCREEN_KEY];
const RATE_LIMIT_MS: u64 = 6 * 60 * 60 * 1000;
const STALE_AFTER_MS: u64 = 2 * 24 * 60 * 60 * 1000;
const STATE_FILE: &str = "accountability.json";
pub const MENTEE_APPS_FILE: &str = "mentee_apps.json";
const SHARED_SETTINGS: [&str; 10] = [
    "delayTimeOut",
    crate::overlay_guard::KEY,
    crate::overlay_message::KEY,
    crate::NEW_INSTALLS_KEY,
    crate::SERVICE_KEY,
    crate::CONTENT_KEY,
    crate::PROTECTIVE_DNS_KEY,
    crate::DNS_STRICT,
    crate::WATCHDOG_KEY,
    crate::SCREEN_KEY,
];
const SHARED_LISTS: [&str; 4] = ["blockedWebsites", "blockedApps", "whitelistedWebsites", "appUsageLimits"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Person {
    pub uid: String,
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub setting_id: String,
    pub target: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Invite {
    pub email: String,
    pub at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct State {
    pub uid: String,
    pub partner: Option<Person>,
    pub invite: Option<Invite>,
    pub removal_at: Option<u64>,
    pub changes: BTreeMap<String, Change>,
    pub apps_at: Option<u64>,
    pub published: Option<Value>,
    pub published_at: Option<u64>,
    pub listed: Option<String>,
    pub apps_version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Me {
    pub uid: String,
    pub email: String,
    pub token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub email: String,
    pub partner: Option<Person>,
    pub invited: Option<String>,
    pub mentees: Vec<Person>,
    pub notifications: Vec<Value>,
}

fn checked_email(email: &str) -> Result<String, String> {
    let email = email.trim().to_lowercase();
    let valid = email.len() <= 254
        && email.split_once('@').is_some_and(|(name, domain)| !name.is_empty() && domain.contains('.'))
        && !email.chars().any(|c| c.is_whitespace() || "#$[]/?%".contains(c));
    if !valid {
        return Err("Please enter a valid email address".to_string());
    }
    Ok(email)
}

fn email_key(email: &str) -> Result<String, String> {
    Ok(checked_email(email)?.replace('.', ","))
}

fn canonical_key(email: &str) -> Result<String, String> {
    let email = checked_email(email)?;
    let Some((local, domain)) = email.split_once('@') else {
        return Err("Please enter a valid email address".to_string());
    };
    if domain != "gmail.com" && domain != "googlemail.com" {
        return Ok(email.replace('.', ","));
    }
    let local = local.split('+').next().unwrap_or_default().replace('.', "");
    if local.is_empty() {
        return Err("Please enter a valid email address".to_string());
    }
    Ok(format!("{local}@gmailcom"))
}

fn find_uid(database: &dyn Database, me: &Me, email: &str) -> Result<Option<String>, String> {
    let canonical = canonical_key(email)?;
    let exact = email_key(email)?;
    let keys = if canonical == exact { vec![canonical] } else { vec![canonical, exact] };
    for key in keys {
        let found = database.get(&format!("emails/{key}"), &me.token)?;
        if let Some(uid) = found.as_str() {
            return Ok(Some(uid.to_string()));
        }
    }
    Ok(None)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn flag(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn within(since: Option<u64>, now: u64, window: u64) -> bool {
    since.is_some_and(|since| now.saturating_sub(since) <= window)
}

fn notification(me: &Me, action: &str, is_request: bool) -> Map<String, Value> {
    let value = json!({
        "fromUid": me.uid,
        "fromEmail": me.email,
        "action": action,
        "isRequest": is_request,
        "at": { ".sv": "timestamp" }
    });
    value.as_object().cloned().unwrap_or_default()
}

fn partner_of(database: &dyn Database, me: &Me, mentee: &str) -> Result<Option<Person>, String> {
    let found = database.get(&format!("partnerships/{mentee}"), &me.token)?;
    let uid = text(&found, "partnerUid");
    Ok((!uid.is_empty()).then(|| Person { uid: uid.to_string(), email: text(&found, "partnerEmail").to_string() }))
}

pub fn invite(
    database: &dyn Database,
    me: &Me,
    state: &mut State,
    email: &str,
    id: &str,
    now: u64,
) -> Result<(), String> {
    if canonical_key(email)? == canonical_key(&me.email)? {
        return Err("You cannot be your own accountability partner".to_string());
    }
    if partner_of(database, me, &me.uid)?.is_some() {
        return Err("You already have an accountability partner".to_string());
    }
    if within(state.invite.as_ref().map(|invite| invite.at), now, RATE_LIMIT_MS) {
        return Err("You can send one partner request every 6 hours. Please try again later".to_string());
    }
    let partner = find_uid(database, me, email)?.ok_or("Nobody has signed in to Eagle Blocker with that email yet")?;
    let mut changes = Map::new();
    changes.insert(format!("invites/{}/{partner}", me.uid), json!(true));
    changes.insert(format!("notifications/{partner}/{id}"), Value::Object(notification(me, ADD_PARTNER, true)));
    database.update("", &me.token, &Value::Object(changes))?;
    state.invite = Some(Invite { email: email.trim().to_lowercase(), at: now });
    Ok(())
}

pub fn request_change(
    database: &dyn Database,
    me: &Me,
    state: &mut State,
    change: Change,
    id: &str,
) -> Result<(), String> {
    let partner = partner_of(database, me, &me.uid)?.ok_or("You do not have an accountability partner yet")?;
    if state.changes.values().any(|pending| *pending == change) {
        return Ok(());
    }
    let mut message = notification(me, CHANGE, true);
    message.insert("settingId".to_string(), json!(change.setting_id));
    if let Some(target) = change.target {
        message.insert("target".to_string(), json!(target));
    }
    let mut changes = Map::new();
    changes.insert(format!("notifications/{}/{id}", partner.uid), Value::Object(message));
    database.update("", &me.token, &Value::Object(changes))?;
    state.changes.insert(id.to_string(), change);
    Ok(())
}

pub fn request_removal(database: &dyn Database, me: &Me, state: &mut State, id: &str, now: u64) -> Result<(), String> {
    let partner = partner_of(database, me, &me.uid)?.ok_or("You do not have an accountability partner")?;
    if within(state.removal_at, now, RATE_LIMIT_MS) {
        return Err("You have already asked in the last 6 hours. Please try again later".to_string());
    }
    let mut changes = Map::new();
    changes.insert(
        format!("notifications/{}/{id}", partner.uid),
        Value::Object(notification(me, REMOVE_PARTNER, true)),
    );
    database.update("", &me.token, &Value::Object(changes))?;
    state.removal_at = Some(now);
    Ok(())
}

pub fn respond(database: &dyn Database, me: &Me, request: &str, approve: bool, id: &str) -> Result<(), String> {
    let asked = database.get(&format!("notifications/{}/{request}", me.uid), &me.token)?;
    let from = text(&asked, "fromUid").to_string();
    if from.is_empty() || !flag(&asked, "isRequest") || flag(&asked, "handled") {
        return Err("This request has already been dealt with".to_string());
    }
    let action = text(&asked, "action").to_string();
    let mut reply = notification(me, &action, false);
    reply.insert("response".to_string(), json!(approve));
    reply.insert("requestId".to_string(), json!(request));
    let mut changes = Map::new();
    match action.as_str() {
        ADD_PARTNER => {
            changes.insert(format!("invites/{from}/{}", me.uid), Value::Null);
            if approve {
                changes.insert(
                    format!("partnerships/{from}"),
                    json!({ "partnerUid": me.uid, "partnerEmail": me.email }),
                );
                changes.insert(format!("mentees/{}/{from}", me.uid), json!(text(&asked, "fromEmail")));
            }
        }
        CHANGE => {
            for key in ["settingId", "target"] {
                if let Some(value) = asked.get(key) {
                    reply.insert(key.to_string(), value.clone());
                }
            }
        }
        REMOVE_PARTNER => {
            if approve {
                changes.insert(format!("partnerships/{from}"), Value::Null);
                changes.insert(format!("mentees/{}/{from}", me.uid), Value::Null);
            }
        }
        _ => return Err("This request is not recognised".to_string()),
    }
    changes.insert(format!("notifications/{from}/{id}"), Value::Object(reply));
    changes.insert(format!("notifications/{}/{request}/handled", me.uid), json!(true));
    changes.insert(format!("notifications/{}/{request}/read", me.uid), json!(true));
    database.update("", &me.token, &Value::Object(changes))
}

pub fn remove_mentee(database: &dyn Database, me: &Me, mentee: &str, id: &str) -> Result<(), String> {
    let mut changes = Map::new();
    changes.insert(format!("partnerships/{mentee}"), Value::Null);
    changes.insert(format!("mentees/{}/{mentee}", me.uid), Value::Null);
    changes.insert(format!("notifications/{mentee}/{id}"), Value::Object(notification(me, PARTNER_LEFT, false)));
    database.update("", &me.token, &Value::Object(changes))
}

fn inbox(database: &dyn Database, me: &Me) -> Result<Vec<(String, Value)>, String> {
    let found = database.get(&format!("notifications/{}", me.uid), &me.token)?;
    let mut list: Vec<(String, Value)> = found.as_object().cloned().unwrap_or_default().into_iter().collect();
    list.sort_by_key(|(_, value)| std::cmp::Reverse(value.get("at").and_then(Value::as_u64).unwrap_or(0)));
    Ok(list)
}

pub fn mark_read(database: &dyn Database, me: &Me, id: &str) -> Result<(), String> {
    database.update(&format!("notifications/{}/{id}", me.uid), &me.token, &json!({ "read": true }))
}

pub fn delete(database: &dyn Database, me: &Me, id: &str) -> Result<(), String> {
    let mut changes = Map::new();
    changes.insert(id.to_string(), Value::Null);
    database.update(&format!("notifications/{}", me.uid), &me.token, &Value::Object(changes))
}

fn expired(value: &Value, state: &State, now: u64) -> bool {
    let settled = !flag(value, "isRequest") || flag(value, "handled") || flag(value, "read");
    let old = value.get("at").and_then(Value::as_u64).is_some_and(|at| now.saturating_sub(at) > STALE_AFTER_MS);
    settled && old && !state.changes.contains_key(text(value, "requestId"))
}

pub fn overview(database: &dyn Database, me: &Me, state: &State, now: u64) -> Result<Overview, String> {
    let partner = partner_of(database, me, &me.uid)?;
    let listed = database.get(&format!("mentees/{}", me.uid), &me.token)?;
    let mentees = listed
        .as_object()
        .map(|found| {
            found
                .iter()
                .map(|(uid, email)| Person { uid: uid.clone(), email: email.as_str().unwrap_or("").to_string() })
                .collect()
        })
        .unwrap_or_default();
    let mut notifications = Vec::new();
    for (id, mut value) in inbox(database, me)? {
        if expired(&value, state, now) {
            delete(database, me, &id)?;
            continue;
        }
        let summary = crate::actions::of(text(&value, "settingId"), value.get("target").and_then(Value::as_u64))
            .map(|action| action.describe());
        if let Some(entry) = value.as_object_mut() {
            entry.insert("id".to_string(), json!(id));
            if let Some(summary) = summary {
                entry.insert("summary".to_string(), json!(summary));
            }
        }
        notifications.push(value);
    }
    let invited = state.invite.as_ref().filter(|_| partner.is_none()).map(|invite| invite.email.clone());
    Ok(Overview { email: me.email.clone(), partner, invited, mentees, notifications })
}

pub fn shared_view(preferences: &Map<String, Value>, blocks: &Map<String, Value>) -> Value {
    let pick = |source: &Map<String, Value>, keys: &[&str]| {
        keys.iter()
            .filter_map(|key| source.get(*key).map(|value| (key.to_string(), value.clone())))
            .collect::<Map<String, Value>>()
    };
    let mut lists = pick(blocks, &SHARED_LISTS);
    if let Some(apps) = lists.get_mut("blockedApps").and_then(Value::as_array_mut) {
        apps.iter_mut().filter_map(Value::as_object_mut).for_each(|app| {
            app.remove("path");
        });
    }
    json!({
        "settings": pick(preferences, &SHARED_SETTINGS),
        "lists": lists,
        "lastSeenAt": { ".sv": "timestamp" }
    })
}

pub fn mentee(database: &dyn Database, me: &Me, uid: &str, saved_apps: &mut Value) -> Result<Value, String> {
    let mut found = database.get(&format!("shared/{uid}/view"), &me.token)?;
    if let Some(shared) = found.as_object_mut() {
        if let Some(version) = shared.get("appsVersion").and_then(Value::as_str) {
            if saved_apps["version"] != version {
                let list = database.get(&format!("shared/{uid}/apps"), &me.token)?;
                *saved_apps = json!({ "version": version, "list": list });
            }
            shared.insert("apps".to_string(), saved_apps["list"].clone());
        }
        let pending: Vec<Value> = queued(database, me, uid)
            .unwrap_or_default()
            .into_iter()
            .filter(|(_, value)| text(value, "fromUid") == me.uid)
            .flat_map(|(id, value)| edits_in(&value).into_iter().map(move |edit| json!({ "id": id, "edit": edit })))
            .collect();
        shared.insert("pending".to_string(), json!(pending));
    }
    Ok(found)
}

pub fn sync(database: &dyn Database, me: &Me, state: &mut State, shared: &Value) -> Result<Vec<Change>, String> {
    let listing = format!("{} {}", me.uid, me.email);
    if state.listed.as_deref() != Some(listing.as_str()) {
        let mut mine = Map::new();
        mine.insert(email_key(&me.email)?, json!(me.uid));
        database.update("emails", &me.token, &Value::Object(mine))?;
        let canonical = canonical_key(&me.email)?;
        if canonical != email_key(&me.email)? {
            let mut normalised = Map::new();
            normalised.insert(canonical, json!(me.uid));
            if let Err(e) = database.update("emails", &me.token, &Value::Object(normalised)) {
                eprintln!("the normalised email entry was not saved: {}", e);
            }
        }
        state.listed = Some(listing);
    }

    let partner = partner_of(database, me, &me.uid)?;
    if state.partner != partner {
        state.published = None;
        state.apps_at = None;
        state.apps_version = None;
    }
    if partner.is_some() {
        let mut content = shared.clone();
        if let Some(fields) = content.as_object_mut() {
            fields.remove("lastSeenAt");
        }
        let now = now_ms();
        let due = state.published.is_none() || firebase_ops::seen_due(state.published_at, now);
        if due || state.published.as_ref() != Some(&content) {
            database.update(&format!("shared/{}/view", me.uid), &me.token, if due { shared } else { &content })?;
            state.published = Some(content);
            if due {
                state.published_at = Some(now);
            }
        }
        state.invite = None;
    } else if state.partner.is_some() {
        let mut published = Map::new();
        published.insert(me.uid.clone(), Value::Null);
        database.update("shared", &me.token, &Value::Object(published))?;
        state.changes.clear();
    }
    if state.partner != partner {
        state.apps_at = None;
    }
    state.partner = partner;

    let mut approved = Vec::new();
    for (id, value) in inbox(database, me)? {
        if expired(&value, state, now_ms()) {
            delete(database, me, &id)?;
            continue;
        }
        if flag(&value, "isRequest") || flag(&value, "handled") || text(&value, "action") != CHANGE {
            continue;
        }
        let from_partner = state.partner.as_ref().is_some_and(|partner| partner.uid == text(&value, "fromUid"));
        let request = text(&value, "requestId").to_string();
        let echoed = Change {
            setting_id: text(&value, "settingId").to_string(),
            target: value.get("target").and_then(Value::as_u64),
        };
        if !from_partner || state.changes.get(&request) != Some(&echoed) {
            continue;
        }
        database.update(&format!("notifications/{}/{id}", me.uid), &me.token, &json!({ "handled": true }))?;
        state.changes.remove(&request);
        if flag(&value, "response") {
            approved.push(echoed);
        }
    }
    Ok(approved)
}

pub fn turn_on_for(database: &dyn Database, me: &Me, mentee: &str, setting_id: &str, id: &str) -> Result<(), String> {
    if !REMOTE_SWITCHES.contains(&setting_id) && setting_id != crate::SERVICE_KEY {
        return Err("This setting cannot be turned on remotely".to_string());
    }
    if partner_of(database, me, mentee)?.is_none_or(|partner| partner.uid != me.uid) {
        return Err("You are no longer their accountability partner".to_string());
    }
    let mut message = notification(me, TURN_ON, false);
    message.insert("settingId".to_string(), json!(setting_id));
    let mut changes = Map::new();
    changes.insert(format!("notifications/{mentee}/{id}"), Value::Object(message));
    database.update("", &me.token, &Value::Object(changes))
}

pub fn remote_switches(database: &dyn Database, me: &Me, state: &State) -> Result<Vec<String>, String> {
    let mut wanted = Vec::new();
    for (id, value) in inbox(database, me)? {
        let from_partner = state.partner.as_ref().is_some_and(|partner| partner.uid == text(&value, "fromUid"));
        let setting_id = text(&value, "settingId");
        if text(&value, "action") != TURN_ON || flag(&value, "handled") || !from_partner {
            continue;
        }
        database.update(&format!("notifications/{}/{id}", me.uid), &me.token, &json!({ "handled": true }))?;
        if REMOTE_SWITCHES.contains(&setting_id) {
            wanted.push(setting_id.to_string());
        }
    }
    Ok(wanted)
}

pub fn send_edits(database: &dyn Database, me: &Me, mentee: &str, edits: &[Edit], id: &str) -> Result<(), String> {
    if partner_of(database, me, mentee)?.is_none_or(|partner| partner.uid != me.uid) {
        return Err("You are no longer their accountability partner".to_string());
    }
    if edits.is_empty() || edits.len() > partner_edits::MAX_EDITS {
        return Err("Save between 1 and 100 changes at a time".to_string());
    }
    let edits = edits.iter().map(partner_edits::check).collect::<Result<Vec<_>, _>>()?;
    let mut changes = Map::new();
    let replaced: Vec<String> = edits.iter().map(partner_edits::edit_key).collect();
    for (old, value) in queued(database, me, mentee)? {
        if text(&value, "fromUid") == me.uid && edits_in(&value).iter().any(|edit| replaced.contains(&partner_edits::edit_key(edit))) {
            changes.insert(format!("edits/{mentee}/{old}"), Value::Null);
        }
    }
    for (number, edit) in edits.iter().enumerate() {
        let sent = serde_json::to_string(&[edit]).map_err(|e| e.to_string())?;
        if sent.len() > MAX_EDIT_BYTES {
            return Err("One of those changes is too long to send".to_string());
        }
        changes.insert(
            format!("edits/{mentee}/{id}-{number:03}"),
            json!({ "fromUid": me.uid, "edits": sent, "at": { ".sv": "timestamp" } }),
        );
    }
    let mut message = notification(me, PARTNER_CHANGES, false);
    message.insert("summary".to_string(), json!(partner_edits::summary(&edits)));
    changes.insert(format!("notifications/{mentee}/{id}"), Value::Object(message));
    database.update("", &me.token, &Value::Object(changes))
}

fn queued(database: &dyn Database, me: &Me, mentee: &str) -> Result<Vec<(String, Value)>, String> {
    let found = database.get(&format!("edits/{mentee}"), &me.token)?;
    let mut list: Vec<(String, Value)> = found.as_object().cloned().unwrap_or_default().into_iter().collect();
    list.sort_by_key(|(id, value)| (value.get("at").and_then(Value::as_u64).unwrap_or(0), id.clone()));
    Ok(list)
}

fn edits_in(value: &Value) -> Vec<Edit> {
    serde_json::from_str(text(value, "edits")).unwrap_or_default()
}

#[derive(Debug, Default, PartialEq)]
pub struct Waiting {
    pub ids: Vec<String>,
    pub edits: Vec<Edit>,
}

pub fn take_edits(database: &dyn Database, me: &Me, state: &State) -> Result<Waiting, String> {
    let partner = state.partner.as_ref().map(|partner| partner.uid.as_str());
    let mut waiting = Waiting::default();
    let mut dropped = Map::new();
    for (id, value) in queued(database, me, &me.uid)? {
        let edits = edits_in(&value);
        if partner != Some(text(&value, "fromUid")) || edits.is_empty() {
            dropped.insert(id, Value::Null);
        } else if waiting.edits.len() + edits.len() <= partner_edits::MAX_EDITS {
            waiting.ids.push(id);
            waiting.edits.extend(edits);
        }
    }
    if !dropped.is_empty() {
        database.update(&format!("edits/{}", me.uid), &me.token, &Value::Object(dropped))?;
    }
    Ok(waiting)
}

pub fn finish_edits(
    database: &dyn Database,
    me: &Me,
    ids: &[String],
    shared: &Value,
    failures: &[Failure],
) -> Result<(), String> {
    let view = format!("shared/{}/view", me.uid);
    let mut changes: Map<String, Value> = shared
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, value)| (format!("{view}/{key}"), value.clone()))
        .collect();
    changes.insert(format!("{view}/failed"), json!(failures));
    changes.insert(format!("{view}/appliedAt"), json!({ ".sv": "timestamp" }));
    changes.extend(ids.iter().map(|id| (format!("edits/{}/{id}", me.uid), Value::Null)));
    database.update("", &me.token, &Value::Object(changes))
}

pub fn cancel_edit(database: &dyn Database, me: &Me, mentee: &str, id: &str) -> Result<(), String> {
    if id.is_empty() || id.contains('/') {
        return Err("That change could not be found".to_string());
    }
    let mut changes = Map::new();
    changes.insert(id.to_string(), Value::Null);
    database.update(&format!("edits/{mentee}"), &me.token, &Value::Object(changes))
}

fn version_of(apps: &[InstalledApp]) -> String {
    let mut hasher = DefaultHasher::new();
    json!(apps).to_string().hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

pub fn publish_apps(
    database: &dyn Database,
    me: &Me,
    state: &mut State,
    now: u64,
    installed: &dyn Fn() -> Vec<InstalledApp>,
) -> Result<(), String> {
    if state.partner.is_none() || within(state.apps_at, now, APPS_EVERY_MS) {
        return Ok(());
    }
    let mut apps = installed();
    apps.sort_by(|one, other| (&one.process_name, &one.path).cmp(&(&other.process_name, &other.path)));
    let version = version_of(&apps);
    if state.apps_version.as_ref() != Some(&version) {
        let mut changes = Map::new();
        changes.insert("apps".to_string(), json!(apps));
        changes.insert("view/appsVersion".to_string(), json!(version));
        database.update(&format!("shared/{}", me.uid), &me.token, &Value::Object(changes))?;
        state.apps_version = Some(version);
    }
    state.apps_at = Some(now);
    Ok(())
}

#[tauri::command]
pub async fn change_for_mentee(app_handle: tauri::AppHandle, uid: String, edits: Vec<Edit>) -> Result<(), String> {
    in_background(app_handle, move |database, me, _| send_edits(database, me, &uid, &edits, &new_id()?)).await
}

fn load_state(files: &dyn Files, path: &PathBuf, uid: &str) -> State {
    files
        .read(path)
        .and_then(|content| serde_json::from_str::<State>(&content).ok())
        .filter(|state| state.uid == uid)
        .unwrap_or_else(|| State { uid: uid.to_string(), ..State::default() })
}

fn save_state(files: &dyn Files, path: &PathBuf, state: &State) -> Result<(), String> {
    files.write(path, &serde_json::to_string_pretty(state).map_err(|e| e.to_string())?)
}

fn open(database: &dyn Database, files: &dyn Files, vault: &dyn Vault, paths: &Paths) -> Result<Me, String> {
    let Some(Account { uid: Some(uid), email: Some(email), .. }) = account::load(files, &paths.account) else {
        return Err("Sign in with Google to use accountability".to_string());
    };
    let protected = files.read(&paths.session).ok_or("Sign in with Google again to use accountability")?;
    let session = database.refresh(&vault.reveal(&protected)?)?;
    firebase_ops::save_session(files, vault, &paths.session, &session.refresh_token)?;
    Ok(Me { uid, email, token: session.id_token })
}

static STATE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_millis() as u64).unwrap_or(0)
}

fn new_id() -> Result<String, String> {
    let mut bytes = [0u8; 12];
    getrandom::getrandom(&mut bytes).map_err(|e| e.to_string())?;
    Ok(format!("{}{}", now_ms(), URL_SAFE_NO_PAD.encode(bytes)))
}

pub(crate) fn with_cloud<T>(
    app_handle: &tauri::AppHandle,
    action: impl FnOnce(&dyn Database, &Me, &mut State) -> Result<T, String>,
) -> Result<T, String> {
    let _guard = STATE_LOCK.lock().map_err(|e| e.to_string())?;
    let database = crate::live_cache::Live { real: Firebase { api_key: account::FIREBASE_API_KEY }, heard: &crate::live_cache::HEARD };
    let files = crate::RealMachine;
    let me = open(&database, &files, &WindowsVault, &account::paths(app_handle)?)?;
    let path = crate::get_app_file_path(app_handle, STATE_FILE)?;
    let mut state = load_state(&files, &path, &me.uid);
    let done = action(&database, &me, &mut state);
    save_state(&files, &path, &state)?;
    done
}

async fn in_background<T: Send + 'static>(
    app_handle: tauri::AppHandle,
    action: impl FnOnce(&dyn Database, &Me, &mut State) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || with_cloud(&app_handle, action))
        .await
        .map_err(|e| e.to_string())?
}

pub fn lock() -> Result<std::sync::MutexGuard<'static, ()>, String> {
    STATE_LOCK.lock().map_err(|e| e.to_string())
}

fn saved_preferences(app_handle: &tauri::AppHandle) -> Result<Map<String, Value>, String> {
    crate::read_json_map(&crate::get_app_file_path(app_handle, "savedPreferences.json")?)
}

fn current_uid(app_handle: &tauri::AppHandle) -> Result<Option<String>, String> {
    let paths = account::paths(app_handle)?;
    Ok(account::load(&crate::RealMachine, &paths.account).and_then(|account| account.uid))
}

pub fn report(app_handle: &tauri::AppHandle) -> Value {
    let preferences = saved_preferences(app_handle).unwrap_or_default();
    let asked = current_uid(app_handle)
        .ok()
        .flatten()
        .zip(crate::get_app_file_path(app_handle, STATE_FILE).ok())
        .map(|(uid, path)| load_state(&crate::RealMachine, &path, &uid).changes)
        .unwrap_or_default();
    approval::report(&preferences, &asked)
}

pub(crate) fn outgoing(app_handle: &tauri::AppHandle) -> Value {
    let preferences = saved_preferences(app_handle).unwrap_or_default();
    let blocks = crate::get_app_file_path(app_handle, "blockData.json")
        .and_then(|path| crate::read_json_map(&path))
        .unwrap_or_default();
    let mut shared = shared_view(&preferences, &blocks);
    if let Some(fields) = shared.as_object_mut() {
        fields.remove("lastSeenAt");
    }
    json!([shared, report(app_handle)])
}

fn asked_about(state: &State, setting_id: &str) -> bool {
    state.changes.values().any(|change| change.setting_id == setting_id)
}

fn take_requests(state: &mut State, setting_id: &str) -> Vec<String> {
    let ids: Vec<String> = state
        .changes
        .iter()
        .filter(|(_, change)| change.setting_id == setting_id)
        .map(|(id, _)| id.clone())
        .collect();
    state.changes.retain(|id, _| !ids.contains(id));
    ids
}

pub fn withdraw(database: &dyn Database, me: &Me, partner_uid: &str, ids: &[String]) -> Result<(), String> {
    let changes: Map<String, Value> = ids.iter().map(|id| (id.clone(), Value::Null)).collect();
    database.update(&format!("notifications/{partner_uid}"), &me.token, &Value::Object(changes))
}

pub fn waiting(app_handle: &tauri::AppHandle, setting_id: &str) -> bool {
    current_uid(app_handle)
        .ok()
        .flatten()
        .zip(crate::get_app_file_path(app_handle, STATE_FILE).ok())
        .is_some_and(|(uid, path)| asked_about(&load_state(&crate::RealMachine, &path, &uid), setting_id))
}

pub fn awaited(app_handle: &tauri::AppHandle) -> Vec<Change> {
    current_uid(app_handle)
        .ok()
        .flatten()
        .zip(crate::get_app_file_path(app_handle, STATE_FILE).ok())
        .map(|(uid, path)| load_state(&crate::RealMachine, &path, &uid).changes.into_values().collect())
        .unwrap_or_default()
}

pub fn forget(app_handle: &tauri::AppHandle, setting_id: &str) -> Result<Vec<String>, String> {
    let Some(uid) = current_uid(app_handle)? else {
        return Ok(Vec::new());
    };
    let _guard = lock()?;
    let path = crate::get_app_file_path(app_handle, STATE_FILE)?;
    let mut state = load_state(&crate::RealMachine, &path, &uid);
    let ids = take_requests(&mut state, setting_id);
    if !ids.is_empty() {
        save_state(&crate::RealMachine, &path, &state)?;
    }
    Ok(ids)
}

#[tauri::command]
pub async fn cancel_request(app_handle: tauri::AppHandle, setting_id: String) -> Result<(), String> {
    let ids = forget(&app_handle, &setting_id)?;
    let _ = app_handle.emit_all("timer-updated", json!({}));
    if ids.is_empty() {
        return Ok(());
    }
    let withdrawn = in_background(app_handle, move |database, me, state| match &state.partner {
        Some(partner) => withdraw(database, me, &partner.uid, &ids),
        None => Ok(()),
    })
    .await;
    if let Err(e) = withdrawn {
        eprintln!("the request was cancelled here but not removed from the partner's list: {}", e);
    }
    Ok(())
}

static APPLY_LOCK: Mutex<()> = Mutex::new(());

fn apply_waiting_edits(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let Ok(_applying) = APPLY_LOCK.try_lock() else {
        return Ok(());
    };
    let waiting = with_cloud(app_handle, |database, me, state| take_edits(database, me, state))?;
    if waiting.edits.is_empty() {
        return Ok(());
    }
    let failures = crate::apply_partner_edits(app_handle, &waiting.edits);
    let _ = app_handle.emit_all("preferences-updated", json!({}));
    let _ = app_handle.emit_all("block-data-updated", json!({}));
    let preferences = saved_preferences(app_handle)?;
    let blocks = crate::read_json_map(&crate::get_app_file_path(app_handle, "blockData.json")?)?;
    let mut shared = shared_view(&preferences, &blocks);
    if let Some(fields) = shared.as_object_mut() {
        fields.remove("lastSeenAt");
    }
    with_cloud(app_handle, |database, me, state| {
        finish_edits(database, me, &waiting.ids, &shared, &failures)?;
        state.published = Some(shared.clone());
        Ok(())
    })
}

#[tauri::command]
pub async fn cancel_mentee_change(app_handle: tauri::AppHandle, uid: String, id: String) -> Result<(), String> {
    in_background(app_handle, move |database, me, _| cancel_edit(database, me, &uid, &id)).await
}

pub fn sync_now(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let preferences = saved_preferences(app_handle)?;
    let blocks = crate::read_json_map(&crate::get_app_file_path(app_handle, "blockData.json")?)?;
    let shared = shared_view(&preferences, &blocks);
    let (approved, switches, answered) = with_cloud(app_handle, |database, me, state| {
        let waiting = state.changes.len();
        let approved = sync(database, me, state, &shared)?;
        let switches = remote_switches(database, me, state)?;
        if let Err(e) = publish_apps(database, me, state, now_ms(), &crate::installed_apps::list) {
            eprintln!("the installed apps were not shared: {}", e);
        }
        Ok((approved, switches, state.changes.len() < waiting))
    })?;
    if let Err(e) = apply_waiting_edits(app_handle) {
        eprintln!("the partner's changes could not be handled: {}", e);
    }
    if answered {
        let _ = app_handle.emit_all("timer-updated", json!({}));
    }
    for setting_id in switches {
        if let Err(e) = crate::apply_remote_switch(app_handle, &setting_id) {
            eprintln!("'{}' could not be turned on remotely: {}", setting_id, e);
        }
    }
    for change in approved {
        if let Err(e) = crate::apply_approved_change(app_handle, &change) {
            eprintln!("approved change '{}' could not be applied: {}", change.setting_id, e);
        }
    }
    Ok(())
}

fn held_overview(heard: &crate::live_cache::Store, uid: String, email: String, state: &State, now: u64) -> Option<Overview> {
    let me = Me { uid, email, token: String::new() };
    overview(&crate::live_cache::Held(heard), &me, state, now).ok()
}

#[tauri::command]
pub async fn accountability_overview(app_handle: tauri::AppHandle) -> Result<Overview, String> {
    if let Some(Account { uid: Some(uid), email: Some(email), .. }) =
        account::load(&crate::RealMachine, &account::paths(&app_handle)?.account)
    {
        let path = crate::get_app_file_path(&app_handle, STATE_FILE)?;
        let state = load_state(&crate::RealMachine, &path, &uid);
        if let Some(found) = held_overview(&crate::live_cache::HEARD, uid, email, &state, now_ms()) {
            return Ok(found);
        }
    }
    let handle = app_handle.clone();
    tauri::async_runtime::spawn_blocking(move || sync_now(&handle)).await.map_err(|e| e.to_string())??;
    in_background(app_handle, |database, me, state| overview(database, me, state, now_ms())).await
}

#[tauri::command]
pub fn partner_email(app_handle: tauri::AppHandle) -> Result<Option<String>, String> {
    let Some(Account { uid: Some(uid), .. }) = account::load(&crate::RealMachine, &account::paths(&app_handle)?.account)
    else {
        return Ok(None);
    };
    let path = crate::get_app_file_path(&app_handle, STATE_FILE)?;
    Ok(load_state(&crate::RealMachine, &path, &uid).partner.map(|partner| partner.email))
}

#[tauri::command]
pub async fn invite_partner(app_handle: tauri::AppHandle, email: String) -> Result<(), String> {
    in_background(app_handle, move |database, me, state| invite(database, me, state, &email, &new_id()?, now_ms())).await
}

pub async fn ask(app_handle: tauri::AppHandle, setting_id: String, target: Option<u64>) -> Result<(), String> {
    let change = Change { setting_id, target };
    in_background(app_handle, move |database, me, state| request_change(database, me, state, change, &new_id()?)).await
}

#[tauri::command]
pub async fn ask_to_remove_partner(app_handle: tauri::AppHandle) -> Result<(), String> {
    in_background(app_handle, |database, me, state| request_removal(database, me, state, &new_id()?, now_ms())).await
}

#[tauri::command]
pub async fn answer_request(app_handle: tauri::AppHandle, id: String, approve: bool) -> Result<(), String> {
    in_background(app_handle, move |database, me, _| respond(database, me, &id, approve, &new_id()?)).await
}

#[tauri::command]
pub async fn read_notification(app_handle: tauri::AppHandle, id: String) -> Result<(), String> {
    in_background(app_handle, move |database, me, _| mark_read(database, me, &id)).await
}

#[tauri::command]
pub async fn delete_notification(app_handle: tauri::AppHandle, id: String) -> Result<(), String> {
    in_background(app_handle, move |database, me, _| delete(database, me, &id)).await
}

fn keep_copy(saved: &mut Value, found: &Value) {
    match found.as_object() {
        Some(fields) => {
            let mut view = fields.clone();
            view.remove("apps");
            saved["view"] = Value::Object(view);
        }
        None => {
            if let Some(kept) = saved.as_object_mut() {
                kept.remove("view");
            }
        }
    }
}

fn last_copy(saved: &Value) -> Value {
    let mut view = saved["view"].clone();
    if let (Some(fields), false) = (view.as_object_mut(), saved["list"].is_null()) {
        fields.insert("apps".to_string(), saved["list"].clone());
    }
    view
}

#[tauri::command]
pub fn saved_mentee(app_handle: tauri::AppHandle, uid: String) -> Result<Value, String> {
    let path = crate::get_app_file_path(&app_handle, MENTEE_APPS_FILE)?;
    let saved = crate::RealMachine
        .read(&path)
        .and_then(|content| serde_json::from_str::<Value>(&content).ok())
        .unwrap_or_default();
    Ok(last_copy(&saved[&uid]))
}

#[tauri::command]
pub async fn mentee_account(app_handle: tauri::AppHandle, uid: String) -> Result<Value, String> {
    let path = crate::get_app_file_path(&app_handle, MENTEE_APPS_FILE)?;
    in_background(app_handle, move |database, me, _| {
        let files = crate::RealMachine;
        let mut saved = files
            .read(&path)
            .and_then(|content| serde_json::from_str::<Value>(&content).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}));
        let before = saved[&uid].clone();
        let found = mentee(database, me, &uid, &mut saved[&uid])?;
        keep_copy(&mut saved[&uid], &found);
        if saved[&uid] != before {
            files.write(&path, &saved.to_string())?;
        }
        Ok(found)
    })
    .await
}

#[tauri::command]
pub async fn turn_on_for_mentee(app_handle: tauri::AppHandle, uid: String, setting_id: String) -> Result<(), String> {
    in_background(app_handle, move |database, me, _| turn_on_for(database, me, &uid, &setting_id, &new_id()?)).await
}

#[tauri::command]
pub async fn stop_mentoring(app_handle: tauri::AppHandle, uid: String) -> Result<(), String> {
    in_background(app_handle, move |database, me, _| remove_mentee(database, me, &uid, &new_id()?)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firebase_ops::Session;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeDatabase {
        data: RefCell<Value>,
        writes: RefCell<usize>,
    }

    impl FakeDatabase {
        fn with(data: Value) -> FakeDatabase {
            FakeDatabase { data: RefCell::new(data), writes: RefCell::default() }
        }

        fn at(&self, path: &str) -> Value {
            path.split('/')
                .filter(|part| !part.is_empty())
                .fold(self.data.borrow().clone(), |node, part| node.get(part).cloned().unwrap_or(Value::Null))
        }
    }

    fn put(node: &mut Value, parts: &[&str], value: &Value) {
        if !node.is_object() {
            *node = json!({});
        }
        let Some(map) = node.as_object_mut() else { return };
        match parts {
            [last] if value.is_null() => {
                map.remove(*last);
            }
            [last] => {
                map.insert(last.to_string(), value.clone());
            }
            [first, rest @ ..] => put(map.entry(first.to_string()).or_insert(json!({})), rest, value),
            [] => {}
        }
    }

    impl Database for FakeDatabase {
        fn get(&self, path: &str, _: &str) -> Result<Value, String> {
            Ok(self.at(path))
        }

        fn update(&self, path: &str, _: &str, changes: &Value) -> Result<(), String> {
            *self.writes.borrow_mut() += 1;
            for (key, value) in changes.as_object().ok_or("not an object")? {
                let full = format!("{path}/{key}");
                let parts: Vec<&str> = full.split('/').filter(|part| !part.is_empty()).collect();
                put(&mut self.data.borrow_mut(), &parts, value);
            }
            Ok(())
        }

        fn refresh(&self, _: &str) -> Result<Session, String> {
            Ok(Session { id_token: "token".to_string(), refresh_token: "next".to_string() })
        }
    }

    struct RejectsNormalisedEmails(FakeDatabase);

    impl Database for RejectsNormalisedEmails {
        fn get(&self, path: &str, token: &str) -> Result<Value, String> {
            self.0.get(path, token)
        }

        fn update(&self, path: &str, token: &str, changes: &Value) -> Result<(), String> {
            if changes.to_string().contains("@gmailcom") {
                return Err("the database could not be written".to_string());
            }
            self.0.update(path, token, changes)
        }

        fn refresh(&self, token: &str) -> Result<Session, String> {
            self.0.refresh(token)
        }
    }

    fn gmail_user(uid: &str, email: &str) -> Me {
        Me { uid: uid.to_string(), email: email.to_string(), token: "token".to_string() }
    }

    #[test]
    fn gmail_addresses_are_matched_whatever_the_dots_tags_and_case() {
        for typed in [
            "jashmond@gmail.com",
            "jash.mond@gmail.com",
            "J.A.S.H.Mond@Gmail.com",
            "jash.mond+anything@gmail.com",
            " jashmond@googlemail.com ",
        ] {
            assert_eq!(canonical_key(typed).unwrap(), "jashmond@gmailcom", "{typed}");
        }
    }

    #[test]
    fn other_addresses_keep_their_dots_and_tags() {
        assert_eq!(canonical_key("Pat.Lee@Example.com").unwrap(), "pat,lee@example,com");
        assert_ne!(canonical_key("pat.lee@example.com").unwrap(), canonical_key("patlee@example.com").unwrap());
        assert_ne!(canonical_key("pat+a@example.com").unwrap(), canonical_key("pat@example.com").unwrap());
    }

    #[test]
    fn a_gmail_address_with_nothing_before_the_tag_is_refused() {
        for bad in ["+tag@gmail.com", "...@gmail.com", "@gmail.com", "a@gmail"] {
            assert!(canonical_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_partner_is_found_by_any_spelling_of_their_gmail_address() {
        let database = FakeDatabase::with(json!({ "emails": { "jashmond@gmailcom": "jash" } }));
        let mut mine = state("sam");
        invite(&database, &me("sam"), &mut mine, "Jash.Mond+test@googlemail.com", "n1", 0).unwrap();
        assert_eq!(database.at("invites/sam/jash"), json!(true));
    }

    #[test]
    fn a_partner_saved_before_normalising_is_still_found_by_their_exact_address() {
        let database = FakeDatabase::with(json!({ "emails": { "jash,mond@gmail,com": "jash" } }));
        let mut mine = state("sam");
        invite(&database, &me("sam"), &mut mine, "jash.mond@gmail.com", "n1", 0).unwrap();
        assert_eq!(database.at("invites/sam/jash"), json!(true));
    }

    #[test]
    fn nobody_is_found_for_an_address_that_was_never_registered() {
        let database = FakeDatabase::with(json!({ "emails": { "jashmond@gmailcom": "jash" } }));
        let error = invite(&database, &me("sam"), &mut state("sam"), "someone.else@gmail.com", "n1", 0).unwrap_err();
        assert!(error.contains("Nobody has signed in"));
    }

    #[test]
    fn another_spelling_of_your_own_address_is_still_you() {
        let database = FakeDatabase::with(json!({ "emails": { "jashmond@gmailcom": "jash" } }));
        let me = gmail_user("jash", "jash.mond@gmail.com");
        for typed in ["jashmond@gmail.com", "jash.mond+x@gmail.com", "JASHMOND@googlemail.com"] {
            let error = invite(&database, &me, &mut state("jash"), typed, "n1", 0).unwrap_err();
            assert!(error.contains("your own"), "{typed}");
        }
    }

    #[test]
    fn signing_in_saves_both_the_exact_and_the_normalised_entry() {
        let database = FakeDatabase::default();
        let me = gmail_user("jash", "Jash.Mond@gmail.com");
        sync(&database, &me, &mut state("jash"), &json!({})).unwrap();
        assert_eq!(database.at("emails/jash,mond@gmail,com"), json!("jash"));
        assert_eq!(database.at("emails/jashmond@gmailcom"), json!("jash"));
    }

    #[test]
    fn signing_in_still_works_while_the_rules_refuse_the_normalised_entry() {
        let database = RejectsNormalisedEmails(FakeDatabase::default());
        let me = gmail_user("jash", "jash.mond@gmail.com");
        sync(&database, &me, &mut state("jash"), &json!({})).unwrap();
        assert_eq!(database.0.at("emails/jash,mond@gmail,com"), json!("jash"));
        assert_eq!(database.0.at("emails/jashmond@gmailcom"), Value::Null);
    }

    #[test]
    fn people_are_still_found_by_their_exact_address_while_the_rules_refuse_the_normalised_entry() {
        let database = RejectsNormalisedEmails(FakeDatabase::default());
        sync(&database, &gmail_user("jash", "jash.mond@gmail.com"), &mut state("jash"), &json!({})).unwrap();
        let mut mine = state("sam");
        invite(&database, &me("sam"), &mut mine, "jash.mond@gmail.com", "n1", 0).unwrap();
        assert_eq!(database.0.at("invites/sam/jash"), json!(true));
        assert!(invite(&database, &me("sam"), &mut state("sam"), "jashmond@gmail.com", "n2", 0).is_err());
    }

    #[test]
    fn a_screen_is_built_from_memory_only_when_everything_it_needs_is_held() {
        let heard = crate::live_cache::Store::new();
        heard.own(Some("sam"));
        let state = State { uid: "sam".to_string(), ..State::default() };
        let shown = || held_overview(&heard, "sam".to_string(), "sam@example.com".to_string(), &state, 1);

        heard.keep("partnerships/sam", &json!({ "partnerUid": "pat", "partnerEmail": "pat@example.com" }));
        heard.keep("mentees/sam", &json!({}));
        assert!(shown().is_none());

        heard.keep("notifications/sam", &json!({}));
        assert_eq!(shown().unwrap().partner.unwrap().email, "pat@example.com");

        heard.forget("notifications/sam");
        assert!(shown().is_none());
    }

    #[test]
    fn the_last_copy_of_a_mentee_comes_back_with_their_apps() {
        let mut saved = json!({ "version": "v1", "list": [{ "processName": "chat.exe" }] });
        keep_copy(&mut saved, &json!({ "lastSeenAt": 5, "apps": [{ "processName": "chat.exe" }] }));
        assert!(saved["view"].get("apps").is_none());
        assert_eq!(last_copy(&saved), json!({ "lastSeenAt": 5, "apps": [{ "processName": "chat.exe" }] }));

        keep_copy(&mut saved, &Value::Null);
        assert_eq!(last_copy(&saved), Value::Null);
        assert_eq!(saved["version"], "v1");
        assert_eq!(last_copy(&Value::Null), Value::Null);
    }

    fn me(name: &str) -> Me {
        Me { uid: name.to_string(), email: format!("{name}@example.com"), token: "token".to_string() }
    }

    fn state(name: &str) -> State {
        State { uid: name.to_string(), ..State::default() }
    }

    fn directory() -> FakeDatabase {
        FakeDatabase::with(json!({ "emails": { "pat@example,com": "pat", "sam@example,com": "sam" } }))
    }

    fn partnered() -> FakeDatabase {
        FakeDatabase::with(json!({
            "partnerships": { "sam": { "partnerUid": "pat", "partnerEmail": "pat@example.com" } },
            "mentees": { "pat": { "sam": "sam@example.com" } }
        }))
    }

    fn unblock() -> Change {
        Change { setting_id: "allowedForUnblockWebsites-->example.com".to_string(), target: None }
    }

    #[test]
    fn only_a_real_other_person_can_be_invited_and_not_twice_in_six_hours() {
        let database = directory();
        let mut mine = state("sam");
        for bad in ["", "nobody", "a b@example.com", "sam@example.com", " SAM@Example.com "] {
            assert!(invite(&database, &me("sam"), &mut mine, bad, "n0", 0).is_err(), "{bad}");
        }
        assert!(invite(&database, &me("sam"), &mut mine, "stranger@example.com", "n0", 0).is_err());
        assert_eq!(*database.writes.borrow(), 0);

        invite(&database, &me("sam"), &mut mine, " Pat@Example.com ", "n1", 1000).unwrap();
        assert_eq!(database.at("invites/sam/pat"), json!(true));
        assert_eq!(database.at("notifications/pat/n1/action"), json!(ADD_PARTNER));
        assert!(invite(&database, &me("sam"), &mut mine, "pat@example.com", "n2", 1000 + RATE_LIMIT_MS).is_err());
        invite(&database, &me("sam"), &mut mine, "pat@example.com", "n2", 1001 + RATE_LIMIT_MS).unwrap();
    }

    #[test]
    fn accepting_an_invite_links_both_people_and_declining_does_not() {
        for approve in [true, false] {
            let database = directory();
            invite(&database, &me("sam"), &mut state("sam"), "pat@example.com", "n1", 0).unwrap();

            respond(&database, &me("pat"), "n1", approve, "n2").unwrap();

            assert_eq!(database.at("partnerships/sam/partnerUid") == json!("pat"), approve);
            assert_eq!(database.at("mentees/pat/sam") == json!("sam@example.com"), approve);
            assert_eq!(database.at("invites/sam/pat"), Value::Null);
            assert_eq!(database.at("notifications/sam/n2/response"), json!(approve));
            assert!(respond(&database, &me("pat"), "n1", approve, "n3").is_err());
        }
    }

    #[test]
    fn a_change_is_applied_once_and_only_when_the_partner_approves_what_was_asked() {
        let database = partnered();
        let mut mine = state("sam");
        request_change(&database, &me("sam"), &mut mine, unblock(), "n1").unwrap();
        request_change(&database, &me("sam"), &mut mine, unblock(), "again").unwrap();
        assert_eq!(database.at("notifications/pat/again"), Value::Null);

        respond(&database, &me("pat"), "n1", true, "n2").unwrap();

        assert_eq!(sync(&database, &me("sam"), &mut mine, &json!({})).unwrap(), vec![unblock()]);
        assert!(mine.changes.is_empty());
        assert!(sync(&database, &me("sam"), &mut mine, &json!({})).unwrap().is_empty());
    }

    #[test]
    fn a_declined_forged_or_altered_answer_unlocks_nothing() {
        let database = partnered();
        let mut mine = state("sam");
        request_change(&database, &me("sam"), &mut mine, unblock(), "n1").unwrap();
        let answer = |from: &str, setting: &str, request: &str| {
            json!({ "fromUid": from, "action": CHANGE, "isRequest": false, "response": true, "settingId": setting, "requestId": request })
        };
        database
            .update(
                "notifications/sam",
                "token",
                &json!({
                    "stranger": answer("eve", &unblock().setting_id, "n1"),
                    "altered": answer("pat", crate::CONTENT_KEY, "n1"),
                    "unasked": answer("pat", crate::CONTENT_KEY, "n9")
                }),
            )
            .unwrap();
        assert!(sync(&database, &me("sam"), &mut mine, &json!({})).unwrap().is_empty());
        assert_eq!(mine.changes.len(), 1);

        respond(&database, &me("pat"), "n1", false, "n2").unwrap();
        assert!(sync(&database, &me("sam"), &mut mine, &json!({})).unwrap().is_empty());
        assert!(mine.changes.is_empty());
    }

    #[test]
    fn a_partner_can_turn_on_only_the_remote_switches_and_only_once() {
        let database = partnered();
        let mut mine = state("sam");
        sync(&database, &me("sam"), &mut mine, &json!({})).unwrap();
        assert!(turn_on_for(&database, &me("pat"), "sam", "enforceSafeSearch", "n0").is_err());
        assert!(turn_on_for(&database, &me("eve"), "sam", crate::CONTENT_KEY, "n0").is_err());

        turn_on_for(&database, &me("pat"), "sam", crate::SERVICE_KEY, "n9").unwrap();
        assert!(!REMOTE_SWITCHES.contains(&crate::SERVICE_KEY));
        turn_on_for(&database, &me("pat"), "sam", crate::SCREEN_KEY, "n1").unwrap();
        database
            .update(
                "notifications/sam",
                "token",
                &json!({
                    "stranger": { "fromUid": "eve", "action": TURN_ON, "settingId": crate::CONTENT_KEY },
                    "other": { "fromUid": "pat", "action": TURN_ON, "settingId": "autoStart" }
                }),
            )
            .unwrap();

        assert_eq!(remote_switches(&database, &me("sam"), &mine).unwrap(), [crate::SCREEN_KEY]);
        assert!(remote_switches(&database, &me("sam"), &mine).unwrap().is_empty());
    }

    #[test]
    fn a_change_cannot_be_asked_for_without_a_partner() {
        let database = directory();
        assert!(request_change(&database, &me("sam"), &mut state("sam"), unblock(), "n1").is_err());
        assert_eq!(*database.writes.borrow(), 0);
    }

    #[test]
    fn a_cancelled_request_is_forgotten_and_cannot_be_approved_later() {
        let database = partnered();
        let mut mine = state("sam");
        request_change(&database, &me("sam"), &mut mine, unblock(), "n1").unwrap();
        assert!(asked_about(&mine, &unblock().setting_id));
        assert!(!asked_about(&mine, "logout"));
        respond(&database, &me("pat"), "n1", true, "n2").unwrap();

        let ids = take_requests(&mut mine, &unblock().setting_id);
        withdraw(&database, &me("sam"), "pat", &ids).unwrap();

        assert_eq!(ids, vec!["n1".to_string()]);
        assert!(!asked_about(&mine, &unblock().setting_id));
        assert_eq!(database.at("notifications/pat/n1"), Value::Null);
        assert_eq!(sync(&database, &me("sam"), &mut mine, &json!({})).unwrap(), Vec::<Change>::new());
    }

    #[test]
    fn a_declined_request_stops_waiting_and_changes_nothing() {
        let database = partnered();
        let mut mine = state("sam");
        request_change(&database, &me("sam"), &mut mine, unblock(), "n1").unwrap();
        respond(&database, &me("pat"), "n1", false, "n2").unwrap();

        assert_eq!(sync(&database, &me("sam"), &mut mine, &json!({})).unwrap(), Vec::<Change>::new());
        assert!(!asked_about(&mine, &unblock().setting_id));
    }

    #[test]
    fn a_partner_sees_each_request_in_the_action_files_wording() {
        let database = partnered();
        let change = Change { setting_id: "overlayTimeout".to_string(), target: Some(30_000) };
        request_change(&database, &me("sam"), &mut state("sam"), change, "n1").unwrap();

        let seen = overview(&database, &me("pat"), &state("pat"), 0).unwrap();

        assert_eq!(seen.notifications[0]["summary"], json!("shorten the overlay timeout to 30 seconds"));
    }

    #[test]
    fn leaving_a_partner_needs_their_approval() {
        for approve in [false, true] {
            let database = partnered();
            let mut mine = state("sam");
            request_removal(&database, &me("sam"), &mut mine, "n1", 5).unwrap();
            assert_eq!(database.at("partnerships/sam/partnerUid"), json!("pat"));
            assert!(request_removal(&database, &me("sam"), &mut mine, "n2", 6).is_err());

            respond(&database, &me("pat"), "n1", approve, "n3").unwrap();

            assert_eq!(database.at("partnerships/sam") == Value::Null, approve);
        }
    }

    #[test]
    fn a_partner_can_drop_a_mentee_and_the_mentee_is_told() {
        let database = partnered();
        remove_mentee(&database, &me("pat"), "sam", "n1").unwrap();
        assert_eq!(database.at("partnerships/sam"), Value::Null);
        assert_eq!(database.at("mentees/pat/sam"), Value::Null);
        assert_eq!(database.at("notifications/sam/n1/action"), json!(PARTNER_LEFT));
    }

    #[test]
    fn a_partner_is_never_sent_where_an_app_is_installed() {
        let database = partnered();
        let mut mine = paired();
        let apps = || vec![InstalledApp { display_name: "Game".into(), process_name: "game.exe".into(), path: r"C:\Users\sam\game.exe".into(), icon: None }];
        publish_apps(&database, &me("sam"), &mut mine, APPS_EVERY_MS * 2, &apps).unwrap();
        assert_eq!(database.at("shared/sam/apps"), json!([{ "displayName": "Game", "processName": "game.exe", "icon": null }]));

        let blocks = json!({ "blockedApps": ["old.exe", { "processName": "game.exe", "path": r"C:\Users\sam\game.exe" }] });
        let shared = shared_view(&Map::new(), blocks.as_object().unwrap());
        assert_eq!(shared["lists"]["blockedApps"], json!(["old.exe", { "processName": "game.exe" }]));
    }

    #[test]
    fn settings_are_shared_only_while_there_is_a_partner() {
        let database = partnered();
        let mut mine = state("sam");
        let preferences = json!({ crate::PROTECTIVE_DNS_KEY: true, "delayTimeOut": 9, "dnsUnlocked": true, "timerInfo": {} });
        let blocks = json!({ "blockedWebsites": ["a.com"], "allowedForUnblockWebsites": ["a.com"] });
        let shared = shared_view(preferences.as_object().unwrap(), blocks.as_object().unwrap());
        assert_eq!(shared["settings"], json!({ crate::PROTECTIVE_DNS_KEY: true, "delayTimeOut": 9 }));
        assert_eq!(shared["lists"], json!({ "blockedWebsites": ["a.com"] }));

        sync(&database, &me("sam"), &mut mine, &shared).unwrap();
        assert_eq!(database.at("shared/sam/view/lists/blockedWebsites"), json!(["a.com"]));
        assert_eq!(mentee(&database, &me("pat"), "sam", &mut Value::Null).unwrap()["settings"]["delayTimeOut"], json!(9));

        remove_mentee(&database, &me("pat"), "sam", "n1").unwrap();
        sync(&database, &me("sam"), &mut mine, &shared).unwrap();
        assert_eq!(database.at("shared/sam"), Value::Null);
        assert_eq!(mine.partner, None);
    }

    fn paired() -> State {
        State { partner: Some(Person { uid: "pat".to_string(), email: "pat@example.com".to_string() }), ..state("sam") }
    }

    fn block(site: &str) -> Edit {
        Edit::Website { site: site.to_string(), allowed: false, add: true }
    }

    #[test]
    fn only_the_partner_can_send_valid_changes_and_the_mentee_takes_them_once() {
        let database = partnered();
        assert!(send_edits(&database, &me("eve"), "sam", &[block("a.com")], "e1").is_err());
        assert!(send_edits(&database, &me("pat"), "sam", &[], "e1").is_err());
        assert!(send_edits(&database, &me("pat"), "sam", &[block("no site")], "e1").is_err());

        send_edits(&database, &me("pat"), "sam", &[block("a.com")], "e1").unwrap();

        let told = database.at("notifications/sam/e1");
        assert_eq!(told["action"], json!("partner_changes"));
        assert_eq!(told["summary"], json!("a.com added to blocked websites"));
        let waiting = take_edits(&database, &me("sam"), &paired()).unwrap();
        assert_eq!((waiting.ids.as_slice(), waiting.edits.as_slice()), (["e1-000".to_string()].as_slice(), [block("a.com")].as_slice()));
        assert_eq!(take_edits(&database, &me("sam"), &paired()).unwrap(), waiting);

        finish_edits(&database, &me("sam"), &waiting.ids, &json!({ "settings": {} }), &[]).unwrap();

        assert_eq!(take_edits(&database, &me("sam"), &paired()).unwrap(), Waiting::default());
    }

    #[test]
    fn the_partner_sees_what_is_pending_until_the_mentee_has_applied_it() {
        let database = partnered();
        database.update("shared/sam/view", "token", &json!({ "lastSeenAt": 5 })).unwrap();
        send_edits(&database, &me("pat"), "sam", &[block("a.com"), block("b.com")], "e1").unwrap();

        let pending = mentee(&database, &me("pat"), "sam", &mut Value::Null).unwrap()["pending"].clone();
        assert_eq!(pending[0]["id"], json!("e1-000"));
        assert_eq!(pending[1]["edit"]["site"], json!("b.com"));

        let waiting = take_edits(&database, &me("sam"), &paired()).unwrap();
        let failed = Failure { edit: Some(block("b.com")), message: "b.com: no".to_string() };
        finish_edits(&database, &me("sam"), &waiting.ids, &json!({ "lastSeenAt": 9 }), &[failed]).unwrap();

        let seen = mentee(&database, &me("pat"), "sam", &mut Value::Null).unwrap();
        assert_eq!(seen["pending"], json!([]));
        assert_eq!(seen["lastSeenAt"], json!(9));
        assert_eq!(seen["failed"][0]["edit"]["site"], json!("b.com"));
    }

    struct QueueRefused(FakeDatabase);

    impl Database for QueueRefused {
        fn get(&self, path: &str, token: &str) -> Result<Value, String> {
            if path.starts_with("edits/") {
                return Err("the database could not be read".to_string());
            }
            self.0.get(path, token)
        }

        fn update(&self, path: &str, token: &str, changes: &Value) -> Result<(), String> {
            self.0.update(path, token, changes)
        }

        fn refresh(&self, token: &str) -> Result<Session, String> {
            self.0.refresh(token)
        }
    }

    #[test]
    fn the_mentee_still_shows_when_the_waiting_changes_cannot_be_read() {
        let database = QueueRefused(partnered());
        database.update("shared/sam/view", "token", &json!({ "lastSeenAt": 5 })).unwrap();
        database.update("shared/sam/view", "token", &json!({ "settings": {} })).unwrap();

        let seen = mentee(&database, &me("pat"), "sam", &mut Value::Null).unwrap();

        assert_eq!((seen["lastSeenAt"].clone(), seen["pending"].clone()), (json!(5), json!([])));
    }

    #[test]
    fn the_email_entry_is_written_once_and_never_again() {
        let database = partnered();
        let mut mine = paired();
        let shared = json!({});
        sync(&database, &me("sam"), &mut mine, &shared).unwrap();
        assert_eq!(database.at("emails/sam@example,com"), json!("sam"));
        database.update("", "t", &json!({ "emails/sam@example,com": null })).unwrap();

        mine.published_at = None;
        sync(&database, &me("sam"), &mut mine, &shared).unwrap();

        assert_eq!(database.at("emails/sam@example,com"), Value::Null);
    }

    #[test]
    fn a_sync_with_nothing_new_neither_reads_nor_writes() {
        let heard = crate::live_cache::Store::new();
        heard.keep("partnerships/sam", &json!({ "partnerUid": "pat", "partnerEmail": "pat@example.com" }));
        heard.keep("notifications/sam", &Value::Null);
        heard.keep("edits/sam", &Value::Null);
        let database = crate::live_cache::Live { real: FakeDatabase::with(json!({})), heard: &heard };
        let mut mine = paired();
        let shared = json!({ "settings": { "a": 1 }, "lastSeenAt": 1 });
        sync(&database, &me("sam"), &mut mine, &shared).unwrap();
        let writes = *database.real.writes.borrow();

        sync(&database, &me("sam"), &mut mine, &shared).unwrap();
        assert!(take_edits(&database, &me("sam"), &mine).unwrap().edits.is_empty());

        assert_eq!(*database.real.writes.borrow(), writes);
        assert_eq!(mine.partner, paired().partner);
    }

    #[test]
    fn the_shared_copy_is_sent_when_it_changes_or_once_a_day() {
        let database = partnered();
        let mut mine = paired();
        let first = json!({ "settings": { "a": 1 }, "lastSeenAt": 1 });
        sync(&database, &me("sam"), &mut mine, &first).unwrap();

        sync(&database, &me("sam"), &mut mine, &json!({ "settings": { "a": 1 }, "lastSeenAt": 2 })).unwrap();
        assert_eq!(database.at("shared/sam/view/lastSeenAt"), json!(1));

        sync(&database, &me("sam"), &mut mine, &json!({ "settings": { "a": 2 }, "lastSeenAt": 3 })).unwrap();
        assert_eq!(database.at("shared/sam/view/settings/a"), json!(2));
        assert_eq!(database.at("shared/sam/view/lastSeenAt"), json!(1));

        mine.published_at = Some(0);
        sync(&database, &me("sam"), &mut mine, &json!({ "settings": { "a": 2 }, "lastSeenAt": 4 })).unwrap();
        assert_eq!(database.at("shared/sam/view/lastSeenAt"), json!(4));
    }

    #[test]
    fn a_newer_change_replaces_the_waiting_one_and_a_change_can_be_cancelled() {
        let database = partnered();
        send_edits(&database, &me("pat"), "sam", &[Edit::Delay { ms: 60_000 }, block("a.com")], "e1").unwrap();
        send_edits(&database, &me("pat"), "sam", &[Edit::Delay { ms: 120_000 }], "e2").unwrap();

        let waiting = take_edits(&database, &me("sam"), &paired()).unwrap();
        assert_eq!(waiting.edits, [block("a.com"), Edit::Delay { ms: 120_000 }]);

        assert!(cancel_edit(&database, &me("pat"), "sam", "a/b").is_err());
        cancel_edit(&database, &me("pat"), "sam", "e1-001").unwrap();
        assert_eq!(take_edits(&database, &me("sam"), &paired()).unwrap().edits, [Edit::Delay { ms: 120_000 }]);
    }

    #[test]
    fn changes_from_anyone_but_the_current_partner_are_dropped() {
        let database = partnered();
        send_edits(&database, &me("pat"), "sam", &[block("a.com")], "e1").unwrap();

        assert!(take_edits(&database, &me("sam"), &state("sam")).unwrap().edits.is_empty());
        assert_eq!(database.at("edits/sam/e1-000"), Value::Null);
    }

    #[test]
    fn applying_changes_is_one_write_and_tells_the_partner_nothing() {
        let database = partnered();
        send_edits(&database, &me("pat"), "sam", &[block("a.com")], "e1").unwrap();
        let writes = *database.writes.borrow();
        let failed = Failure { edit: None, message: "Delay: denied".to_string() };

        finish_edits(&database, &me("sam"), &["e1-000".to_string()], &json!({ "settings": {} }), &[failed]).unwrap();

        assert_eq!(*database.writes.borrow(), writes + 1);
        assert_eq!(database.at("edits/sam/e1-000"), Value::Null);
        assert!(!database.at("shared/sam/view/appliedAt").is_null());
        assert_eq!(database.at("notifications/pat"), Value::Null);
    }

    #[test]
    fn installed_apps_are_sent_again_only_when_they_change_and_fetched_again_only_then() {
        let database = partnered();
        let mut mine = paired();
        let one = || vec![InstalledApp { display_name: "Game".into(), process_name: "game.exe".into(), path: String::new(), icon: None }];
        publish_apps(&database, &me("sam"), &mut mine, APPS_EVERY_MS * 2, &one).unwrap();
        let writes = *database.writes.borrow();

        publish_apps(&database, &me("sam"), &mut mine, APPS_EVERY_MS * 4, &one).unwrap();
        assert_eq!(*database.writes.borrow(), writes);

        let mut saved = Value::Null;
        let seen = mentee(&database, &me("pat"), "sam", &mut saved).unwrap();
        assert_eq!(seen["apps"][0]["processName"], json!("game.exe"));
        database.update("shared/sam", "token", &json!({ "apps": null })).unwrap();
        let again = mentee(&database, &me("pat"), "sam", &mut saved).unwrap();
        assert_eq!(again["apps"][0]["processName"], json!("game.exe"));

        publish_apps(&database, &me("sam"), &mut mine, APPS_EVERY_MS * 6, &Vec::new).unwrap();
        assert_eq!(mentee(&database, &me("pat"), "sam", &mut saved).unwrap()["apps"], json!([]));
    }

    #[test]
    fn installed_apps_are_shared_with_a_partner_once_an_hour_and_survive_a_sync() {
        let database = partnered();
        let apps = || vec![InstalledApp { display_name: "Game".into(), process_name: "game.exe".into(), path: String::new(), icon: None }];
        let mut alone = state("sam");
        publish_apps(&database, &me("sam"), &mut alone, APPS_EVERY_MS * 2, &apps).unwrap();
        assert_eq!(database.at("shared/sam"), Value::Null);

        let mut mine = paired();
        publish_apps(&database, &me("sam"), &mut mine, APPS_EVERY_MS * 2, &apps).unwrap();
        sync(&database, &me("sam"), &mut mine, &json!({ "settings": {} })).unwrap();
        assert_eq!(database.at("shared/sam/apps")[0]["processName"], json!("game.exe"));

        let none = || -> Vec<InstalledApp> { panic!("listed again too soon") };
        publish_apps(&database, &me("sam"), &mut mine, APPS_EVERY_MS * 2 + 1, &none).unwrap();
    }

    #[test]
    fn the_overview_lists_newest_first_and_clears_out_old_settled_notices() {
        let database = partnered();
        let old = 1000;
        let now = old + STALE_AFTER_MS + 1;
        database
            .update(
                "notifications/pat",
                "token",
                &json!({
                    "done": { "isRequest": false, "at": old },
                    "waiting": { "isRequest": true, "at": old },
                    "new": { "isRequest": false, "at": now }
                }),
            )
            .unwrap();

        let found = overview(&database, &me("pat"), &state("pat"), now).unwrap();

        let ids: Vec<&str> = found.notifications.iter().map(|value| text(value, "id")).collect();
        assert_eq!(ids, ["new", "waiting"]);
        assert_eq!(database.at("notifications/pat/done"), Value::Null);
        assert_eq!(found.mentees, vec![Person { uid: "sam".to_string(), email: "sam@example.com".to_string() }]);
        assert_eq!(found.partner, None);
    }

    #[test]
    fn saved_requests_belong_to_the_account_that_made_them() {
        struct OneFile(RefCell<String>);
        impl Files for OneFile {
            fn read(&self, _: &PathBuf) -> Option<String> {
                Some(self.0.borrow().clone())
            }
            fn write(&self, _: &PathBuf, content: &str) -> Result<(), String> {
                *self.0.borrow_mut() = content.to_string();
                Ok(())
            }
        }
        let files = OneFile(RefCell::default());
        let path = PathBuf::from(r"C:\fake\accountability.json");
        let mut mine = state("sam");
        mine.changes.insert("n1".to_string(), unblock());
        save_state(&files, &path, &mine).unwrap();
        assert_eq!(load_state(&files, &path, "sam"), mine);
        assert_eq!(load_state(&files, &path, "pat"), state("pat"));
    }

    #[test]
    fn syncing_clears_old_handled_notifications() {
        let database = partnered();
        database.update("notifications/sam", "token", &json!({ "old": { "at": 1, "handled": true } })).unwrap();

        sync(&database, &me("sam"), &mut state("sam"), &json!({})).unwrap();

        assert!(database.at("notifications/sam/old").is_null());
    }
}
