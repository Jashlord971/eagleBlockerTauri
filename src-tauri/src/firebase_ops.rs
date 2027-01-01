use std::path::PathBuf;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};

use crate::account::{self, Account, Files};
use crate::dpapi::run_crypt;

const DATABASE_URL: &str = "https://eagleblocker-for-pc-default-rtdb.firebaseio.com";
const REFRESH_URL: &str = "https://securetoken.googleapis.com/v1/token";
const DEFAULT_DELAY_MS: u64 = 180_000;
const SCHEMA_VERSION: u64 = 1;
pub const SIGN_IN_ENDED: &str = "the sign-in has ended";
const ENDED_CODES: [&str; 4] = ["TOKEN_EXPIRED", "USER_DISABLED", "USER_NOT_FOUND", "INVALID_REFRESH_TOKEN"];

#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub id_token: String,
    pub refresh_token: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Device {
    pub id: String,
    pub name: String,
}

pub trait Database {
    fn get(&self, path: &str, id_token: &str) -> Result<Value, String>;
    fn update(&self, path: &str, id_token: &str, changes: &Value) -> Result<(), String>;
    fn refresh(&self, refresh_token: &str) -> Result<Session, String>;
}

pub trait Vault {
    fn protect(&self, secret: &str) -> Result<String, String>;
    fn reveal(&self, protected: &str) -> Result<String, String>;
}

pub struct Paths {
    pub account: PathBuf,
    pub session: PathBuf,
}

fn server_time() -> Value {
    json!({ ".sv": "timestamp" })
}

fn default_settings() -> Value {
    json!({
        "delayTimeOutMs": DEFAULT_DELAY_MS,
        crate::CONTENT_KEY: false,
        crate::PROTECTIVE_DNS_KEY: false,
        crate::DNS_STRICT: true,
        "enforceSafeSearch": false,
        crate::WATCHDOG_KEY: false,
        crate::SCREEN_KEY: false,
        "updatedAt": server_time()
    })
}

fn sign_in_changes(existing: &Value, email: &str, device: &Device) -> Value {
    let mut changes = Map::new();
    changes.insert("profile/email".to_string(), json!(email));
    changes.insert(
        "device".to_string(),
        json!({
            "id": device.id,
            "name": device.name,
            "appVersion": env!("CARGO_PKG_VERSION"),
            "signedInAt": server_time(),
            "lastSeenAt": server_time()
        }),
    );
    if existing.get("settings").is_none() {
        changes.insert("settings".to_string(), default_settings());
        changes.insert("profile/createdAt".to_string(), server_time());
        changes.insert("profile/schemaVersion".to_string(), json!(SCHEMA_VERSION));
    }
    Value::Object(changes)
}

const SIGNED_IN_ELSEWHERE: &str = "This account is already signed in somewhere else. Log out there first.";

pub fn record_sign_in(database: &dyn Database, uid: &str, id_token: &str, email: &str, device: &Device) -> Result<bool, String> {
    let path = format!("users/{uid}");
    let existing = database.get(&path, id_token)?;
    if existing["device"]["id"].as_str().is_some_and(|holder| holder != device.id) {
        return Err(SIGNED_IN_ELSEWHERE.to_string());
    }
    database.update(&path, id_token, &sign_in_changes(&existing, email, device))?;
    Ok(existing.get("settings").is_some())
}

pub fn release_device(
    database: &dyn Database,
    files: &dyn Files,
    vault: &dyn Vault,
    paths: &Paths,
    device: &Device,
) -> Result<(), String> {
    change_if_held(database, files, vault, paths, device, json!({ "device": null }))
}

pub fn report_removal(
    database: &dyn Database,
    files: &dyn Files,
    vault: &dyn Vault,
    paths: &Paths,
    device: &Device,
) -> Result<(), String> {
    change_if_held(database, files, vault, paths, device, json!({ "device/removedAt": server_time() }))
}

fn change_if_held(
    database: &dyn Database,
    files: &dyn Files,
    vault: &dyn Vault,
    paths: &Paths,
    device: &Device,
    changes: Value,
) -> Result<(), String> {
    let Some(Account { uid: Some(uid), .. }) = account::load(files, &paths.account) else {
        return Ok(());
    };
    let protected = files.read(&paths.session).ok_or("no saved session")?;
    let session = match database.refresh(&vault.reveal(&protected)?) {
        Err(e) if e == SIGN_IN_ENDED => return Ok(()),
        refreshed => refreshed?,
    };
    save_session(files, vault, &paths.session, &session.refresh_token)?;
    let holder = database.get(&format!("users/{uid}/device/id"), &session.id_token)?;
    if holder.as_str() == Some(device.id.as_str()) {
        database.update(&format!("users/{uid}"), &session.id_token, &changes)?;
    }
    Ok(())
}

pub fn save_session(files: &dyn Files, vault: &dyn Vault, path: &PathBuf, refresh_token: &str) -> Result<(), String> {
    files.write(path, &vault.protect(refresh_token)?)
}

pub fn forget(files: &dyn Files, paths: &Paths) -> Result<(), String> {
    files.write(&paths.account, "")?;
    files.write(&paths.session, "")?;
    crate::live_sync::account_changed();
    Ok(())
}

fn sign_in_ended(status: u16, body: &str) -> bool {
    let reply: Value = serde_json::from_str(body).unwrap_or_default();
    let message = reply["error"]["message"].as_str().unwrap_or_default();
    status == 400 && ENDED_CODES.iter().any(|code| message.starts_with(code))
}

const SEEN_EVERY_MS: u64 = 24 * 60 * 60 * 1000;

pub fn seen_due(seen: Option<u64>, now: u64) -> bool {
    seen.is_none_or(|seen| now.abs_diff(seen) >= SEEN_EVERY_MS)
}

pub fn check_device(
    database: &dyn Database,
    files: &dyn Files,
    vault: &dyn Vault,
    paths: &Paths,
    device: &Device,
    report: &Value,
    reported: &mut Value,
    now: u64,
) -> Result<bool, String> {
    let Some(Account { uid: Some(uid), .. }) = account::load(files, &paths.account) else {
        return Ok(false);
    };
    let protected = files.read(&paths.session).ok_or("no saved session")?;
    let session = match database.refresh(&vault.reveal(&protected)?) {
        Err(e) if e == SIGN_IN_ENDED => {
            forget(files, paths)?;
            return Ok(true);
        }
        refreshed => refreshed?,
    };
    save_session(files, vault, &paths.session, &session.refresh_token)?;
    let held = database.get(&format!("users/{uid}/device"), &session.id_token)?;
    if held["id"].as_str().is_some_and(|holder| holder != device.id) {
        forget(files, paths)?;
        return Ok(true);
    }
    let mut changes = match report.as_object() {
        Some(fields) if report != reported => fields.clone(),
        _ => Default::default(),
    };
    if seen_due(held["lastSeenAt"].as_u64(), now) {
        changes.insert("device/lastSeenAt".to_string(), server_time());
    }
    if changes.is_empty() {
        return Ok(false);
    }
    database.update(&format!("users/{uid}"), &session.id_token, &Value::Object(changes))?;
    *reported = report.clone();
    Ok(false)
}

pub fn device(files: &dyn Files, path: &PathBuf, name: String, random: impl FnOnce() -> Result<[u8; 16], String>) -> Result<Device, String> {
    if let Some(id) = files.read(path).filter(|id| !id.trim().is_empty()) {
        return Ok(Device { id: id.trim().to_string(), name });
    }
    let id = URL_SAFE_NO_PAD.encode(random()?);
    files.write(path, &id)?;
    Ok(Device { id, name })
}

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

static AGENT: Lazy<ureq::Agent> = Lazy::new(|| ureq::AgentBuilder::new().build());

fn read_at(agent: &ureq::Agent, url: &str, id_token: &str) -> Result<String, String> {
    agent
        .get(url)
        .query("auth", id_token)
        .timeout(REQUEST_TIMEOUT)
        .call()
        .map_err(|_| "the database could not be read".to_string())?
        .into_string()
        .map_err(|e| e.to_string())
}

fn write_at(agent: &ureq::Agent, url: &str, id_token: &str, body: &str) -> Result<(), String> {
    let send = || {
        agent
            .patch(url)
            .query("auth", id_token)
            .query("print", "silent")
            .set("Content-Type", "application/json")
            .timeout(REQUEST_TIMEOUT)
            .send_string(body)
    };
    match send() {
        Err(ureq::Error::Transport(_)) => send(),
        answered => answered,
    }
    .map(|_| ())
    .map_err(|_| "the database could not be written".to_string())
}

pub struct Firebase {
    pub api_key: &'static str,
}

impl Database for Firebase {
    fn get(&self, path: &str, id_token: &str) -> Result<Value, String> {
        let text = read_at(&AGENT, &format!("{DATABASE_URL}/{path}.json"), id_token)?;
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    fn update(&self, path: &str, id_token: &str, changes: &Value) -> Result<(), String> {
        write_at(&AGENT, &format!("{DATABASE_URL}/{path}.json"), id_token, &changes.to_string())
    }

    fn refresh(&self, refresh_token: &str) -> Result<Session, String> {
        let text = ureq::post(REFRESH_URL)
            .query("key", self.api_key)
            .timeout(Duration::from_secs(20))
            .send_form(&[("grant_type", "refresh_token"), ("refresh_token", refresh_token)])
            .map_err(|error| {
                if let ureq::Error::Status(status, response) = error {
                    if sign_in_ended(status, &response.into_string().unwrap_or_default()) {
                        return SIGN_IN_ENDED.to_string();
                    }
                }
                "the sign-in could not be renewed".to_string()
            })?
            .into_string()
            .map_err(|e| e.to_string())?;
        let reply: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let field = |key: &str| reply.get(key).and_then(Value::as_str).map(str::to_string);
        match (field("id_token"), field("refresh_token")) {
            (Some(id_token), Some(refresh_token)) => Ok(Session { id_token, refresh_token }),
            _ => Err("Firebase sent an unreadable reply".to_string()),
        }
    }
}

pub struct WindowsVault;

impl Vault for WindowsVault {
    fn protect(&self, secret: &str) -> Result<String, String> {
        Ok(URL_SAFE_NO_PAD.encode(run_crypt(secret.as_bytes(), true)?))
    }

    fn reveal(&self, protected: &str) -> Result<String, String> {
        let bytes = URL_SAFE_NO_PAD.decode(protected.trim()).map_err(|e| e.to_string())?;
        String::from_utf8(run_crypt(&bytes, false)?).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    fn answer(connection: &mut BufReader<std::net::TcpStream>) -> String {
        let (mut head, mut line, mut length) = (String::new(), String::new(), 0);
        while connection.read_line(&mut line).unwrap() > 2 {
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                }
            }
            head.push_str(&line);
            line.clear();
        }
        connection.read_exact(&mut vec![0; length]).unwrap();
        connection.get_mut().write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        head
    }

    fn server(requests_on_each_connection: Vec<usize>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/users.json", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let mut heads = Vec::new();
            for requests in requests_on_each_connection {
                let mut connection = BufReader::new(listener.accept().unwrap().0);
                heads.extend((0..requests).map(|_| answer(&mut connection)));
            }
            heads
        });
        (url, served)
    }

    #[test]
    fn writes_share_one_connection_and_ask_for_nothing_back() {
        let (url, served) = server(vec![2]);
        let agent = ureq::AgentBuilder::new().build();

        write_at(&agent, &url, "token", "{}").unwrap();
        write_at(&agent, &url, "token", r#"{"a":1}"#).unwrap();

        let heads = served.join().unwrap();
        assert!(heads.iter().all(|head| head.starts_with("PATCH ") && head.contains("print=silent")));
    }

    #[test]
    fn a_write_on_a_connection_the_server_closed_is_sent_again() {
        let (url, served) = server(vec![1, 1]);
        let agent = ureq::AgentBuilder::new().build();

        write_at(&agent, &url, "token", "{}").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        write_at(&agent, &url, "token", "{}").unwrap();

        assert_eq!(served.join().unwrap().len(), 2);
    }

    #[derive(Default)]
    struct FakeFiles(RefCell<HashMap<PathBuf, String>>);

    impl Files for FakeFiles {
        fn read(&self, path: &PathBuf) -> Option<String> {
            self.0.borrow().get(path).cloned()
        }

        fn write(&self, path: &PathBuf, content: &str) -> Result<(), String> {
            self.0.borrow_mut().insert(path.clone(), content.to_string());
            Ok(())
        }
    }

    struct FakeVault;

    impl Vault for FakeVault {
        fn protect(&self, secret: &str) -> Result<String, String> {
            Ok(format!("locked:{secret}"))
        }

        fn reveal(&self, protected: &str) -> Result<String, String> {
            protected.strip_prefix("locked:").map(str::to_string).ok_or_else(|| "not protected".to_string())
        }
    }

    #[derive(Default)]
    struct FakeDatabase {
        stored: Value,
        offline: bool,
        rejected: bool,
        updates: RefCell<Vec<(String, Value)>>,
    }

    impl Database for FakeDatabase {
        fn get(&self, _: &str, _: &str) -> Result<Value, String> {
            Ok(self.stored.clone())
        }

        fn update(&self, path: &str, _: &str, changes: &Value) -> Result<(), String> {
            self.updates.borrow_mut().push((path.to_string(), changes.clone()));
            Ok(())
        }

        fn refresh(&self, refresh_token: &str) -> Result<Session, String> {
            if self.offline {
                return Err("offline".to_string());
            }
            if self.rejected {
                return Err(SIGN_IN_ENDED.to_string());
            }
            Ok(Session { id_token: "id".to_string(), refresh_token: format!("{refresh_token}-next") })
        }
    }

    fn this_pc() -> Device {
        Device { id: "this".to_string(), name: "PC".to_string() }
    }

    fn signed_in_files() -> (FakeFiles, Paths) {
        let files = FakeFiles::default();
        let paths = Paths { account: PathBuf::from("account"), session: PathBuf::from("session") };
        files.write(&paths.account, r#"{"method":"google","uid":"u1","email":"person@example.com"}"#).unwrap();
        files.write(&paths.session, "locked:token").unwrap();
        (files, paths)
    }

    #[test]
    fn a_first_sign_in_writes_the_defaults_and_claims_the_device() {
        let database = FakeDatabase::default();

        assert!(!record_sign_in(&database, "u1", "id", "person@example.com", &this_pc()).unwrap());

        let updates = database.updates.borrow();
        let (path, changes) = &updates[0];
        assert_eq!(path, "users/u1");
        assert_eq!(changes["settings"]["delayTimeOutMs"], json!(180_000));
        assert_eq!(changes["settings"][crate::DNS_STRICT], json!(true));
        assert_eq!(changes["settings"][crate::CONTENT_KEY], json!(false));
        assert_eq!(changes["device"]["id"], json!("this"));
        assert_eq!(changes["profile/email"], json!("person@example.com"));
        assert!(changes.get("profile/name").is_none());
    }

    #[test]
    fn a_sign_in_is_refused_while_another_pc_holds_the_account() {
        let stored = json!({ "device": { "id": "other", "name": "DESK" } });
        let database = FakeDatabase { stored, ..FakeDatabase::default() };

        let refused = record_sign_in(&database, "u1", "id", "person@example.com", &this_pc());

        assert_eq!(refused, Err(SIGNED_IN_ELSEWHERE.to_string()));
        assert!(!SIGNED_IN_ELSEWHERE.contains("DESK"));
        assert!(database.updates.borrow().is_empty());
    }

    #[test]
    fn logging_out_frees_the_account_only_from_the_pc_that_holds_it() {
        let (files, paths) = signed_in_files();
        let mine = FakeDatabase { stored: json!("this"), ..FakeDatabase::default() };
        release_device(&mine, &files, &FakeVault, &paths, &this_pc()).unwrap();
        assert_eq!(mine.updates.borrow()[0].1, json!({ "device": null }));

        let theirs = FakeDatabase { stored: json!("other"), ..FakeDatabase::default() };
        release_device(&theirs, &files, &FakeVault, &paths, &this_pc()).unwrap();
        assert!(theirs.updates.borrow().is_empty());

        let offline = FakeDatabase { offline: true, ..FakeDatabase::default() };
        assert!(release_device(&offline, &files, &FakeVault, &paths, &this_pc()).is_err());
    }

    #[test]
    fn an_uninstall_is_reported_only_by_the_pc_that_holds_the_account() {
        let (files, paths) = signed_in_files();
        let mine = FakeDatabase { stored: json!("this"), ..FakeDatabase::default() };
        report_removal(&mine, &files, &FakeVault, &paths, &this_pc()).unwrap();
        assert_eq!(mine.updates.borrow()[0].0, "users/u1");
        assert_eq!(mine.updates.borrow()[0].1, json!({ "device/removedAt": { ".sv": "timestamp" } }));

        let theirs = FakeDatabase { stored: json!("other"), ..FakeDatabase::default() };
        report_removal(&theirs, &files, &FakeVault, &paths, &this_pc()).unwrap();
        assert!(theirs.updates.borrow().is_empty());
    }

    #[test]
    fn logging_out_without_details_needs_no_internet() {
        let files = FakeFiles::default();
        let paths = Paths { account: PathBuf::from("account"), session: PathBuf::from("session") };
        files.write(&paths.account, r#"{"method":"guest"}"#).unwrap();
        let offline = FakeDatabase { offline: true, ..FakeDatabase::default() };

        assert_eq!(release_device(&offline, &files, &FakeVault, &paths, &this_pc()), Ok(()));
        assert!(offline.updates.borrow().is_empty());
    }

    #[test]
    fn a_later_sign_in_on_the_same_pc_keeps_the_saved_settings() {
        let database = FakeDatabase { stored: json!({ "settings": { "delayTimeOutMs": 9 } }), ..FakeDatabase::default() };

        assert!(record_sign_in(&database, "u1", "id", "person@example.com", &this_pc()).unwrap());

        let updates = database.updates.borrow();
        assert!(updates[0].1.get("settings").is_none());
        assert!(updates[0].1.get("profile/createdAt").is_none());
        assert_eq!(updates[0].1["device"]["id"], json!("this"));
    }

    #[test]
    fn a_pc_that_no_longer_holds_the_account_signs_out() {
        let (files, paths) = signed_in_files();
        let database = FakeDatabase { stored: json!({ "id": "other" }), ..FakeDatabase::default() };

        assert_eq!(check(&database, &files, &paths, &Value::Null), Ok(true));

        assert_eq!(account::load(&files, &paths.account), None);
        assert_eq!(files.read(&paths.session).as_deref(), Some(""));
        assert!(database.updates.borrow().is_empty());
    }

    #[test]
    fn the_current_pc_stays_signed_in_and_reports_that_it_was_seen() {
        let (files, paths) = signed_in_files();
        let database = FakeDatabase { stored: json!({ "id": "this" }), ..FakeDatabase::default() };

        let report = json!({ "settings/approvalMode": "delay" });

        assert_eq!(check(&database, &files, &paths, &report), Ok(false));

        assert!(account::load(&files, &paths.account).is_some());
        assert_eq!(files.read(&paths.session).as_deref(), Some("locked:token-next"));
        assert_eq!(database.updates.borrow()[0].0, "users/u1");
        assert_eq!(database.updates.borrow()[0].1["settings/approvalMode"], json!("delay"));
        assert!(database.updates.borrow()[0].1.get("device/lastSeenAt").is_some());
    }

    #[test]
    fn being_offline_does_not_sign_anyone_out() {
        let (files, paths) = signed_in_files();
        let database = FakeDatabase { offline: true, ..FakeDatabase::default() };

        assert!(check(&database, &files, &paths, &Value::Null).is_err());

        assert!(account::load(&files, &paths.account).is_some());
    }

    #[test]
    fn a_rejected_session_signs_this_pc_out() {
        let (files, paths) = signed_in_files();
        let database = FakeDatabase { rejected: true, ..FakeDatabase::default() };

        assert_eq!(check(&database, &files, &paths, &Value::Null), Ok(true));

        assert_eq!(account::load(&files, &paths.account), None);
        assert_eq!(files.read(&paths.session).as_deref(), Some(""));
    }

    const NOW: u64 = 10 * SEEN_EVERY_MS;

    fn check(database: &FakeDatabase, files: &FakeFiles, paths: &Paths, report: &Value) -> Result<bool, String> {
        check_device(database, files, &FakeVault, paths, &this_pc(), report, &mut Value::Null, NOW)
    }

    #[test]
    fn last_seen_is_written_once_a_day_or_alongside_a_changed_report() {
        let (files, paths) = signed_in_files();
        let stored = json!({ "id": "this", "lastSeenAt": NOW - SEEN_EVERY_MS + 1 });
        let database = FakeDatabase { stored, ..FakeDatabase::default() };
        let report = json!({ "settings/approvalMode": "delay" });
        let mut reported = report.clone();
        let mut run = |report: &Value, now: u64| {
            check_device(&database, &files, &FakeVault, &paths, &this_pc(), report, &mut reported, now).unwrap()
        };

        run(&report, NOW);
        assert!(database.updates.borrow().is_empty());

        run(&json!({ "settings/approvalMode": "partner" }), NOW);
        assert_eq!(database.updates.borrow()[0].1, json!({ "settings/approvalMode": "partner" }));

        run(&json!({ "settings/approvalMode": "partner" }), NOW + 1);
        assert_eq!(database.updates.borrow()[1].1, json!({ "device/lastSeenAt": { ".sv": "timestamp" } }));
    }

    #[test]
    fn a_wrong_clock_writes_last_seen_instead_of_skipping_it() {
        assert!(seen_due(None, NOW));
        assert!(seen_due(Some(NOW + SEEN_EVERY_MS), NOW));
        assert!(!seen_due(Some(NOW + 1), NOW));
    }

    #[test]
    fn only_a_rejected_token_counts_as_the_sign_in_ending() {
        for code in ENDED_CODES {
            assert!(sign_in_ended(400, &json!({ "error": { "message": code } }).to_string()), "{code}");
        }
        let expired = json!({ "error": { "message": "TOKEN_EXPIRED" } }).to_string();
        assert!(!sign_in_ended(503, &expired));
        assert!(!sign_in_ended(400, &json!({ "error": { "message": "API key not valid" } }).to_string()));
        assert!(!sign_in_ended(400, "not json"));
    }

    #[test]
    fn the_device_id_is_made_once_and_then_reused() {
        let files = FakeFiles::default();
        let path = PathBuf::from("device");

        let first = device(&files, &path, "PC".to_string(), || Ok([7; 16])).unwrap();
        let second = device(&files, &path, "PC".to_string(), || panic!("made a second id")).unwrap();

        assert_eq!(first, second);
        assert!(!first.id.is_empty());
    }
}
