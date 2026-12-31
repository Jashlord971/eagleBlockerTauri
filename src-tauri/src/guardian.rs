use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const ACCOUNT: &str = "EagleGuardian";
pub const STATE_FILE: &str = "guardian.json";
const FUNCTION_URL: &str = "https://us-central1-eagleblocker-for-pc.cloudfunctions.net/guardian";
const PASSWORD_LENGTH: usize = 24;
const ALPHABETS: [&[u8]; 4] = [b"ABCDEFGHJKLMNPQRSTUVWXYZ", b"abcdefghijkmnpqrstuvwxyz", b"23456789", b"!#%+-=?@"];

#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Debug)]
pub struct State {
    pub uid: String,
    pub user_sid: String,
    pub locked: bool,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Status {
    pub admin: bool,
    pub locked: bool,
    pub other_admins: Vec<String>,
}

pub trait Accounts {
    fn is_admin(&self, user_sid: &str) -> Result<bool, String>;
    fn other_admins(&self, user_sid: &str) -> Result<Vec<String>, String>;
    fn exists(&self) -> Result<bool, String>;
    fn create(&self, password: &str) -> Result<(), String>;
    fn set_password(&self, password: &str) -> Result<(), String>;
    fn works_as_admin(&self, password: &str) -> bool;
    fn delete(&self) -> Result<(), String>;
    fn add_admin(&self, user_sid: &str) -> Result<(), String>;
    fn remove_admin(&self, user_sid: &str) -> Result<(), String>;
}

pub trait Server {
    fn call(&self, data: Value) -> Result<Value, String>;
}

pub trait Store {
    fn load(&self) -> Option<State>;
    fn save(&self, state: &State) -> Result<(), String>;
    fn clear(&self) -> Result<(), String>;
}

pub struct Function {
    pub id_token: String,
}

pub fn result_in(reply: &str) -> Result<Value, String> {
    let mut reply: Value = serde_json::from_str(reply).map_err(|_| "The server sent an unreadable reply".to_string())?;
    if let Some(message) = reply.pointer("/error/message").and_then(Value::as_str) {
        return Err(message.to_string());
    }
    match reply.get_mut("result") {
        Some(result) => Ok(result.take()),
        None => Err("The server sent an unreadable reply".to_string()),
    }
}

pub fn call_function(url: &str, id_token: &str, data: Value) -> Result<Value, String> {
    let sent = ureq::post(url)
        .set("Authorization", &format!("Bearer {id_token}"))
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(30))
        .send_string(&json!({ "data": data }).to_string());
    let response = match sent {
        Ok(response) => response,
        Err(ureq::Error::Status(_, response)) => response,
        Err(_) => return Err("The server could not be reached. Nothing was changed".to_string()),
    };
    result_in(&response.into_string().map_err(|e| e.to_string())?)
}

impl Server for Function {
    fn call(&self, data: Value) -> Result<Value, String> {
        call_function(FUNCTION_URL, &self.id_token, data)
    }
}

pub fn password_from(random: &[u8; PASSWORD_LENGTH]) -> String {
    let all: Vec<u8> = ALPHABETS.concat();
    random
        .iter()
        .enumerate()
        .map(|(position, byte)| {
            let alphabet = ALPHABETS.get(position).copied().unwrap_or(&all);
            char::from(alphabet[usize::from(*byte) % alphabet.len()])
        })
        .collect()
}

pub fn new_password() -> Result<String, String> {
    let mut random = [0u8; PASSWORD_LENGTH];
    getrandom::getrandom(&mut random).map_err(|e| e.to_string())?;
    Ok(password_from(&random))
}

struct Staged {
    id: String,
    uid: String,
}

fn stage(server: &dyn Server, password: &str) -> Result<Staged, String> {
    let reply = server.call(json!({ "action": "stage", "password": password }))?;
    let text = |key: &str| reply.get(key).and_then(Value::as_str).filter(|value| !value.is_empty()).map(str::to_string);
    match (text("id"), text("uid")) {
        (Some(id), Some(uid)) => Ok(Staged { id, uid }),
        _ => Err("The server did not confirm that the password was stored".to_string()),
    }
}

fn promote(server: &dyn Server, id: &str, delay_ms: u64) -> Result<(), String> {
    let reply = server.call(json!({ "action": "promote", "id": id, "delayMs": delay_ms }))?;
    match reply.get("locked").and_then(Value::as_bool) {
        Some(true) => Ok(()),
        _ => Err("The server did not confirm the password".to_string()),
    }
}

pub fn status(accounts: &dyn Accounts, store: &dyn Store, user_sid: &str) -> Result<Status, String> {
    Ok(Status {
        admin: accounts.is_admin(user_sid)?,
        locked: store.load().is_some_and(|state| state.locked),
        other_admins: accounts.other_admins(user_sid)?,
    })
}

fn lock_steps(
    accounts: &dyn Accounts,
    server: &dyn Server,
    store: &dyn Store,
    state: &State,
    id: &str,
    delay_ms: u64,
    password: &str,
) -> Result<(), String> {
    if accounts.exists()? {
        accounts.set_password(password)?;
    } else {
        accounts.create(password)?;
    }
    if !accounts.works_as_admin(password) {
        return Err("The new administrator account could not be tested. Your account was not changed".to_string());
    }
    promote(server, id, delay_ms)?;
    store.save(&State { locked: true, ..state.clone() })?;
    accounts.remove_admin(&state.user_sid)
}

pub fn setup(
    accounts: &dyn Accounts,
    server: &dyn Server,
    store: &dyn Store,
    user_sid: &str,
    delay_ms: u64,
    password: &str,
) -> Result<(), String> {
    let earlier = store.load();
    if !accounts.is_admin(user_sid)? {
        return Err(match earlier {
            Some(state) if state.locked => "Uninstall protection is already on".to_string(),
            _ => "This Windows account is not an administrator, so there is nothing to lock".to_string(),
        });
    }
    if earlier.is_none() && accounts.exists()? {
        return Err(format!("A Windows account called {ACCOUNT} already exists. Remove it first"));
    }
    let staged = stage(server, password)?;
    let state = State { uid: staged.uid, user_sid: user_sid.to_string(), locked: false };
    store.save(&state)?;
    lock_steps(accounts, server, store, &state, &staged.id, delay_ms, password).inspect_err(|_| {
        if accounts.is_admin(user_sid).unwrap_or(false) {
            let _ = accounts.delete();
            let _ = store.clear();
        }
    })
}

fn locked_state(store: &dyn Store, user_sid: &str) -> Result<State, String> {
    let state = store.load().filter(|state| state.locked).ok_or("Uninstall protection is not on")?;
    if state.user_sid != user_sid {
        return Err("Only the protected Windows account can do this".to_string());
    }
    Ok(state)
}

pub fn renew(
    accounts: &dyn Accounts,
    server: &dyn Server,
    store: &dyn Store,
    user_sid: &str,
    delay_ms: u64,
    password: &str,
) -> Result<(), String> {
    let state = locked_state(store, user_sid)?;
    let staged = stage(server, password)?;
    if staged.uid != state.uid {
        return Err("Sign in with the Google account that turned protection on".to_string());
    }
    accounts.set_password(password)?;
    if !accounts.works_as_admin(password) {
        return Err("The new password could not be tested. Both the old and new ones are still stored".to_string());
    }
    promote(server, &staged.id, delay_ms)
}

pub fn restore(accounts: &dyn Accounts, server: &dyn Server, store: &dyn Store, user_sid: &str) -> Result<(), String> {
    locked_state(store, user_sid)?;
    let reply = server.call(json!({ "action": "status" }))?;
    if reply.pointer("/request/ready").and_then(Value::as_bool) != Some(true) {
        return Err("Wait for your delay or your partner's approval first".to_string());
    }
    accounts.add_admin(user_sid)?;
    if !accounts.is_admin(user_sid)? {
        return Err("Your account could not be made an administrator again".to_string());
    }
    accounts.delete()?;
    let _ = server.call(json!({ "action": "close" }));
    store.clear()
}

pub const PREFIX: &str = "guardian_";

pub fn perform(
    op: &str,
    accounts: &dyn Accounts,
    server: &dyn Server,
    store: &dyn Store,
    user_sid: Option<&str>,
    delay_ms: u64,
    password: impl FnOnce() -> Result<String, String>,
) -> Value {
    let done = |result: Result<(), String>| match result {
        Ok(()) => json!({ "ok": true }),
        Err(error) => json!({ "ok": false, "error": error }),
    };
    let Some(user_sid) = user_sid else {
        return done(Err("The Windows account asking could not be identified".to_string()));
    };
    match op.strip_prefix(PREFIX) {
        Some("status") => match status(accounts, store, user_sid) {
            Ok(found) => json!({ "ok": true, "admin": found.admin, "locked": found.locked, "other_admins": found.other_admins }),
            Err(error) => done(Err(error)),
        },
        Some("setup") => done(password().and_then(|password| setup(accounts, server, store, user_sid, delay_ms, &password))),
        Some("renew") => done(password().and_then(|password| renew(accounts, server, store, user_sid, delay_ms, &password))),
        Some("restore") => done(restore(accounts, server, store, user_sid)),
        _ => done(Err("unknown operation".to_string())),
    }
}

#[cfg(test)]
pub struct Untouchable;

#[cfg(test)]
impl Accounts for Untouchable {
    fn is_admin(&self, _: &str) -> Result<bool, String> {
        Err("tests never look at real accounts".to_string())
    }

    fn other_admins(&self, _: &str) -> Result<Vec<String>, String> {
        Err("tests never look at real accounts".to_string())
    }

    fn exists(&self) -> Result<bool, String> {
        Err("tests never look at real accounts".to_string())
    }

    fn create(&self, _: &str) -> Result<(), String> {
        Err("tests never change real accounts".to_string())
    }

    fn set_password(&self, _: &str) -> Result<(), String> {
        Err("tests never change real accounts".to_string())
    }

    fn works_as_admin(&self, _: &str) -> bool {
        false
    }

    fn delete(&self) -> Result<(), String> {
        Err("tests never change real accounts".to_string())
    }

    fn add_admin(&self, _: &str) -> Result<(), String> {
        Err("tests never change real accounts".to_string())
    }

    fn remove_admin(&self, _: &str) -> Result<(), String> {
        Err("tests never change real accounts".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const PASSWORD: &str = "Aa2!aaaaaaaaaaaaaaaaaaaa";

    #[derive(Default)]
    struct Pc {
        admin: Cell<bool>,
        guardian: RefCell<Option<String>>,
        fail: Cell<&'static str>,
        log: RefCell<Vec<&'static str>>,
    }

    impl Pc {
        fn with_admin_user() -> Pc {
            let pc = Pc::default();
            pc.admin.set(true);
            pc
        }

        fn step(&self, name: &'static str) -> Result<(), String> {
            self.log.borrow_mut().push(name);
            if self.fail.get() == name {
                return Err(format!("{name} failed"));
            }
            Ok(())
        }
    }

    impl Accounts for Pc {
        fn is_admin(&self, _: &str) -> Result<bool, String> {
            Ok(self.admin.get())
        }

        fn other_admins(&self, _: &str) -> Result<Vec<String>, String> {
            Ok(vec!["Other".to_string()])
        }

        fn exists(&self) -> Result<bool, String> {
            Ok(self.guardian.borrow().is_some())
        }

        fn create(&self, password: &str) -> Result<(), String> {
            self.step("create")?;
            *self.guardian.borrow_mut() = Some(password.to_string());
            Ok(())
        }

        fn set_password(&self, password: &str) -> Result<(), String> {
            self.step("set_password")?;
            *self.guardian.borrow_mut() = Some(password.to_string());
            Ok(())
        }

        fn works_as_admin(&self, password: &str) -> bool {
            self.step("test").is_ok() && self.guardian.borrow().as_deref() == Some(password)
        }

        fn delete(&self) -> Result<(), String> {
            self.step("delete")?;
            *self.guardian.borrow_mut() = None;
            Ok(())
        }

        fn add_admin(&self, _: &str) -> Result<(), String> {
            self.step("add_admin")?;
            self.admin.set(true);
            Ok(())
        }

        fn remove_admin(&self, _: &str) -> Result<(), String> {
            self.step("remove_admin")?;
            self.admin.set(false);
            Ok(())
        }
    }

    #[derive(Default)]
    struct Cloud {
        fail: &'static str,
        ready: bool,
        uid: &'static str,
        calls: RefCell<Vec<Value>>,
    }

    impl Cloud {
        fn actions(&self) -> Vec<String> {
            self.calls.borrow().iter().map(|call| call["action"].as_str().unwrap().to_string()).collect()
        }
    }

    impl Server for Cloud {
        fn call(&self, data: Value) -> Result<Value, String> {
            self.calls.borrow_mut().push(data.clone());
            let action = data["action"].as_str().unwrap();
            if action == self.fail {
                return Err(format!("{action} failed"));
            }
            let uid = if self.uid.is_empty() { "me" } else { self.uid };
            Ok(match action {
                "stage" => json!({ "id": "p1", "uid": uid }),
                "promote" => json!({ "locked": true }),
                "status" => json!({ "request": { "ready": self.ready } }),
                _ => json!({}),
            })
        }
    }

    #[derive(Default)]
    struct Memory(RefCell<Option<State>>);

    impl Store for Memory {
        fn load(&self) -> Option<State> {
            self.0.borrow().clone()
        }

        fn save(&self, state: &State) -> Result<(), String> {
            *self.0.borrow_mut() = Some(state.clone());
            Ok(())
        }

        fn clear(&self) -> Result<(), String> {
            *self.0.borrow_mut() = None;
            Ok(())
        }
    }

    fn locked() -> (Pc, Memory) {
        let (pc, store) = (Pc::with_admin_user(), Memory::default());
        setup(&pc, &Cloud::default(), &store, "S-1", 500, PASSWORD).unwrap();
        pc.log.borrow_mut().clear();
        (pc, store)
    }

    #[test]
    fn setup_stores_creates_tests_confirms_and_only_then_locks() {
        let (pc, cloud, store) = (Pc::with_admin_user(), Cloud::default(), Memory::default());

        setup(&pc, &cloud, &store, "S-1", 500, PASSWORD).unwrap();

        assert_eq!(*pc.log.borrow(), ["create", "test", "remove_admin"]);
        assert_eq!(cloud.actions(), ["stage", "promote"]);
        assert_eq!(cloud.calls.borrow()[1]["delayMs"], json!(500));
        assert!(!pc.admin.get());
        assert_eq!(store.load(), Some(State { uid: "me".to_string(), user_sid: "S-1".to_string(), locked: true }));
    }

    #[test]
    fn nothing_changes_when_the_password_cannot_be_stored_first() {
        let (pc, store) = (Pc::with_admin_user(), Memory::default());

        assert!(setup(&pc, &Cloud { fail: "stage", ..Cloud::default() }, &store, "S-1", 0, PASSWORD).is_err());

        assert!(pc.log.borrow().is_empty());
        assert!(pc.admin.get());
        assert_eq!(store.load(), None);
    }

    #[test]
    fn any_later_failure_leaves_the_user_an_administrator_and_removes_the_new_account() {
        for (windows, server) in [("create", ""), ("test", ""), ("", "promote"), ("remove_admin", "")] {
            let (pc, store) = (Pc::with_admin_user(), Memory::default());
            pc.fail.set(windows);
            let cloud = Cloud { fail: server, ..Cloud::default() };

            assert!(setup(&pc, &cloud, &store, "S-1", 0, PASSWORD).is_err(), "{windows}{server}");

            assert!(pc.admin.get(), "{windows}{server}");
            assert_eq!(*pc.guardian.borrow(), None, "{windows}{server}");
            assert_eq!(store.load(), None, "{windows}{server}");
        }
    }

    #[test]
    fn setup_refuses_a_standard_user_a_second_run_and_a_strangers_account() {
        let store = Memory::default();
        assert!(setup(&Pc::default(), &Cloud::default(), &store, "S-1", 0, PASSWORD).is_err());

        let pc = Pc::with_admin_user();
        *pc.guardian.borrow_mut() = Some("theirs".to_string());
        assert!(setup(&pc, &Cloud::default(), &store, "S-1", 0, PASSWORD).is_err());
        assert_eq!(pc.guardian.borrow().as_deref(), Some("theirs"));

        let (pc, store) = locked();
        let cloud = Cloud::default();
        assert!(setup(&pc, &cloud, &store, "S-1", 0, PASSWORD).is_err());
        assert!(cloud.calls.borrow().is_empty());
    }

    #[test]
    fn a_lock_interrupted_before_the_demotion_can_be_run_again() {
        let (pc, store) = locked();
        pc.admin.set(true);

        setup(&pc, &Cloud::default(), &store, "S-1", 0, PASSWORD).unwrap();

        assert_eq!(*pc.log.borrow(), ["set_password", "test", "remove_admin"]);
        assert!(!pc.admin.get());
    }

    #[test]
    fn renewing_stores_the_new_password_before_windows_gets_it() {
        let (pc, store) = locked();
        let cloud = Cloud::default();

        renew(&pc, &cloud, &store, "S-1", 9, "Bb3?bbbbbbbbbbbbbbbbbbbb").unwrap();

        assert_eq!(cloud.actions(), ["stage", "promote"]);
        assert_eq!(*pc.log.borrow(), ["set_password", "test"]);

        pc.log.borrow_mut().clear();
        assert!(renew(&pc, &Cloud { fail: "stage", ..Cloud::default() }, &store, "S-1", 9, PASSWORD).is_err());
        assert!(renew(&pc, &Cloud { uid: "other", ..Cloud::default() }, &store, "S-1", 9, PASSWORD).is_err());
        assert!(renew(&pc, &cloud, &store, "S-2", 9, PASSWORD).is_err());
        assert!(pc.log.borrow().is_empty());
    }

    #[test]
    fn restoring_needs_the_servers_release_and_the_same_windows_account() {
        let (pc, store) = locked();
        assert!(restore(&pc, &Cloud::default(), &store, "S-1").is_err());
        assert!(restore(&pc, &Cloud { ready: true, ..Cloud::default() }, &store, "S-2").is_err());
        assert!(!pc.admin.get());

        let cloud = Cloud { ready: true, ..Cloud::default() };
        restore(&pc, &cloud, &store, "S-1").unwrap();

        assert!(pc.admin.get());
        assert_eq!(*pc.log.borrow(), ["add_admin", "delete"]);
        assert_eq!(cloud.actions(), ["status", "close"]);
        assert_eq!(store.load(), None);
    }

    #[test]
    fn the_guardian_is_kept_if_the_user_cannot_be_made_administrator_again() {
        let (pc, store) = locked();
        pc.fail.set("add_admin");

        assert!(restore(&pc, &Cloud { ready: true, ..Cloud::default() }, &store, "S-1").is_err());

        assert!(pc.guardian.borrow().is_some());
        assert!(store.load().is_some());
    }

    #[test]
    fn requests_are_answered_without_ever_returning_the_password() {
        let (pc, store) = (Pc::with_admin_user(), Memory::default());
        let cloud = Cloud::default();
        let ask = |op: &str, sid: Option<&str>| perform(op, &pc, &cloud, &store, sid, 7, || Ok(PASSWORD.to_string()));

        assert_eq!(ask("guardian_setup", None)["ok"], json!(false));
        assert_eq!(ask("guardian_nonsense", Some("S-1"))["ok"], json!(false));
        assert!(pc.log.borrow().is_empty());
        assert_eq!(ask("guardian_setup", Some("S-1")), json!({ "ok": true }));
        let status = ask("guardian_status", Some("S-1"));
        assert_eq!((&status["admin"], &status["locked"]), (&json!(false), &json!(true)));
        assert!(!status.to_string().contains(PASSWORD));
    }

    #[test]
    fn status_says_who_is_an_administrator() {
        let (pc, store) = locked();
        assert_eq!(
            status(&pc, &store, "S-1"),
            Ok(Status { admin: false, locked: true, other_admins: vec!["Other".to_string()] })
        );
    }

    #[test]
    fn passwords_are_long_and_use_every_kind_of_character() {
        let password = password_from(&[200; PASSWORD_LENGTH]);
        assert_eq!(password.len(), PASSWORD_LENGTH);
        for alphabet in ALPHABETS {
            assert!(password.bytes().any(|byte| alphabet.contains(&byte)), "{password}");
        }
        assert_ne!(new_password().unwrap(), new_password().unwrap());
    }

    #[test]
    fn server_replies_are_read_and_errors_passed_on() {
        assert_eq!(result_in(r#"{"result":{"locked":true}}"#), Ok(json!({ "locked": true })));
        assert_eq!(result_in(r#"{"error":{"message":"Too many"}}"#), Err("Too many".to_string()));
        assert!(result_in("<html>").is_err());
        assert!(result_in("{}").is_err());
    }
}
