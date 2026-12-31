use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::account;
use crate::service::{self, ServiceError};

pub const OP: &str = "pc_account";
pub const TAKEN: &str = "Another account is already signed in on this PC. Log it out first.";
const ACCOUNT_FILE: &str = "account.json";

fn inside_profile(users: &Path, own: &Path) -> Option<PathBuf> {
    let mut parts = own.strip_prefix(users).ok()?.components();
    parts.next()?;
    let inside: PathBuf = parts.collect();
    (inside.file_name()? == ACCOUNT_FILE).then_some(inside)
}

fn taken_by_another(users: &Path, profiles: &[PathBuf], own: &Path, uid: &str, files: &dyn account::Files) -> Option<bool> {
    let inside = inside_profile(users, own)?;
    Some(profiles.iter().map(|profile| profile.join(&inside)).filter(|path| path != own).any(|path| {
        account::load(files, &path).and_then(|held| held.uid).is_some_and(|held| held != uid)
    }))
}

pub fn perform(request: &Value, users: &Path, profiles: &[PathBuf], files: &dyn account::Files) -> Value {
    let text = |key: &str| request.get(key).and_then(Value::as_str).filter(|value| !value.is_empty());
    let (Some(uid), Some(own)) = (text("uid"), text("path")) else {
        return json!({ "ok": false, "error": "missing account" });
    };
    match taken_by_another(users, profiles, Path::new(own), uid, files) {
        Some(taken) => json!({ "ok": true, "taken": taken }),
        None => json!({ "ok": false, "error": "not an account file" }),
    }
}

pub fn users_folder() -> PathBuf {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    PathBuf::from(format!(r"{drive}\Users"))
}

pub fn profiles(users: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(users)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default()
}

fn verdict(sent: Result<Value, ServiceError>) -> Result<(), String> {
    match sent {
        Ok(reply) if reply.get("taken").and_then(Value::as_bool) == Some(true) => Err(TAKEN.to_string()),
        _ => Ok(()),
    }
}

pub fn check(uid: &str, own: &Path) -> Result<(), String> {
    let request = json!({ "op": OP, "uid": uid, "path": own.to_string_lossy() });
    verdict(service::request_at(service::PIPE_NAME, &request))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Memory(RefCell<HashMap<PathBuf, String>>);

    impl account::Files for Memory {
        fn read(&self, path: &PathBuf) -> Option<String> {
            self.0.borrow().get(path).cloned()
        }

        fn write(&self, path: &PathBuf, content: &str) -> Result<(), String> {
            self.0.borrow_mut().insert(path.clone(), content.to_string());
            Ok(())
        }
    }

    const INSIDE: &str = r"AppData\Roaming\app\account.json";

    fn path(user: &str) -> PathBuf {
        Path::new(r"C:\Users").join(user).join(INSIDE)
    }

    fn ask(files: &Memory, own: &Path, uid: &str) -> Value {
        let profiles = [PathBuf::from(r"C:\Users\amy"), PathBuf::from(r"C:\Users\ben")];
        perform(&json!({ "uid": uid, "path": own.to_string_lossy() }), Path::new(r"C:\Users"), &profiles, files)
    }

    fn signed_in(uid: &str) -> String {
        json!({ "method": "google", "uid": uid }).to_string()
    }

    #[test]
    fn a_second_account_is_refused_until_the_first_logs_out() {
        let files = Memory::default();
        account::Files::write(&files, &path("amy"), &signed_in("u1")).unwrap();
        assert_eq!(ask(&files, &path("ben"), "u2")["taken"], true);
        assert_eq!(ask(&files, &path("ben"), "u1")["taken"], false);
        assert_eq!(ask(&files, &path("amy"), "u2")["taken"], false);

        account::Files::write(&files, &path("amy"), "").unwrap();
        assert_eq!(ask(&files, &path("ben"), "u2")["taken"], false);
    }

    #[test]
    fn a_guest_does_not_hold_the_pc() {
        let files = Memory::default();
        account::Files::write(&files, &path("amy"), r#"{"method":"guest"}"#).unwrap();
        assert_eq!(ask(&files, &path("ben"), "u2")["taken"], false);
    }

    #[test]
    fn only_an_account_file_inside_a_profile_is_accepted() {
        let files = Memory::default();
        for bad in [r"C:\Windows\account.json", r"C:\Users\amy\secrets.txt", r"C:\Users\account.json"] {
            assert_eq!(ask(&files, Path::new(bad), "u1")["ok"], false, "{bad}");
        }
    }

    #[test]
    fn only_a_clear_answer_from_the_service_refuses_a_sign_in() {
        assert_eq!(verdict(Ok(json!({ "ok": true, "taken": true }))), Err(TAKEN.to_string()));
        assert!(verdict(Ok(json!({ "ok": true, "taken": false }))).is_ok());
        assert!(verdict(Ok(json!({ "ok": false, "error": "unknown file" }))).is_ok());
        assert!(verdict(Err(ServiceError::Unreachable("off".to_string()))).is_ok());
    }
}
