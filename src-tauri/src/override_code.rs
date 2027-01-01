use std::path::PathBuf;

use serde_json::{json, Value};

use crate::account::Files;
use crate::firebase_ops::Database;

pub const STATE_FILE: &str = "overrideAttempts.json";
const CODES: &str = "overrideCodes";
const CODE_LENGTH: usize = 8;
const MAX_ATTEMPTS: u64 = 3;
const WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

fn used(files: &dyn Files, path: &PathBuf, now: u64) -> u64 {
    let state: Value = files.read(path).and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    let last = state["lastAt"].as_u64().unwrap_or(0);
    if now.saturating_sub(last) > WINDOW_MS {
        return 0;
    }
    state["used"].as_u64().unwrap_or(0)
}

pub fn attempts_left(files: &dyn Files, path: &PathBuf, now: u64) -> u64 {
    MAX_ATTEMPTS.saturating_sub(used(files, path, now))
}

fn stored_code(value: &Value) -> Option<String> {
    value.as_str().map(str::to_string).or_else(|| value.as_u64().map(|number| number.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub fn redeem(
    database: &dyn Database,
    files: &dyn Files,
    path: &PathBuf,
    uid: &str,
    token: &str,
    entered: &str,
    now: u64,
    apply: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    redeem_from(CODES, database, files, path, uid, token, entered, now, apply)
}

#[allow(clippy::too_many_arguments)]
pub fn redeem_from(
    codes: &str,
    database: &dyn Database,
    files: &dyn Files,
    path: &PathBuf,
    uid: &str,
    token: &str,
    entered: &str,
    now: u64,
    apply: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let entered = entered.trim();
    if entered.len() != CODE_LENGTH || !entered.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("The code must be exactly 8 digits.".to_string());
    }
    if attempts_left(files, path, now) == 0 {
        return Err("Too many failed attempts. Please try again tomorrow.".to_string());
    }
    let stored = database.get(&format!("{codes}/{uid}"), token)?;
    files.write(path, &json!({ "used": used(files, path, now) + 1, "lastAt": now }).to_string())?;
    if stored_code(&stored).as_deref() != Some(entered) {
        let left = attempts_left(files, path, now);
        return Err(format!("Invalid code. {left} attempts remaining."));
    }
    database.update(codes, token, &json!({ uid: null }))?;
    apply()?;
    files.write(path, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firebase_ops::Session;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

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

    #[derive(Default)]
    struct FakeDatabase {
        code: RefCell<Value>,
        offline: Cell<bool>,
        read_only: Cell<bool>,
    }

    impl Database for FakeDatabase {
        fn get(&self, path: &str, _: &str) -> Result<Value, String> {
            assert_eq!(path, "overrideCodes/u1");
            if self.offline.get() {
                return Err("the database could not be read".to_string());
            }
            Ok(self.code.borrow().clone())
        }

        fn update(&self, path: &str, _: &str, changes: &Value) -> Result<(), String> {
            assert_eq!(path, "overrideCodes");
            assert_eq!(changes, &json!({ "u1": null }));
            if self.read_only.get() {
                return Err("the database could not be written".to_string());
            }
            *self.code.borrow_mut() = Value::Null;
            Ok(())
        }

        fn refresh(&self, _: &str) -> Result<Session, String> {
            Err("not used".to_string())
        }
    }

    fn issued(code: Value) -> FakeDatabase {
        let database = FakeDatabase::default();
        *database.code.borrow_mut() = code;
        database
    }

    fn try_code(database: &FakeDatabase, files: &FakeFiles, entered: &str, now: u64, applied: &Cell<u32>) -> Result<(), String> {
        redeem(database, files, &PathBuf::from("attempts"), "u1", "token", entered, now, || {
            applied.set(applied.get() + 1);
            Ok(())
        })
    }

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn the_right_code_works_once() {
        for code in [json!("12345678"), json!(12345678)] {
            let (database, files, applied) = (issued(code), FakeFiles::default(), Cell::new(0));
            assert_eq!(try_code(&database, &files, " 12345678 ", NOW, &applied), Ok(()));
            assert_eq!(applied.get(), 1);
            assert!(try_code(&database, &files, "12345678", NOW, &applied).is_err());
            assert_eq!(applied.get(), 1);
        }
    }

    #[test]
    fn three_wrong_codes_lock_it_for_a_day() {
        let (database, files, applied) = (issued(json!("12345678")), FakeFiles::default(), Cell::new(0));
        for left in [2, 1, 0] {
            let error = try_code(&database, &files, "00000000", NOW, &applied).unwrap_err();
            assert_eq!(error, format!("Invalid code. {left} attempts remaining."));
        }
        assert!(try_code(&database, &files, "12345678", NOW + 1000, &applied).unwrap_err().starts_with("Too many"));
        assert_eq!(applied.get(), 0);
        assert_eq!(try_code(&database, &files, "12345678", NOW + WINDOW_MS + 1, &applied), Ok(()));
    }

    #[test]
    fn nothing_is_accepted_when_no_code_was_issued() {
        let (database, files, applied) = (issued(Value::Null), FakeFiles::default(), Cell::new(0));
        assert!(try_code(&database, &files, "12345678", NOW, &applied).is_err());
        assert_eq!(applied.get(), 0);
    }

    #[test]
    fn a_badly_typed_code_or_no_connection_does_not_use_up_an_attempt() {
        let (database, files, applied) = (issued(json!("12345678")), FakeFiles::default(), Cell::new(0));
        for entered in ["", "1234567", "123456789", "1234567a"] {
            assert!(try_code(&database, &files, entered, NOW, &applied).is_err());
        }
        database.offline.set(true);
        assert!(try_code(&database, &files, "12345678", NOW, &applied).is_err());
        assert_eq!(attempts_left(&files, &PathBuf::from("attempts"), NOW), 3);
    }

    #[test]
    fn the_delay_stays_when_the_code_cannot_be_marked_as_used() {
        let (database, files, applied) = (issued(json!("12345678")), FakeFiles::default(), Cell::new(0));
        database.read_only.set(true);
        assert!(try_code(&database, &files, "12345678", NOW, &applied).is_err());
        assert_eq!(applied.get(), 0);
    }

    #[test]
    fn the_account_holder_cannot_give_themselves_a_code() {
        let rules: Value = serde_json::from_str(include_str!("../../firebase/database.rules.json")).unwrap();
        let codes = &rules["rules"][CODES]["$uid"];
        assert_eq!(codes[".write"], json!("auth != null && auth.uid === $uid && !newData.exists()"));
        assert!(rules["rules"][CODES].get(".write").is_none());
    }
}
