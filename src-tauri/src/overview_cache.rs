use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};

use crate::account::Files;
use crate::firebase_ops::{Database, Session};

pub const FILE: &str = "overview_cache.json";
pub const ROOTS: [&str; 3] = ["partnerships", "mentees", "notifications"];
const TTL_MS: u64 = 24 * 60 * 60 * 1000;

static WRITING: Mutex<()> = Mutex::new(());

fn load(files: &dyn Files, path: &PathBuf, uid: &str) -> Value {
    files
        .read(path)
        .and_then(|content| serde_json::from_str::<Value>(&content).ok())
        .filter(|cache| cache["uid"] == uid)
        .unwrap_or_else(|| json!({ "uid": uid, "roots": {} }))
}

pub fn store(files: &dyn Files, path: &PathBuf, uid: &str, root: &str, tree: &Value, now: u64) -> Result<(), String> {
    if !ROOTS.contains(&root) {
        return Ok(());
    }
    let _guard = WRITING.lock().map_err(|e| e.to_string())?;
    let mut cache = load(files, path, uid);
    cache["roots"][root] = json!({ "at": now, "tree": tree });
    files.write(path, &cache.to_string())
}

pub struct Cached {
    uid: String,
    roots: Value,
}

pub fn fresh(files: &dyn Files, path: &PathBuf, uid: &str, now: u64) -> Option<Cached> {
    let roots = load(files, path, uid)["roots"].take();
    ROOTS
        .iter()
        .all(|root| roots[*root]["at"].as_u64().is_some_and(|at| now.saturating_sub(at) <= TTL_MS))
        .then(|| Cached { uid: uid.to_string(), roots })
}

impl Database for Cached {
    fn get(&self, path: &str, _id_token: &str) -> Result<Value, String> {
        let (root, uid) = path.split_once('/').unwrap_or((path, ""));
        if !ROOTS.contains(&root) || uid != self.uid {
            return Err(format!("'{path}' is not cached"));
        }
        Ok(self.roots[root]["tree"].clone())
    }

    fn update(&self, _path: &str, _id_token: &str, _changes: &Value) -> Result<(), String> {
        Ok(())
    }

    fn refresh(&self, _refresh_token: &str) -> Result<Session, String> {
        Err("the cache cannot sign in".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeFiles(RefCell<Option<String>>);

    impl Files for FakeFiles {
        fn read(&self, _path: &PathBuf) -> Option<String> {
            self.0.borrow().clone()
        }

        fn write(&self, _path: &PathBuf, content: &str) -> Result<(), String> {
            *self.0.borrow_mut() = Some(content.to_string());
            Ok(())
        }
    }

    fn filled(at: u64) -> FakeFiles {
        let files = FakeFiles::default();
        for root in ROOTS {
            store(&files, &PathBuf::new(), "sam", root, &json!({ "root": root }), at).unwrap();
        }
        files
    }

    #[test]
    fn it_answers_from_what_the_listeners_stored() {
        let cached = fresh(&filled(100), &PathBuf::new(), "sam", 100 + TTL_MS).unwrap();
        assert_eq!(cached.get("mentees/sam", "").unwrap(), json!({ "root": "mentees" }));
        assert!(cached.get("mentees/pat", "").is_err());
        assert!(cached.get("shared/sam", "").is_err());
    }

    #[test]
    fn a_later_change_replaces_the_cached_one() {
        let files = filled(100);
        store(&files, &PathBuf::new(), "sam", "mentees", &Value::Null, 200).unwrap();
        let cached = fresh(&files, &PathBuf::new(), "sam", 200).unwrap();
        assert_eq!(cached.get("mentees/sam", "").unwrap(), Value::Null);
    }

    #[test]
    fn it_is_not_used_when_old_incomplete_or_for_another_account() {
        let path = PathBuf::new();
        assert!(fresh(&filled(100), &path, "sam", 101 + TTL_MS).is_none());
        assert!(fresh(&filled(100), &path, "pat", 100).is_none());
        let files = FakeFiles::default();
        store(&files, &path, "sam", "mentees", &Value::Null, 100).unwrap();
        store(&files, &path, "sam", "users", &Value::Null, 100).unwrap();
        assert!(fresh(&files, &path, "sam", 100).is_none());
    }
}
