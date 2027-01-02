use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{Map, Value};

use crate::firebase_ops::{Database, Session};
use crate::live_sync::{segments, set_at};

pub static HEARD: Store = Store::new();

const OWN: [&str; 4] = ["users", "partnerships", "mentees", "edits"];
const CHANGED_BY_OTHERS: [&str; 3] = ["partnerships", "mentees", "edits"];

#[derive(Default)]
struct Kept {
    trees: BTreeMap<String, Value>,
    owner: Option<String>,
    forgotten: u64,
}

pub struct Store(Mutex<Kept>);

impl Store {
    pub const fn new() -> Store {
        Store(Mutex::new(Kept { trees: BTreeMap::new(), owner: None, forgotten: 0 }))
    }

    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn keep(&self, path: &str, tree: &Value) {
        self.kept().trees.insert(path.to_string(), tree.clone());
    }

    pub fn forget(&self, path: &str) {
        let mut kept = self.kept();
        kept.trees.remove(path);
        kept.forgotten += 1;
    }

    pub fn own(&self, uid: Option<&str>) {
        let mut kept = self.kept();
        kept.trees.clear();
        kept.owner = uid.map(str::to_string);
        kept.forgotten += 1;
    }

    pub fn changed_by_others(&self, uid: &str) {
        for root in CHANGED_BY_OTHERS {
            self.forget(&format!("{root}/{uid}"));
        }
    }

    fn owns(&self, parts: &[&str]) -> bool {
        parts.len() >= 2 && OWN.contains(&parts[0]) && self.kept().owner.as_deref() == Some(parts[1])
    }

    fn read(&self, path: &str) -> Option<Value> {
        let wanted = segments(path);
        let kept = self.kept();
        let depth = (2..=wanted.len()).rev().find(|depth| kept.trees.contains_key(&wanted[..*depth].join("/")))?;
        Some(dig(&kept.trees[&wanted[..depth].join("/")], &wanted[depth..]))
    }

    fn keep_unless_changed(&self, path: &str, tree: &Value, seen: u64) {
        let mut kept = self.kept();
        if kept.forgotten == seen {
            kept.trees.insert(path.to_string(), tree.clone());
        }
    }

    fn write(&self, path: &str, changes: &Value, now: u64) {
        let mut kept = self.kept();
        for (key, value) in changes.as_object().into_iter().flatten() {
            let full: Vec<&str> = segments(path).into_iter().chain(segments(key)).collect();
            if full.len() < 2 {
                continue;
            }
            if let Some(tree) = kept.trees.get_mut(&full[..2].join("/")) {
                set_at(tree, &full[2..], stamped(value, now));
            }
        }
    }
}

fn dig(tree: &Value, parts: &[&str]) -> Value {
    as_fetched(parts.iter().fold(tree, |found, part| &found[*part]))
}

fn guards_the_account(parts: &[&str]) -> bool {
    parts.first() == Some(&"users") && parts.get(2) == Some(&"device")
}

fn stamped(value: &Value, now: u64) -> Value {
    match value.as_object() {
        Some(fields) if fields.get(".sv").is_some() => Value::from(now),
        Some(fields) => Value::Object(fields.iter().map(|(key, value)| (key.clone(), stamped(value, now))).collect::<Map<_, _>>()),
        None => value.clone(),
    }
}

fn as_fetched(value: &Value) -> Value {
    match value {
        Value::Object(fields) => {
            let indexes: Option<Vec<usize>> = fields.keys().map(|key| key.parse().ok()).collect();
            match indexes.filter(|found| found.iter().max().is_some_and(|last| *last < found.len() * 2)) {
                Some(found) => {
                    let last = found.into_iter().max().unwrap_or_default();
                    Value::Array((0..=last).map(|index| fields.get(&index.to_string()).map(as_fetched).unwrap_or_default()).collect())
                }
                None => Value::Object(fields.iter().map(|(key, value)| (key.clone(), as_fetched(value))).collect()),
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(as_fetched).collect()),
        _ => value.clone(),
    }
}

pub struct Held<'a>(pub &'a Store);

impl Database for Held<'_> {
    fn get(&self, path: &str, _id_token: &str) -> Result<Value, String> {
        self.0.read(path).ok_or_else(|| "not held in memory".to_string())
    }

    fn update(&self, _path: &str, _id_token: &str, _changes: &Value) -> Result<(), String> {
        Err("memory cannot be written to".to_string())
    }

    fn refresh(&self, _refresh_token: &str) -> Result<Session, String> {
        Err("memory has no session".to_string())
    }
}

pub struct Live<'a, D: Database> {
    pub real: D,
    pub heard: &'a Store,
}

impl<D: Database> Database for Live<'_, D> {
    fn get(&self, path: &str, id_token: &str) -> Result<Value, String> {
        let parts = segments(path);
        if guards_the_account(&parts) {
            let found = self.real.get(path, id_token)?;
            let mut kept = self.heard.kept();
            if let Some(tree) = kept.trees.get_mut(&parts[..2].join("/")) {
                set_at(tree, &parts[2..], found.clone());
            }
            return Ok(found);
        }
        if let Some(found) = self.heard.read(path) {
            return Ok(found);
        }
        if !self.heard.owns(&parts) {
            return self.real.get(path, id_token);
        }
        let seen = self.heard.kept().forgotten;
        let base = parts[..2].join("/");
        let tree = self.real.get(&base, id_token)?;
        self.heard.keep_unless_changed(&base, &tree, seen);
        Ok(dig(&tree, &parts[2..]))
    }

    fn update(&self, path: &str, id_token: &str, changes: &Value) -> Result<(), String> {
        self.real.update(path, id_token, changes)?;
        self.heard.write(path, changes, crate::accountability::now_ms());
        Ok(())
    }

    fn refresh(&self, refresh_token: &str) -> Result<Session, String> {
        self.real.refresh(refresh_token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::Cell;

    #[derive(Default)]
    struct Counted {
        reads: Cell<u32>,
    }

    impl Database for Counted {
        fn get(&self, _: &str, _: &str) -> Result<Value, String> {
            self.reads.set(self.reads.get() + 1);
            Ok(json!("fetched"))
        }

        fn update(&self, _: &str, _: &str, _: &Value) -> Result<(), String> {
            Ok(())
        }

        fn refresh(&self, _: &str) -> Result<Session, String> {
            Err("not used".to_string())
        }
    }

    #[test]
    fn what_a_listener_delivered_is_not_fetched_again() {
        let heard = Store::new();
        heard.keep("users/u1", &json!({ "settings": { "delayTimeOut": 9 } }));
        let database = Live { real: Counted::default(), heard: &heard };

        assert_eq!(database.get("users/u1/settings", "t").unwrap(), json!({ "delayTimeOut": 9 }));
        assert_eq!(database.get("users/u1/lists", "t").unwrap(), Value::Null);
        assert_eq!(database.real.reads.get(), 0);

        assert_eq!(database.get("users/u2", "t").unwrap(), json!("fetched"));
        heard.forget("users/u1");
        assert_eq!(database.get("users/u1/settings", "t").unwrap(), json!("fetched"));
    }

    #[test]
    fn a_write_updates_the_copy_so_it_is_not_read_back() {
        let heard = Store::new();
        heard.keep("edits/u1", &json!({ "e1": { "at": 1 }, "e2": { "at": 2 } }));
        heard.keep("users/u1", &json!({}));
        let database = Live { real: Counted::default(), heard: &heard };

        database.update("edits/u1", "t", &json!({ "e1": null })).unwrap();
        database.update("", "t", &json!({ "users/u1/device/lastSeenAt": { ".sv": "timestamp" } })).unwrap();

        assert_eq!(database.get("edits/u1", "t").unwrap(), json!({ "e2": { "at": 2 } }));
        assert!(heard.read("users/u1/device/lastSeenAt").unwrap().as_u64().is_some());
    }

    #[test]
    fn my_own_record_is_fetched_once_and_again_only_after_a_change() {
        let heard = Store::new();
        heard.own(Some("u1"));
        let database = Live { real: Counted::default(), heard: &heard };
        database.get("partnerships/u1", "t").unwrap();
        database.get("partnerships/u1", "t").unwrap();
        assert_eq!(database.real.reads.get(), 1);

        heard.changed_by_others("u1");
        database.get("partnerships/u1", "t").unwrap();
        assert_eq!(database.real.reads.get(), 2);

        database.get("partnerships/someone", "t").unwrap();
        database.get("partnerships/someone", "t").unwrap();
        assert_eq!(database.real.reads.get(), 4);
    }

    #[test]
    fn which_pc_holds_the_account_is_always_asked() {
        let heard = Store::new();
        heard.own(Some("u1"));
        heard.keep("users/u1", &json!({ "device": { "id": "this" } }));
        let database = Live { real: Counted::default(), heard: &heard };

        assert_eq!(database.get("users/u1/device", "t").unwrap(), json!("fetched"));

        assert_eq!(database.real.reads.get(), 1);
        assert_eq!(database.get("users/u1", "t").unwrap(), json!({ "device": "fetched" }));
    }

    #[test]
    fn a_list_changed_entry_by_entry_still_reads_as_a_list() {
        let heard = Store::new();
        heard.keep("users/u1", &json!({ "lists": { "blockedWebsites": { "0": "a.com", "1": "b.com" } } }));
        let database = Live { real: Counted::default(), heard: &heard };

        assert_eq!(database.get("users/u1/lists/blockedWebsites", "t").unwrap(), json!(["a.com", "b.com"]));
    }
}
